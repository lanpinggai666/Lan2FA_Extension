/**
 * Lan2FA Manifest V3 Stateless Background Service Worker.
 *
 * Security & Architecture Guarantees:
 * - Persistent encrypted ciphertexts & settings live in chrome.storage.local (with AES-GCM AAD).
 * - Unlocked session secrets & vault cache live STRICTLY in memory-only chrome.storage.session
 *   (TRUSTED_CONTEXTS only, never written to disk IndexedDB; cleared on lock and browser exit).
 * - App Lock protects BOTH the 2FA vault AND cloud sync credentials (OAuth tokens / API Key / vaultKey).
 * - Strict sender validation (sender.id + extension origin + non-opaque content origin).
 * - Content scripts operate under least privilege: ONLY matched-domain codes, NEVER full vault dump,
 *   NEVER refreshing auto-lock activity on passive page scans, and NEVER broadcasting OTPs across frames.
 */

import {
  APP_LOCK_KDF_ITERATIONS,
  base64ToBytes,
  bytesToBase64,
  decryptJsonWithAesKey,
  decryptLanp,
  encryptJsonWithAesKey,
  encryptLanp,
  exportVaultBundleJson,
  hashAppPassword,
  importPbkdf2BaseKey,
  LEGACY_APP_LOCK_KDF_ITERATIONS,
  LEGACY_MIN_PASSWORD_LENGTH,
  maxLockMode,
  MIN_PASSWORD_LENGTH,
  normalizeLockMode,
  parseVaultBundleJson,
  verifyAppPassword
} from '../lib/crypto-lanp.js';
import { deleteStoredKey, getOrCreateDeviceAesKey, KEY_IDS } from '../lib/key-store.js';
import {
  computeDedupKey,
  formatCodeForDisplay,
  generateOtpCode,
  generateUuidV4,
  getRemainingSeconds,
  isValidBase32,
  normalizeAccount,
  nowUnixSeconds,
  parseAnyOtpText
} from '../lib/otp.js';
import {
  getProviderIconRelativePath,
  isPublicSuffix,
  isTrustedDomainMatchTier,
  normalizeHostname,
  rankAccountsForUrl,
  scoreAccountForHostname
} from '../lib/providers-domains.js';
import {
  checkServerHealth,
  normalizeServerUrl,
  resolveServerBaseUrl,
  revokeSession,
  runWebOAuthLogin,
  SYNC_CONFIG,
  SYNC_STATUS,
  syncVault,
  verifyConnection
} from '../lib/sync.js';

const STORAGE_KEYS = {
  SETTINGS: 'lan2fa_settings',
  VAULT_ENC: 'lan2fa_vault_enc',
  SYNC_CRED_ENC: 'lan2fa_sync_cred_enc',
  LOCK_THROTTLE: 'lan2fa_lock_throttle'
};

const SESSION_KEYS = {
  UNLOCKED: 'lan2fa_unlocked',
  LAST_ACTIVITY: 'lan2fa_last_activity',
  APP_SECRET: 'lan2fa_session_app_secret',
  SYNC_SECRET: 'lan2fa_session_sync_secret',
  VAULT_CACHE: 'lan2fa_session_vault_cache',
  PENDING_QR_IMAGE: 'lan2fa_pending_qr_image',
  LAST_FOCUSED_FRAME: 'lan2fa_last_focused_frame'
};

const AAD_CONTEXTS = {
  VAULT: 'lan2fa:vault:v2',
  SYNC_CRED: 'lan2fa:sync_cred:v2'
};

const ALARMS = {
  AUTO_LOCK: 'lan2fa-auto-lock',
  PERIODIC_SYNC: 'lan2fa-periodic-sync'
};

const MENU_IDS = {
  FILL_OTP: 'lan2fa-fill-otp',
  SCAN_QR: 'lan2fa-scan-qr',
  OPEN_SIDEPANEL: 'lan2fa-open-sidepanel'
};

const VALID_THEMES = new Set(['system', 'light', 'dark']);
const VALID_AUTO_LOCK_MINUTES = new Set([0, 1, 5, 15, 30]);
const FOCUS_TRACK_TTL_MS = 5 * 60 * 1000;

// In-flight serialization queue (ephemeral concurrency guard; no business state cached here)
let vaultOpQueue = Promise.resolve();
function withVaultMutex(fn) {
  const prev = vaultOpQueue;
  let release;
  vaultOpQueue = new Promise((resolve) => {
    release = resolve;
  });
  return (async () => {
    try {
      await prev;
      return await fn();
    } finally {
      release();
    }
  })();
}

async function ensureSessionAccessLevel() {
  try {
    if (chrome.storage?.session?.setAccessLevel) {
      await chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    }
  } catch {
    // Ignore on browsers where setAccessLevel is unavailable
  }
}

/**
 * Purge legacy disk-backed PBKDF2 CryptoKeys from IndexedDB (migrated to RAM-only storage.session).
 */
async function purgeLegacyDiskPbkdf2Keys() {
  try {
    await deleteStoredKey(KEY_IDS.SESSION_APP_PBKDF2);
    await deleteStoredKey(KEY_IDS.SYNC_PBKDF2);
  } catch {
    // Ignore IndexedDB cleanup errors
  }
}

ensureSessionAccessLevel();

function defaultSettings() {
  return {
    theme: 'system', // 'system' | 'light' | 'dark'
    hideCodes: false,
    showNextCode: true,
    copyWithoutSpaces: true,
    autoSubmit: false,
    trustedAutofillEnabled: false,
    trustedSites: [],
    lockEnabled: false,
    passwordSaltHex: '',
    passwordHashHex: '',
    passwordKdfIterations: LEGACY_APP_LOCK_KDF_ITERATIONS,
    autoLockMinutes: 5, // 0 = browser session only, 1 / 5 / 15 / 30 = idle minutes
    syncEnabled: false,
    syncProviderMode: 0, // 0 = Official, 1 = SelfHosted
    syncAuthMode: 0, // 0 = OAuth PKCE, 1 = API Key
    syncServerUrl: '',
    syncOAuthClientId: '',
    syncAccountEmail: '',
    syncDeviceId: generateUuidV4(),
    syncAutoEnabled: true,
    syncRemoteLockMode: 'none',
    syncOtherDevicesLockMode: 'none',
    syncLastRevision: 0,
    syncLastTime: 0,
    syncLastError: ''
  };
}

function sanitizeSettingsForUi(settings) {
  return {
    ...settings,
    passwordSaltHex: '',
    passwordHashHex: '',
    hasAppPassword: Boolean(settings.passwordHashHex)
  };
}

function isAllowedContentUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  try {
    const u = new URL(rawUrl);
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function areSameOrigin(urlA, urlB) {
  try {
    const a = new URL(urlA);
    const b = new URL(urlB);
    return a.origin !== 'null' && a.origin === b.origin;
  } catch {
    return false;
  }
}

// ============================================================================
// Password Brute-Force Throttling (Exponential Backoff)
// ============================================================================

async function checkPasswordThrottle() {
  const data = (await chrome.storage.local.get(STORAGE_KEYS.LOCK_THROTTLE))[STORAGE_KEYS.LOCK_THROTTLE];
  if (!data || !data.lockedUntilMs) return { blocked: false };
  const remainingMs = Number(data.lockedUntilMs) - Date.now();
  if (remainingMs <= 0) return { blocked: false };
  const remainingSec = Math.max(1, Math.ceil(remainingMs / 1000));
  return {
    blocked: true,
    remainingSec,
    error: `密码尝试次数过多，请 ${remainingSec} 秒后重试`
  };
}

async function recordPasswordFailure() {
  const data = (await chrome.storage.local.get(STORAGE_KEYS.LOCK_THROTTLE))[STORAGE_KEYS.LOCK_THROTTLE] || {};
  const failedAttempts = (Number(data.failedAttempts) || 0) + 1;
  let cooldownSec = 0;
  if (failedAttempts === 5) cooldownSec = 5;
  else if (failedAttempts === 6) cooldownSec = 15;
  else if (failedAttempts === 7) cooldownSec = 30;
  else if (failedAttempts === 8) cooldownSec = 60;
  else if (failedAttempts >= 9) cooldownSec = 300;
  const lockedUntilMs = cooldownSec > 0 ? Date.now() + cooldownSec * 1000 : 0;
  await chrome.storage.local.set({
    [STORAGE_KEYS.LOCK_THROTTLE]: { failedAttempts, lockedUntilMs }
  });
  return { failedAttempts, cooldownSec };
}

async function resetPasswordThrottle() {
  await chrome.storage.local.remove(STORAGE_KEYS.LOCK_THROTTLE);
}

async function verifyStoredAppPassword(settings, password) {
  const iters = Number(settings.passwordKdfIterations) || LEGACY_APP_LOCK_KDF_ITERATIONS;
  return verifyAppPassword(password, settings.passwordSaltHex, settings.passwordHashHex, iters);
}

// ============================================================================
// Persistent Settings & Encrypted Storage Helpers (Zero Global Business State)
// ============================================================================

async function loadSettings() {
  const data = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
  const stored = data[STORAGE_KEYS.SETTINGS];
  const merged = { ...defaultSettings(), ...(stored || {}) };
  if (!stored || !stored.syncDeviceId) {
    await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: merged });
  }
  return merged;
}

async function saveSettings(settings) {
  await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: settings });
}

function getLocalDeviceLockMode(settings) {
  return settings.lockEnabled && settings.passwordHashHex ? 'password' : 'none';
}

function getEffectiveLockMode(settings) {
  return maxLockMode(
    getLocalDeviceLockMode(settings),
    maxLockMode(settings.syncRemoteLockMode, settings.syncOtherDevicesLockMode)
  );
}

async function getSessionAppKey() {
  const sess = await chrome.storage.session.get(SESSION_KEYS.APP_SECRET);
  const secret = sess[SESSION_KEYS.APP_SECRET];
  if (typeof secret !== 'string' || secret.length === 0) return null;
  return importPbkdf2BaseKey(secret);
}

async function getSessionSyncKey(settings) {
  const sess = await chrome.storage.session.get(SESSION_KEYS.SYNC_SECRET);
  const syncSecret = sess[SESSION_KEYS.SYNC_SECRET];
  if (typeof syncSecret === 'string' && syncSecret.length > 0) {
    return importPbkdf2BaseKey(syncSecret);
  }
  if (settings.lockEnabled) {
    return getSessionAppKey();
  }
  return null;
}

async function isVaultLocked(settings) {
  if (!settings.lockEnabled || !settings.passwordHashHex) return false;
  const sess = await chrome.storage.session.get([
    SESSION_KEYS.UNLOCKED,
    SESSION_KEYS.LAST_ACTIVITY,
    SESSION_KEYS.APP_SECRET
  ]);
  if (!sess[SESSION_KEYS.UNLOCKED] || typeof sess[SESSION_KEYS.APP_SECRET] !== 'string' || !sess[SESSION_KEYS.APP_SECRET]) {
    await purgeLegacyDiskPbkdf2Keys();
    return true;
  }
  const idleMin = Number(settings.autoLockMinutes) || 0;
  if (idleMin > 0 && sess[SESSION_KEYS.LAST_ACTIVITY]) {
    const elapsedMs = Date.now() - Number(sess[SESSION_KEYS.LAST_ACTIVITY]);
    if (elapsedMs >= idleMin * 60 * 1000) {
      await performLock();
      return true;
    }
  }
  return false;
}

async function touchSessionActivity(settings) {
  if (!settings.lockEnabled) return;
  const sess = await chrome.storage.session.get(SESSION_KEYS.UNLOCKED);
  if (sess[SESSION_KEYS.UNLOCKED]) {
    await chrome.storage.session.set({ [SESSION_KEYS.LAST_ACTIVITY]: Date.now() });
  }
}

async function writeSessionVaultCache(vaultData) {
  await chrome.storage.session.set({ [SESSION_KEYS.VAULT_CACHE]: vaultData });
}

async function readSessionVaultCache() {
  const sess = await chrome.storage.session.get(SESSION_KEYS.VAULT_CACHE);
  const cached = sess[SESSION_KEYS.VAULT_CACHE];
  if (!cached || !Array.isArray(cached.accounts)) return null;
  return cached;
}

async function performLock() {
  await chrome.storage.session.clear();
  await purgeLegacyDiskPbkdf2Keys();
  await broadcastVaultStateChanged(true);
}

/**
 * Load decrypted vault ({ accounts, tombstones }). Throws if locked.
 */
async function loadVault(settings) {
  if (await isVaultLocked(settings)) {
    throw new Error('VAULT_LOCKED');
  }

  const stored = (await chrome.storage.local.get(STORAGE_KEYS.VAULT_ENC))[STORAGE_KEYS.VAULT_ENC];
  if (!stored) {
    return { accounts: [], tombstones: [] };
  }

  if (settings.lockEnabled && settings.passwordHashHex) {
    const cached = await readSessionVaultCache();
    if (cached && Array.isArray(cached.accounts)) {
      return {
        accounts: cached.accounts.map((a) => normalizeAccount(a)),
        tombstones: Array.isArray(cached.tombstones) ? cached.tombstones : []
      };
    }
    if (stored.mode === 'lanp' && stored.b64) {
      const appKey = await getSessionAppKey();
      if (!(appKey instanceof CryptoKey)) {
        throw new Error('VAULT_LOCKED');
      }
      const plainJson = await decryptLanp(base64ToBytes(stored.b64), appKey);
      const bundle = parseVaultBundleJson(plainJson);
      const vault = { accounts: bundle.accounts, tombstones: bundle.tombstones };
      await writeSessionVaultCache(vault);
      return vault;
    }
  }

  if (stored.mode === 'device_aes' && stored.iv && stored.ct) {
    const devKey = await getOrCreateDeviceAesKey(KEY_IDS.DEVICE_VAULT_AES);
    const parsed = await decryptJsonWithAesKey(stored, devKey, AAD_CONTEXTS.VAULT);
    if (parsed && Array.isArray(parsed.accounts)) {
      return {
        accounts: parsed.accounts.map((a) => normalizeAccount(a)),
        tombstones: Array.isArray(parsed.tombstones) ? parsed.tombstones : []
      };
    }
  }

  return { accounts: [], tombstones: [] };
}

/**
 * Persist vault strictly encrypted in chrome.storage.local.
 */
async function saveVault(settings, accounts, tombstones) {
  const cleanVault = {
    accounts: (accounts || []).map((a) => normalizeAccount(a)),
    tombstones: Array.isArray(tombstones) ? tombstones : []
  };

  if (settings.lockEnabled && settings.passwordHashHex) {
    const appKey = await getSessionAppKey();
    if (!(appKey instanceof CryptoKey)) {
      throw new Error('VAULT_LOCKED');
    }
    const json = exportVaultBundleJson(cleanVault.accounts, cleanVault.tombstones, 'password');
    const lanpBytes = await encryptLanp(json, appKey);
    await chrome.storage.local.set({
      [STORAGE_KEYS.VAULT_ENC]: {
        mode: 'lanp',
        b64: bytesToBase64(lanpBytes)
      }
    });
    await writeSessionVaultCache(cleanVault);
  } else {
    const devKey = await getOrCreateDeviceAesKey(KEY_IDS.DEVICE_VAULT_AES);
    const enc = await encryptJsonWithAesKey(cleanVault, devKey, AAD_CONTEXTS.VAULT);
    await chrome.storage.local.set({
      [STORAGE_KEYS.VAULT_ENC]: {
        mode: 'device_aes',
        ...enc
      }
    });
  }
}

function emptyCredentials() {
  return { accessToken: '', refreshToken: '', tokenExpiresAt: 0, apiKey: '', vaultKey: '' };
}

function normalizeCredentials(parsed) {
  return {
    accessToken: String(parsed?.accessToken || ''),
    refreshToken: String(parsed?.refreshToken || ''),
    tokenExpiresAt: Number(parsed?.tokenExpiresAt) || 0,
    apiKey: String(parsed?.apiKey || ''),
    vaultKey: String(parsed?.vaultKey || '')
  };
}

async function loadSyncCredentials(settings) {
  const stored = (await chrome.storage.local.get(STORAGE_KEYS.SYNC_CRED_ENC))[STORAGE_KEYS.SYNC_CRED_ENC];
  if (!stored) return emptyCredentials();

  try {
    if (stored.mode === 'lanp' && stored.b64) {
      if (settings && (await isVaultLocked(settings))) {
        return emptyCredentials();
      }
      const appKey = await getSessionAppKey();
      if (!(appKey instanceof CryptoKey)) return emptyCredentials();
      const plainJson = await decryptLanp(base64ToBytes(stored.b64), appKey);
      return normalizeCredentials(JSON.parse(plainJson));
    }

    if (stored.iv && stored.ct) {
      const credKey = await getOrCreateDeviceAesKey(KEY_IDS.DEVICE_CRED_AES);
      const parsed = await decryptJsonWithAesKey(stored, credKey, AAD_CONTEXTS.SYNC_CRED);
      const cred = normalizeCredentials(parsed);
      // Transparently migrate legacy device_aes sync creds to App-Lock .lanp when App Lock is enabled & unlocked
      if (settings?.lockEnabled && settings?.passwordHashHex && !(await isVaultLocked(settings))) {
        if (cred.accessToken || cred.apiKey || cred.refreshToken || cred.vaultKey) {
          await saveSyncCredentials(cred, settings);
        }
      }
      return cred;
    }
  } catch {
    return emptyCredentials();
  }
  return emptyCredentials();
}

async function saveSyncCredentials(cred, settings) {
  const clean = normalizeCredentials(cred);
  if (settings?.lockEnabled && settings?.passwordHashHex) {
    const appKey = await getSessionAppKey();
    if (!(appKey instanceof CryptoKey)) {
      throw new Error('VAULT_LOCKED');
    }
    const lanpBytes = await encryptLanp(JSON.stringify(clean), appKey);
    await chrome.storage.local.set({
      [STORAGE_KEYS.SYNC_CRED_ENC]: {
        mode: 'lanp',
        b64: bytesToBase64(lanpBytes)
      }
    });
    return;
  }

  const credKey = await getOrCreateDeviceAesKey(KEY_IDS.DEVICE_CRED_AES);
  const enc = await encryptJsonWithAesKey(clean, credKey, AAD_CONTEXTS.SYNC_CRED);
  await chrome.storage.local.set({
    [STORAGE_KEYS.SYNC_CRED_ENC]: {
      mode: 'device_aes',
      ...enc
    }
  });
}

async function clearSyncCredentials() {
  await chrome.storage.local.remove(STORAGE_KEYS.SYNC_CRED_ENC);
  await chrome.storage.session.remove(SESSION_KEYS.SYNC_SECRET);
  await purgeLegacyDiskPbkdf2Keys();
}

async function broadcastVaultStateChanged(locked) {
  try {
    await chrome.runtime.sendMessage({ type: 'VAULT_STATE_CHANGED', locked });
  } catch {
    // No open popup/sidepanel listeners
  }
}

// ============================================================================
// Alarms & Context Menu Setup
// ============================================================================

async function ensureAlarms() {
  const existingAutoLock = await chrome.alarms.get(ALARMS.AUTO_LOCK);
  if (!existingAutoLock) {
    await chrome.alarms.create(ALARMS.AUTO_LOCK, { periodInMinutes: 1 });
  }
  const existingSync = await chrome.alarms.get(ALARMS.PERIODIC_SYNC);
  if (!existingSync) {
    await chrome.alarms.create(ALARMS.PERIODIC_SYNC, { periodInMinutes: 15 });
  }
}

async function setupContextMenus() {
  try {
    await chrome.contextMenus.removeAll();
    chrome.contextMenus.create({
      id: MENU_IDS.FILL_OTP,
      title: '使用 Lan2FA 填入验证码',
      contexts: ['editable']
    });
    chrome.contextMenus.create({
      id: MENU_IDS.SCAN_QR,
      title: '使用 Lan2FA 识别当前页二维码',
      contexts: ['page', 'image']
    });
    chrome.contextMenus.create({
      id: MENU_IDS.OPEN_SIDEPANEL,
      title: '打开 Lan2FA 侧边栏',
      contexts: ['page']
    });
  } catch (err) {
    console.error('[Lan2FA] contextMenus setup error:', err);
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  await ensureSessionAccessLevel();
  await purgeLegacyDiskPbkdf2Keys();
  await loadSettings();
  await setupContextMenus();
  await ensureAlarms();
});

chrome.runtime.onStartup.addListener(async () => {
  await ensureSessionAccessLevel();
  await purgeLegacyDiskPbkdf2Keys();
  await setupContextMenus();
  await ensureAlarms();
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === ALARMS.AUTO_LOCK) {
    const settings = await loadSettings();
    await isVaultLocked(settings); // automatically locks if idle timeout exceeded
  } else if (alarm.name === ALARMS.PERIODIC_SYNC) {
    await withVaultMutex(async () => {
      const settings = await loadSettings();
      if (!settings.syncEnabled || !settings.syncAutoEnabled) return;
      if (await isVaultLocked(settings)) return;
      await runSyncInternal(settings, { silent: true });
    });
  }
});

// ============================================================================
// Sync Orchestration
// ============================================================================

async function runSyncInternal(settings, options = {}) {
  if (!settings.syncEnabled) {
    return { ok: false, status: SYNC_STATUS.AUTH_FAILED, errorMessage: '云同步未启用' };
  }
  const server = resolveServerBaseUrl(settings);
  if (!server.ok) {
    return { ok: false, status: SYNC_STATUS.INVALID_SERVER_URL, errorMessage: server.error };
  }

  // Verify host permission for self-hosted servers
  const hasPerm = await chrome.permissions.contains({ origins: [server.originPattern] });
  if (!hasPerm) {
    return {
      ok: false,
      status: 'HOST_PERMISSION_REQUIRED',
      originPattern: server.originPattern,
      errorMessage: `需要授予访问 ${server.origin} 的网络权限`
    };
  }

  const cred = await loadSyncCredentials(settings);
  if (!cred.accessToken && !cred.apiKey) {
    return { ok: false, status: SYNC_STATUS.AUTH_FAILED, errorMessage: '缺少同步身份凭证，请重新登录' };
  }

  const vault = await loadVault(settings);
  const clientId =
    settings.syncProviderMode === 0
      ? SYNC_CONFIG.OFFICIAL_CLIENT_ID
      : settings.syncOAuthClientId || SYNC_CONFIG.DEFAULT_SELF_HOSTED_CLIENT_ID;

  const cachedKey = await getSessionSyncKey(settings);

  const res = await syncVault({
    serverBaseUrl: server.url,
    authMode: settings.syncAuthMode,
    cred,
    clientId,
    deviceId: settings.syncDeviceId,
    localDeviceLockMode: getLocalDeviceLockMode(settings),
    knownRemoteLockMode: settings.syncRemoteLockMode,
    knownRevision: settings.syncLastRevision,
    forcePush: Boolean(options.forcePush),
    allowDowngrade: Boolean(options.allowDowngrade),
    cachedSyncKey: cachedKey,
    overrideDecryptKey: options.overrideDecryptKey || null,
    overrideEncryptKey: options.overrideEncryptKey || null,
    localAccounts: vault.accounts,
    localTombstones: vault.tombstones
  });

  if (res.credUpdated) {
    await saveSyncCredentials(cred, settings);
  }

  if (res.remoteLockMode && res.status !== SYNC_STATUS.LOCK_DOWNGRADE_BLOCKED) {
    settings.syncRemoteLockMode = options.allowDowngrade
      ? normalizeLockMode(res.remoteLockMode)
      : maxLockMode(settings.syncRemoteLockMode, res.remoteLockMode);
  }
  if (res.otherDevicesLockMode) {
    settings.syncOtherDevicesLockMode = normalizeLockMode(res.otherDevicesLockMode);
  }

  if (res.status === SYNC_STATUS.OK) {
    if (res.localChanged) {
      await saveVault(settings, res.mergedAccounts, res.mergedTombstones);
    }
    settings.syncLastRevision = res.newRevision;
    settings.syncLastTime = nowUnixSeconds();
    settings.syncLastError = '';
    await saveSettings(settings);
    await broadcastVaultStateChanged(false);
    return { ok: true, ...res };
  }

  // Always surface security downgrade blocks even during silent background sync
  if (!options.silent || res.status === SYNC_STATUS.LOCK_DOWNGRADE_BLOCKED) {
    settings.syncLastError = res.errorMessage || '';
    await saveSettings(settings);
  }
  return { ok: false, ...res };
}

async function triggerAutoSyncIfEnabled(settings) {
  if (!settings.syncEnabled || !settings.syncAutoEnabled) return;
  try {
    await runSyncInternal(settings, { silent: true });
  } catch {
    // Non-blocking background sync failure
  }
}

// ============================================================================
// Safe Metadata / Live OTP Projection for Content Scripts (Least Privilege)
// ============================================================================

function toPublicAccountMeta(account, score = 0, tier = 'none', isDark = false) {
  return {
    id: account.id,
    issuer: account.issuer || account.account || '未命名',
    account: account.issuer ? account.account : '',
    type: account.type,
    digits: account.digits,
    period: account.period,
    isSteam: Boolean(account.isSteam),
    isFavorite: Boolean(account.isFavorite),
    colorHex: account.colorHex || '#0078D4',
    iconPath: getProviderIconRelativePath(account, isDark),
    matchScore: score,
    matchTier: tier
  };
}

/**
 * Build strictly domain-matched OTP metadata/codes for a content script frame.
 * Security guarantees:
 * - NEVER refreshes idle auto-lock activity (prevents untrusted webpages from keeping vault unlocked).
 * - NEVER returns unmatched accounts (`others`) to untrusted webpage renderer processes.
 * - ONLY returns accounts matched via verified domain tiers (exact/subdomain/provider/issuer_domain).
 */
async function buildContentMatches(pageUrl, { includeCodes = false, isDark = false } = {}) {
  const settings = await loadSettings();
  const locked = await isVaultLocked(settings);
  const host = normalizeHostname(pageUrl);
  const isTrustedSite =
    Boolean(settings.trustedAutofillEnabled) &&
    Boolean(host) &&
    Array.isArray(settings.trustedSites) &&
    settings.trustedSites.some((d) => normalizeHostname(d) === host);

  if (locked) {
    return {
      ok: true,
      locked: true,
      theme: settings.theme,
      host,
      isTrustedSite: false,
      autoSubmit: false,
      matched: [],
      others: []
    };
  }

  const vault = await loadVault(settings);
  const { matched } = rankAccountsForUrl(vault.accounts, pageUrl);
  const trustedMatched = matched.filter((m) => isTrustedDomainMatchTier(m.tier));
  const nowSec = nowUnixSeconds();
  const nowDouble = Date.now() / 1000;

  const matchedOut = [];
  for (const m of trustedMatched) {
    const meta = toPublicAccountMeta(m.account, m.score, m.tier, isDark);
    if (includeCodes) {
      const code = await generateOtpCode(m.account, nowSec, 0);
      meta.code = code;
      meta.displayCode = formatCodeForDisplay(code, m.account.isSteam);
      meta.remaining = m.account.type === 'totp' ? getRemainingSeconds(m.account.period, nowDouble) : null;
    }
    matchedOut.push(meta);
  }

  return {
    ok: true,
    locked: false,
    theme: settings.theme,
    host,
    isTrustedSite,
    autoSubmit: Boolean(settings.autoSubmit),
    totalCount: vault.accounts.length,
    matched: matchedOut,
    others: []
  };
}

/**
 * Preview OTP code without advancing HOTP counter yet (prevents desync if target tab fill fails).
 * When requiredFrameUrl is provided, enforces strict domain match for content-script requests.
 */
async function previewAccountCodeForFill(accountId, requiredFrameUrl = null) {
  const settings = await loadSettings();
  if (await isVaultLocked(settings)) {
    return { ok: false, locked: true, error: 'Lan2FA 已锁定，请先解锁' };
  }
  const vault = await loadVault(settings);
  const acc = vault.accounts.find((a) => a.id === accountId);
  if (!acc) {
    return { ok: false, error: '未找到指定账户' };
  }
  if (requiredFrameUrl !== null) {
    const match = scoreAccountForHostname(acc, requiredFrameUrl);
    if (!isTrustedDomainMatchTier(match.tier)) {
      return { ok: false, error: '当前网站与所选 2FA 账户域名不匹配' };
    }
  }
  const code = await generateOtpCode(acc, nowUnixSeconds(), 0);
  if (!code) {
    return { ok: false, error: '验证码计算失败' };
  }
  return {
    ok: true,
    account: acc,
    code,
    isHotp: acc.type === 'hotp',
    displayTitle: acc.issuer || acc.account || 'Lan2FA',
    autoSubmit: Boolean(settings.autoSubmit)
  };
}

/**
 * Persist HOTP counter increment AFTER a fill is confirmed (or consumed by explicit click).
 */
async function commitHotpIncrement(accountId) {
  const settings = await loadSettings();
  if (await isVaultLocked(settings)) return;
  await touchSessionActivity(settings);
  const vault = await loadVault(settings);
  const idx = vault.accounts.findIndex((a) => a.id === accountId);
  if (idx === -1 || vault.accounts[idx].type !== 'hotp') return;
  vault.accounts[idx].counter = (Number(vault.accounts[idx].counter) || 0) + 1;
  vault.accounts[idx].updatedAt = nowUnixSeconds();
  await saveVault(settings, vault.accounts, vault.tombstones);
  await triggerAutoSyncIfEnabled(settings);
}

/**
 * Resolve a SINGLE verified target frameId for tab-wide fill commands (Popup Fill / Alt+Shift+2).
 * NEVER returns undefined (which would broadcast OTP codes to all cross-origin iframes).
 */
async function resolveTargetFrameForTab(tab, accountForMatch = null) {
  const topUrl = tab?.url || '';
  const sess = await chrome.storage.session.get(SESSION_KEYS.LAST_FOCUSED_FRAME);
  const focused = sess[SESSION_KEYS.LAST_FOCUSED_FRAME];

  if (
    focused &&
    focused.tabId === tab?.id &&
    Date.now() - Number(focused.at || 0) <= FOCUS_TRACK_TTL_MS &&
    typeof focused.frameId === 'number' &&
    focused.frameId !== 0 &&
    focused.origin !== 'null' &&
    isAllowedContentUrl(focused.frameUrl)
  ) {
    const sameOriginAsTop = areSameOrigin(topUrl, focused.frameUrl);
    const frameMatchesAccount =
      accountForMatch &&
      isTrustedDomainMatchTier(scoreAccountForHostname(accountForMatch, focused.frameUrl).tier);
    if (sameOriginAsTop || frameMatchesAccount) {
      return { frameId: focused.frameId, frameUrl: focused.frameUrl };
    }
  }

  return { frameId: 0, frameUrl: topUrl };
}

// ============================================================================
// Commands (Alt+Shift+2) & Context Menus
// ============================================================================

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== 'fill-otp') return;
  try {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (!tab?.id || !tab.url) return;
    await triggerTabFillCommand(tab, undefined, undefined);
  } catch (err) {
    console.error('[Lan2FA] command fill-otp error:', err);
  }
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab?.id) return;
  try {
    if (info.menuItemId === MENU_IDS.FILL_OTP) {
      const targetFrameId = typeof info.frameId === 'number' ? info.frameId : 0;
      const targetUrl = info.frameUrl || tab.url || '';
      await triggerTabFillCommand(tab, targetUrl, targetFrameId);
    } else if (info.menuItemId === MENU_IDS.OPEN_SIDEPANEL) {
      await chrome.sidePanel.open({ windowId: tab.windowId });
    } else if (info.menuItemId === MENU_IDS.SCAN_QR) {
      const settings = await loadSettings();
      if (!(await isVaultLocked(settings))) {
        // Context menu click activates activeTab -> captureVisibleTab works immediately
        const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, { format: 'png' });
        await chrome.storage.session.set({
          [SESSION_KEYS.PENDING_QR_IMAGE]: { dataUrl, capturedAt: Date.now() }
        });
      }
      await chrome.sidePanel.open({ windowId: tab.windowId });
    }
  } catch (err) {
    console.error('[Lan2FA] contextMenu action error:', err);
  }
});

async function triggerTabFillCommand(tab, explicitPageUrl, explicitFrameId) {
  const settings = await loadSettings();
  const locked = await isVaultLocked(settings);

  let targetFrameId;
  let targetUrl;
  if (typeof explicitFrameId === 'number') {
    targetFrameId = explicitFrameId;
    targetUrl = explicitPageUrl || tab.url || '';
  } else {
    const resolved = await resolveTargetFrameForTab(tab, null);
    targetFrameId = resolved.frameId;
    targetUrl = resolved.frameUrl;
  }

  if (!isAllowedContentUrl(targetUrl)) return;

  const sendToFrame = async (payload, frameId = targetFrameId) => {
    try {
      return await chrome.tabs.sendMessage(tab.id, payload, { frameId });
    } catch {
      return null;
    }
  };

  if (locked) {
    await sendToFrame({ type: 'CS_SHOW_UNLOCK_PROMPT' });
    return;
  }

  const vault = await loadVault(settings);
  const { matched } = rankAccountsForUrl(vault.accounts, targetUrl);
  const trustedMatched = matched.filter((m) => isTrustedDomainMatchTier(m.tier));

  if (trustedMatched.length === 1) {
    const preview = await previewAccountCodeForFill(trustedMatched[0].account.id, targetUrl);
    if (preview.ok) {
      const fillResp = await sendToFrame({
        type: 'CS_DIRECT_FILL',
        code: preview.code,
        title: preview.displayTitle,
        autoSubmit: preview.autoSubmit,
        allowFocusedFallback: true
      });
      if (fillResp?.filled) {
        await touchSessionActivity(settings);
        if (preview.isHotp) {
          await withVaultMutex(() => commitHotpIncrement(preview.account.id));
        }
        return;
      }
      // If a focused subframe closed/had no target, fall back ONLY to top-level frame (0) when same-origin
      if (targetFrameId !== 0 && areSameOrigin(tab.url || '', targetUrl)) {
        const topResp = await sendToFrame(
          {
            type: 'CS_DIRECT_FILL',
            code: preview.code,
            title: preview.displayTitle,
            autoSubmit: preview.autoSubmit,
            allowFocusedFallback: isTrustedDomainMatchTier(
              scoreAccountForHostname(preview.account, tab.url || '').tier
            )
          },
          0
        );
        if (topResp?.filled) {
          await touchSessionActivity(settings);
          if (preview.isHotp) {
            await withVaultMutex(() => commitHotpIncrement(preview.account.id));
          }
          return;
        }
      }
      return;
    }
  }

  // 0 matches or multiple matches -> open compact in-page Fluent picker strictly in targetFrameId
  await sendToFrame({
    type: 'CS_OPEN_PICKER',
    allowFocusedFallback: trustedMatched.length > 0
  });
}

// ============================================================================
// Sync-Turn Permission Helper (MV3 Rule #20: NO await before permissions.request!)
// ============================================================================

function validateHttpsOriginPatternSync(rawOrigin) {
  const norm = normalizeServerUrl(rawOrigin);
  if (!norm.ok) return null;
  if (!norm.originPattern.startsWith('https://')) return null;
  return norm.originPattern;
}

// ============================================================================
// Message Router (Strict Sender Verification + Least Privilege)
// ============================================================================

function classifySender(sender) {
  if (!sender || sender.id !== chrome.runtime.id) {
    return 'untrusted';
  }
  const extPrefix = chrome.runtime.getURL('');
  if (typeof sender.url === 'string' && sender.url.startsWith(extPrefix)) {
    return 'extension_ui';
  }
  if (sender.tab) {
    return 'content_script';
  }
  return 'untrusted';
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== 'string') {
    return false;
  }

  const senderKind = classifySender(sender);
  if (senderKind === 'untrusted') {
    sendResponse({ ok: false, error: '未授权的调用来源' });
    return false;
  }

  // CRITICAL MV3 RULE: Call chrome.permissions.request() synchronously BEFORE any await
  if (message.type === 'REQUEST_HOST_PERMISSION' && senderKind === 'extension_ui') {
    const pattern = validateHttpsOriginPatternSync(message.serverUrl || message.originPattern);
    if (!pattern) {
      sendResponse({ ok: false, granted: false, error: '自部署同步服务器必须为有效的 HTTPS 地址' });
      return false;
    }
    const reqPromise = chrome.permissions.request({ origins: [pattern] });
    (async () => {
      try {
        const granted = await reqPromise;
        sendResponse({ ok: true, granted: Boolean(granted), originPattern: pattern });
      } catch (err) {
        sendResponse({ ok: false, granted: false, error: err?.message || '权限请求失败' });
      }
    })();
    return true;
  }

  // Handle all other messages asynchronously
  (async () => {
    try {
      const response =
        senderKind === 'content_script'
          ? await handleContentScriptMessage(message, sender)
          : await handleExtensionUiMessage(message);
      sendResponse(response);
    } catch (err) {
      console.error('[Lan2FA] onMessage error:', message.type, err);
      sendResponse({ ok: false, error: err?.message || '操作失败' });
    }
  })();

  return true; // Keeps message channel open for async sendResponse
});

/**
 * Restricted handler for Content Scripts (NEVER exposes Base32 secrets or unmatched accounts).
 */
async function handleContentScriptMessage(message, sender) {
  const frameUrl = sender.url || '';
  if (sender.origin === 'null' || !isAllowedContentUrl(frameUrl)) {
    return { ok: false, error: '不受信任的页面来源' };
  }

  switch (message.type) {
    case 'CS_REPORT_FOCUS': {
      if (typeof sender.tab?.id === 'number') {
        await chrome.storage.session.set({
          [SESSION_KEYS.LAST_FOCUSED_FRAME]: {
            tabId: sender.tab.id,
            frameId: typeof sender.frameId === 'number' ? sender.frameId : 0,
            frameUrl,
            origin: sender.origin || '',
            at: Date.now()
          }
        });
      }
      return { ok: true };
    }

    case 'CS_GET_MATCHES':
      return buildContentMatches(frameUrl, {
        includeCodes: false,
        isDark: Boolean(message.isDark)
      });

    case 'CS_GET_LIVE_CODES':
      return buildContentMatches(frameUrl, {
        includeCodes: true,
        isDark: Boolean(message.isDark)
      });

    case 'CS_CONSUME_FILL': {
      const accountId = String(message.accountId || '');
      const preview = await previewAccountCodeForFill(accountId, frameUrl);
      if (!preview.ok) return preview;
      const settings = await loadSettings();
      await touchSessionActivity(settings);
      if (preview.isHotp) {
        await withVaultMutex(() => commitHotpIncrement(accountId));
      }
      return {
        ok: true,
        code: preview.code,
        displayTitle: preview.displayTitle,
        autoSubmit: preview.autoSubmit
      };
    }

    case 'CS_OPEN_UNLOCK': {
      const url = chrome.runtime.getURL('popup/popup.html?mode=unlock');
      await chrome.windows.create({
        url,
        type: 'popup',
        width: 396,
        height: 500,
        focused: true
      });
      return { ok: true };
    }

    default:
      return { ok: false, error: '不允许的请求类型' };
  }
}

/**
 * Validate and sanitize settings patch fields.
 */
function applyValidatedSettingsPatch(settings, patch) {
  if (!patch || typeof patch !== 'object') return;
  if ('theme' in patch && VALID_THEMES.has(patch.theme)) {
    settings.theme = patch.theme;
  }
  for (const boolKey of [
    'hideCodes',
    'showNextCode',
    'copyWithoutSpaces',
    'autoSubmit',
    'trustedAutofillEnabled',
    'syncAutoEnabled'
  ]) {
    if (boolKey in patch) {
      settings[boolKey] = Boolean(patch[boolKey]);
    }
  }
  if ('autoLockMinutes' in patch) {
    const mins = Number(patch.autoLockMinutes);
    if (VALID_AUTO_LOCK_MINUTES.has(mins)) {
      settings.autoLockMinutes = mins;
    }
  }
  if ('trustedSites' in patch && Array.isArray(patch.trustedSites)) {
    const cleaned = new Set();
    for (const raw of patch.trustedSites.slice(0, 200)) {
      const h = normalizeHostname(String(raw || ''));
      if (h && h.includes('.') && !isPublicSuffix(h)) {
        cleaned.add(h);
      }
    }
    settings.trustedSites = Array.from(cleaned);
  }
}

/**
 * Full-privilege handler strictly for Extension Pages (Popup / Side Panel).
 */
async function handleExtensionUiMessage(message) {
  switch (message.type) {
    case 'GET_STATE': {
      const settings = await loadSettings();
      const locked = await isVaultLocked(settings);
      let accounts = [];
      let tombstones = [];
      let pendingQr = null;
      let hasSyncAuth = Boolean(settings.syncEnabled);
      let hasCachedSyncKey = false;

      if (!locked) {
        await touchSessionActivity(settings);
        const v = await loadVault(settings);
        accounts = v.accounts;
        tombstones = v.tombstones;
        const cred = await loadSyncCredentials(settings);
        hasSyncAuth = Boolean(cred.accessToken || cred.apiKey);
        hasCachedSyncKey = Boolean(await getSessionSyncKey(settings));
        pendingQr = (await chrome.storage.session.get(SESSION_KEYS.PENDING_QR_IMAGE))[
          SESSION_KEYS.PENDING_QR_IMAGE
        ];
        if (pendingQr) {
          await chrome.storage.session.remove(SESSION_KEYS.PENDING_QR_IMAGE);
        }
      }

      // Query current active tab URL (uses tabs permission, safe in both popup & sidepanel)
      let activeTabUrl = '';
      let activeTabId = null;
      let activeWindowId = null;
      try {
        const win = await chrome.windows.getLastFocused({ populate: false });
        activeWindowId = win?.id ?? null;
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        if (tab) {
          activeTabUrl = tab.url || '';
          activeTabId = tab.id ?? null;
          if (tab.windowId) activeWindowId = tab.windowId;
        }
      } catch {
        // Ignore window query failure
      }

      return {
        ok: true,
        locked,
        settings: sanitizeSettingsForUi(settings),
        effectiveLockMode: getEffectiveLockMode(settings),
        localDeviceLockMode: getLocalDeviceLockMode(settings),
        hasSyncAuth,
        hasCachedSyncKey,
        accounts,
        tombstoneCount: tombstones.length,
        activeTabUrl,
        activeTabId,
        activeWindowId,
        redirectUri: chrome.identity.getRedirectURL('callback'),
        pendingQrImage: pendingQr?.dataUrl || null
      };
    }

    case 'UNLOCK_VAULT':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        const password = String(message.password || '');
        if (!settings.lockEnabled || !settings.passwordHashHex) {
          return { ok: true };
        }
        const throttle = await checkPasswordThrottle();
        if (throttle.blocked) {
          return { ok: false, error: throttle.error };
        }
        const valid = await verifyStoredAppPassword(settings, password);
        if (!valid) {
          const fail = await recordPasswordFailure();
          const hint = fail.cooldownSec > 0 ? `（请 ${fail.cooldownSec} 秒后重试）` : '';
          return { ok: false, error: `应用锁密码错误${hint}` };
        }
        await resetPasswordThrottle();

        const pbkdf2Key = await importPbkdf2BaseKey(password);
        const stored = (await chrome.storage.local.get(STORAGE_KEYS.VAULT_ENC))[STORAGE_KEYS.VAULT_ENC];
        let vault = { accounts: [], tombstones: [] };
        if (stored?.mode === 'lanp' && stored.b64) {
          const plain = await decryptLanp(base64ToBytes(stored.b64), pbkdf2Key);
          const bundle = parseVaultBundleJson(plain);
          vault = { accounts: bundle.accounts, tombstones: bundle.tombstones };
        }
        await purgeLegacyDiskPbkdf2Keys();
        await chrome.storage.session.set({
          [SESSION_KEYS.UNLOCKED]: true,
          [SESSION_KEYS.LAST_ACTIVITY]: Date.now(),
          [SESSION_KEYS.APP_SECRET]: password,
          [SESSION_KEYS.VAULT_CACHE]: vault
        });
        // Migrate legacy device_aes sync credentials into App-Lock .lanp encryption on unlock
        await loadSyncCredentials(settings);
        await broadcastVaultStateChanged(false);
        return { ok: true };
      });

    case 'LOCK_VAULT':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (settings.lockEnabled && settings.passwordHashHex) {
          await performLock();
        }
        return { ok: true };
      });

    case 'ADD_ACCOUNT':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        const raw = message.account || {};
        if (!isValidBase32(raw.secret)) {
          return { ok: false, error: '密钥格式无效（需为至少 8 位有效 Base32 字符）' };
        }
        const acc = normalizeAccount({ ...raw, createdAt: nowUnixSeconds(), updatedAt: nowUnixSeconds() });
        const vault = await loadVault(settings);
        const dk = computeDedupKey(acc);
        if (vault.accounts.some((existing) => computeDedupKey(existing) === dk)) {
          return { ok: false, error: '该 2FA 密钥已存在，无需重复添加' };
        }
        vault.accounts.push(acc);
        await saveVault(settings, vault.accounts, vault.tombstones);
        await triggerAutoSyncIfEnabled(settings);
        return { ok: true, account: acc };
      });

    case 'UPDATE_ACCOUNT':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        const patch = message.account || {};
        const vault = await loadVault(settings);
        const idx = vault.accounts.findIndex((a) => a.id === patch.id);
        if (idx === -1) return { ok: false, error: '未找到要编辑的账户' };
        const existing = vault.accounts[idx];
        const nextSecret = patch.secret ? patch.secret : existing.secret;
        if (!isValidBase32(nextSecret)) {
          return { ok: false, error: '密钥格式无效（需为至少 8 位有效 Base32 字符）' };
        }
        const merged = normalizeAccount({
          ...existing,
          ...patch,
          id: existing.id,
          secret: nextSecret,
          createdAt: existing.createdAt,
          updatedAt: nowUnixSeconds()
        });
        vault.accounts[idx] = merged;
        await saveVault(settings, vault.accounts, vault.tombstones);
        await triggerAutoSyncIfEnabled(settings);
        return { ok: true, account: merged };
      });

    case 'DELETE_ACCOUNT':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        const id = String(message.id || '');
        const vault = await loadVault(settings);
        const next = vault.accounts.filter((a) => a.id !== id);
        if (next.length === vault.accounts.length) {
          return { ok: false, error: '账户不存在' };
        }
        const now = nowUnixSeconds();
        const tombs = vault.tombstones.filter((t) => t.id !== id);
        tombs.push({ id, deletedAt: now });
        await saveVault(settings, next, tombs);
        await triggerAutoSyncIfEnabled(settings);
        return { ok: true };
      });

    case 'TOGGLE_FAVORITE':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        const id = String(message.id || '');
        const vault = await loadVault(settings);
        const idx = vault.accounts.findIndex((a) => a.id === id);
        if (idx === -1) return { ok: false, error: '账户不存在' };
        vault.accounts[idx].isFavorite = !vault.accounts[idx].isFavorite;
        vault.accounts[idx].updatedAt = nowUnixSeconds();
        await saveVault(settings, vault.accounts, vault.tombstones);
        await triggerAutoSyncIfEnabled(settings);
        return { ok: true, isFavorite: vault.accounts[idx].isFavorite };
      });

    case 'INCREMENT_HOTP':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        const id = String(message.id || '');
        const vault = await loadVault(settings);
        const idx = vault.accounts.findIndex((a) => a.id === id);
        if (idx === -1) return { ok: false, error: '账户不存在' };
        if (vault.accounts[idx].type !== 'hotp') return { ok: false, error: '非 HOTP 账户' };
        vault.accounts[idx].counter = (Number(vault.accounts[idx].counter) || 0) + 1;
        vault.accounts[idx].updatedAt = nowUnixSeconds();
        await saveVault(settings, vault.accounts, vault.tombstones);
        await triggerAutoSyncIfEnabled(settings);
        return { ok: true, counter: vault.accounts[idx].counter };
      });

    case 'IMPORT_ACCOUNTS':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        let incoming = Array.isArray(message.accounts) ? message.accounts : [];
        if (typeof message.rawText === 'string' && message.rawText.trim()) {
          incoming = parseAnyOtpText(message.rawText);
        }
        if (incoming.length === 0) {
          return { ok: false, error: '未解析到有效的 2FA 账户' };
        }
        const vault = await loadVault(settings);
        const existingKeys = new Set(vault.accounts.map((a) => computeDedupKey(a)));
        let added = 0;
        let skipped = 0;
        const now = nowUnixSeconds();
        for (const item of incoming) {
          if (!isValidBase32(item.secret)) {
            skipped++;
            continue;
          }
          const acc = normalizeAccount({ ...item, createdAt: now, updatedAt: now });
          const dk = computeDedupKey(acc);
          if (existingKeys.has(dk)) {
            skipped++;
            continue;
          }
          existingKeys.add(dk);
          vault.accounts.push(acc);
          added++;
        }
        if (added > 0) {
          await saveVault(settings, vault.accounts, vault.tombstones);
          await triggerAutoSyncIfEnabled(settings);
        }
        return { ok: true, added, skipped };
      });

    case 'EXPORT_LANP': {
      const settings = await loadSettings();
      if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
      await touchSessionActivity(settings);

      // Require re-authentication with App Lock password when App Lock is enabled
      if (settings.lockEnabled && settings.passwordHashHex) {
        const throttle = await checkPasswordThrottle();
        if (throttle.blocked) return { ok: false, error: throttle.error };
        const appPassword = String(message.appPassword || '');
        if (!appPassword) {
          return { ok: false, error: '请验证当前应用锁密码后再导出加密备份' };
        }
        const valid = await verifyStoredAppPassword(settings, appPassword);
        if (!valid) {
          const fail = await recordPasswordFailure();
          const hint = fail.cooldownSec > 0 ? `（请 ${fail.cooldownSec} 秒后重试）` : '';
          return { ok: false, error: `应用锁密码错误${hint}` };
        }
        await resetPasswordThrottle();
      }

      const password = String(message.password || '');
      if (password.length < MIN_PASSWORD_LENGTH) {
        return { ok: false, error: `加密备份密码至少需要 ${MIN_PASSWORD_LENGTH} 位字符` };
      }
      const vault = await loadVault(settings);
      const json = exportVaultBundleJson(vault.accounts, vault.tombstones, getLocalDeviceLockMode(settings));
      const lanpBytes = await encryptLanp(json, password);
      return {
        ok: true,
        b64: bytesToBase64(lanpBytes),
        count: vault.accounts.length
      };
    }

    case 'IMPORT_LANP':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        const password = String(message.password || '');
        const b64 = String(message.b64 || '');
        if (!b64 || !password) {
          return { ok: false, error: '请提供加密备份文件与解密密码' };
        }
        let plainJson;
        try {
          plainJson = await decryptLanp(base64ToBytes(b64), password);
        } catch (err) {
          return { ok: false, error: err?.message || '解密失败，请检查备份密码' };
        }
        const bundle = parseVaultBundleJson(plainJson);
        const vault = await loadVault(settings);
        const existingKeys = new Set(vault.accounts.map((a) => computeDedupKey(a)));
        let added = 0;
        let skipped = 0;
        for (const item of bundle.accounts) {
          const dk = computeDedupKey(item);
          if (existingKeys.has(dk)) {
            skipped++;
            continue;
          }
          existingKeys.add(dk);
          vault.accounts.push(item);
          added++;
        }
        if (added > 0) {
          await saveVault(settings, vault.accounts, vault.tombstones);
          await triggerAutoSyncIfEnabled(settings);
        }
        return { ok: true, added, skipped, totalParsed: bundle.accounts.length };
      });

    case 'SET_SETTINGS':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        applyValidatedSettingsPatch(settings, message.patch);
        await saveSettings(settings);
        return { ok: true, settings: sanitizeSettingsForUi(settings) };
      });

    case 'FILL_ACTIVE_TAB': {
      const settings = await loadSettings();
      if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      if (!tab?.id || !isAllowedContentUrl(tab.url || '')) {
        return { ok: false, error: '当前页面不支持自动填充（仅支持 HTTPS 或本地开发地址）' };
      }

      const accountId = String(message.accountId || '');
      const preview = await previewAccountCodeForFill(accountId, null);
      if (!preview.ok) return preview;

      // Resolve a SINGLE verified target frameId (NEVER broadcast OTP to all frames)
      const target = await resolveTargetFrameForTab(tab, preview.account);
      const accountMatchesFrame = isTrustedDomainMatchTier(
        scoreAccountForHostname(preview.account, target.frameUrl).tier
      );
      const accountMatchesTop = isTrustedDomainMatchTier(
        scoreAccountForHostname(preview.account, tab.url || '').tier
      );
      try {
        let fillResp = await chrome.tabs.sendMessage(
          tab.id,
          {
            type: 'CS_DIRECT_FILL',
            code: preview.code,
            title: preview.displayTitle,
            autoSubmit: preview.autoSubmit,
            allowFocusedFallback: accountMatchesFrame
          },
          { frameId: target.frameId }
        );

        // If a focused subframe closed/had no target and was same-origin, try top-level frame 0 once
        if (!fillResp?.filled && target.frameId !== 0 && areSameOrigin(tab.url || '', target.frameUrl)) {
          fillResp = await chrome.tabs.sendMessage(
            tab.id,
            {
              type: 'CS_DIRECT_FILL',
              code: preview.code,
              title: preview.displayTitle,
              autoSubmit: preview.autoSubmit,
              allowFocusedFallback: accountMatchesTop
            },
            { frameId: 0 }
          );
        }

        if (fillResp?.filled) {
          await touchSessionActivity(settings);
          if (preview.isHotp) {
            await withVaultMutex(() => commitHotpIncrement(accountId));
          }
          return { ok: true, filled: true };
        }
        return { ok: false, error: fillResp?.error || '当前页面未找到可见的 2FA 输入框' };
      } catch {
        return { ok: false, error: '当前页面不支持自动填充（请刷新网页后重试）' };
      }
    }

    case 'CAPTURE_TAB_FOR_QR': {
      const settings = await loadSettings();
      if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
      await touchSessionActivity(settings);
      const win = await chrome.windows.getLastFocused({ populate: false });
      const windowId = win?.id;
      try {
        const dataUrl = await chrome.tabs.captureVisibleTab(windowId, { format: 'png' });
        return { ok: true, dataUrl };
      } catch (err) {
        return {
          ok: false,
          error:
            '无法直接截取当前标签页（受浏览器权限限制，请在弹窗点击扫码、右键网页选择「识别当前页二维码」，或直接选择/粘贴二维码图片）。',
          detail: err?.message || ''
        };
      }
    }

    // ==================== App Lock Setup / Change / Disable ====================

    case 'SETUP_APP_LOCK':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (settings.lockEnabled) return { ok: false, error: '应用锁已开启' };
        const password = String(message.password || '');
        if (password.length < MIN_PASSWORD_LENGTH) {
          return { ok: false, error: `应用锁密码至少 ${MIN_PASSWORD_LENGTH} 位字符` };
        }
        const vault = await loadVault(settings);
        const existingCred = await loadSyncCredentials(settings);
        const prevSyncKey = await getSessionSyncKey(settings);

        const { saltHex, hashHex, iterations } = await hashAppPassword(password, APP_LOCK_KDF_ITERATIONS);
        const newAppKey = await importPbkdf2BaseKey(password);

        settings.lockEnabled = true;
        settings.passwordSaltHex = saltHex;
        settings.passwordHashHex = hashHex;
        settings.passwordKdfIterations = iterations;

        await purgeLegacyDiskPbkdf2Keys();
        await chrome.storage.session.set({
          [SESSION_KEYS.UNLOCKED]: true,
          [SESSION_KEYS.LAST_ACTIVITY]: Date.now(),
          [SESSION_KEYS.APP_SECRET]: password
        });
        await saveVault(settings, vault.accounts, vault.tombstones);
        if (existingCred.accessToken || existingCred.apiKey || existingCred.refreshToken || existingCred.vaultKey) {
          await saveSyncCredentials(existingCred, settings);
        }
        await saveSettings(settings);

        // Sync cloud vault upgrade from none -> password (unless already sync_password)
        let syncResult = null;
        if (settings.syncEnabled && settings.syncRemoteLockMode !== 'sync_password') {
          syncResult = await runSyncInternal(settings, {
            forcePush: true,
            overrideDecryptKey: prevSyncKey || null,
            overrideEncryptKey: newAppKey
          });
          if (syncResult.ok) {
            await chrome.storage.session.remove(SESSION_KEYS.SYNC_SECRET);
          }
        }
        return { ok: true, syncResult };
      });

    case 'CHANGE_APP_LOCK':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (!settings.lockEnabled) return { ok: false, error: '尚未开启应用锁' };
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };

        const throttle = await checkPasswordThrottle();
        if (throttle.blocked) return { ok: false, error: throttle.error };

        const oldPassword = String(message.oldPassword || '');
        const newPassword = String(message.newPassword || '');
        if (newPassword.length < MIN_PASSWORD_LENGTH) {
          return { ok: false, error: `新密码至少 ${MIN_PASSWORD_LENGTH} 位字符` };
        }
        const valid = await verifyStoredAppPassword(settings, oldPassword);
        if (!valid) {
          const fail = await recordPasswordFailure();
          const hint = fail.cooldownSec > 0 ? `（请 ${fail.cooldownSec} 秒后重试）` : '';
          return { ok: false, error: `原应用锁密码不正确${hint}` };
        }
        await resetPasswordThrottle();

        const oldKey = await importPbkdf2BaseKey(oldPassword);
        const newKey = await importPbkdf2BaseKey(newPassword);
        const vault = await loadVault(settings);
        const existingCred = await loadSyncCredentials(settings);
        const { saltHex, hashHex, iterations } = await hashAppPassword(newPassword, APP_LOCK_KDF_ITERATIONS);

        settings.passwordSaltHex = saltHex;
        settings.passwordHashHex = hashHex;
        settings.passwordKdfIterations = iterations;
        await chrome.storage.session.set({
          [SESSION_KEYS.APP_SECRET]: newPassword,
          [SESSION_KEYS.LAST_ACTIVITY]: Date.now()
        });
        await saveVault(settings, vault.accounts, vault.tombstones);
        if (existingCred.accessToken || existingCred.apiKey || existingCred.refreshToken || existingCred.vaultKey) {
          await saveSyncCredentials(existingCred, settings);
        }
        await saveSettings(settings);

        // Re-encrypt cloud vault when in password mode (not sync_password)
        let syncResult = null;
        if (settings.syncEnabled && settings.syncRemoteLockMode !== 'sync_password') {
          syncResult = await runSyncInternal(settings, {
            forcePush: true,
            overrideDecryptKey: oldKey,
            overrideEncryptKey: newKey
          });
          if (syncResult.ok) {
            await chrome.storage.session.remove(SESSION_KEYS.SYNC_SECRET);
          } else {
            // Preserve old sync secret in RAM session until cloud push succeeds
            await chrome.storage.session.set({ [SESSION_KEYS.SYNC_SECRET]: oldPassword });
          }
        }
        return { ok: true, syncResult };
      });

    case 'DISABLE_APP_LOCK':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (!settings.lockEnabled) return { ok: true };
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };

        const throttle = await checkPasswordThrottle();
        if (throttle.blocked) return { ok: false, error: throttle.error };

        const password = String(message.password || '');
        const valid = await verifyStoredAppPassword(settings, password);
        if (!valid) {
          const fail = await recordPasswordFailure();
          const hint = fail.cooldownSec > 0 ? `（请 ${fail.cooldownSec} 秒后重试）` : '';
          return { ok: false, error: `应用锁密码不正确${hint}` };
        }
        await resetPasswordThrottle();

        const oldAppKey = await importPbkdf2BaseKey(password);
        const vault = await loadVault(settings);
        const existingCred = await loadSyncCredentials(settings);

        settings.lockEnabled = false;
        settings.passwordSaltHex = '';
        settings.passwordHashHex = '';
        settings.passwordKdfIterations = APP_LOCK_KDF_ITERATIONS;

        await chrome.storage.session.clear();
        await purgeLegacyDiskPbkdf2Keys();
        await saveVault(settings, vault.accounts, vault.tombstones);
        if (existingCred.accessToken || existingCred.apiKey || existingCred.refreshToken || existingCred.vaultKey) {
          await saveSyncCredentials(existingCred, settings);
        }
        await saveSettings(settings);

        // Check cloud downgrade eligibility via /api/v1/auth/verify?request_vault_key=1
        let syncResult = null;
        if (settings.syncEnabled) {
          const server = resolveServerBaseUrl(settings);
          const cred = await loadSyncCredentials(settings);
          const clientId =
            settings.syncProviderMode === 0
              ? SYNC_CONFIG.OFFICIAL_CLIENT_ID
              : settings.syncOAuthClientId || SYNC_CONFIG.DEFAULT_SELF_HOSTED_CLIENT_ID;

          if (server.ok && (cred.accessToken || cred.apiKey)) {
            const v = await verifyConnection({
              serverBaseUrl: server.url,
              authMode: settings.syncAuthMode,
              cred,
              clientId,
              deviceId: settings.syncDeviceId,
              requestVaultKey: true
            });
            if (v.credUpdated) await saveSyncCredentials(cred, settings);
            if (v.status === SYNC_STATUS.OK) {
              settings.syncOtherDevicesLockMode = v.otherDevicesLockMode;
              await saveSettings(settings);
              if (v.otherDevicesLockMode === 'none' && v.vaultKey) {
                syncResult = await runSyncInternal(settings, {
                  forcePush: true,
                  allowDowngrade: true,
                  overrideDecryptKey: oldAppKey,
                  overrideEncryptKey: v.vaultKey
                });
                if (syncResult.ok) {
                  await chrome.storage.session.remove(SESSION_KEYS.SYNC_SECRET);
                }
              } else if (settings.syncRemoteLockMode === 'password') {
                // Keep sync password in RAM-only session storage for this browser session (never on disk)
                await chrome.storage.session.set({ [SESSION_KEYS.SYNC_SECRET]: password });
              }
            }
          }
        }

        return { ok: true, syncResult };
      });

    // ==================== Cloud Sync Operations ====================

    case 'SYNC_HEALTH_CHECK': {
      const settings = await loadSettings();
      if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
      const url = message.providerMode === 0 ? SYNC_CONFIG.OFFICIAL_SERVER_URL : message.serverUrl;
      return checkServerHealth(url);
    }

    case 'SYNC_OAUTH_LOGIN': {
      const settings = await loadSettings();
      if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
      const providerMode = Number(message.providerMode) === 1 ? 1 : 0;
      const serverUrl =
        providerMode === 0 ? SYNC_CONFIG.OFFICIAL_SERVER_URL : String(message.serverUrl || '').trim();
      const clientId =
        providerMode === 0
          ? SYNC_CONFIG.OFFICIAL_CLIENT_ID
          : String(message.clientId || '').trim() || SYNC_CONFIG.DEFAULT_SELF_HOSTED_CLIENT_ID;

      const norm = normalizeServerUrl(serverUrl);
      if (!norm.ok) return { ok: false, error: norm.error };

      const loginRes = await runWebOAuthLogin({
        serverBaseUrl: norm.url,
        clientId,
        deviceId: settings.syncDeviceId
      });
      if (loginRes.status !== SYNC_STATUS.OK) {
        return { ok: false, status: loginRes.status, error: loginRes.errorMessage };
      }

      return withVaultMutex(async () => {
        const latestSettings = await loadSettings();
        if (await isVaultLocked(latestSettings)) return { ok: false, error: 'VAULT_LOCKED' };
        await saveSyncCredentials(loginRes.credentials, latestSettings);
        latestSettings.syncEnabled = true;
        latestSettings.syncProviderMode = providerMode;
        latestSettings.syncAuthMode = 0;
        latestSettings.syncServerUrl = providerMode === 1 ? norm.url : '';
        latestSettings.syncOAuthClientId = providerMode === 1 ? clientId : '';
        latestSettings.syncAccountEmail =
          loginRes.accountInfo.email || loginRes.accountInfo.displayName || '已连接账户';
        latestSettings.syncRemoteLockMode = loginRes.accountInfo.lockMode;
        latestSettings.syncOtherDevicesLockMode = loginRes.accountInfo.otherDevicesLockMode;
        latestSettings.syncLastRevision = loginRes.accountInfo.revision || 0;
        latestSettings.syncLastError = '';
        await saveSettings(latestSettings);

        const syncRes = await runSyncInternal(latestSettings);
        return { ok: true, accountInfo: loginRes.accountInfo, syncResult: syncRes };
      });
    }

    case 'SYNC_CONNECT_APIKEY':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        const norm = normalizeServerUrl(message.serverUrl);
        if (!norm.ok) return { ok: false, error: norm.error };
        const apiKey = String(message.apiKey || '').trim();
        if (!apiKey) return { ok: false, error: '请输入自部署服务器的 API Key' };

        const cred = { accessToken: '', refreshToken: '', tokenExpiresAt: 0, apiKey, vaultKey: '' };
        const v = await verifyConnection({
          serverBaseUrl: norm.url,
          authMode: 1,
          cred,
          clientId: SYNC_CONFIG.DEFAULT_SELF_HOSTED_CLIENT_ID,
          deviceId: settings.syncDeviceId
        });
        if (v.status !== SYNC_STATUS.OK) {
          return { ok: false, status: v.status, error: v.errorMessage };
        }

        await saveSyncCredentials(cred, settings);
        settings.syncEnabled = true;
        settings.syncProviderMode = 1;
        settings.syncAuthMode = 1;
        settings.syncServerUrl = norm.url;
        settings.syncAccountEmail = v.email || v.displayName || 'API Key 账户';
        settings.syncRemoteLockMode = v.lockMode;
        settings.syncOtherDevicesLockMode = v.otherDevicesLockMode;
        settings.syncLastRevision = v.revision || 0;
        settings.syncLastError = '';
        await saveSettings(settings);

        const syncRes = await runSyncInternal(settings);
        return { ok: true, accountInfo: v, syncResult: syncRes };
      });

    case 'SYNC_NOW':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        return runSyncInternal(settings, { forcePush: Boolean(message.forcePush) });
      });

    case 'SYNC_VERIFY_PASSWORD':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        const password = String(message.password || '');
        if (password.length < LEGACY_MIN_PASSWORD_LENGTH) {
          return { ok: false, error: `密码长度至少 ${LEGACY_MIN_PASSWORD_LENGTH} 位` };
        }
        const pbkdf2Key = await importPbkdf2BaseKey(password);
        const syncRes = await runSyncInternal(settings, {
          overrideDecryptKey: pbkdf2Key,
          overrideEncryptKey: pbkdf2Key
        });
        if (syncRes.ok) {
          // Cache strictly in RAM-only chrome.storage.session (cleared on lock & browser exit, never written to disk)
          await chrome.storage.session.set({ [SESSION_KEYS.SYNC_SECRET]: password });
        }
        return syncRes;
      });

    case 'SYNC_CHANGE_PASSWORD':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        if (getEffectiveLockMode(settings) !== 'sync_password') {
          return { ok: false, error: '仅在同步密码模式（sync_password）下允许修改同步密码' };
        }
        const oldPassword = String(message.oldPassword || '');
        const newPassword = String(message.newPassword || '');
        if (!oldPassword) {
          return { ok: false, error: '为确保安全，必须输入当前同步密码进行验证' };
        }
        if (newPassword.length < MIN_PASSWORD_LENGTH) {
          return { ok: false, error: `新同步密码至少 ${MIN_PASSWORD_LENGTH} 位` };
        }

        const oldKey = await importPbkdf2BaseKey(oldPassword);
        const newKey = await importPbkdf2BaseKey(newPassword);

        const syncRes = await runSyncInternal(settings, {
          forcePush: true,
          overrideDecryptKey: oldKey,
          overrideEncryptKey: newKey
        });
        if (syncRes.ok) {
          await chrome.storage.session.set({ [SESSION_KEYS.SYNC_SECRET]: newPassword });
        }
        return syncRes;
      });

    case 'SYNC_DISCONNECT':
      return withVaultMutex(async () => {
        const settings = await loadSettings();
        if (await isVaultLocked(settings)) return { ok: false, error: 'VAULT_LOCKED' };
        await touchSessionActivity(settings);
        const server = resolveServerBaseUrl(settings);
        const cred = await loadSyncCredentials(settings);
        if (server.ok && (cred.accessToken || cred.apiKey)) {
          try {
            await revokeSession({
              serverBaseUrl: server.url,
              authMode: settings.syncAuthMode,
              cred,
              deviceId: settings.syncDeviceId
            });
          } catch {
            // Best-effort remote revoke
          }
        }
        // Revoke optional host permission granted for self-hosted server
        if (settings.syncProviderMode === 1 && server.ok) {
          try {
            const officialOrigin = new URL(SYNC_CONFIG.OFFICIAL_SERVER_URL).origin;
            if (server.origin !== officialOrigin) {
              await chrome.permissions.remove({ origins: [server.originPattern] });
            }
          } catch {
            // Ignore permission cleanup failure
          }
        }

        await clearSyncCredentials();
        settings.syncEnabled = false;
        settings.syncAccountEmail = '';
        settings.syncRemoteLockMode = 'none';
        settings.syncOtherDevicesLockMode = 'none';
        settings.syncLastRevision = 0;
        settings.syncLastTime = 0;
        settings.syncLastError = '';
        await saveSettings(settings);
        return { ok: true };
      });

    default:
      return { ok: false, error: `未知请求: ${message.type}` };
  }
}
