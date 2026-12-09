/**
 * Lan2FA End-to-End Encrypted Cloud Sync Protocol Client (MV3).
 *
 * 100% compatible with Lan2FA Official Cloud (https://2fa.lanpinggai.top)
 * and Self-Hosted PHP/MySQL Server (OAuth 2.0 + PKCE S256 or API Key).
 */

import {
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  constantTimeEqual,
  decryptLanp,
  encryptLanp,
  exportVaultBundleJson,
  isLanpBytes,
  lockModeRank,
  maxLockMode,
  mergeVaults,
  normalizeLockMode,
  parseVaultBundleJson,
  sha256Hex
} from './crypto-lanp.js';
import { nowUnixSeconds } from './otp.js';

export const SYNC_CONFIG = {
  OFFICIAL_SERVER_URL: 'https://2fa.lanpinggai.top',
  OFFICIAL_CLIENT_ID: 'lan2fa-extension',
  DEFAULT_SELF_HOSTED_CLIENT_ID: 'lan2fa-extension',
  DEVICE_NAME: 'Lan2FA-Extension',
  OAUTH_SCOPE: 'vault:sync',
  PATHS: {
    HEALTH: '/api/v1/health',
    OAUTH_AUTHORIZE: '/oauth/authorize',
    OAUTH_TOKEN: '/api/v1/oauth/token',
    AUTH_VERIFY: '/api/v1/auth/verify',
    AUTH_REVOKE: '/api/v1/auth/revoke',
    VAULT: '/api/v1/vault',
    FORGET: '/forget'
  }
};

export const SYNC_STATUS = {
  OK: 'OK',
  NETWORK_ERROR: 'NETWORK_ERROR',
  INVALID_SERVER_URL: 'INVALID_SERVER_URL',
  AUTH_FAILED: 'AUTH_FAILED',
  SERVER_ERROR: 'SERVER_ERROR',
  CORRUPTED_PAYLOAD: 'CORRUPTED_PAYLOAD',
  SYNC_PASSWORD_REQUIRED: 'SYNC_PASSWORD_REQUIRED',
  SYNC_PASSWORD_MISMATCH: 'SYNC_PASSWORD_MISMATCH',
  LOCK_DOWNGRADE_BLOCKED: 'LOCK_DOWNGRADE_BLOCKED',
  CANCELLED: 'CANCELLED'
};

function isLocalhostHost(hostname) {
  const h = String(hostname || '').toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
}

export function normalizeServerUrl(rawUrl) {
  let trimmed = String(rawUrl || '').trim();
  if (!trimmed) {
    return { ok: false, error: '请输入服务器地址' };
  }
  if (!/^https?:\/\//i.test(trimmed)) {
    trimmed = 'https://' + trimmed;
  }
  trimmed = trimmed.replace(/\/+$/, '');

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: '服务器 URL 格式无效' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: '服务器 URL 不允许包含嵌入账号或密码' };
  }

  const isHttps = parsed.protocol === 'https:';
  const isLocalHttp = parsed.protocol === 'http:' && isLocalhostHost(parsed.hostname);
  if (!isHttps && !isLocalHttp) {
    return { ok: false, error: '远程云同步服务器必须使用 HTTPS 加密传输' };
  }

  const originPattern = `${parsed.origin}/*`;
  const normalized = `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
  return { ok: true, url: normalized, origin: parsed.origin, originPattern };
}

export function resolveServerBaseUrl(settings) {
  if ((settings?.syncProviderMode ?? 0) === 0) {
    return normalizeServerUrl(SYNC_CONFIG.OFFICIAL_SERVER_URL);
  }
  return normalizeServerUrl(settings?.syncServerUrl || '');
}

export function buildForgetUrl(serverBaseUrl, focus = 'sync') {
  const norm = normalizeServerUrl(serverBaseUrl || SYNC_CONFIG.OFFICIAL_SERVER_URL);
  const base = norm.ok ? norm.url : SYNC_CONFIG.OFFICIAL_SERVER_URL;
  const safeFocus = focus === 'account' ? 'account' : 'sync';
  return `${base}${SYNC_CONFIG.PATHS.FORGET}?focus=${safeFocus}`;
}

export function shouldApplyRemoteLockReset({
  remoteLockMode,
  remoteLockResetAt,
  lastHandledResetAt = 0,
  localLockSetAt = 0
}) {
  const mode = normalizeLockMode(remoteLockMode);
  const resetAt = Math.max(0, Number(remoteLockResetAt) || 0);
  const handledAt = Math.max(0, Number(lastHandledResetAt) || 0);
  const localSetAt = Math.max(0, Number(localLockSetAt) || 0);
  return mode === 'none' && resetAt > 0 && resetAt > handledAt && resetAt >= localSetAt;
}

export function randomBase64Url(byteCount) {
  const buf = new Uint8Array(byteCount);
  crypto.getRandomValues(buf);
  return bytesToBase64Url(buf);
}

export async function computePkceChallengeS256(codeVerifier) {
  const bytes = new TextEncoder().encode(codeVerifier);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToBase64Url(new Uint8Array(digest));
}

async function fetchJson(method, url, { body = null, headers = {}, deviceId = '', timeoutMs = 15000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const reqHeaders = {
    Accept: 'application/json',
    ...headers
  };
  if (deviceId) {
    reqHeaders['X-Device-Id'] = deviceId;
  }
  let payload;
  if (body !== null && body !== undefined) {
    reqHeaders['Content-Type'] = 'application/json; charset=utf-8';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }

  try {
    const resp = await fetch(url, {
      method,
      headers: reqHeaders,
      body: payload,
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
      signal: controller.signal
    });
    const text = await resp.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : {};
    } catch {
      json = null;
    }
    return { transportOk: true, statusCode: resp.status, text, json };
  } catch (err) {
    const isAbort = err && err.name === 'AbortError';
    const msg = String(err?.message || '');
    const isRedirect = err?.name === 'TypeError' && /redirect/i.test(msg);
    return {
      transportOk: false,
      statusCode: 0,
      text: '',
      json: null,
      error: isAbort
        ? '连接云同步服务器超时'
        : isRedirect
          ? '云同步请求因存在不安全的 HTTP 重定向而被拦截，请检查服务器地址'
          : `无法连接到云同步服务器：${msg || '网络异常'}`
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkServerHealth(serverBaseUrl) {
  const norm = normalizeServerUrl(serverBaseUrl);
  if (!norm.ok) {
    return { status: SYNC_STATUS.INVALID_SERVER_URL, errorMessage: norm.error };
  }
  const resp = await fetchJson('GET', `${norm.url}${SYNC_CONFIG.PATHS.HEALTH}`);
  if (!resp.transportOk) {
    return { status: SYNC_STATUS.NETWORK_ERROR, errorMessage: resp.error };
  }
  if (resp.statusCode < 200 || resp.statusCode >= 300 || !resp.json?.ok) {
    return {
      status: SYNC_STATUS.SERVER_ERROR,
      errorMessage: resp.json?.message || `服务器健康检查失败 (HTTP ${resp.statusCode})`
    };
  }
  return {
    status: SYNC_STATUS.OK,
    version: resp.json.version || '1.0',
    oauthEnabled: Boolean(resp.json.oauth_enabled ?? true),
    officialName: resp.json.official_name || 'Lan2FA Cloud'
  };
}

async function tryRefreshOAuthToken(serverBaseUrl, clientId, deviceId, cred) {
  if (!cred?.refreshToken) return false;
  const resp = await fetchJson('POST', `${serverBaseUrl}${SYNC_CONFIG.PATHS.OAUTH_TOKEN}`, {
    deviceId,
    body: {
      grant_type: 'refresh_token',
      refresh_token: cred.refreshToken,
      client_id: clientId,
      device_id: deviceId
    }
  });
  if (!resp.transportOk || resp.statusCode < 200 || resp.statusCode >= 300 || !resp.json?.access_token) {
    return false;
  }
  cred.accessToken = String(resp.json.access_token);
  if (resp.json.refresh_token) {
    cred.refreshToken = String(resp.json.refresh_token);
  }
  const expiresIn = Math.max(60, Number(resp.json.expires_in) || 3600);
  cred.tokenExpiresAt = nowUnixSeconds() + expiresIn;
  return true;
}

async function sendAuthorizedJson(method, fullUrl, { body = null, serverBaseUrl, authMode, cred, clientId, deviceId }) {
  let credUpdated = false;
  const makeAuthHeader = () =>
    authMode === 1
      ? { 'X-API-Key': cred.apiKey || '' }
      : { Authorization: `Bearer ${cred.accessToken || ''}` };

  if (
    authMode === 0 &&
    cred.tokenExpiresAt > 0 &&
    nowUnixSeconds() + 30 >= cred.tokenExpiresAt &&
    cred.refreshToken
  ) {
    if (await tryRefreshOAuthToken(serverBaseUrl, clientId, deviceId, cred)) {
      credUpdated = true;
    }
  }

  let resp = await fetchJson(method, fullUrl, {
    body,
    headers: makeAuthHeader(),
    deviceId
  });

  if (resp.transportOk && resp.statusCode === 401 && authMode === 0 && cred.refreshToken) {
    if (await tryRefreshOAuthToken(serverBaseUrl, clientId, deviceId, cred)) {
      credUpdated = true;
      resp = await fetchJson(method, fullUrl, {
        body,
        headers: makeAuthHeader(),
        deviceId
      });
    }
  }

  return { resp, credUpdated };
}

/**
 * Standard OAuth 2.0 + PKCE (S256) + state login via chrome.identity.launchWebAuthFlow.
 */
export async function runWebOAuthLogin({ serverBaseUrl, clientId, deviceId }) {
  const norm = normalizeServerUrl(serverBaseUrl);
  if (!norm.ok) {
    return { status: SYNC_STATUS.INVALID_SERVER_URL, errorMessage: norm.error };
  }

  const cid = String(clientId || '').trim() || SYNC_CONFIG.OFFICIAL_CLIENT_ID;
  const redirectUri = chrome.identity.getRedirectURL('callback');
  const codeVerifier = randomBase64Url(32);
  const codeChallenge = await computePkceChallengeS256(codeVerifier);
  const state = randomBase64Url(16);

  const authParams = new URLSearchParams({
    response_type: 'code',
    client_id: cid,
    redirect_uri: redirectUri,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    state,
    scope: SYNC_CONFIG.OAUTH_SCOPE,
    device_id: deviceId,
    device_name: SYNC_CONFIG.DEVICE_NAME
  });

  const authUrl = `${norm.url}${SYNC_CONFIG.PATHS.OAUTH_AUTHORIZE}?${authParams.toString()}`;

  let callbackUrl;
  try {
    callbackUrl = await chrome.identity.launchWebAuthFlow({
      url: authUrl,
      interactive: true
    });
  } catch (err) {
    const msg = String(err?.message || '');
    if (msg.toLowerCase().includes('cancel') || msg.toLowerCase().includes('closed')) {
      return { status: SYNC_STATUS.CANCELLED, errorMessage: '已取消网页授权登录' };
    }
    // Diagnose HTTP 4xx/5xx returned by /oauth/authorize (Chrome maps non-2xx/3xx to "Authorization page could not be loaded.")
    let detail = '';
    try {
      const probe = await fetch(authUrl, { method: 'GET', credentials: 'omit', redirect: 'manual' });
      if (probe.status >= 400) {
        const html = await probe.text();
        const titleMatch = html.match(/<title[^>]*>([^<]+)<\/title>/i);
        const descMatch = html.match(/class="auth-desc"[^>]*>([^<]+)</i);
        const serverMsg = (descMatch?.[1] || titleMatch?.[1] || '').trim();
        detail = `HTTP ${probe.status}${serverMsg ? `：${serverMsg}` : ''}（client_id=${cid}，redirect_uri=${redirectUri}）`;
      }
    } catch {
      // Ignore diagnostic fetch failure
    }
    return {
      status: SYNC_STATUS.AUTH_FAILED,
      errorMessage: detail || `网页授权窗口异常：${msg || '未能完成授权'}`
    };
  }

  if (!callbackUrl) {
    return { status: SYNC_STATUS.CANCELLED, errorMessage: '未收到 OAuth 回调' };
  }

  let cbParsed;
  try {
    cbParsed = new URL(callbackUrl);
  } catch {
    return { status: SYNC_STATUS.AUTH_FAILED, errorMessage: '回调 URL 解析失败' };
  }

  const gotState = cbParsed.searchParams.get('state') || '';
  if (!constantTimeEqual(gotState, state)) {
    return { status: SYNC_STATUS.AUTH_FAILED, errorMessage: 'OAuth 状态校验失败（CSRF 防护）' };
  }

  const oauthError = cbParsed.searchParams.get('error');
  if (oauthError) {
    const desc = cbParsed.searchParams.get('error_description') || oauthError;
    return { status: SYNC_STATUS.AUTH_FAILED, errorMessage: `授权被拒绝：${desc}` };
  }

  const authCode = cbParsed.searchParams.get('code') || '';
  if (!authCode) {
    return { status: SYNC_STATUS.AUTH_FAILED, errorMessage: '回调参数缺少授权码' };
  }

  const tokenResp = await fetchJson('POST', `${norm.url}${SYNC_CONFIG.PATHS.OAUTH_TOKEN}`, {
    deviceId,
    body: {
      grant_type: 'authorization_code',
      code: authCode,
      code_verifier: codeVerifier,
      redirect_uri: redirectUri,
      client_id: cid,
      device_id: deviceId
    }
  });

  if (!tokenResp.transportOk) {
    return { status: SYNC_STATUS.NETWORK_ERROR, errorMessage: tokenResp.error };
  }
  if (tokenResp.statusCode < 200 || tokenResp.statusCode >= 300) {
    const msg =
      tokenResp.json?.error_description ||
      tokenResp.json?.message ||
      tokenResp.json?.error ||
      `换取登录令牌失败 (HTTP ${tokenResp.statusCode})`;
    return {
      status: tokenResp.statusCode === 401 || tokenResp.statusCode === 403 ? SYNC_STATUS.AUTH_FAILED : SYNC_STATUS.SERVER_ERROR,
      errorMessage: msg
    };
  }

  const tj = tokenResp.json || {};
  if (!tj.access_token) {
    return { status: SYNC_STATUS.SERVER_ERROR, errorMessage: '服务端响应缺少 access_token' };
  }

  const cred = {
    accessToken: String(tj.access_token),
    refreshToken: String(tj.refresh_token || ''),
    tokenExpiresAt: nowUnixSeconds() + Math.max(60, Number(tj.expires_in) || 3600),
    apiKey: '',
    vaultKey: String(tj.vault_key || '')
  };

  const verified = await verifyConnection({
    serverBaseUrl: norm.url,
    authMode: 0,
    cred,
    clientId: cid,
    deviceId
  });

  if (verified.status === SYNC_STATUS.OK) {
    if (!cred.vaultKey && verified.vaultKey) {
      cred.vaultKey = verified.vaultKey;
    }
    return { status: SYNC_STATUS.OK, credentials: cred, accountInfo: verified };
  }

  // Fallback to fields returned in token response if /auth/verify unavailable
  const fallbackLockMode = normalizeLockMode(tj.lock_mode, Boolean(tj.lock_required));
  const fallbackInfo = {
    status: SYNC_STATUS.OK,
    userId: Math.max(0, Number(tj.user_id) || 0),
    email: String(tj.email || ''),
    displayName: String(tj.display_name || ''),
    lockMode: fallbackLockMode,
    otherDevicesLockMode: normalizeLockMode(tj.other_devices_lock_mode, false),
    lockRequired: fallbackLockMode !== 'none',
    hasVault: Boolean(tj.has_vault),
    revision: Math.max(0, Number(tj.revision) || 0),
    lockResetAt: Math.max(0, Number(tj.lock_reset_at) || 0),
    vaultKey: String(tj.vault_key || '')
  };

  if (!fallbackInfo.email) {
    return { status: verified.status, errorMessage: verified.errorMessage || '验证身份失败' };
  }
  return { status: SYNC_STATUS.OK, credentials: cred, accountInfo: fallbackInfo };
}

export async function verifyConnection({
  serverBaseUrl,
  authMode,
  cred,
  clientId,
  deviceId,
  requestVaultKey = false
}) {
  const norm = normalizeServerUrl(serverBaseUrl);
  if (!norm.ok) {
    return { status: SYNC_STATUS.INVALID_SERVER_URL, errorMessage: norm.error, credUpdated: false };
  }

  let url = `${norm.url}${SYNC_CONFIG.PATHS.AUTH_VERIFY}`;
  if (requestVaultKey) url += '?request_vault_key=1';

  const { resp, credUpdated: tokUpdated } = await sendAuthorizedJson('GET', url, {
    serverBaseUrl: norm.url,
    authMode,
    cred,
    clientId,
    deviceId
  });
  let credUpdated = tokUpdated;

  if (!resp.transportOk) {
    return { status: SYNC_STATUS.NETWORK_ERROR, errorMessage: resp.error, credUpdated };
  }
  if (resp.statusCode === 401 || resp.statusCode === 403) {
    return {
      status: SYNC_STATUS.AUTH_FAILED,
      httpStatus: resp.statusCode,
      errorMessage: resp.json?.message || '身份凭证无效或已过期，请重新登录',
      credUpdated
    };
  }
  if (resp.statusCode < 200 || resp.statusCode >= 300 || !resp.json) {
    return {
      status: SYNC_STATUS.SERVER_ERROR,
      errorMessage: resp.json?.message || `服务器返回异常 (HTTP ${resp.statusCode})`,
      credUpdated
    };
  }

  const j = resp.json;
  const lockMode = normalizeLockMode(j.lock_mode, Boolean(j.lock_required));
  const otherDevicesLockMode = normalizeLockMode(j.other_devices_lock_mode, false);
  const lockResetAt = Math.max(0, Number(j.lock_reset_at) || 0);
  const vaultKey = String(j.vault_key || '');
  if (vaultKey && vaultKey !== cred.vaultKey) {
    cred.vaultKey = vaultKey;
    credUpdated = true;
  }

  return {
    status: SYNC_STATUS.OK,
    userId: Math.max(0, Number(j.user_id) || 0),
    email: String(j.email || ''),
    displayName: String(j.display_name || ''),
    lockMode,
    otherDevicesLockMode,
    lockRequired: lockMode !== 'none',
    hasVault: Boolean(j.has_vault),
    revision: Math.max(0, Number(j.revision) || 0),
    updatedAt: Math.max(0, Number(j.updated_at) || 0),
    lockResetAt,
    vaultKey,
    credUpdated
  };
}

/**
 * Bidirectional E2EE Cloud Sync with 409 Conflict auto-pull-merge-retry
 * and strict three-state lock_mode handling.
 */
export async function syncVault({
  serverBaseUrl,
  authMode,
  cred,
  clientId,
  deviceId,
  localDeviceLockMode = 'none',
  knownRemoteLockMode = 'none',
  knownRevision = 0,
  localLockSetAt = 0,
  lastHandledResetAt = 0,
  forcePush = false,
  allowDowngrade = false,
  cachedSyncKey = null,
  overrideDecryptKey = null,
  overrideEncryptKey = null,
  localAccounts = [],
  localTombstones = []
}) {
  const norm = normalizeServerUrl(serverBaseUrl);
  if (!norm.ok) {
    return { status: SYNC_STATUS.INVALID_SERVER_URL, errorMessage: norm.error, credUpdated: false };
  }

  const vaultUrl = `${norm.url}${SYNC_CONFIG.PATHS.VAULT}`;
  let effectiveLocalDeviceLockMode = normalizeLockMode(localDeviceLockMode);
  let effectiveAllowDowngrade = Boolean(allowDowngrade);
  let effectivePersistedFloor = effectiveAllowDowngrade ? 'none' : normalizeLockMode(knownRemoteLockMode);
  let lockResetTriggered = false;
  let handledResetAt = 0;
  let curOverrideDecryptKey = overrideDecryptKey;
  let curOverrideEncryptKey = overrideEncryptKey;
  let curCachedSyncKey = cachedSyncKey;
  let credUpdated = false;

  for (let attempt = 0; attempt < 3; attempt++) {
    // 1. Pull remote vault
    const getCall = await sendAuthorizedJson('GET', vaultUrl, {
      serverBaseUrl: norm.url,
      authMode,
      cred,
      clientId,
      deviceId
    });
    if (getCall.credUpdated) credUpdated = true;
    const getResp = getCall.resp;

    if (!getResp.transportOk) {
      return { status: SYNC_STATUS.NETWORK_ERROR, errorMessage: getResp.error, credUpdated };
    }
    if (getResp.statusCode === 401 || getResp.statusCode === 403) {
      return {
        status: SYNC_STATUS.AUTH_FAILED,
        httpStatus: getResp.statusCode,
        errorMessage: '登录凭证已过期，请重新登录云同步',
        credUpdated
      };
    }

    let remoteAccounts = [];
    let remoteTombstones = [];
    let remoteLockMode = 'none';
    let otherDevicesLockMode = 'none';
    let remoteRevision = 0;
    let remoteHasData = false;

    if (getResp.statusCode === 200 || getResp.statusCode === 404) {
      const jr = getResp.json || {};
      remoteRevision = Math.max(0, Number(jr.revision) || 0);
      remoteLockMode = normalizeLockMode(jr.lock_mode, Boolean(jr.lock_required));
      otherDevicesLockMode = normalizeLockMode(jr.other_devices_lock_mode, false);
      const remoteLockResetAt = Math.max(0, Number(jr.lock_reset_at) || 0);
      const prevHandledAt = Math.max(Number(lastHandledResetAt) || 0, handledResetAt);

      // Check server /forget lock_reset_at BEFORE anti-downgrade guard and lock escalation
      if (
        shouldApplyRemoteLockReset({
          remoteLockMode,
          remoteLockResetAt,
          lastHandledResetAt: prevHandledAt,
          localLockSetAt
        })
      ) {
        lockResetTriggered = true;
        handledResetAt = remoteLockResetAt;
        effectiveLocalDeviceLockMode = 'none';
        effectiveAllowDowngrade = true;
        effectivePersistedFloor = 'none';
        curOverrideDecryptKey = null;
        curOverrideEncryptKey = null;
        curCachedSyncKey = null;
      } else if (remoteLockMode === 'none' && remoteLockResetAt > prevHandledAt) {
        // Remote reset occurred prior to a newer local lock setup; acknowledge reset timestamp
        handledResetAt = remoteLockResetAt;
        effectivePersistedFloor = 'none';
      }

      // Anti-downgrade guard: NEVER let a compromised server downgrade a known password/sync_password
      // E2EE vault to 'none' or return a sudden empty/404 vault to trick the client into re-encrypting
      // under a server-supplied vault_key.
      if (!effectiveAllowDowngrade && lockModeRank(effectivePersistedFloor) > 0) {
        if (lockModeRank(remoteLockMode) < lockModeRank(effectivePersistedFloor)) {
          return {
            status: SYNC_STATUS.LOCK_DOWNGRADE_BLOCKED,
            remoteLockMode: effectivePersistedFloor,
            otherDevicesLockMode,
            remoteHasVault: Boolean(getResp.statusCode === 200 && jr.payload_b64),
            errorMessage: '安全拦截：检测到云端加密锁模式异常降级，已中止同步以防止密钥泄露',
            credUpdated
          };
        }
        if ((getResp.statusCode === 404 || !jr.payload_b64) && Number(knownRevision) > 0 && !forcePush) {
          return {
            status: SYNC_STATUS.LOCK_DOWNGRADE_BLOCKED,
            remoteLockMode: effectivePersistedFloor,
            otherDevicesLockMode,
            remoteHasVault: false,
            errorMessage: '安全拦截：云端加密金库意外缺失，已中止自动推送以保护端到端加密安全',
            credUpdated
          };
        }
      }

      // Accept server-supplied vault_key whenever remote is legitimately in 'none' lock mode
      if (remoteLockMode === 'none' && jr.vault_key && jr.vault_key !== cred.vaultKey) {
        cred.vaultKey = String(jr.vault_key);
        credUpdated = true;
      }

      if (getResp.statusCode === 200 && jr.payload_b64) {
        remoteHasData = true;
        let cipherBytes;
        try {
          cipherBytes = base64ToBytes(jr.payload_b64);
        } catch {
          return { status: SYNC_STATUS.CORRUPTED_PAYLOAD, errorMessage: '云端密文 Base64 解码失败', credUpdated };
        }
        if (!isLanpBytes(cipherBytes)) {
          return { status: SYNC_STATUS.CORRUPTED_PAYLOAD, errorMessage: '云端密文格式异常（缺少 LANP 魔数头）', credUpdated };
        }
        if (jr.checksum_sha256) {
          const actualSha = await sha256Hex(cipherBytes);
          if (!constantTimeEqual(actualSha, String(jr.checksum_sha256).toLowerCase())) {
            return { status: SYNC_STATUS.CORRUPTED_PAYLOAD, errorMessage: '云端密文 SHA-256 完整性校验失败', credUpdated };
          }
        }

        // Resolve decryption secret matching remoteLockMode
        let decryptSecret = null;
        if (remoteLockMode === 'none') {
          if (!cred.vaultKey) {
            const v = await verifyConnection({
              serverBaseUrl: norm.url,
              authMode,
              cred,
              clientId,
              deviceId,
              requestVaultKey: true
            });
            if (v.credUpdated) credUpdated = true;
            if (v.status === SYNC_STATUS.OK && v.vaultKey) {
              cred.vaultKey = v.vaultKey;
              credUpdated = true;
            }
          }
          if (!cred.vaultKey) {
            return { status: SYNC_STATUS.SERVER_ERROR, errorMessage: '服务端未提供免密加密密钥 (vault_key)', credUpdated };
          }
          decryptSecret = cred.vaultKey;
        } else {
          decryptSecret = curOverrideDecryptKey || curCachedSyncKey;
          if (!decryptSecret) {
            return {
              status: SYNC_STATUS.SYNC_PASSWORD_REQUIRED,
              remoteLockMode,
              otherDevicesLockMode,
              remoteHasVault: true,
              errorMessage:
                remoteLockMode === 'password'
                  ? '请输入应用锁密码以完成云同步验证'
                  : '请输入同步密码以完成云同步验证',
              credUpdated
            };
          }
        }

        let plainJson;
        try {
          plainJson = await decryptLanp(cipherBytes, decryptSecret);
        } catch {
          if (remoteLockMode === 'none') {
            return {
              status: SYNC_STATUS.CORRUPTED_PAYLOAD,
              remoteLockMode,
              otherDevicesLockMode,
              remoteHasVault: true,
              errorMessage: '账户密钥无法解密云端密文',
              credUpdated
            };
          }
          return {
            status: SYNC_STATUS.SYNC_PASSWORD_MISMATCH,
            remoteLockMode,
            otherDevicesLockMode,
            remoteHasVault: true,
            errorMessage:
              remoteLockMode === 'password'
                ? '应用锁密码不匹配，无法解密云端密文'
                : '同步密码不匹配，无法解密云端密文',
            credUpdated
          };
        }

        let bundle;
        try {
          bundle = parseVaultBundleJson(plainJson);
        } catch {
          return { status: SYNC_STATUS.CORRUPTED_PAYLOAD, errorMessage: '解密后的云端备份结构无效', credUpdated };
        }
        remoteAccounts = bundle.accounts;
        remoteTombstones = bundle.tombstones;
        if (!effectiveAllowDowngrade) {
          remoteLockMode = maxLockMode(remoteLockMode, bundle.lockMode);
        }
      }
    } else {
      return {
        status: SYNC_STATUS.SERVER_ERROR,
        errorMessage: getResp.json?.message || `拉取云端数据失败 (HTTP ${getResp.statusCode})`,
        credUpdated
      };
    }

    // 2. Compute effective lock mode across this device, other devices, and persisted high-water mark
    const deviceFloor = maxLockMode(effectiveLocalDeviceLockMode, otherDevicesLockMode);
    const protectedFloor = effectiveAllowDowngrade ? deviceFloor : maxLockMode(deviceFloor, effectivePersistedFloor);
    const effectiveLockMode = effectiveAllowDowngrade ? deviceFloor : maxLockMode(protectedFloor, remoteLockMode);

    // Resolve outgoing encryption key
    let encryptSecret = null;
    if (effectiveLockMode === 'none') {
      if (curOverrideEncryptKey) {
        encryptSecret = curOverrideEncryptKey;
      } else {
        if (!cred.vaultKey) {
          const v = await verifyConnection({
            serverBaseUrl: norm.url,
            authMode,
            cred,
            clientId,
            deviceId,
            requestVaultKey: true
          });
          if (v.credUpdated) credUpdated = true;
          if (v.status === SYNC_STATUS.OK && v.vaultKey) {
            cred.vaultKey = v.vaultKey;
            credUpdated = true;
          }
        }
        if (!cred.vaultKey) {
          return { status: SYNC_STATUS.SERVER_ERROR, errorMessage: '服务端未提供免密加密密钥 (vault_key)', credUpdated };
        }
        encryptSecret = cred.vaultKey;
      }
    } else {
      encryptSecret = curOverrideEncryptKey || curCachedSyncKey;
      if (!encryptSecret) {
        return {
          status: SYNC_STATUS.SYNC_PASSWORD_REQUIRED,
          remoteLockMode: effectiveLockMode,
          otherDevicesLockMode,
          remoteHasVault: remoteHasData,
          errorMessage:
            effectiveLockMode === 'password' ? '请先验证应用锁密码以加密同步' : '请先验证同步密码',
          credUpdated
        };
      }
    }

    // 3. Bidirectional LWW merge + tombstone pruning + DedupKey deduplication
    const { mergedAccounts, mergedTombstones, localChanged, remoteDiffers } = mergeVaults(
      localAccounts,
      localTombstones,
      remoteAccounts,
      remoteTombstones
    );

    const lockStateChanged = effectiveLockMode !== remoteLockMode;
    const needPush =
      forcePush ||
      remoteDiffers ||
      lockStateChanged ||
      (!remoteHasData && (mergedAccounts.length > 0 || effectiveLockMode !== 'none'));

    const newRevision = Math.max(remoteRevision, Number(knownRevision) || 0);
    if (!needPush) {
      return {
        status: SYNC_STATUS.OK,
        mergedAccounts,
        mergedTombstones,
        localChanged,
        pushedToCloud: false,
        newRevision,
        remoteLockMode: effectiveLockMode,
        otherDevicesLockMode,
        remoteHasVault: remoteHasData,
        lockResetTriggered,
        lockResetAt: handledResetAt,
        credUpdated
      };
    }

    // 4. Encrypt merged vault locally into .lanp v1 and PUT over HTTPS
    const plainJson = exportVaultBundleJson(mergedAccounts, mergedTombstones, effectiveLockMode);
    let encryptedBytes;
    try {
      encryptedBytes = await encryptLanp(plainJson, encryptSecret);
    } catch (err) {
      return {
        status: SYNC_STATUS.SYNC_PASSWORD_REQUIRED,
        remoteLockMode: effectiveLockMode,
        otherDevicesLockMode,
        errorMessage: err?.message || '本地加密同步载荷失败',
        credUpdated
      };
    }

    const payloadB64 = bytesToBase64(encryptedBytes);
    const checksumSha256 = await sha256Hex(encryptedBytes);

    const putCall = await sendAuthorizedJson('PUT', vaultUrl, {
      serverBaseUrl: norm.url,
      authMode,
      cred,
      clientId,
      deviceId,
      body: {
        base_revision: remoteRevision,
        device_id: deviceId,
        device_lock_mode: effectiveLocalDeviceLockMode,
        lock_mode: effectiveLockMode,
        lock_enabled: effectiveLockMode !== 'none',
        checksum_sha256: checksumSha256,
        payload_b64: payloadB64
      }
    });
    if (putCall.credUpdated) credUpdated = true;
    const putResp = putCall.resp;

    if (!putResp.transportOk) {
      return { status: SYNC_STATUS.NETWORK_ERROR, errorMessage: putResp.error, credUpdated };
    }
    if (putResp.statusCode === 409 && attempt < 2) {
      // Optimistic concurrency or lock-mode conflict (e.g. /forget reset) -> auto pull, re-merge, retry
      continue;
    }
    if (putResp.statusCode === 401 || putResp.statusCode === 403) {
      return {
        status: SYNC_STATUS.AUTH_FAILED,
        httpStatus: putResp.statusCode,
        errorMessage: '登录凭证已失效，请重新登录',
        credUpdated
      };
    }
    if (putResp.statusCode < 200 || putResp.statusCode >= 300) {
      return {
        status: SYNC_STATUS.SERVER_ERROR,
        errorMessage: putResp.json?.message || `上传云端密文失败 (HTTP ${putResp.statusCode})`,
        credUpdated
      };
    }

    const pjr = putResp.json || {};
    const parsedPutLockMode = pjr.lock_mode
      ? normalizeLockMode(pjr.lock_mode, effectiveLockMode !== 'none')
      : effectiveLockMode;
    const finalLockMode = effectiveAllowDowngrade
      ? parsedPutLockMode
      : maxLockMode(effectiveLockMode, parsedPutLockMode);
    const finalOtherMode = pjr.other_devices_lock_mode
      ? normalizeLockMode(pjr.other_devices_lock_mode, false)
      : otherDevicesLockMode;

    return {
      status: SYNC_STATUS.OK,
      mergedAccounts,
      mergedTombstones,
      localChanged,
      pushedToCloud: true,
      newRevision: Math.max(remoteRevision + 1, Number(pjr.revision) || remoteRevision + 1),
      remoteLockMode: finalLockMode,
      otherDevicesLockMode: finalOtherMode,
      remoteHasVault: true,
      lockResetTriggered,
      lockResetAt: handledResetAt,
      credUpdated
    };
  }

  return { status: SYNC_STATUS.SERVER_ERROR, errorMessage: '同步版本冲突，请稍后重试', credUpdated };
}

export async function revokeSession({ serverBaseUrl, authMode, cred, deviceId }) {
  const norm = normalizeServerUrl(serverBaseUrl);
  if (!norm.ok) return;
  const authHeader =
    authMode === 1
      ? cred.apiKey
        ? { 'X-API-Key': cred.apiKey }
        : null
      : cred.accessToken
        ? { Authorization: `Bearer ${cred.accessToken}` }
        : null;
  if (!authHeader) return;
  await fetchJson('POST', `${norm.url}${SYNC_CONFIG.PATHS.AUTH_REVOKE}`, {
    headers: authHeader,
    deviceId,
    body: { device_id: deviceId }
  });
}
