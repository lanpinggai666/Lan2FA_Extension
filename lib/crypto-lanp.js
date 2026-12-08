/**
 * Lan2FA End-to-End Encrypted .lanp v1 Binary Format, Password KDF,
 * Local Storage AES-256-GCM Envelope, and LWW Vault Merge Engine.
 *
 * 100% byte-for-byte compatible with Lan2FA Windows (C++ CNG), Web, and Android:
 *   0..7   (8B):  'L','A','N','P', 0x01, 0x00, 0x00, 0x00
 *   8..11  (4B):  PBKDF2 iterations uint32 LE (default 300000)
 *   12..27 (16B): Random Salt
 *   28..39 (12B): Random AES-GCM Nonce
 *   40..55 (16B): AES-256-GCM Auth Tag (split from Web Crypto ciphertext||tag)
 *   56..59 (4B):  Ciphertext length N uint32 LE
 *   60..   (NB):  AES-256-GCM Ciphertext
 *   AAD: bytes[0..39] (40 bytes)
 *   KDF: PBKDF2-HMAC-SHA256(passwordUtf8, salt, iterations, 256 bits)
 */

import { computeDedupKey, normalizeAccount, nowUnixSeconds, parseJsonAccounts } from './otp.js';

export const LANP_MAGIC = new Uint8Array([0x4c, 0x41, 0x4e, 0x50, 0x01, 0x00, 0x00, 0x00]); // LANP\x01\0\0\0
export const LANP_AAD_SIZE = 40;
export const LANP_HEADER_SIZE = 60;
export const LANP_KDF_ITERATIONS = 300000;
export const LANP_MIN_DECRYPT_ITERATIONS = 50000;
export const LANP_MAX_DECRYPT_ITERATIONS = 1500000;
export const APP_LOCK_KDF_ITERATIONS = 600000;
export const LEGACY_APP_LOCK_KDF_ITERATIONS = 200000;
export const MIN_PASSWORD_LENGTH = 8;
export const LEGACY_MIN_PASSWORD_LENGTH = 4;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8');

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(v)) return null;
    out[i] = v;
  }
  return out;
}

export function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const cleaned = String(b64 || '').replace(/\s+/g, '');
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function constantTimeEqual(a, b) {
  const sa = String(a || '');
  const sb = String(b || '');
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) {
    diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  }
  return diff === 0;
}

export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function isLanpBytes(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < LANP_HEADER_SIZE) return false;
  for (let i = 0; i < LANP_MAGIC.length; i++) {
    if (bytes[i] !== LANP_MAGIC[i]) return false;
  }
  return true;
}

/**
 * Import a UTF-8 password string as a non-extractable PBKDF2 base CryptoKey.
 * Can be persisted in IndexedDB without ever storing plaintext password.
 */
export async function importPbkdf2BaseKey(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Password must be a non-empty string');
  }
  const raw = textEncoder.encode(password);
  try {
    return await crypto.subtle.importKey('raw', raw, 'PBKDF2', false, ['deriveKey', 'deriveBits']);
  } finally {
    raw.fill(0);
  }
}

async function resolvePbkdf2Key(passwordOrKey) {
  if (passwordOrKey instanceof CryptoKey) {
    return passwordOrKey;
  }
  return importPbkdf2BaseKey(passwordOrKey);
}

async function deriveAesGcmKeyFromPbkdf2(passwordOrKey, salt, iterations) {
  const baseKey = await resolvePbkdf2Key(passwordOrKey);
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256'
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt UTF-8 plaintext JSON into exact .lanp v1 binary layout (60 + N bytes).
 * Accepts either a password string (len >= 4) or a non-extractable PBKDF2 CryptoKey.
 */
export async function encryptLanp(plaintextJson, passwordOrKey, iterations = LANP_KDF_ITERATIONS) {
  if (typeof passwordOrKey === 'string' && passwordOrKey.length < LEGACY_MIN_PASSWORD_LENGTH) {
    throw new Error(`密码长度至少需要 ${MIN_PASSWORD_LENGTH} 位`);
  }
  const plainBytes = textEncoder.encode(plaintextJson);
  if (plainBytes.length > 64 * 1024 * 1024) {
    throw new Error('数据体积超过 64MB 上限');
  }

  const salt = new Uint8Array(16);
  const nonce = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(nonce);

  const headerAndAad = new Uint8Array(LANP_HEADER_SIZE);
  headerAndAad.set(LANP_MAGIC, 0);
  const view = new DataView(headerAndAad.buffer);
  view.setUint32(8, iterations, true);
  headerAndAad.set(salt, 12);
  headerAndAad.set(nonce, 28);
  view.setUint32(56, plainBytes.length, true);

  const aad = headerAndAad.subarray(0, LANP_AAD_SIZE);
  const aesKey = await deriveAesGcmKeyFromPbkdf2(passwordOrKey, salt, iterations);

  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: aad,
        tagLength: 128
      },
      aesKey,
      plainBytes
    )
  );

  // Web Crypto outputs ciphertext || tag(16B); split tag into bytes[40..55]
  const ctLen = encrypted.length - 16;
  const ciphertext = encrypted.subarray(0, ctLen);
  const tag = encrypted.subarray(ctLen);

  const out = new Uint8Array(LANP_HEADER_SIZE + ctLen);
  out.set(headerAndAad, 0);
  out.set(tag, 40);
  new DataView(out.buffer).setUint32(56, ctLen, true);
  out.set(ciphertext, LANP_HEADER_SIZE);

  plainBytes.fill(0);
  return out;
}

/**
 * Authenticate and decrypt .lanp v1 binary bytes into UTF-8 JSON string.
 * Accepts either a password string or a non-extractable PBKDF2 CryptoKey.
 */
export async function decryptLanp(lanpBytes, passwordOrKey) {
  if (!isLanpBytes(lanpBytes)) {
    throw new Error('无效的 .lanp 加密文件格式');
  }
  const view = new DataView(lanpBytes.buffer, lanpBytes.byteOffset, lanpBytes.byteLength);
  const iterations = view.getUint32(8, true);
  if (iterations < LANP_MIN_DECRYPT_ITERATIONS || iterations > LANP_MAX_DECRYPT_ITERATIONS) {
    throw new Error('不支持的密钥派生迭代次数');
  }
  const ctLen = view.getUint32(56, true);
  if (ctLen !== lanpBytes.length - LANP_HEADER_SIZE || ctLen > 64 * 1024 * 1024) {
    throw new Error('.lanp 密文长度校验失败');
  }

  const salt = lanpBytes.subarray(12, 28);
  const nonce = lanpBytes.subarray(28, 40);
  const tag = lanpBytes.subarray(40, 56);
  const aad = lanpBytes.subarray(0, LANP_AAD_SIZE);
  const ciphertext = lanpBytes.subarray(LANP_HEADER_SIZE);

  // Recombine ciphertext || tag for Web Crypto AES-GCM decrypt
  const combined = new Uint8Array(ctLen + 16);
  combined.set(ciphertext, 0);
  combined.set(tag, ctLen);

  const aesKey = await deriveAesGcmKeyFromPbkdf2(passwordOrKey, salt, iterations);

  try {
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: aad,
        tagLength: 128
      },
      aesKey,
      combined
    );
    const plainBytes = new Uint8Array(plainBuf);
    const text = textDecoder.decode(plainBytes);
    plainBytes.fill(0);
    return text;
  } catch {
    throw new Error('密码错误或密文已被篡改');
  }
}

// ============================================================================
// Extension App Lock Password Hash / Verify (PBKDF2-HMAC-SHA256, 600k iters)
// ============================================================================

export async function hashAppPassword(password, iterations = APP_LOCK_KDF_ITERATIONS) {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(`应用密码至少需要 ${MIN_PASSWORD_LENGTH} 位`);
  }
  const safeIters = Math.min(
    LANP_MAX_DECRYPT_ITERATIONS,
    Math.max(LANP_MIN_DECRYPT_ITERATIONS, Math.trunc(Number(iterations) || APP_LOCK_KDF_ITERATIONS))
  );
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const baseKey = await importPbkdf2BaseKey(password);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: safeIters, hash: 'SHA-256' },
    baseKey,
    256
  );
  return {
    saltHex: bytesToHex(salt),
    hashHex: bytesToHex(new Uint8Array(bits)),
    iterations: safeIters
  };
}

export async function verifyAppPassword(
  password,
  saltHex,
  expectedHashHex,
  iterations = LEGACY_APP_LOCK_KDF_ITERATIONS
) {
  if (!password || !saltHex || !expectedHashHex) return false;
  const salt = hexToBytes(saltHex);
  if (!salt || salt.length !== 16) return false;
  const safeIters = Math.trunc(Number(iterations) || LEGACY_APP_LOCK_KDF_ITERATIONS);
  if (safeIters < LANP_MIN_DECRYPT_ITERATIONS || safeIters > LANP_MAX_DECRYPT_ITERATIONS) {
    return false;
  }
  const baseKey = await importPbkdf2BaseKey(password);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: safeIters, hash: 'SHA-256' },
    baseKey,
    256
  );
  const derivedHex = bytesToHex(new Uint8Array(bits));
  return constantTimeEqual(derivedHex, expectedHashHex.toLowerCase());
}

// ============================================================================
// Local AES-256-GCM Envelope (for chrome.storage.local encryption with AAD)
// ============================================================================

export async function encryptJsonWithAesKey(obj, aesKey, aadContext = '') {
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const plain = textEncoder.encode(JSON.stringify(obj));
  const params = { name: 'AES-GCM', iv, tagLength: 128 };
  if (aadContext) {
    params.additionalData = textEncoder.encode(String(aadContext));
  }
  const ct = new Uint8Array(await crypto.subtle.encrypt(params, aesKey, plain));
  plain.fill(0);
  return {
    v: aadContext ? 2 : 1,
    iv: bytesToBase64(iv),
    ct: bytesToBase64(ct)
  };
}

export async function decryptJsonWithAesKey(envelope, aesKey, aadContext = '') {
  if (!envelope || !envelope.iv || !envelope.ct) return null;
  const iv = base64ToBytes(envelope.iv);
  if (iv.length !== 12) return null;
  const ct = base64ToBytes(envelope.ct);
  const params = { name: 'AES-GCM', iv, tagLength: 128 };
  if (envelope.v === 2 && aadContext) {
    params.additionalData = textEncoder.encode(String(aadContext));
  }
  const plainBuf = await crypto.subtle.decrypt(params, aesKey, ct);
  const plainBytes = new Uint8Array(plainBuf);
  const parsed = JSON.parse(textDecoder.decode(plainBytes));
  plainBytes.fill(0);
  return parsed;
}

// ============================================================================
// Vault JSON Bundle Serialization & Bidirectional LWW Merge (1:1 with Windows)
// ============================================================================

export function normalizeLockMode(mode, fallbackLockRequired = false) {
  const s = String(mode || '').trim().toLowerCase();
  if (s === 'none') return 'none';
  if (s === 'password' || s === 'app_password') return 'password';
  if (s === 'sync_password' || s === 'windows_hello') return 'sync_password';
  return fallbackLockRequired ? 'sync_password' : 'none';
}

export function lockModeRank(mode) {
  const m = normalizeLockMode(mode);
  if (m === 'sync_password') return 2;
  if (m === 'password') return 1;
  return 0;
}

export function maxLockMode(a, b) {
  return lockModeRank(a) >= lockModeRank(b) ? normalizeLockMode(a) : normalizeLockMode(b);
}

export function exportVaultBundleJson(accounts, tombstones = [], lockMode = 'none') {
  const normMode = normalizeLockMode(lockMode);
  const canonicalAccounts = (accounts || []).map((raw) => {
    const a = normalizeAccount(raw);
    const out = {
      id: a.id,
      issuer: a.issuer,
      account: a.account,
      secret: a.secret,
      type: a.type,
      algorithm: a.algorithm,
      digits: a.digits,
      period: a.period,
      counter: a.counter,
      isSteam: a.isSteam,
      isFavorite: a.isFavorite,
      group: a.group,
      colorHex: a.colorHex
    };
    if (a.iconType) out.iconType = a.iconType;
    if (a.iconValue) out.iconValue = a.iconValue;
    if (a.iconSourceUrl) out.iconSourceUrl = a.iconSourceUrl;
    if (Array.isArray(a.domains) && a.domains.length > 0) out.domains = a.domains;
    out.createdAt = a.createdAt;
    out.updatedAt = a.updatedAt > 0 ? a.updatedAt : a.createdAt;
    return out;
  });

  const canonicalTombs = (tombstones || [])
    .filter((t) => t && t.id && Number(t.deletedAt) > 0)
    .map((t) => ({ id: String(t.id), deletedAt: Math.floor(Number(t.deletedAt)) }));

  return JSON.stringify(
    {
      format: 'Lan2FA',
      version: 1,
      lockMode: normMode,
      lockEnabled: normMode !== 'none',
      accounts: canonicalAccounts,
      tombstones: canonicalTombs
    },
    null,
    2
  );
}

export function parseVaultBundleJson(jsonText) {
  let root;
  try {
    root = JSON.parse(jsonText);
  } catch {
    throw new Error('无效的备份 JSON 数据');
  }
  if (!root || (typeof root !== 'object' && !Array.isArray(root))) {
    throw new Error('无效的备份结构');
  }

  let lockMode = 'none';
  const tombstones = [];
  if (!Array.isArray(root)) {
    lockMode = normalizeLockMode(root.lockMode, Boolean(root.lockEnabled));
    if (Array.isArray(root.tombstones)) {
      for (const t of root.tombstones) {
        if (t && t.id && Number(t.deletedAt) > 0) {
          tombstones.push({ id: String(t.id), deletedAt: Math.floor(Number(t.deletedAt)) });
        }
      }
    }
  }
  const accounts = parseJsonAccounts(jsonText);
  return { accounts, tombstones, lockMode };
}

/**
 * Bidirectional LWW merge + 90-day tombstone pruning + DedupKey deduplication.
 * 1:1 with Lan2FA Windows SyncService::MergeVaults.
 */
export function mergeVaults(localAccounts, localTombstones, remoteAccounts, remoteTombstones) {
  const now = nowUnixSeconds();
  const RETENTION_SEC = 90 * 24 * 3600;

  // 1. Merge tombstones (max deletedAt per id, prune > 90 days)
  const tombs = new Map();
  const addTomb = (t) => {
    if (!t || !t.id || !(Number(t.deletedAt) > 0)) return;
    const ts = Math.floor(Number(t.deletedAt));
    if (now - ts > RETENTION_SEC) return;
    const prev = tombs.get(t.id);
    if (prev === undefined || ts > prev) {
      tombs.set(t.id, ts);
    }
  };
  for (const t of localTombstones || []) addTomb(t);
  for (const t of remoteTombstones || []) addTomb(t);

  // 2. Merge accounts by ID (LWW by updatedAt; tombstones >= updatedAt win)
  const byId = new Map();
  const accTime = (a) => (Number(a.updatedAt) > 0 ? Number(a.updatedAt) : Number(a.createdAt) || 0);
  const ingest = (raw) => {
    if (!raw || !raw.id) return;
    const acc = normalizeAccount(raw);
    const ts = accTime(acc);
    const deletedAt = tombs.get(acc.id);
    if (deletedAt !== undefined && deletedAt >= ts) return;

    const existing = byId.get(acc.id);
    if (!existing) {
      byId.set(acc.id, acc);
    } else if (ts > accTime(existing)) {
      // Preserve local extension-only domains if remote client didn't carry domains field
      if ((!acc.domains || acc.domains.length === 0) && existing.domains?.length > 0) {
        acc.domains = [...existing.domains];
      }
      byId.set(acc.id, acc);
    } else if (acc.domains?.length > 0 && (!existing.domains || existing.domains.length === 0)) {
      existing.domains = [...acc.domains];
    }
  };

  for (const a of localAccounts || []) ingest(a);
  for (const a of remoteAccounts || []) ingest(a);

  // 3. Deduplicate independently imported accounts with identical DedupKey
  const dedupToId = new Map();
  const dropIds = [];
  for (const [id, acc] of byId.entries()) {
    const dk = computeDedupKey(acc);
    const prevId = dedupToId.get(dk);
    if (!prevId) {
      dedupToId.set(dk, id);
    } else {
      const existing = byId.get(prevId);
      if (accTime(acc) > accTime(existing)) {
        if (existing.isFavorite) acc.isFavorite = true;
        if ((!acc.domains || acc.domains.length === 0) && existing.domains?.length > 0) {
          acc.domains = [...existing.domains];
        }
        dropIds.push(prevId);
        dedupToId.set(dk, id);
      } else {
        if (acc.isFavorite) existing.isFavorite = true;
        if ((!existing.domains || existing.domains.length === 0) && acc.domains?.length > 0) {
          existing.domains = [...acc.domains];
        }
        dropIds.push(id);
      }
    }
  }
  for (const id of dropIds) byId.delete(id);

  const mergedAccounts = Array.from(byId.values()).sort((a, b) => a.id.localeCompare(b.id));
  const mergedTombstones = Array.from(tombs.entries())
    .map(([id, deletedAt]) => ({ id, deletedAt }))
    .sort((a, b) => a.id.localeCompare(b.id));

  const fingerprint = (accs, tms) => {
    const sAccs = [...(accs || [])].sort((a, b) => String(a.id).localeCompare(String(b.id)));
    const sTms = [...(tms || [])].sort((a, b) => String(a.id).localeCompare(String(b.id)));
    return exportVaultBundleJson(sAccs, sTms, 'none');
  };

  const mergedFp = fingerprint(mergedAccounts, mergedTombstones);
  const localChanged = mergedFp !== fingerprint(localAccounts, localTombstones);
  const remoteDiffers = mergedFp !== fingerprint(remoteAccounts, remoteTombstones);

  return { mergedAccounts, mergedTombstones, localChanged, remoteDiffers };
}
