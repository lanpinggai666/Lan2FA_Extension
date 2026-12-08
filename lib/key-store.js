/**
 * IndexedDB Non-Extractable Device CryptoKey Store (MV3 Service Worker).
 *
 * Security notes:
 * - Device AES-256-GCM keys (extractable = false) are used ONLY when App Lock is disabled.
 * - User password-derived keys (App Lock / Sync Password) are NEVER persisted to disk-backed
 *   IndexedDB; legacy SYNC_PBKDF2 / SESSION_APP_PBKDF2 entries are actively purged on startup/lock.
 */

const DB_NAME = 'lan2fa_keystore_v1';
const STORE_NAME = 'keys';
const DB_VERSION = 1;

export const KEY_IDS = {
  DEVICE_VAULT_AES: 'device_vault_aes',
  DEVICE_CRED_AES: 'device_cred_aes',
  SYNC_PBKDF2: 'sync_pbkdf2',
  SESSION_APP_PBKDF2: 'session_app_pbkdf2'
};

function openKeyDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('Failed to open keystore IndexedDB'));
  });
}

export async function getStoredKey(keyId) {
  const db = await openKeyDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const req = tx.objectStore(STORE_NAME).get(keyId);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export async function putStoredKey(keyId, cryptoKey) {
  const db = await openKeyDb();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const req = tx.objectStore(STORE_NAME).put(cryptoKey, keyId);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export async function deleteStoredKey(keyId) {
  const db = await openKeyDb();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const req = tx.objectStore(STORE_NAME).delete(keyId);
      req.onsuccess = () => resolve();
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

/**
 * Retrieve or create a non-extractable AES-256-GCM device key in IndexedDB.
 */
export async function getOrCreateDeviceAesKey(keyId) {
  const existing = await getStoredKey(keyId);
  if (existing instanceof CryptoKey) {
    return existing;
  }
  const fresh = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  await putStoredKey(keyId, fresh);
  return fresh;
}
