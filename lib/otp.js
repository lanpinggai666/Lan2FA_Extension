/**
 * Pure Web Crypto OTP Engine (RFC 6238 TOTP, RFC 4226 HOTP, Steam Guard)
 * + Base32 + otpauth:// & otpauth-migration:// (Google Protobuf) URI Parser.
 * 100% aligned with Lan2FA Windows OtpEngine.cpp & OtpUriParser.cpp.
 */

import { matchProviderByIssuer, pickDefaultAccentHex } from './providers-domains.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';

export function normalizeBase32(input) {
  return String(input || '')
    .replace(/[\s\-=\t\r\n]+/g, '')
    .toUpperCase();
}

export function isValidBase32(input) {
  const norm = normalizeBase32(input);
  if (norm.length < 8) return false;
  for (let i = 0; i < norm.length; i++) {
    if (BASE32_ALPHABET.indexOf(norm[i]) === -1) return false;
  }
  return true;
}

export function decodeBase32(input) {
  const norm = normalizeBase32(input);
  if (!norm) return null;
  const out = [];
  let bits = 0;
  let value = 0;
  for (let i = 0; i < norm.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(norm[i]);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return out.length > 0 ? new Uint8Array(out) : null;
}

export function encodeBase32(bytes) {
  if (!bytes || bytes.length === 0) return '';
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 31];
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function normalizeAlgorithm(algo) {
  const upper = String(algo || 'SHA1').replace(/[-_\s]/g, '').toUpperCase();
  if (upper === 'SHA256') return 'SHA256';
  if (upper === 'SHA512') return 'SHA512';
  return 'SHA1';
}

function toWebCryptoHash(algo) {
  const norm = normalizeAlgorithm(algo);
  if (norm === 'SHA256') return 'SHA-256';
  if (norm === 'SHA512') return 'SHA-512';
  return 'SHA-1';
}

export function generateUuidV4() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0'));
  return `${hex.slice(0, 4).join('')}-${hex.slice(4, 6).join('')}-${hex.slice(6, 8).join('')}-${hex.slice(8, 10).join('')}-${hex.slice(10, 16).join('')}`;
}

export function nowUnixSeconds() {
  return Math.floor(Date.now() / 1000);
}

/**
 * Compute RFC 4226 HOTP / Steam Guard using browser-native Web Crypto HMAC.
 */
export async function generateHotp(secretBytes, counter, algorithm = 'SHA1', digits = 6, isSteam = false) {
  if (!secretBytes || secretBytes.length === 0) return '';

  const counterBuf = new Uint8Array(8);
  const safeCounter = Number.isFinite(Number(counter)) ? Math.trunc(Math.max(0, Number(counter))) : 0;
  let c = BigInt(safeCounter);
  for (let i = 7; i >= 0; i--) {
    counterBuf[i] = Number(c & 0xffn);
    c >>= 8n;
  }

  const key = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: { name: toWebCryptoHash(algorithm) } },
    false,
    ['sign']
  );

  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBuf));
  if (sig.length < 20) return '';

  const offset = sig[sig.length - 1] & 0x0f;
  let binary =
    (((sig[offset] & 0x7f) << 24) |
      ((sig[offset + 1] & 0xff) << 16) |
      ((sig[offset + 2] & 0xff) << 8) |
      (sig[offset + 3] & 0xff)) >>>
    0;

  if (isSteam) {
    let code = '';
    for (let i = 0; i < 5; i++) {
      code += STEAM_ALPHABET[binary % STEAM_ALPHABET.length];
      binary = Math.floor(binary / STEAM_ALPHABET.length);
    }
    return code;
  }

  const d = Math.min(10, Math.max(4, Number(digits) || 6));
  const mod = 10 ** d;
  return String(binary % mod).padStart(d, '0');
}

export async function generateOtpCode(account, unixTimeSeconds = nowUnixSeconds(), stepOffset = 0) {
  const secretBytes = decodeBase32(account?.secret || account?.secretBase32 || '');
  if (!secretBytes) return '';
  const type = String(account.type || 'totp').toLowerCase();
  const algo = normalizeAlgorithm(account.algorithm);
  const isSteam = Boolean(account.isSteam);
  const digits = isSteam ? 5 : Math.min(10, Math.max(4, Number(account.digits) || 6));

  if (type === 'hotp') {
    const ctr = Math.max(0, (Number(account.counter) || 0) + stepOffset);
    return generateHotp(secretBytes, ctr, algo, digits, isSteam);
  }
  const period = Number(account.period) > 0 ? Number(account.period) : 30;
  const step = Math.max(0, Math.floor(unixTimeSeconds / period) + stepOffset);
  return generateHotp(secretBytes, step, algo, digits, isSteam);
}

export function formatCodeForDisplay(rawCode, isSteam = false) {
  const s = String(rawCode || '');
  if (isSteam || s.length <= 5) return s;
  if (s.length === 6) return `${s.slice(0, 3)} ${s.slice(3)}`;
  if (s.length === 7) return `${s.slice(0, 3)} ${s.slice(3)}`;
  if (s.length === 8) return `${s.slice(0, 4)} ${s.slice(4)}`;
  return s.replace(/(.{3})(?=.)/g, '$1 ');
}

export function maskCodeForDisplay(digits = 6, isSteam = false) {
  if (isSteam || digits <= 5) return '•••••';
  if (digits === 6) return '••• •••';
  if (digits === 7) return '••• ••••';
  if (digits === 8) return '•••• ••••';
  return '•'.repeat(Math.min(10, Math.max(4, digits)));
}

export function getRemainingSeconds(period = 30, unixTimeDouble = Date.now() / 1000) {
  const p = Number(period) > 0 ? Number(period) : 30;
  let elapsed = unixTimeDouble % p;
  if (elapsed < 0) elapsed += p;
  const rem = p - elapsed;
  return rem <= 0 ? p : rem;
}

/**
 * Exact DedupKey matching Lan2FA Windows OtpModels.cpp:
 * normalizedSecret|typeNum|algoNum|digits|period|isSteam(1/0)
 */
export function computeDedupKey(account) {
  const normSecret = normalizeBase32(account.secret || account.secretBase32 || '');
  const typeNum = String(account.type || 'totp').toLowerCase() === 'hotp' ? 1 : 0;
  const algo = normalizeAlgorithm(account.algorithm);
  const algoNum = algo === 'SHA256' ? 1 : algo === 'SHA512' ? 2 : 0;
  const isSteam = Boolean(account.isSteam);
  const digits = isSteam ? 5 : Math.min(10, Math.max(4, Number(account.digits) || 6));
  const period = Number(account.period) > 0 ? Number(account.period) : 30;
  return `${normSecret}|${typeNum}|${algoNum}|${digits}|${period}|${isSteam ? '1' : '0'}`;
}

/**
 * Normalize an account object to canonical Lan2FA JSON schema.
 */
export function normalizeAccount(raw) {
  const now = nowUnixSeconds();
  const isSteam = Boolean(raw.isSteam) || String(raw.type || '').toLowerCase() === 'steam';
  const type = String(raw.type || 'totp').toLowerCase() === 'hotp' ? 'hotp' : 'totp';
  const issuer = String(raw.issuer || '').trim();
  const account = String(raw.account ?? raw.name ?? '').trim();
  const secret = normalizeBase32(raw.secret || raw.secretBase32 || '');
  const algorithm = normalizeAlgorithm(raw.algorithm || raw.algo || 'SHA1');
  const digits = isSteam ? 5 : Math.min(10, Math.max(4, parseInt(raw.digits, 10) || 6));
  const period = parseInt(raw.period, 10) > 0 ? Math.min(3600, parseInt(raw.period, 10)) : 30;
  const counter = Math.max(0, parseInt(raw.counter, 10) || 0);
  const createdAt = parseInt(raw.createdAt, 10) > 0 ? parseInt(raw.createdAt, 10) : now;
  const updatedAt = parseInt(raw.updatedAt, 10) > 0 ? parseInt(raw.updatedAt, 10) : createdAt;

  let iconType = String(raw.iconType || '');
  let iconValue = String(raw.iconValue || '');
  if (!iconType || !iconValue) {
    const matched = matchProviderByIssuer(issuer || account);
    if (matched) {
      iconType = 'builtin';
      iconValue = matched.id;
    }
  }

  const rawColor = String(raw.colorHex || '').trim();
  const colorHex = /^#[0-9a-fA-F]{6}$/.test(rawColor)
    ? rawColor
    : pickDefaultAccentHex(issuer || account || 'Lan2FA');
  const rawId = String(raw.id || '').trim();

  const acc = {
    id: rawId && rawId.length <= 128 ? rawId : generateUuidV4(),
    issuer,
    account,
    secret,
    type,
    algorithm,
    digits,
    period,
    counter,
    isSteam,
    isFavorite: Boolean(raw.isFavorite ?? raw.favorite ?? false),
    group: String(raw.group || '').trim(),
    colorHex,
    iconType,
    iconValue,
    createdAt,
    updatedAt
  };

  if (raw.iconSourceUrl && String(raw.iconSourceUrl).trim()) {
    acc.iconSourceUrl = String(raw.iconSourceUrl).trim();
  }
  if (Array.isArray(raw.domains) && raw.domains.length > 0) {
    acc.domains = raw.domains
      .map((d) => String(d).trim())
      .filter((d) => d && d.length <= 253)
      .slice(0, 50);
  }
  return acc;
}

// ============================================================================
// otpauth:// & otpauth-migration:// (Google Authenticator Protobuf) Parsers
// ============================================================================

function decodeBase64Flexible(str) {
  const cleaned = String(str || '')
    .trim()
    .replace(/\s+/g, '+')
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  const pad = cleaned.length % 4 === 0 ? '' : '='.repeat(4 - (cleaned.length % 4));
  try {
    const bin = atob(cleaned + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function parseOtpAuthUri(rawUri) {
  const uri = String(rawUri || '').trim();
  const lower = uri.toLowerCase();

  if (lower.startsWith('steam://')) {
    const secret = uri.slice(8).trim();
    if (!isValidBase32(secret)) return null;
    return normalizeAccount({
      issuer: 'Steam',
      account: 'Steam Guard',
      secret,
      type: 'totp',
      algorithm: 'SHA1',
      digits: 5,
      period: 30,
      isSteam: true,
      iconType: 'builtin',
      iconValue: 'steam'
    });
  }

  if (!lower.startsWith('otpauth://')) return null;

  let parsed;
  try {
    parsed = new URL(uri);
  } catch {
    return null;
  }

  const hostType = parsed.hostname.toLowerCase();
  let type = 'totp';
  let isSteam = false;
  if (hostType === 'totp') type = 'totp';
  else if (hostType === 'hotp') type = 'hotp';
  else if (hostType === 'steam') {
    type = 'totp';
    isSteam = true;
  } else {
    return null;
  }

  const rawLabel = parsed.pathname.replace(/^\/+/, '');
  let decodedLabel = rawLabel;
  try {
    decodedLabel = decodeURIComponent(rawLabel);
  } catch {
    // keep rawLabel
  }

  let labelIssuer = '';
  let labelName = decodedLabel;
  const colonIdx = decodedLabel.indexOf(':');
  if (colonIdx !== -1) {
    labelIssuer = decodedLabel.slice(0, colonIdx).trim();
    labelName = decodedLabel.slice(colonIdx + 1).trim();
  }

  const params = parsed.searchParams;
  const secret = params.get('secret') || '';
  if (!isValidBase32(secret)) return null;

  if ((params.get('encoder') || '').toLowerCase() === 'steam') {
    isSteam = true;
  }

  const paramIssuer = (params.get('issuer') || '').trim();
  let issuer = paramIssuer || labelIssuer;
  if (!issuer && isSteam) issuer = 'Steam';

  return normalizeAccount({
    issuer,
    account: labelName,
    secret,
    type,
    algorithm: params.get('algorithm') || 'SHA1',
    digits: isSteam ? 5 : parseInt(params.get('digits') || '6', 10) || 6,
    period: parseInt(params.get('period') || '30', 10) || 30,
    counter: parseInt(params.get('counter') || '0', 10) || 0,
    isSteam
  });
}

class ProtoReader {
  constructor(bytes) {
    this.data = bytes;
    this.pos = 0;
  }

  get eof() {
    return this.pos >= this.data.length;
  }

  readVarint() {
    let out = 0n;
    let shift = 0n;
    while (this.pos < this.data.length && shift < 64n) {
      const b = this.data[this.pos++];
      out |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return out;
      shift += 7n;
    }
    return null;
  }

  readBytes() {
    const len = this.readVarint();
    if (len === null) return null;
    const n = Number(len);
    if (n < 0 || this.pos + n > this.data.length) return null;
    const slice = this.data.subarray(this.pos, this.pos + n);
    this.pos += n;
    return slice;
  }

  skipField(wireType) {
    if (wireType === 0) return this.readVarint() !== null;
    if (wireType === 1) {
      if (this.pos + 8 > this.data.length) return false;
      this.pos += 8;
      return true;
    }
    if (wireType === 2) return this.readBytes() !== null;
    if (wireType === 5) {
      if (this.pos + 4 > this.data.length) return false;
      this.pos += 4;
      return true;
    }
    return false;
  }
}

export function parseGoogleMigrationUri(rawUri) {
  const uri = String(rawUri || '').trim();
  if (!uri.toLowerCase().startsWith('otpauth-migration://')) return [];

  let dataParam = '';
  const qIdx = uri.indexOf('?');
  if (qIdx === -1) return [];
  const query = uri.slice(qIdx + 1);
  for (const pair of query.split('&')) {
    const eq = pair.indexOf('=');
    if (eq === -1) continue;
    const k = pair.slice(0, eq).toLowerCase();
    if (k === 'data') {
      try {
        dataParam = decodeURIComponent(pair.slice(eq + 1));
      } catch {
        dataParam = pair.slice(eq + 1);
      }
      break;
    }
  }
  if (!dataParam) return [];

  const bytes = decodeBase64Flexible(dataParam);
  if (!bytes || bytes.length === 0) return [];

  const decoder = new TextDecoder('utf-8');
  const root = new ProtoReader(bytes);
  const results = [];

  while (!root.eof) {
    const tag = root.readVarint();
    if (tag === null) break;
    const fieldNum = Number(tag >> 3n);
    const wireType = Number(tag & 7n);

    if (fieldNum === 1 && wireType === 2) {
      const msgBytes = root.readBytes();
      if (!msgBytes) break;
      const sub = new ProtoReader(msgBytes);
      let secretBytes = null;
      let name = '';
      let issuer = '';
      let algorithm = 'SHA1';
      let digits = 6;
      let type = 'totp';
      let counter = 0;

      while (!sub.eof) {
        const subTag = sub.readVarint();
        if (subTag === null) break;
        const sf = Number(subTag >> 3n);
        const sw = Number(subTag & 7n);
        if (sf === 1 && sw === 2) {
          secretBytes = sub.readBytes();
        } else if (sf === 2 && sw === 2) {
          const b = sub.readBytes();
          if (b) name = decoder.decode(b);
        } else if (sf === 3 && sw === 2) {
          const b = sub.readBytes();
          if (b) issuer = decoder.decode(b);
        } else if (sf === 4 && sw === 0) {
          const v = Number(sub.readVarint() ?? 1n);
          algorithm = v === 2 ? 'SHA256' : v === 3 ? 'SHA512' : 'SHA1';
        } else if (sf === 5 && sw === 0) {
          const v = Number(sub.readVarint() ?? 1n);
          digits = v === 2 ? 8 : 6;
        } else if (sf === 6 && sw === 0) {
          const v = Number(sub.readVarint() ?? 2n);
          type = v === 1 ? 'hotp' : 'totp';
        } else if (sf === 7 && sw === 0) {
          counter = Number(sub.readVarint() ?? 0n);
        } else {
          if (!sub.skipField(sw)) break;
        }
      }

      if (secretBytes && secretBytes.length > 0) {
        if (!issuer && name.includes(':')) {
          const idx = name.indexOf(':');
          issuer = name.slice(0, idx).trim();
          name = name.slice(idx + 1).trim();
        }
        results.push(
          normalizeAccount({
            issuer,
            account: name,
            secret: encodeBase32(secretBytes),
            type,
            algorithm,
            digits,
            period: 30,
            counter
          })
        );
      }
    } else {
      if (!root.skipField(wireType)) break;
    }
  }
  return results;
}

export function buildOtpAuthUri(acc) {
  const typeStr = acc.type === 'hotp' ? 'hotp' : 'totp';
  let label;
  if (acc.issuer && acc.account) {
    label = `${encodeURIComponent(acc.issuer)}:${encodeURIComponent(acc.account)}`;
  } else if (acc.issuer) {
    label = encodeURIComponent(acc.issuer);
  } else {
    label = encodeURIComponent(acc.account || 'Account');
  }
  let url = `otpauth://${typeStr}/${label}?secret=${normalizeBase32(acc.secret)}`;
  if (acc.issuer) url += `&issuer=${encodeURIComponent(acc.issuer)}`;
  if (acc.algorithm && acc.algorithm !== 'SHA1') url += `&algorithm=${encodeURIComponent(acc.algorithm)}`;
  if (acc.isSteam) url += '&digits=5&encoder=steam';
  else if (acc.digits && acc.digits !== 6) url += `&digits=${acc.digits}`;
  if (typeStr === 'totp' && acc.period && acc.period !== 30) url += `&period=${acc.period}`;
  if (typeStr === 'hotp') url += `&counter=${acc.counter || 0}`;
  return url;
}

function accountFromJsonEntry(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const primary =
    entry.info && typeof entry.info === 'object'
      ? entry.info
      : entry.otp && typeof entry.otp === 'object'
        ? entry.otp
        : entry;

  const uriField = entry.uri || (primary !== entry ? primary.uri : '');
  if (uriField && typeof uriField === 'string') {
    const parsed = parseOtpAuthUri(uriField);
    if (parsed) {
      if (!parsed.group && entry.group) parsed.group = String(entry.group);
      if (typeof entry.isFavorite === 'boolean') parsed.isFavorite = entry.isFavorite;
      return parsed;
    }
  }

  const secret = primary.secret || entry.secret || entry.secretBase32 || '';
  if (!isValidBase32(secret)) return null;

  const issuer = entry.issuer || (primary !== entry ? primary.issuer : '') || entry.name || '';
  let account = entry.account || (primary !== entry ? primary.account : '') || entry.label || '';
  if (!account && entry.issuer && entry.name) account = entry.name;

  const typeStr = String(entry.type || primary.tokenType || 'totp').toLowerCase();
  const isSteam =
    typeStr === 'steam' ||
    Boolean(entry.isSteam) ||
    String(primary.encoder || '').toLowerCase() === 'steam';

  return normalizeAccount({
    id: entry.id,
    issuer,
    account,
    secret,
    type: typeStr === 'hotp' ? 'hotp' : 'totp',
    algorithm: primary.algo || primary.algorithm || entry.algorithm || 'SHA1',
    digits: primary.digits ?? entry.digits ?? (isSteam ? 5 : 6),
    period: primary.period ?? entry.period ?? 30,
    counter: primary.counter ?? entry.counter ?? 0,
    isSteam,
    isFavorite: Boolean(entry.isFavorite ?? entry.favorite ?? false),
    group: entry.group || '',
    colorHex: entry.colorHex || '',
    iconType: entry.iconType || '',
    iconValue: entry.iconValue || '',
    iconSourceUrl: entry.iconSourceUrl || '',
    domains: entry.domains,
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt
  });
}

export function parseJsonAccounts(jsonText) {
  let root;
  try {
    root = JSON.parse(jsonText);
  } catch {
    return [];
  }
  let entries = null;
  if (Array.isArray(root)) entries = root;
  else if (root && typeof root === 'object') {
    if (Array.isArray(root.accounts)) entries = root.accounts;
    else if (Array.isArray(root.services)) entries = root.services;
    else if (Array.isArray(root.entries)) entries = root.entries;
    else if (root.db && Array.isArray(root.db.entries)) entries = root.db.entries;
  }
  if (!entries) return [];
  const out = [];
  for (const item of entries) {
    const acc = accountFromJsonEntry(item);
    if (acc) out.push(acc);
  }
  return out;
}

export function parseAnyOtpText(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed) return [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const jsonAccounts = parseJsonAccounts(trimmed);
    if (jsonAccounts.length > 0) return jsonAccounts;
  }

  const results = [];
  const uriRegex = /(?:otpauth-migration|otpauth|steam):\/\/[^\s"'<>]+/gi;
  let match;
  while ((match = uriRegex.exec(trimmed)) !== null) {
    const token = match[0];
    if (token.toLowerCase().startsWith('otpauth-migration://')) {
      results.push(...parseGoogleMigrationUri(token));
    } else {
      const acc = parseOtpAuthUri(token);
      if (acc) results.push(acc);
    }
  }
  return results;
}
