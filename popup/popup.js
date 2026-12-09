/**
 * Lan2FA Popup & Side Panel UI Controller (Fluent Design System 2).
 *
 * Strictly CSP-compliant:
 * - Zero inline scripts / inline event handlers
 * - Zero innerHTML (all DOM constructed via createElement / createElementNS + textContent)
 * - Strictly async/await promise handling
 */

import { bytesToBase64, base64ToBytes, MIN_PASSWORD_LENGTH } from '../lib/crypto-lanp.js';
import {
  computeDedupKey,
  formatCodeForDisplay,
  generateOtpCode,
  getRemainingSeconds,
  isValidBase32,
  maskCodeForDisplay,
  nowUnixSeconds,
  parseAnyOtpText
} from '../lib/otp.js';
import {
  findProviderById,
  getProviderIconRelativePath,
  isPublicSuffix,
  normalizeHostname,
  PROVIDERS,
  rankAccountsForUrl
} from '../lib/providers-domains.js';
import { decodeQrFromFile, decodeQrFromImageSrc } from '../lib/qr-decode.js';
import { buildForgetUrl, normalizeServerUrl, SYNC_CONFIG, SYNC_STATUS } from '../lib/sync.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const urlParams = new URLSearchParams(window.location.search);
const UI_MODE = urlParams.get('mode') || 'popup'; // 'popup' | 'sidepanel' | 'unlock'

// Local UI view state (ephemeral to this open popup/sidepanel window only)
const ui = {
  activeTab: 'all', // 'all' | 'favorites' | 'sync' | 'settings'
  searchQuery: '',
  locked: false,
  settings: null,
  effectiveLockMode: 'none',
  localDeviceLockMode: 'none',
  hasSyncAuth: false,
  hasCachedSyncKey: false,
  accounts: [],
  activeTabUrl: '',
  activeTabId: null,
  activeWindowId: null,
  redirectUri: '',
  syncNeedVerifyMode: null, // null | 'password' | 'sync_password'
  syncProviderDraft: 0,
  syncAuthDraft: 0,
  syncUrlDraft: '',
  syncClientIdDraft: '',
  // Privacy temporary 5s reveal: Map<accountId, { untilMs, step }>
  revealedMap: new Map(),
  // Live card DOM bindings: Map<accountId, { codeEl, nextEl, ringProg, ringNum, acc, lastStep, rawCode, nextCode }>
  cardBindings: new Map(),
  tickTimer: null
};

const els = {
  topbar: document.getElementById('topbar'),
  searchWrap: document.getElementById('searchWrap'),
  searchInput: document.getElementById('searchInput'),
  btnPrivacy: document.getElementById('btnPrivacy'),
  iconPrivacyEye: document.getElementById('iconPrivacyEye'),
  btnScanQr: document.getElementById('btnScanQr'),
  btnLockNow: document.getElementById('btnLockNow'),
  btnSidePanel: document.getElementById('btnSidePanel'),
  viewLock: document.getElementById('viewLock'),
  unlockForm: document.getElementById('unlockForm'),
  unlockPassword: document.getElementById('unlockPassword'),
  unlockError: document.getElementById('unlockError'),
  btnForgetUnlock: document.getElementById('btnForgetUnlock'),
  btnRecoveryOAuthUnlock: document.getElementById('btnRecoveryOAuthUnlock'),
  viewVault: document.getElementById('viewVault'),
  vaultHeading: document.getElementById('vaultHeading'),
  btnAddManual: document.getElementById('btnAddManual'),
  vaultListContainer: document.getElementById('vaultListContainer'),
  viewSync: document.getElementById('viewSync'),
  viewSettings: document.getElementById('viewSettings'),
  bottomNav: document.getElementById('bottomNav'),
  navAllBadge: document.getElementById('navAllBadge'),
  fileImportLanp: document.getElementById('fileImportLanp'),
  fileImportQr: document.getElementById('fileImportQr'),
  modalBackdrop: document.getElementById('modalBackdrop'),
  modalDialog: document.getElementById('modalDialog'),
  toastHost: document.getElementById('toastHost')
};

// ============================================================================
// Helpers: Messaging, DOM Builders, Theme, Toast
// ============================================================================

async function rpc(payload) {
  return chrome.runtime.sendMessage(payload);
}

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function el(tag, className = '', text = '') {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== '' && text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

function createSvgIcon(pathD, size = 16, viewBox = '0 0 20 20') {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', viewBox);
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('aria-hidden', 'true');
  const p = document.createElementNS(SVG_NS, 'path');
  p.setAttribute('fill', 'currentColor');
  p.setAttribute('d', pathD);
  svg.appendChild(p);
  return svg;
}

const ICONS = {
  copy: 'M6.5 3A2.5 2.5 0 0 0 4 5.5v7A2.5 2.5 0 0 0 6.5 15H7v-1.5h-.5a1 1 0 0 1-1-1v-7a1 1 0 0 1 1-1h5a1 1 0 0 1 1 1V6H14v-.5A2.5 2.5 0 0 0 11.5 3h-5Zm3 4A2.5 2.5 0 0 0 7 9.5v6A2.5 2.5 0 0 0 9.5 18h5a2.5 2.5 0 0 0 2.5-2.5v-6A2.5 2.5 0 0 0 14.5 7h-5Zm0 1.5h5a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-5a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1Z',
  starOutline: 'M9.1 2.9a1 1 0 0 1 1.8 0l1.82 3.7 4.08.59a1 1 0 0 1 .55 1.7l-2.95 2.88.7 4.06a1 1 0 0 1-1.45 1.05L10 14.96l-3.65 1.92a1 1 0 0 1-1.45-1.05l.7-4.06-2.95-2.88a1 1 0 0 1 .55-1.7l4.08-.6 1.82-3.69Zm.9 1.66-1.42 2.88a1 1 0 0 1-.75.55l-3.18.46 2.3 2.24a1 1 0 0 1 .29.89l-.54 3.16 2.84-1.5a1 1 0 0 1 .93 0l2.84 1.5-.54-3.16a1 1 0 0 1 .28-.89l2.3-2.24-3.17-.46a1 1 0 0 1-.76-.55L10 4.56Z',
  starFilled: 'M9.1 2.9a1 1 0 0 1 1.8 0l1.94 3.93 4.34.63a1 1 0 0 1 .55 1.7l-3.14 3.06.74 4.32a1 1 0 0 1-1.45 1.05L10 15.55l-3.88 2.04a1 1 0 0 1-1.45-1.05l.74-4.32-3.14-3.06a1 1 0 0 1 .55-1.7l4.34-.63L9.1 2.9Z',
  edit: 'M13.59 3.59a2 2 0 0 1 2.82 2.82l-8.5 8.5a2 2 0 0 1-.84.5l-2.8.8a.75.75 0 0 1-.92-.92l.8-2.8a2 2 0 0 1 .5-.84l8.5-8.5Zm1.76 1.06a.5.5 0 0 0-.7 0l-8.5 8.5a.5.5 0 0 0-.13.21l-.5 1.76 1.76-.5a.5.5 0 0 0 .21-.13l8.5-8.5a.5.5 0 0 0 0-.7l-.64-.64Z',
  trash: 'M8.5 3a1.5 1.5 0 0 0-1.41 1H4.25a.75.75 0 0 0 0 1.5h.58l.74 9.62A2.25 2.25 0 0 0 7.82 17h4.36a2.25 2.25 0 0 0 2.25-1.88l.74-9.62h.58a.75.75 0 0 0 0-1.5h-2.84A1.5 1.5 0 0 0 11.5 3h-3Zm5.16 2.5-.72 9.5a.75.75 0 0 1-.75.5H7.81a.75.75 0 0 1-.75-.5l-.72-9.5h7.32Z',
  refresh: 'M10 3.5a6.5 6.5 0 0 1 5.66 3.31l.52-1.8a.75.75 0 1 1 1.44.41l-.96 3.36a.75.75 0 0 1-.93.52l-3.36-.96a.75.75 0 1 1 .41-1.44l1.48.42A5 5 0 0 0 5.1 9a.75.75 0 0 1-1.48-.25A6.5 6.5 0 0 1 10 3.5Z',
  eyeOn: 'M10 4.5C5.9 4.5 2.54 7.05 1.38 10c1.16 2.95 4.52 5.5 8.62 5.5s7.46-2.55 8.62-5.5C17.46 7.05 14.1 4.5 10 4.5Zm0 8.5a3 3 0 1 1 0-6 3 3 0 0 1 0 6Zm0-4.8a1.8 1.8 0 1 0 0 3.6 1.8 1.8 0 0 0 0-3.6Z',
  eyeOff: 'M3.28 2.22a.75.75 0 1 0-1.06 1.06l2.14 2.14A9.85 9.85 0 0 0 1.38 10c1.16 2.95 4.52 5.5 8.62 5.5 1.67 0 3.22-.43 4.56-1.15l2.16 2.16a.75.75 0 1 0 1.06-1.06L3.28 2.22ZM10 14c-3.16 0-5.87-1.82-7-4a8.42 8.42 0 0 1 2.43-3.02l1.68 1.68a3 3 0 0 0 4.23 4.23l1.1 1.1c-.76.01-1.56.01-2.44.01Zm0-9.5c-1.15 0-2.25.2-3.27.56l1.24 1.24c.63-.2 1.31-.3 2.03-.3 3.16 0 5.87 1.82 7 4a8.43 8.43 0 0 1-1.92 2.54l1.06 1.06A9.87 9.87 0 0 0 18.62 10c-1.16-2.95-4.52-5.5-8.62-5.5Z'
};

function isResolvedDark() {
  const mode = ui.settings?.theme || 'system';
  if (mode === 'dark') return true;
  if (mode === 'light') return false;
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function applyTheme() {
  const dark = isResolvedDark();
  document.documentElement.setAttribute('data-resolved-theme', dark ? 'dark' : 'light');
}

function showToast(text, isError = false) {
  clearNode(els.toastHost);
  const msg = el('div', `toast-msg ${isError ? 'error' : ''}`, text);
  els.toastHost.appendChild(msg);
  setTimeout(() => {
    if (msg.isConnected) msg.remove();
  }, 2200);
}

let clipboardClearTimer = null;
let clipboardCopySeq = 0;

async function copyOtpToClipboard(text, isHotp = false) {
  await navigator.clipboard.writeText(text);
  const seq = ++clipboardCopySeq;
  if (clipboardClearTimer) clearTimeout(clipboardClearTimer);
  // Best-effort clipboard hygiene after 30s when view remains focused (especially important for HOTP)
  clipboardClearTimer = setTimeout(async () => {
    if (clipboardCopySeq !== seq || !document.hasFocus()) return;
    try {
      await navigator.clipboard.writeText('');
    } catch {
      // Ignore focus/permission refusal
    }
  }, 30000);
  showToast(isHotp ? '已复制 HOTP 验证码（使用后请注意清理剪贴板）' : '已复制验证码');
}

function clearAllTempReveals() {
  if (ui.revealedMap.size === 0) return;
  ui.revealedMap.clear();
  refreshVisibleCodes(true);
}

function formatTimestamp(unixSec) {
  if (!unixSec) return '从未同步';
  const d = new Date(unixSec * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function lockModeLabel(mode) {
  if (mode === 'sync_password') return '同步密码';
  if (mode === 'password') return '应用锁密码';
  return '无';
}

async function openForgetPage(focus = 'sync', explicitBaseUrl = null) {
  let baseUrl = explicitBaseUrl;
  if (!baseUrl) {
    if ((ui.settings?.syncProviderMode ?? 0) === 1 && ui.settings?.syncServerUrl) {
      const norm = normalizeServerUrl(ui.settings.syncServerUrl);
      baseUrl = norm.ok ? norm.url : SYNC_CONFIG.OFFICIAL_SERVER_URL;
    } else {
      baseUrl = SYNC_CONFIG.OFFICIAL_SERVER_URL;
    }
  }
  const targetUrl = buildForgetUrl(baseUrl, focus);
  try {
    const normalWins = await chrome.windows.getAll({ windowTypes: ['normal'] });
    const targetWin = normalWins.find((w) => w.focused) || normalWins[0];
    if (targetWin?.id) {
      await chrome.tabs.create({ windowId: targetWin.id, url: targetUrl, active: true });
      await chrome.windows.update(targetWin.id, { focused: true });
    } else {
      await chrome.tabs.create({ url: targetUrl, active: true });
    }
  } catch {
    window.open(targetUrl, '_blank', 'noopener,noreferrer');
  }
}

function createForgetLinkRow(labelText = '忘记密码 / 重置全平台应用锁', focus = 'sync', getBaseUrlFn = null) {
  const row = el('div', 'forget-link-row');
  const btn = el('button', 'link-btn', labelText);
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    const resolvedUrl = getBaseUrlFn ? getBaseUrlFn() : null;
    if (getBaseUrlFn && resolvedUrl === null) return;
    await openForgetPage(focus, resolvedUrl);
  });
  row.appendChild(btn);
  return row;
}

// ============================================================================
// Modal Management
// ============================================================================

function closeModal() {
  els.modalBackdrop.classList.add('hidden');
  clearNode(els.modalDialog);
}

function openModal(titleText, buildBodyFn) {
  clearNode(els.modalDialog);
  const header = el('div', 'modal-header');
  header.appendChild(el('h2', 'modal-title', titleText));
  const closeBtn = el('button', 'icon-btn');
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', '关闭');
  closeBtn.textContent = '✕';
  closeBtn.addEventListener('click', closeModal);
  header.appendChild(closeBtn);
  els.modalDialog.appendChild(header);

  buildBodyFn(els.modalDialog);
  els.modalBackdrop.classList.remove('hidden');
}

// ============================================================================
// State Load & Main View Routing
// ============================================================================

async function reloadState() {
  const res = await rpc({ type: 'GET_STATE' });
  if (!res || !res.ok) {
    showToast(res?.error || '加载扩展状态失败', true);
    return;
  }

  ui.locked = Boolean(res.locked);
  ui.settings = res.settings;
  ui.effectiveLockMode = res.effectiveLockMode || 'none';
  ui.localDeviceLockMode = res.localDeviceLockMode || 'none';
  ui.hasSyncAuth = Boolean(res.hasSyncAuth);
  ui.hasCachedSyncKey = Boolean(res.hasCachedSyncKey);
  ui.accounts = Array.isArray(res.accounts) ? res.accounts : [];
  ui.activeTabUrl = res.activeTabUrl || '';
  ui.activeTabId = res.activeTabId;
  ui.activeWindowId = res.activeWindowId;
  ui.redirectUri = res.redirectUri || '';

  if (ui.settings) {
    ui.syncProviderDraft = ui.settings.syncProviderMode ?? 0;
    ui.syncAuthDraft = ui.settings.syncAuthMode ?? 0;
    ui.syncUrlDraft = ui.settings.syncServerUrl || '';
    ui.syncClientIdDraft = ui.settings.syncOAuthClientId || '';
  }

  if (ui.effectiveLockMode === 'none' || !ui.settings?.syncEnabled || !ui.hasSyncAuth) {
    ui.syncNeedVerifyMode = null;
  }

  applyTheme();
  updateChromeControls();
  renderCurrentView();

  // If opened from right-click context menu "识别当前页二维码"
  if (!ui.locked && res.pendingQrImage) {
    await processQrImageDataUrl(res.pendingQrImage);
  }
}

function updateChromeControls() {
  const hideCodes = Boolean(ui.settings?.hideCodes);
  els.btnPrivacy.classList.toggle('active', hideCodes);
  const eyePath = els.iconPrivacyEye.querySelector('path');
  if (eyePath) eyePath.setAttribute('d', hideCodes ? ICONS.eyeOff : ICONS.eyeOn);
  els.btnPrivacy.title = hideCodes ? '隐私隐藏已开启（点击关闭）' : '切换隐私隐藏模式';

  const canLock = Boolean(ui.settings?.lockEnabled && !ui.locked);
  els.btnLockNow.classList.toggle('hidden', !canLock);

  const count = ui.accounts.length;
  els.navAllBadge.textContent = String(count);
  els.navAllBadge.classList.toggle('hidden', ui.locked || count === 0);

  if (UI_MODE === 'sidepanel' || UI_MODE === 'unlock') {
    els.btnSidePanel.classList.add('hidden');
  }

  els.topbar.classList.toggle('hidden', ui.locked && UI_MODE === 'unlock');
  els.bottomNav.classList.toggle('hidden', ui.locked);
  els.searchWrap.classList.toggle('hidden', ui.locked);
  els.btnPrivacy.classList.toggle('hidden', ui.locked);
  els.btnScanQr.classList.toggle('hidden', ui.locked);

  const canOAuthRecover = Boolean(
    ui.locked &&
      (ui.settings?.syncAuthMode ?? 0) === 0 &&
      (ui.settings?.syncEnabled || ui.settings?.syncAuthRevoked || ui.settings?.syncAccountEmail)
  );
  els.btnRecoveryOAuthUnlock.classList.toggle('hidden', !canOAuthRecover);
}

function setActiveTab(tab) {
  if (ui.activeTab !== tab) {
    clearAllTempReveals();
    ui.activeTab = tab;
  }
  for (const btn of els.bottomNav.querySelectorAll('.nav-item')) {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  }
  renderCurrentView();
}

function renderCurrentView() {
  els.viewLock.classList.add('hidden');
  els.viewVault.classList.add('hidden');
  els.viewSync.classList.add('hidden');
  els.viewSettings.classList.add('hidden');

  if (ui.locked) {
    // Scrub all decrypted secrets, live OTP bindings, DOM nodes, and any open modal immediately on lock
    closeModal();
    ui.revealedMap.clear();
    ui.cardBindings.clear();
    ui.accounts = [];
    clearNode(els.vaultListContainer);
    clearNode(els.viewSync);
    clearNode(els.viewSettings);

    els.viewLock.classList.remove('hidden');
    els.unlockError.classList.add('hidden');
    els.unlockPassword.value = '';
    setTimeout(() => els.unlockPassword.focus(), 40);
    return;
  }

  if (ui.activeTab === 'all' || ui.activeTab === 'favorites') {
    els.viewVault.classList.remove('hidden');
    renderVaultView();
  } else if (ui.activeTab === 'sync') {
    els.viewSync.classList.remove('hidden');
    renderSyncView();
  } else if (ui.activeTab === 'settings') {
    els.viewSettings.classList.remove('hidden');
    renderSettingsView();
  }
}

// ============================================================================
// Vault View (All / Favorites + Site Matching + Live OTP + Privacy Mask)
// ============================================================================

function createCountdownRingElement() {
  const wrap = el('div', 'ring-wrap');
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 26 26');
  svg.setAttribute('width', '26');
  svg.setAttribute('height', '26');

  const r = 10;
  const circ = 2 * Math.PI * r;
  const track = document.createElementNS(SVG_NS, 'circle');
  track.setAttribute('cx', '13');
  track.setAttribute('cy', '13');
  track.setAttribute('r', String(r));
  track.setAttribute('class', 'ring-track');
  svg.appendChild(track);

  const prog = document.createElementNS(SVG_NS, 'circle');
  prog.setAttribute('cx', '13');
  prog.setAttribute('cy', '13');
  prog.setAttribute('r', String(r));
  prog.setAttribute('stroke-dasharray', circ.toFixed(2));
  prog.setAttribute('stroke-dashoffset', '0');
  prog.setAttribute('class', 'ring-progress');
  svg.appendChild(prog);

  const num = document.createElementNS(SVG_NS, 'text');
  num.setAttribute('x', '13');
  num.setAttribute('y', '13.5');
  num.setAttribute('class', 'ring-num');
  num.textContent = '30';
  svg.appendChild(num);

  wrap.appendChild(svg);
  return { wrap, prog, num, circ };
}

function buildOtpCard(acc, { isSiteMatch = false, canFillTab = false } = {}) {
  const card = el('article', `otp-card ${isSiteMatch ? 'site-match' : ''}`);
  const dark = isResolvedDark();

  // Top Row: Icon + Issuer/Account + Actions
  const top = el('div', 'card-top');

  const chip = el('div', 'provider-chip');
  const iconRel = getProviderIconRelativePath(acc, dark);
  if (iconRel) {
    const img = document.createElement('img');
    img.src = `../${iconRel}`;
    img.alt = '';
    chip.appendChild(img);
  } else {
    const mono = el('span', 'provider-monogram', (acc.issuer || acc.account || '?').slice(0, 1).toUpperCase());
    mono.style.backgroundColor = acc.colorHex || '#0078D4';
    chip.appendChild(mono);
  }
  top.appendChild(chip);

  const meta = el('div', 'card-meta');
  const issuerRow = el('div', 'card-issuer-row');
  issuerRow.appendChild(el('span', 'card-issuer', acc.issuer || acc.account || '未命名'));
  if (acc.isSteam) issuerRow.appendChild(el('span', 'card-tag', 'Steam'));
  else if (acc.type === 'hotp') issuerRow.appendChild(el('span', 'card-tag', 'HOTP'));
  else if (acc.group) issuerRow.appendChild(el('span', 'card-tag', acc.group));
  meta.appendChild(issuerRow);

  if (acc.issuer && acc.account) {
    meta.appendChild(el('div', 'card-account', acc.account));
  }
  top.appendChild(meta);

  const actions = el('div', 'card-actions');
  if (canFillTab) {
    const fillBtn = el('button', 'fill-pill-btn', '填入');
    fillBtn.type = 'button';
    fillBtn.title = '填入当前网页的 2FA 输入框';
    fillBtn.addEventListener('click', async () => {
      const res = await rpc({ type: 'FILL_ACTIVE_TAB', accountId: acc.id });
      if (res?.ok && res.filled) {
        showToast(`已填入 ${acc.issuer || acc.account || 'Lan2FA'} 验证码`);
        if (UI_MODE === 'popup') {
          setTimeout(() => window.close(), 350);
        } else {
          await reloadState();
        }
      } else {
        showToast(res?.error || '未找到可填入的 2FA 输入框', true);
      }
    });
    actions.appendChild(fillBtn);
  }

  // Copy button (silent copy in privacy mode: never reveals digits or leaks plaintext in toast)
  const copyBtn = el('button', 'card-mini-btn');
  copyBtn.type = 'button';
  copyBtn.title = '复制验证码';
  copyBtn.setAttribute('aria-label', '复制验证码');
  copyBtn.appendChild(createSvgIcon(ICONS.copy, 15));
  copyBtn.addEventListener('click', async () => {
    const binding = ui.cardBindings.get(acc.id);
    const raw = binding?.rawCode || (await generateOtpCode(acc, nowUnixSeconds(), 0));
    if (!raw) return;
    const toCopy = ui.settings?.copyWithoutSpaces ? raw : formatCodeForDisplay(raw, acc.isSteam);
    try {
      await copyOtpToClipboard(toCopy, acc.type === 'hotp');
    } catch {
      showToast('复制失败，请重试', true);
    }
  });
  actions.appendChild(copyBtn);

  // Favorite button
  const favBtn = el('button', `card-mini-btn ${acc.isFavorite ? 'fav-on' : ''}`);
  favBtn.type = 'button';
  favBtn.title = acc.isFavorite ? '取消收藏' : '收藏';
  favBtn.setAttribute('aria-label', favBtn.title);
  favBtn.appendChild(createSvgIcon(acc.isFavorite ? ICONS.starFilled : ICONS.starOutline, 15));
  favBtn.addEventListener('click', async () => {
    const res = await rpc({ type: 'TOGGLE_FAVORITE', id: acc.id });
    if (res?.ok) await reloadState();
  });
  actions.appendChild(favBtn);

  // Edit button
  const editBtn = el('button', 'card-mini-btn');
  editBtn.type = 'button';
  editBtn.title = '编辑';
  editBtn.setAttribute('aria-label', '编辑');
  editBtn.appendChild(createSvgIcon(ICONS.edit, 15));
  editBtn.addEventListener('click', () => openAccountModal(acc));
  actions.appendChild(editBtn);

  // Delete button
  const delBtn = el('button', 'card-mini-btn');
  delBtn.type = 'button';
  delBtn.title = '删除';
  delBtn.setAttribute('aria-label', '删除');
  delBtn.appendChild(createSvgIcon(ICONS.trash, 15));
  delBtn.addEventListener('click', () => openDeleteConfirmModal(acc));
  actions.appendChild(delBtn);

  top.appendChild(actions);
  card.appendChild(top);

  // Bottom Row: OTP Digits + Next Code Preview + Countdown Ring / HOTP Next
  const bottom = el('div', 'card-bottom');

  const codeZone = el('div', 'code-zone');
  codeZone.title = ui.settings?.hideCodes ? '点击临时显示 5 秒' : '点击复制验证码';
  const codeEl = el('span', 'otp-digits', '------');
  const nextEl = el('span', 'next-code-pill hidden', '');
  codeZone.appendChild(codeEl);
  codeZone.appendChild(nextEl);

  codeZone.addEventListener('click', async () => {
    const hideCodes = Boolean(ui.settings?.hideCodes);
    const period = acc.period || 30;
    const currentStep = Math.floor(nowUnixSeconds() / period);

    if (hideCodes) {
      const existing = ui.revealedMap.get(acc.id);
      if (existing && existing.untilMs > Date.now() && existing.step === currentStep) {
        // Already temporarily revealed -> copy without exposing digits in toast
        const binding = ui.cardBindings.get(acc.id);
        const raw = binding?.rawCode || (await generateOtpCode(acc, nowUnixSeconds(), 0));
        if (raw) {
          const text = ui.settings?.copyWithoutSpaces ? raw : formatCodeForDisplay(raw, acc.isSteam);
          await copyOtpToClipboard(text, acc.type === 'hotp');
        }
      } else {
        // Reveal this card for 5 seconds (auto-hides on 5s, blur, tab switch, or step change)
        ui.revealedMap.set(acc.id, { untilMs: Date.now() + 5000, step: currentStep });
        await refreshVisibleCodes(true);
      }
    } else {
      const binding = ui.cardBindings.get(acc.id);
      const raw = binding?.rawCode || (await generateOtpCode(acc, nowUnixSeconds(), 0));
      if (raw) {
        const text = ui.settings?.copyWithoutSpaces ? raw : formatCodeForDisplay(raw, acc.isSteam);
        await copyOtpToClipboard(text, acc.type === 'hotp');
      }
    }
  });

  bottom.appendChild(codeZone);

  const right = el('div', 'code-right');
  let ringObj = null;
  if (acc.type === 'hotp') {
    const nextHotpBtn = el('button', 'icon-btn');
    nextHotpBtn.type = 'button';
    nextHotpBtn.title = '生成下一组 HOTP 验证码';
    nextHotpBtn.appendChild(createSvgIcon(ICONS.refresh, 16));
    nextHotpBtn.addEventListener('click', async () => {
      const res = await rpc({ type: 'INCREMENT_HOTP', id: acc.id });
      if (res?.ok) {
        await reloadState();
        showToast('已刷新 HOTP 计数器');
      }
    });
    right.appendChild(nextHotpBtn);
  } else {
    ringObj = createCountdownRingElement();
    right.appendChild(ringObj.wrap);
  }
  bottom.appendChild(right);
  card.appendChild(bottom);

  ui.cardBindings.set(acc.id, {
    acc,
    codeEl,
    nextEl,
    ringObj,
    lastStep: -1,
    rawCode: '',
    nextCode: ''
  });

  return card;
}

function renderVaultView() {
  ui.cardBindings.clear();
  clearNode(els.vaultListContainer);

  const isFavTab = ui.activeTab === 'favorites';
  els.vaultHeading.textContent = isFavTab ? '已收藏' : '全部验证码';

  const q = ui.searchQuery.trim().toLowerCase();
  let list = ui.accounts.filter((a) => {
    if (isFavTab && !a.isFavorite) return false;
    if (!q) return true;
    return (
      (a.issuer || '').toLowerCase().includes(q) ||
      (a.account || '').toLowerCase().includes(q) ||
      (a.group || '').toLowerCase().includes(q) ||
      (Array.isArray(a.domains) && a.domains.some((d) => d.toLowerCase().includes(q)))
    );
  });

  if (list.length === 0) {
    const empty = el('div', 'empty-state');
    const iconBox = el('div', 'empty-icon');
    const logoImg = document.createElement('img');
    logoImg.src = '../assets/logo.svg';
    logoImg.width = 28;
    logoImg.height = 28;
    logoImg.alt = '';
    iconBox.appendChild(logoImg);
    empty.appendChild(iconBox);

    empty.appendChild(
      el('div', 'empty-title', q ? '无匹配结果' : isFavTab ? '暂无收藏' : '暂无验证码')
    );

    if (!q && !isFavTab) {
      const actions = el('div', 'empty-actions');
      const scanBtn = el('button', 'fluent-btn primary', '识别二维码');
      scanBtn.type = 'button';
      scanBtn.addEventListener('click', handleScanCurrentPageQr);
      const addBtn = el('button', 'fluent-btn', '手动添加');
      addBtn.type = 'button';
      addBtn.addEventListener('click', () => openAccountModal(null));
      actions.appendChild(scanBtn);
      actions.appendChild(addBtn);
      empty.appendChild(actions);
    }

    els.vaultListContainer.appendChild(empty);
    return;
  }

  const host = normalizeHostname(ui.activeTabUrl);
  const canFillTab = /^https?:\/\//i.test(ui.activeTabUrl);

  if (!isFavTab && host) {
    const { matched, others } = rankAccountsForUrl(list, ui.activeTabUrl);
    if (matched.length > 0) {
      const head = el('div', 'group-label');
      head.appendChild(el('span', '', '当前网站'));
      head.appendChild(el('span', 'group-pill', host));
      els.vaultListContainer.appendChild(head);

      for (const m of matched) {
        els.vaultListContainer.appendChild(
          buildOtpCard(m.account, { isSiteMatch: true, canFillTab })
        );
      }

      if (others.length > 0) {
        const otherHead = el('div', 'group-label');
        otherHead.appendChild(el('span', '', '全部账户'));
        els.vaultListContainer.appendChild(otherHead);
      }
      for (const acc of others) {
        els.vaultListContainer.appendChild(buildOtpCard(acc, { isSiteMatch: false, canFillTab }));
      }
    } else {
      for (const acc of list) {
        els.vaultListContainer.appendChild(buildOtpCard(acc, { isSiteMatch: false, canFillTab }));
      }
    }
  } else {
    for (const acc of list) {
      els.vaultListContainer.appendChild(buildOtpCard(acc, { isSiteMatch: false, canFillTab }));
    }
  }

  refreshVisibleCodes(true);
}

async function refreshVisibleCodes(forceRecompute = false) {
  if (ui.locked || ui.cardBindings.size === 0) return;

  const nowMs = Date.now();
  const nowDouble = nowMs / 1000;
  const nowSec = Math.floor(nowDouble);
  const hideCodes = Boolean(ui.settings?.hideCodes);
  const showNext = Boolean(ui.settings?.showNextCode);

  for (const [id, binding] of ui.cardBindings.entries()) {
    const { acc, codeEl, nextEl, ringObj } = binding;
    const period = acc.period || 30;
    const step = acc.type === 'hotp' ? acc.counter : Math.floor(nowSec / period);

    if (forceRecompute || binding.lastStep !== step || !binding.rawCode) {
      binding.rawCode = await generateOtpCode(acc, nowSec, 0);
      binding.nextCode = acc.type === 'totp' ? await generateOtpCode(acc, nowSec, 1) : '';
      binding.lastStep = step;
    }

    // Check 5-second temporary reveal (auto-hide on timeout or TOTP step change)
    let isTempRevealed = false;
    if (hideCodes) {
      const rev = ui.revealedMap.get(id);
      if (rev) {
        if (nowMs < rev.untilMs && rev.step === step) {
          isTempRevealed = true;
        } else {
          ui.revealedMap.delete(id);
        }
      }
    }

    const shouldMask = hideCodes && !isTempRevealed;
    let remaining = null;
    if (acc.type === 'totp') {
      remaining = getRemainingSeconds(period, nowDouble);
    }

    if (shouldMask) {
      codeEl.textContent = maskCodeForDisplay(acc.digits, acc.isSteam);
      codeEl.className = 'otp-digits masked';
      nextEl.classList.add('hidden');
    } else {
      codeEl.textContent = formatCodeForDisplay(binding.rawCode, acc.isSteam);
      const tone =
        remaining !== null && remaining <= 3
          ? 'danger'
          : remaining !== null && remaining <= 7
            ? 'warn'
            : '';
      codeEl.className = `otp-digits ${tone}`;

      if (showNext && acc.type === 'totp' && remaining !== null && remaining <= 5 && binding.nextCode) {
        nextEl.textContent = `下一组 ${formatCodeForDisplay(binding.nextCode, acc.isSteam)}`;
        nextEl.classList.remove('hidden');
      } else {
        nextEl.classList.add('hidden');
      }
    }

    if (ringObj && remaining !== null) {
      const ratio = Math.max(0, Math.min(1, remaining / period));
      ringObj.prog.setAttribute('stroke-dashoffset', (ringObj.circ * (1 - ratio)).toFixed(2));
      const tone = remaining <= 3 ? 'danger' : remaining <= 7 ? 'warn' : '';
      ringObj.prog.setAttribute('class', `ring-progress ${tone}`);
      ringObj.num.textContent = String(Math.ceil(remaining));
    }
  }
}

// ============================================================================
// Sync View (Official + Self-Hosted, Three-State Lock Mode Rules)
// ============================================================================

function renderSyncView() {
  clearNode(els.viewSync);
  const s = ui.settings;
  if (!s) return;

  const heading = el('div', 'section-toolbar');
  heading.appendChild(el('div', 'section-heading', '云同步'));
  els.viewSync.appendChild(heading);

  if (!s.syncEnabled || !ui.hasSyncAuth) {
    renderSyncDisconnected(els.viewSync);
    return;
  }

  // Connected Overview Card
  const card = el('div', 'fluent-card');
  const topRow = el('div', 'setting-row');
  const titleWrap = el('div');
  titleWrap.appendChild(el('div', 'card-title', s.syncAccountEmail || '已连接云账户'));
  titleWrap.appendChild(
    el(
      'div',
      'setting-hint',
      s.syncProviderMode === 0 ? SYNC_CONFIG.OFFICIAL_SERVER_URL : s.syncServerUrl
    )
  );
  topRow.appendChild(titleWrap);
  topRow.appendChild(el('span', 'status-badge', '已连接'));
  card.appendChild(topRow);

  const kv = el('div', 'kv-list');
  const addKv = (k, v) => {
    const r = el('div', 'kv-row');
    r.appendChild(el('span', '', k));
    r.appendChild(el('span', 'kv-val', v));
    kv.appendChild(r);
  };
  addKv('加密锁模式', lockModeLabel(ui.effectiveLockMode));
  addKv('云端版本', `Rev #${s.syncLastRevision || 0}`);
  addKv('上次同步', formatTimestamp(s.syncLastTime));
  card.appendChild(kv);

  if (ui.effectiveLockMode === 'none') {
    const modeHint = el(
      'div',
      'setting-hint',
      '当前为免密云同步（由同步服务端托管加密密钥）。如需零知识端到端加密，请在「设置」中开启应用锁。'
    );
    modeHint.style.marginTop = '6px';
    card.appendChild(modeHint);
  }

  if (s.syncLastError) {
    card.appendChild(el('div', 'field-error', s.syncLastError));
  }

  const btnRow = el('div', 'row-gap');
  btnRow.style.marginTop = '10px';
  const syncNowBtn = el('button', 'fluent-btn primary', '立即同步');
  syncNowBtn.type = 'button';
  syncNowBtn.style.flex = '1';
  syncNowBtn.addEventListener('click', async () => {
    syncNowBtn.disabled = true;
    syncNowBtn.textContent = '同步中…';
    const res = await rpc({ type: 'SYNC_NOW' });
    syncNowBtn.disabled = false;
    syncNowBtn.textContent = '立即同步';
    await handleSyncOutcome(res);
  });

  const disconnectBtn = el('button', 'fluent-btn danger', '断开连接');
  disconnectBtn.type = 'button';
  disconnectBtn.addEventListener('click', async () => {
    await rpc({ type: 'SYNC_DISCONNECT' });
    ui.syncNeedVerifyMode = null;
    showToast('已断开云同步连接');
    await reloadState();
  });

  btnRow.appendChild(syncNowBtn);
  btnRow.appendChild(disconnectBtn);
  card.appendChild(btnRow);

  // Auto-sync switch
  const autoRow = el('div', 'setting-row');
  autoRow.style.marginTop = '8px';
  autoRow.appendChild(el('div', 'setting-label', '自动同步'));
  autoRow.appendChild(
    createSwitch(Boolean(s.syncAutoEnabled), async (checked) => {
      await rpc({ type: 'SET_SETTINGS', patch: { syncAutoEnabled: checked } });
      await reloadState();
    })
  );
  card.appendChild(autoRow);
  els.viewSync.appendChild(card);

  // One-time Device Password Verification Card (when remote requires password/sync_password and not cached yet)
  const needVerifyMode =
    ui.syncNeedVerifyMode ||
    (ui.effectiveLockMode !== 'none' && !ui.hasCachedSyncKey ? ui.effectiveLockMode : null);

  if (needVerifyMode) {
    const vCard = el('div', 'fluent-card');
    const isSyncPw = needVerifyMode === 'sync_password';
    vCard.appendChild(el('div', 'card-title', isSyncPw ? '验证同步密码' : '验证应用锁密码'));

    const form = el('form', 'stack-gap');
    const pwInput = el('input', 'fluent-input');
    pwInput.type = 'password';
    pwInput.placeholder = isSyncPw ? '同步密码' : '应用锁密码';
    pwInput.required = true;
    form.appendChild(pwInput);
    form.appendChild(createForgetLinkRow('忘记密码 / 重置全平台应用锁', 'sync'));

    const errBox = el('div', 'field-error hidden');
    form.appendChild(errBox);

    const verifyBtn = el('button', 'fluent-btn primary full-width', '验证并同步');
    verifyBtn.type = 'submit';
    form.appendChild(verifyBtn);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errBox.classList.add('hidden');
      verifyBtn.disabled = true;
      verifyBtn.textContent = '验证中…';
      const res = await rpc({ type: 'SYNC_VERIFY_PASSWORD', password: pwInput.value });
      verifyBtn.disabled = false;
      verifyBtn.textContent = '验证并同步';
      if (res?.ok) {
        ui.syncNeedVerifyMode = null;
        showToast(
          res.lockResetNotice || res.lockResetTriggered
            ? '已在其他端重置安全设置，全平台应用锁已关闭'
            : '同步完成'
        );
        await reloadState();
      } else {
        errBox.textContent = res?.errorMessage || res?.error || '验证失败';
        errBox.classList.remove('hidden');
      }
    });

    vCard.appendChild(form);
    els.viewSync.appendChild(vCard);
  }

  // Strictly ONLY show "修改同步密码" card when effectiveLockMode === "sync_password"!
  if (ui.effectiveLockMode === 'sync_password') {
    const chCard = el('div', 'fluent-card');
    chCard.appendChild(el('div', 'card-title', '同步密码'));
    const chBtn = el('button', 'fluent-btn full-width', '修改同步密码');
    chBtn.type = 'button';
    chBtn.addEventListener('click', openChangeSyncPasswordModal);
    chCard.appendChild(chBtn);
    els.viewSync.appendChild(chCard);
  }
}

function renderSyncDisconnected(container) {
  const card = el('div', 'fluent-card stack-gap');
  card.appendChild(el('div', 'card-title', '连接云同步'));

  if (ui.settings?.syncLastError) {
    card.appendChild(el('div', 'field-error', ui.settings.syncLastError));
  }

  // Official vs Self-Hosted switcher
  const seg = el('div', 'segmented');
  const btnOfficial = el('button', `seg-btn ${ui.syncProviderDraft === 0 ? 'active' : ''}`, '官方服务');
  btnOfficial.type = 'button';
  btnOfficial.style.flex = '1';
  const btnSelf = el('button', `seg-btn ${ui.syncProviderDraft === 1 ? 'active' : ''}`, '自部署');
  btnSelf.type = 'button';
  btnSelf.style.flex = '1';
  btnOfficial.addEventListener('click', () => {
    ui.syncProviderDraft = 0;
    renderSyncView();
  });
  btnSelf.addEventListener('click', () => {
    ui.syncProviderDraft = 1;
    renderSyncView();
  });
  seg.appendChild(btnOfficial);
  seg.appendChild(btnSelf);
  card.appendChild(seg);

  const errBox = el('div', 'field-error hidden');

  if (ui.syncProviderDraft === 0) {
    const info = el('div', 'setting-hint', SYNC_CONFIG.OFFICIAL_SERVER_URL);
    card.appendChild(info);

    const loginBtn = el('button', 'fluent-btn primary full-width', '登录');
    loginBtn.type = 'button';
    loginBtn.addEventListener('click', async () => {
      errBox.classList.add('hidden');
      loginBtn.disabled = true;
      loginBtn.textContent = '等待授权…';
      const res = await rpc({ type: 'SYNC_OAUTH_LOGIN', providerMode: 0 });
      loginBtn.disabled = false;
      loginBtn.textContent = '登录';
      if (!res?.ok) {
        errBox.textContent = res?.error || '登录失败';
        errBox.classList.remove('hidden');
        return;
      }
      await handleSyncOutcome(res.syncResult, '已连接');
    });
    card.appendChild(errBox);
    card.appendChild(loginBtn);
    card.appendChild(createForgetLinkRow('忘记密码？', 'account', () => SYNC_CONFIG.OFFICIAL_SERVER_URL));
  } else {
    // Self-hosted configuration
    const urlGroup = el('div', 'field-group');
    urlGroup.appendChild(el('label', 'field-label', '服务器地址'));
    const urlInput = el('input', 'fluent-input');
    urlInput.type = 'url';
    urlInput.placeholder = 'https://2fa.example.com';
    urlInput.value = ui.syncUrlDraft;
    urlInput.addEventListener('input', () => {
      ui.syncUrlDraft = urlInput.value;
    });
    urlGroup.appendChild(urlInput);
    card.appendChild(urlGroup);

    const authSeg = el('div', 'segmented');
    const btnOAuth = el('button', `seg-btn ${ui.syncAuthDraft === 0 ? 'active' : ''}`, 'OAuth 2.0');
    btnOAuth.type = 'button';
    btnOAuth.style.flex = '1';
    const btnApiKey = el('button', `seg-btn ${ui.syncAuthDraft === 1 ? 'active' : ''}`, 'API Key');
    btnApiKey.type = 'button';
    btnApiKey.style.flex = '1';
    btnOAuth.addEventListener('click', () => {
      ui.syncAuthDraft = 0;
      renderSyncView();
    });
    btnApiKey.addEventListener('click', () => {
      ui.syncAuthDraft = 1;
      renderSyncView();
    });
    authSeg.appendChild(btnOAuth);
    authSeg.appendChild(btnApiKey);
    card.appendChild(authSeg);

    let extraInput;
    if (ui.syncAuthDraft === 0) {
      const cidGroup = el('div', 'field-group');
      cidGroup.appendChild(el('label', 'field-label', 'Client ID'));
      extraInput = el('input', 'fluent-input');
      extraInput.type = 'text';
      extraInput.placeholder = 'lan2fa-extension';
      extraInput.value = ui.syncClientIdDraft;
      extraInput.addEventListener('input', () => {
        ui.syncClientIdDraft = extraInput.value;
      });
      cidGroup.appendChild(extraInput);
      card.appendChild(cidGroup);

      const cbHint = el('div', 'setting-hint', `回调：${ui.redirectUri}`);
      cbHint.style.wordBreak = 'break-all';
      card.appendChild(cbHint);
    } else {
      const keyGroup = el('div', 'field-group');
      keyGroup.appendChild(el('label', 'field-label', 'API Key'));
      extraInput = el('input', 'fluent-input');
      extraInput.type = 'password';
      extraInput.placeholder = 'lan2fa_live_...';
      keyGroup.appendChild(extraInput);
      card.appendChild(keyGroup);
    }

    card.appendChild(errBox);

    const connectBtn = el(
      'button',
      'fluent-btn primary full-width',
      ui.syncAuthDraft === 0 ? '授权并登录' : '授权并连接'
    );
    connectBtn.type = 'button';

    // CRITICAL MV3 RULE: Call chrome.permissions.request() synchronously inside click turn BEFORE any await!
    connectBtn.addEventListener('click', () => {
      errBox.classList.add('hidden');
      const norm = normalizeServerUrl(urlInput.value);
      if (!norm.ok || !norm.originPattern.startsWith('https://')) {
        errBox.textContent = norm.ok ? '自部署服务器必须为 HTTPS 地址' : norm.error;
        errBox.classList.remove('hidden');
        return;
      }

      // Synchronous permission request preserving the user gesture!
      const permPromise = chrome.permissions.request({ origins: [norm.originPattern] });

      (async () => {
        connectBtn.disabled = true;
        try {
          const granted = await permPromise;
          if (!granted) {
            errBox.textContent = `未授予访问 ${norm.origin} 的权限，已取消连接`;
            errBox.classList.remove('hidden');
            return;
          }

          let res;
          if (ui.syncAuthDraft === 0) {
            res = await rpc({
              type: 'SYNC_OAUTH_LOGIN',
              providerMode: 1,
              serverUrl: norm.url,
              clientId: extraInput.value.trim()
            });
          } else {
            res = await rpc({
              type: 'SYNC_CONNECT_APIKEY',
              serverUrl: norm.url,
              apiKey: extraInput.value.trim()
            });
          }

          if (!res?.ok) {
            errBox.textContent = res?.error || '连接失败';
            errBox.classList.remove('hidden');
            return;
          }
          await handleSyncOutcome(res.syncResult, '已连接自部署云同步');
        } catch (err) {
          errBox.textContent = err?.message || '连接发生异常';
          errBox.classList.remove('hidden');
        } finally {
          connectBtn.disabled = false;
        }
      })();
    });

    card.appendChild(connectBtn);
    if (ui.syncAuthDraft === 0) {
      card.appendChild(
        createForgetLinkRow('忘记密码？', 'account', () => {
          const norm = normalizeServerUrl(urlInput.value);
          if (!norm.ok) {
            errBox.textContent = norm.error;
            errBox.classList.remove('hidden');
            return null;
          }
          errBox.classList.add('hidden');
          return norm.url;
        })
      );
    }
  }

  container.appendChild(card);
}

async function handleSyncOutcome(syncRes, successPrefix = '云同步已完成') {
  if (!syncRes) {
    await reloadState();
    return;
  }
  if (syncRes.ok) {
    ui.syncNeedVerifyMode = null;
    if (syncRes.lockResetNotice) {
      showToast('已在其他端重置安全设置，全平台应用锁已关闭');
    } else {
      showToast(syncRes.pushedToCloud ? `${successPrefix}（已推送更新）` : successPrefix);
    }
    await reloadState();
    return;
  }
  if (
    syncRes.status === SYNC_STATUS.SYNC_PASSWORD_REQUIRED ||
    syncRes.status === SYNC_STATUS.SYNC_PASSWORD_MISMATCH
  ) {
    ui.syncNeedVerifyMode = syncRes.remoteLockMode || 'password';
    showToast(syncRes.errorMessage || '需要验证同步密码', true);
    await reloadState();
    return;
  }
  if (syncRes.status === SYNC_STATUS.LOCK_DOWNGRADE_BLOCKED) {
    showToast(syncRes.errorMessage || '检测到云端加密锁模式异常降级，已中止同步', true);
    await reloadState();
    return;
  }
  showToast(syncRes.errorMessage || syncRes.error || '同步失败', true);
  await reloadState();
}

function openChangeSyncPasswordModal() {
  openModal('修改同步密码', (dlg) => {
    const form = el('form', 'stack-gap');
    const oldInput = el('input', 'fluent-input');
    oldInput.type = 'password';
    oldInput.placeholder = '当前同步密码';
    oldInput.required = true;
    const newInput = el('input', 'fluent-input');
    newInput.type = 'password';
    newInput.placeholder = `新同步密码（至少 ${MIN_PASSWORD_LENGTH} 位）`;
    newInput.required = true;
    const confirmInput = el('input', 'fluent-input');
    confirmInput.type = 'password';
    confirmInput.placeholder = '确认新同步密码';
    confirmInput.required = true;
    const err = el('div', 'field-error hidden');

    form.appendChild(oldInput);
    form.appendChild(createForgetLinkRow('忘记密码 / 重置全平台应用锁', 'sync'));
    form.appendChild(newInput);
    form.appendChild(confirmInput);
    form.appendChild(err);

    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const submit = el('button', 'fluent-btn primary', '重加密并保存');
    submit.type = 'submit';
    foot.appendChild(cancel);
    foot.appendChild(submit);
    form.appendChild(foot);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.classList.add('hidden');
      if (!oldInput.value) {
        err.textContent = '请输入当前同步密码进行验证';
        err.classList.remove('hidden');
        return;
      }
      if (newInput.value.length < MIN_PASSWORD_LENGTH) {
        err.textContent = `新密码至少需要 ${MIN_PASSWORD_LENGTH} 位`;
        err.classList.remove('hidden');
        return;
      }
      if (newInput.value !== confirmInput.value) {
        err.textContent = '两次输入的新密码不一致';
        err.classList.remove('hidden');
        return;
      }
      submit.disabled = true;
      const res = await rpc({
        type: 'SYNC_CHANGE_PASSWORD',
        oldPassword: oldInput.value,
        newPassword: newInput.value
      });
      submit.disabled = false;
      if (res?.ok) {
        closeModal();
        showToast(
          res.lockResetNotice || res.lockResetTriggered
            ? '已在其他端重置安全设置，全平台应用锁已关闭'
            : '同步密码已更新并重新加密云端数据'
        );
        await reloadState();
      } else {
        err.textContent = res?.errorMessage || res?.error || '修改失败';
        err.classList.remove('hidden');
      }
    });

    dlg.appendChild(form);
  });
}

// ============================================================================
// Settings View (Theme, Privacy, Autofill & Whitelist, App Lock, .lanp Backup)
// ============================================================================

function createSwitch(checked, onChange) {
  const label = el('label', 'switch');
  const input = document.createElement('input');
  input.type = 'checkbox';
  input.checked = checked;
  input.addEventListener('change', () => onChange(input.checked));
  label.appendChild(input);
  label.appendChild(el('span', 'slider'));
  return label;
}

function renderSettingsView() {
  clearNode(els.viewSettings);
  const s = ui.settings;
  if (!s) return;

  const head = el('div', 'section-toolbar');
  head.appendChild(el('div', 'section-heading', '设置'));
  els.viewSettings.appendChild(head);

  // 1. Appearance & Display Card
  const cardLook = el('div', 'fluent-card');
  cardLook.appendChild(el('div', 'card-title', '外观与隐私'));

  const themeRow = el('div', 'setting-row');
  themeRow.appendChild(el('div', 'setting-label', '主题模式'));
  const themeSeg = el('div', 'segmented');
  for (const [val, label] of [
    ['system', '跟随系统'],
    ['light', '浅色'],
    ['dark', '深色']
  ]) {
    const b = el('button', `seg-btn ${s.theme === val ? 'active' : ''}`, label);
    b.type = 'button';
    b.addEventListener('click', async () => {
      await rpc({ type: 'SET_SETTINGS', patch: { theme: val } });
      await reloadState();
    });
    themeSeg.appendChild(b);
  }
  themeRow.appendChild(themeSeg);
  cardLook.appendChild(themeRow);

  const addToggleRow = (card, labelText, hintText, checked, key) => {
    const r = el('div', 'setting-row');
    const left = el('div');
    left.appendChild(el('div', 'setting-label', labelText));
    if (hintText) left.appendChild(el('div', 'setting-hint', hintText));
    r.appendChild(left);
    r.appendChild(
      createSwitch(Boolean(checked), async (val) => {
        await rpc({ type: 'SET_SETTINGS', patch: { [key]: val } });
        await reloadState();
      })
    );
    card.appendChild(r);
  };

  addToggleRow(cardLook, '隐私隐藏', '', s.hideCodes, 'hideCodes');
  addToggleRow(cardLook, '≤5 秒预览下一组', '', s.showNextCode, 'showNextCode');
  addToggleRow(cardLook, '复制去除空格', '', s.copyWithoutSpaces, 'copyWithoutSpaces');
  els.viewSettings.appendChild(cardLook);

  // 2. Autofill & Trusted Sites Card
  const cardFill = el('div', 'fluent-card');
  cardFill.appendChild(el('div', 'card-title', '填充'));

  const scRow = el('div', 'setting-row');
  scRow.appendChild(el('div', 'setting-label', '快捷键'));
  scRow.appendChild(el('span', 'card-tag', 'Alt+Shift+2'));
  cardFill.appendChild(scRow);

  addToggleRow(cardFill, '填入后自动提交', '', s.autoSubmit, 'autoSubmit');
  addToggleRow(cardFill, '可信站点自动填入', '', s.trustedAutofillEnabled, 'trustedAutofillEnabled');

  if (s.trustedAutofillEnabled) {
    const wlWrap = el('div', 'stack-gap');
    wlWrap.style.marginTop = '8px';
    const currentHost = normalizeHostname(ui.activeTabUrl);
    const sites = Array.isArray(s.trustedSites) ? s.trustedSites : [];

    const addRow = el('div', 'row-gap');
    const domainInput = el('input', 'fluent-input');
    domainInput.type = 'text';
    domainInput.placeholder = currentHost || 'github.com';
    if (currentHost && !sites.includes(currentHost)) {
      domainInput.value = currentHost;
    }
    const addSiteBtn = el('button', 'fluent-btn compact', '添加');
    addSiteBtn.type = 'button';
    addSiteBtn.addEventListener('click', async () => {
      const h = normalizeHostname(domainInput.value);
      if (!h || !h.includes('.') || isPublicSuffix(h)) {
        showToast('请输入有效的具体域名（不支持公共后缀）', true);
        return;
      }
      const next = Array.from(new Set([...sites, h]));
      await rpc({ type: 'SET_SETTINGS', patch: { trustedSites: next } });
      showToast(`已添加 ${h}`);
      await reloadState();
    });
    addRow.appendChild(domainInput);
    addRow.appendChild(addSiteBtn);
    wlWrap.appendChild(addRow);

    if (sites.length > 0) {
      const chipList = el('div', 'chip-list');
      for (const site of sites) {
        const chip = el('span', 'site-chip');
        chip.appendChild(el('span', '', site));
        const rm = el('button', '', '×');
        rm.type = 'button';
        rm.title = `移除 ${site}`;
        rm.addEventListener('click', async () => {
          const next = sites.filter((d) => d !== site);
          await rpc({ type: 'SET_SETTINGS', patch: { trustedSites: next } });
          await reloadState();
        });
        chip.appendChild(rm);
        chipList.appendChild(chip);
      }
      wlWrap.appendChild(chipList);
    }
    cardFill.appendChild(wlWrap);
  }
  els.viewSettings.appendChild(cardFill);

  // 3. App Lock Card
  const cardLock = el('div', 'fluent-card');
  cardLock.appendChild(el('div', 'card-title', '应用锁'));

  if (!s.lockEnabled) {
    const enableBtn = el('button', 'fluent-btn primary full-width', '设置密码');
    enableBtn.type = 'button';
    enableBtn.style.marginTop = '6px';
    enableBtn.addEventListener('click', openSetupAppLockModal);
    cardLock.appendChild(enableBtn);
  } else {
    const idleRow = el('div', 'setting-row');
    idleRow.appendChild(el('div', 'setting-label', '自动锁定'));
    const select = el('select', 'fluent-select');
    select.style.width = '136px';
    for (const [min, label] of [
      [0, '关闭浏览器时'],
      [1, '1 分钟'],
      [5, '5 分钟'],
      [15, '15 分钟'],
      [30, '30 分钟']
    ]) {
      const opt = document.createElement('option');
      opt.value = String(min);
      opt.textContent = label;
      if (Number(s.autoLockMinutes) === min) opt.selected = true;
      select.appendChild(opt);
    }
    select.addEventListener('change', async () => {
      await rpc({ type: 'SET_SETTINGS', patch: { autoLockMinutes: Number(select.value) } });
      showToast('已保存');
    });
    idleRow.appendChild(select);
    cardLock.appendChild(idleRow);

    const lockActions = el('div', 'row-gap');
    lockActions.style.marginTop = '8px';
    const changePwBtn = el('button', 'fluent-btn', '修改密码');
    changePwBtn.type = 'button';
    changePwBtn.style.flex = '1';
    changePwBtn.addEventListener('click', openChangeAppLockModal);

    const disablePwBtn = el('button', 'fluent-btn danger', '关闭');
    disablePwBtn.type = 'button';
    disablePwBtn.style.flex = '1';
    disablePwBtn.addEventListener('click', openDisableAppLockModal);

    lockActions.appendChild(changePwBtn);
    lockActions.appendChild(disablePwBtn);
    cardLock.appendChild(lockActions);
  }
  els.viewSettings.appendChild(cardLock);

  // 4. Backup & Import Card
  const cardBackup = el('div', 'fluent-card');
  cardBackup.appendChild(el('div', 'card-title', '备份与导入'));

  const bGrid = el('div', 'grid-2');
  bGrid.style.marginTop = '8px';
  const btnExp = el('button', 'fluent-btn', '导出 .lanp');
  btnExp.type = 'button';
  btnExp.addEventListener('click', openExportLanpModal);

  const btnImpLanp = el('button', 'fluent-btn', '导入 .lanp');
  btnImpLanp.type = 'button';
  btnImpLanp.addEventListener('click', () => {
    els.fileImportLanp.value = '';
    els.fileImportLanp.click();
  });

  const btnImpQr = el('button', 'fluent-btn', '导入二维码');
  btnImpQr.type = 'button';
  btnImpQr.addEventListener('click', () => {
    els.fileImportQr.value = '';
    els.fileImportQr.click();
  });

  const btnImpUri = el('button', 'fluent-btn', '导入文本');
  btnImpUri.type = 'button';
  btnImpUri.addEventListener('click', openImportTextModal);

  bGrid.appendChild(btnExp);
  bGrid.appendChild(btnImpLanp);
  bGrid.appendChild(btnImpQr);
  bGrid.appendChild(btnImpUri);
  cardBackup.appendChild(bGrid);
  els.viewSettings.appendChild(cardBackup);
}

// ============================================================================
// Account Add / Edit / Delete Modals
// ============================================================================

function openAccountModal(existingAcc) {
  const isEdit = Boolean(existingAcc);
  openModal(isEdit ? '编辑 2FA 账户' : '添加 2FA 账户', (dlg) => {
    const form = el('form', 'stack-gap');

    // 57-Provider Template Dropdown
    const tplGroup = el('div', 'field-group');
    tplGroup.appendChild(el('label', 'field-label', '服务商'));
    const tplSelect = el('select', 'fluent-select');
    const blankOpt = document.createElement('option');
    blankOpt.value = '';
    blankOpt.textContent = '— 自定义服务商 —';
    tplSelect.appendChild(blankOpt);
    for (const p of PROVIDERS) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = `${p.displayName} (${p.group})`;
      if (existingAcc?.iconType === 'builtin' && existingAcc?.iconValue === p.id) {
        opt.selected = true;
      }
      tplSelect.appendChild(opt);
    }
    tplGroup.appendChild(tplSelect);
    form.appendChild(tplGroup);

    const issuerGroup = el('div', 'field-group');
    issuerGroup.appendChild(el('label', 'field-label', '服务名称 (Issuer)'));
    const issuerInput = el('input', 'fluent-input');
    issuerInput.type = 'text';
    issuerInput.placeholder = '例如 GitHub / 阿里云';
    issuerInput.value = existingAcc?.issuer || '';
    issuerInput.required = true;
    issuerGroup.appendChild(issuerInput);
    form.appendChild(issuerGroup);

    const accGroup = el('div', 'field-group');
    accGroup.appendChild(el('label', 'field-label', '账号名 / 邮箱'));
    const accInput = el('input', 'fluent-input');
    accInput.type = 'text';
    accInput.placeholder = 'alice@example.com';
    accInput.value = existingAcc?.account || '';
    accGroup.appendChild(accInput);
    form.appendChild(accGroup);

    const secGroup = el('div', 'field-group');
    secGroup.appendChild(
      el('label', 'field-label', isEdit ? 'Base32 密钥（留空则保持不变）' : 'Base32 密钥 *')
    );
    const secInput = el('input', 'fluent-input');
    secInput.type = 'text';
    secInput.placeholder = isEdit ? '留空不修改原密钥' : '例如 JBSWY3DPEHPK3PXP';
    secInput.autocomplete = 'off';
    secInput.spellcheck = false;
    if (!isEdit) secInput.required = true;
    secGroup.appendChild(secInput);
    form.appendChild(secGroup);

    const rowParams = el('div', 'grid-2');
    const typeGroup = el('div', 'field-group');
    typeGroup.appendChild(el('label', 'field-label', '类型'));
    const typeSelect = el('select', 'fluent-select');
    for (const [val, txt] of [
      ['totp', 'TOTP (时间)'],
      ['hotp', 'HOTP (计数)'],
      ['steam', 'Steam Guard']
    ]) {
      const opt = document.createElement('option');
      opt.value = val;
      opt.textContent = txt;
      const curType = existingAcc?.isSteam ? 'steam' : existingAcc?.type || 'totp';
      if (curType === val) opt.selected = true;
      typeSelect.appendChild(opt);
    }
    typeGroup.appendChild(typeSelect);

    const algoGroup = el('div', 'field-group');
    algoGroup.appendChild(el('label', 'field-label', '哈希算法'));
    const algoSelect = el('select', 'fluent-select');
    for (const a of ['SHA1', 'SHA256', 'SHA512']) {
      const opt = document.createElement('option');
      opt.value = a;
      opt.textContent = a;
      if ((existingAcc?.algorithm || 'SHA1') === a) opt.selected = true;
      algoSelect.appendChild(opt);
    }
    algoGroup.appendChild(algoSelect);
    rowParams.appendChild(typeGroup);
    rowParams.appendChild(algoGroup);
    form.appendChild(rowParams);

    const rowNum = el('div', 'grid-2');
    const digGroup = el('div', 'field-group');
    digGroup.appendChild(el('label', 'field-label', '位数'));
    const digInput = el('input', 'fluent-input');
    digInput.type = 'number';
    digInput.min = '4';
    digInput.max = '10';
    digInput.value = String(existingAcc?.digits || 6);
    digGroup.appendChild(digInput);

    const perGroup = el('div', 'field-group');
    const perLabel = el('label', 'field-label', existingAcc?.type === 'hotp' ? '初始计数器' : '周期 (秒)');
    const perInput = el('input', 'fluent-input');
    perInput.type = 'number';
    perInput.min = existingAcc?.type === 'hotp' ? '0' : '5';
    perInput.value = String(existingAcc?.type === 'hotp' ? existingAcc?.counter || 0 : existingAcc?.period || 30);
    perGroup.appendChild(perLabel);
    perGroup.appendChild(perInput);
    rowNum.appendChild(digGroup);
    rowNum.appendChild(perGroup);
    form.appendChild(rowNum);

    const domainGroup = el('div', 'field-group');
    domainGroup.appendChild(el('label', 'field-label', '自定义域名（逗号分隔）'));
    const domainInput = el('input', 'fluent-input');
    domainInput.type = 'text';
    domainInput.placeholder = 'sso.company.com, git.internal.net';
    domainInput.value = Array.isArray(existingAcc?.domains) ? existingAcc.domains.join(', ') : '';
    domainGroup.appendChild(domainInput);
    form.appendChild(domainGroup);

    const grpGroup = el('div', 'field-group');
    grpGroup.appendChild(el('label', 'field-label', '分组'));
    const grpInput = el('input', 'fluent-input');
    grpInput.type = 'text';
    grpInput.placeholder = '开发 / 办公 / 云服务';
    grpInput.value = existingAcc?.group || '';
    grpGroup.appendChild(grpInput);
    form.appendChild(grpGroup);

    const errBox = el('div', 'field-error hidden');
    form.appendChild(errBox);

    // Sync template changes
    tplSelect.addEventListener('change', () => {
      const p = findProviderById(tplSelect.value);
      if (!p) return;
      if (!issuerInput.value.trim() || !isEdit) issuerInput.value = p.displayName;
      if (!grpInput.value.trim()) grpInput.value = p.group;
      typeSelect.value = p.isSteam ? 'steam' : p.type;
      algoSelect.value = p.algorithm;
      digInput.value = String(p.digits);
      perLabel.textContent = p.type === 'hotp' ? '初始计数器' : '周期 (秒)';
      perInput.value = p.type === 'hotp' ? '0' : String(p.period);
    });

    typeSelect.addEventListener('change', () => {
      if (typeSelect.value === 'steam') {
        digInput.value = '5';
        perLabel.textContent = '周期 (秒)';
        perInput.value = '30';
      } else if (typeSelect.value === 'hotp') {
        perLabel.textContent = '初始计数器';
        perInput.value = String(existingAcc?.counter || 0);
      } else {
        perLabel.textContent = '周期 (秒)';
        perInput.value = String(existingAcc?.period || 30);
      }
    });

    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const save = el('button', 'fluent-btn primary', isEdit ? '保存修改' : '添加账户');
    save.type = 'submit';
    foot.appendChild(cancel);
    foot.appendChild(save);
    form.appendChild(foot);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errBox.classList.add('hidden');

      const rawSecret = secInput.value.trim();
      if (!isEdit && !isValidBase32(rawSecret)) {
        errBox.textContent = '密钥格式无效，需至少 8 位合法 Base32 字符';
        errBox.classList.remove('hidden');
        return;
      }
      if (isEdit && rawSecret && !isValidBase32(rawSecret)) {
        errBox.textContent = '新密钥格式无效，需至少 8 位合法 Base32 字符';
        errBox.classList.remove('hidden');
        return;
      }

      const selType = typeSelect.value;
      const isSteam = selType === 'steam';
      const tpl = findProviderById(tplSelect.value);
      const domains = domainInput.value
        .split(/[\s,;]+/)
        .map((d) => normalizeHostname(d))
        .filter((d) => d && d.includes('.'));

      const payload = {
        id: existingAcc?.id,
        issuer: issuerInput.value.trim(),
        account: accInput.value.trim(),
        secret: rawSecret || undefined,
        type: selType === 'hotp' ? 'hotp' : 'totp',
        isSteam,
        algorithm: algoSelect.value,
        digits: isSteam ? 5 : parseInt(digInput.value, 10) || 6,
        period: selType === 'hotp' ? 30 : parseInt(perInput.value, 10) || 30,
        counter: selType === 'hotp' ? parseInt(perInput.value, 10) || 0 : existingAcc?.counter || 0,
        group: grpInput.value.trim(),
        colorHex: tpl?.colorHex || existingAcc?.colorHex || '',
        iconType: tpl ? 'builtin' : existingAcc?.iconType || '',
        iconValue: tpl ? tpl.id : existingAcc?.iconValue || '',
        domains
      };

      const res = await rpc({ type: isEdit ? 'UPDATE_ACCOUNT' : 'ADD_ACCOUNT', account: payload });
      if (res?.ok) {
        closeModal();
        showToast(isEdit ? '已保存账户修改' : '已添加 2FA 账户');
        await reloadState();
      } else {
        errBox.textContent = res?.error || '保存失败';
        errBox.classList.remove('hidden');
      }
    });

    dlg.appendChild(form);
  });
}

function openDeleteConfirmModal(acc) {
  openModal('删除账户', (dlg) => {
    dlg.appendChild(
      el('p', 'card-desc', `确定删除「${acc.issuer || acc.account || '未命名'}」？`)
    );
    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const del = el('button', 'fluent-btn danger', '删除');
    del.type = 'button';
    del.addEventListener('click', async () => {
      const res = await rpc({ type: 'DELETE_ACCOUNT', id: acc.id });
      closeModal();
      if (res?.ok) {
        showToast('已删除账户');
        await reloadState();
      } else {
        showToast(res?.error || '删除失败', true);
      }
    });
    foot.appendChild(cancel);
    foot.appendChild(del);
    dlg.appendChild(foot);
  });
}

// ============================================================================
// QR Code Capture & Preview Import Modal
// ============================================================================

async function handleScanCurrentPageQr() {
  showToast('正在识别当前页二维码…');
  const cap = await rpc({ type: 'CAPTURE_TAB_FOR_QR' });
  if (!cap?.ok || !cap.dataUrl) {
    showToast(cap?.error || '截屏失败，可改用导入二维码图片', true);
    return;
  }
  await processQrImageDataUrl(cap.dataUrl);
}

async function processQrImageDataUrl(dataUrl) {
  try {
    const rawStrings = await decodeQrFromImageSrc(dataUrl);
    if (rawStrings.length === 0) {
      showToast('未在当前画面检测到有效二维码，请确保二维码清晰可见', true);
      return;
    }
    const parsed = [];
    for (const s of rawStrings) {
      parsed.push(...parseAnyOtpText(s));
    }
    if (parsed.length === 0) {
      showToast('检测到二维码，但不是有效的 2FA (otpauth://) 二维码', true);
      return;
    }
    openQrPreviewModal(parsed);
  } catch (err) {
    showToast(`二维码解析失败：${err?.message || ''}`, true);
  }
}

function openQrPreviewModal(accounts) {
  const existingKeys = new Set(ui.accounts.map((a) => computeDedupKey(a)));
  const selected = new Set(
    accounts.map((a, i) => (!existingKeys.has(computeDedupKey(a)) ? i : -1)).filter((i) => i >= 0)
  );

  openModal(`识别到 ${accounts.length} 个 2FA 账户`, (dlg) => {
    const list = el('div', 'stack-gap');
    list.style.maxHeight = '260px';
    list.style.overflowY = 'auto';

    accounts.forEach((acc, idx) => {
      const isDup = existingKeys.has(computeDedupKey(acc));
      const row = el('label', 'qr-preview-item');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = selected.has(idx);
      cb.disabled = isDup;
      cb.addEventListener('change', () => {
        if (cb.checked) selected.add(idx);
        else selected.delete(idx);
      });
      row.appendChild(cb);

      const info = el('div', 'card-meta');
      info.appendChild(el('div', 'card-issuer', acc.issuer || acc.account || '未命名'));
      info.appendChild(
        el(
          'div',
          'card-account',
          `${acc.account || '默认账号'} · ${acc.isSteam ? 'Steam' : acc.type.toUpperCase()} ${acc.digits}位`
        )
      );
      row.appendChild(info);

      if (isDup) {
        row.appendChild(el('span', 'card-tag', '已存在'));
      }
      list.appendChild(row);
    });
    dlg.appendChild(list);

    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const confirm = el('button', 'fluent-btn primary', '确认添加并同步');
    confirm.type = 'button';
    confirm.addEventListener('click', async () => {
      const toImport = Array.from(selected).map((i) => accounts[i]);
      if (toImport.length === 0) {
        showToast('请至少选择一个未重复的账户', true);
        return;
      }
      const res = await rpc({ type: 'IMPORT_ACCOUNTS', accounts: toImport });
      closeModal();
      if (res?.ok) {
        showToast(`成功添加 ${res.added} 个账户`);
        await reloadState();
      } else {
        showToast(res?.error || '添加失败', true);
      }
    });
    foot.appendChild(cancel);
    foot.appendChild(confirm);
    dlg.appendChild(foot);
  });
}

// ============================================================================
// App Lock & .lanp Backup Modals
// ============================================================================

function openSetupAppLockModal() {
  openModal('设置应用锁', (dlg) => {
    const form = el('form', 'stack-gap');
    const p1 = el('input', 'fluent-input');
    p1.type = 'password';
    p1.placeholder = `密码（至少 ${MIN_PASSWORD_LENGTH} 位）`;
    p1.required = true;
    const p2 = el('input', 'fluent-input');
    p2.type = 'password';
    p2.placeholder = '确认密码';
    p2.required = true;
    const err = el('div', 'field-error hidden');
    form.appendChild(p1);
    form.appendChild(p2);
    form.appendChild(err);

    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const ok = el('button', 'fluent-btn primary', '开启应用锁');
    ok.type = 'submit';
    foot.appendChild(cancel);
    foot.appendChild(ok);
    form.appendChild(foot);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.classList.add('hidden');
      if (p1.value.length < MIN_PASSWORD_LENGTH) {
        err.textContent = `密码长度至少 ${MIN_PASSWORD_LENGTH} 位`;
        err.classList.remove('hidden');
        return;
      }
      if (p1.value !== p2.value) {
        err.textContent = '两次输入的密码不一致';
        err.classList.remove('hidden');
        return;
      }
      ok.disabled = true;
      const res = await rpc({ type: 'SETUP_APP_LOCK', password: p1.value });
      ok.disabled = false;
      if (res?.ok) {
        closeModal();
        showToast('已开启扩展应用锁');
        await reloadState();
      } else {
        err.textContent = res?.error || '开启失败';
        err.classList.remove('hidden');
      }
    });
    dlg.appendChild(form);
  });
}

function openChangeAppLockModal() {
  openModal('修改应用锁密码', (dlg) => {
    const form = el('form', 'stack-gap');
    const oldP = el('input', 'fluent-input');
    oldP.type = 'password';
    oldP.placeholder = '当前应用锁密码';
    oldP.required = true;
    const newP = el('input', 'fluent-input');
    newP.type = 'password';
    newP.placeholder = `新应用锁密码（至少 ${MIN_PASSWORD_LENGTH} 位）`;
    newP.required = true;
    const confP = el('input', 'fluent-input');
    confP.type = 'password';
    confP.placeholder = '确认新应用锁密码';
    confP.required = true;
    const err = el('div', 'field-error hidden');
    form.appendChild(oldP);
    form.appendChild(createForgetLinkRow('忘记密码 / 重置全平台应用锁', 'sync'));
    form.appendChild(newP);
    form.appendChild(confP);
    form.appendChild(err);

    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const ok = el('button', 'fluent-btn primary', '修改并同步');
    ok.type = 'submit';
    foot.appendChild(cancel);
    foot.appendChild(ok);
    form.appendChild(foot);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.classList.add('hidden');
      if (newP.value.length < MIN_PASSWORD_LENGTH || newP.value !== confP.value) {
        err.textContent = `请确保新密码至少 ${MIN_PASSWORD_LENGTH} 位且两次输入一致`;
        err.classList.remove('hidden');
        return;
      }
      ok.disabled = true;
      const res = await rpc({
        type: 'CHANGE_APP_LOCK',
        oldPassword: oldP.value,
        newPassword: newP.value
      });
      ok.disabled = false;
      if (res?.ok) {
        closeModal();
        showToast(
          res.syncResult?.lockResetNotice || res.syncResult?.lockResetTriggered
            ? '已在其他端重置安全设置，全平台应用锁已关闭'
            : '应用锁密码已更新'
        );
        await reloadState();
      } else {
        err.textContent = res?.error || '修改失败';
        err.classList.remove('hidden');
      }
    });
    dlg.appendChild(form);
  });
}

function openDisableAppLockModal() {
  openModal('关闭应用锁', (dlg) => {
    const form = el('form', 'stack-gap');
    const pw = el('input', 'fluent-input');
    pw.type = 'password';
    pw.placeholder = '当前密码';
    pw.required = true;
    const err = el('div', 'field-error hidden');
    form.appendChild(pw);
    form.appendChild(createForgetLinkRow('忘记密码 / 重置全平台应用锁', 'sync'));
    form.appendChild(err);

    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const ok = el('button', 'fluent-btn danger', '确认关闭');
    ok.type = 'submit';
    foot.appendChild(cancel);
    foot.appendChild(ok);
    form.appendChild(foot);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.classList.add('hidden');
      ok.disabled = true;
      const res = await rpc({ type: 'DISABLE_APP_LOCK', password: pw.value });
      ok.disabled = false;
      if (res?.ok) {
        closeModal();
        showToast('已关闭扩展应用锁');
        await reloadState();
      } else {
        err.textContent = res?.error || '密码错误';
        err.classList.remove('hidden');
      }
    });
    dlg.appendChild(form);
  });
}

function openExportLanpModal() {
  openModal('导出 .lanp', (dlg) => {
    const form = el('form', 'stack-gap');
    const needAppPw = Boolean(ui.settings?.lockEnabled);
    let appPwInput = null;
    if (needAppPw) {
      appPwInput = el('input', 'fluent-input');
      appPwInput.type = 'password';
      appPwInput.placeholder = '当前应用锁密码（验证身份）';
      appPwInput.required = true;
      form.appendChild(appPwInput);
      form.appendChild(createForgetLinkRow('忘记密码 / 重置全平台应用锁', 'sync'));
    }
    const p1 = el('input', 'fluent-input');
    p1.type = 'password';
    p1.placeholder = `备份密码（至少 ${MIN_PASSWORD_LENGTH} 位）`;
    p1.required = true;
    const p2 = el('input', 'fluent-input');
    p2.type = 'password';
    p2.placeholder = '确认密码';
    p2.required = true;
    const err = el('div', 'field-error hidden');
    form.appendChild(p1);
    form.appendChild(p2);
    form.appendChild(err);

    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const ok = el('button', 'fluent-btn primary', '导出');
    ok.type = 'submit';
    foot.appendChild(cancel);
    foot.appendChild(ok);
    form.appendChild(foot);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.classList.add('hidden');
      if (needAppPw && !appPwInput.value) {
        err.textContent = '请输入当前应用锁密码验证身份';
        err.classList.remove('hidden');
        return;
      }
      if (p1.value.length < MIN_PASSWORD_LENGTH || p1.value !== p2.value) {
        err.textContent = `请确保密码至少 ${MIN_PASSWORD_LENGTH} 位且两次输入一致`;
        err.classList.remove('hidden');
        return;
      }
      ok.disabled = true;
      const res = await rpc({
        type: 'EXPORT_LANP',
        password: p1.value,
        appPassword: appPwInput ? appPwInput.value : ''
      });
      ok.disabled = false;
      if (!res?.ok || !res.b64) {
        err.textContent = res?.error || '导出失败';
        err.classList.remove('hidden');
        return;
      }

      const bytes = base64ToBytes(res.b64);
      const blob = new Blob([bytes], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const now = new Date();
      const stamp = `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, '0')}${String(
        now.getDate()
      ).padStart(2, '0')}`;
      const a = document.createElement('a');
      a.href = url;
      a.download = `Lan2FA-Backup-${stamp}.lanp`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      closeModal();
      showToast(`已加密导出 ${res.count} 个账户`);
    });
    dlg.appendChild(form);
  });
}

function openImportLanpPasswordModal(b64Data, fileName) {
  openModal('解密导入 .lanp 备份', (dlg) => {
    const form = el('form', 'stack-gap');
    form.appendChild(el('div', 'card-desc', `文件：${fileName}`));
    const pw = el('input', 'fluent-input');
    pw.type = 'password';
    pw.placeholder = '输入 .lanp 备份解密密码';
    pw.required = true;
    const err = el('div', 'field-error hidden');
    form.appendChild(pw);
    form.appendChild(createForgetLinkRow('忘记密码 / 重置全平台应用锁', 'sync'));
    form.appendChild(err);

    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const ok = el('button', 'fluent-btn primary', '解密并导入');
    ok.type = 'submit';
    foot.appendChild(cancel);
    foot.appendChild(ok);
    form.appendChild(foot);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.classList.add('hidden');
      ok.disabled = true;
      const res = await rpc({ type: 'IMPORT_LANP', b64: b64Data, password: pw.value });
      ok.disabled = false;
      if (res?.ok) {
        closeModal();
        showToast(`导入成功：新增 ${res.added} 个（跳过重复 ${res.skipped} 个）`);
        await reloadState();
      } else {
        err.textContent = res?.error || '解密导入失败';
        err.classList.remove('hidden');
      }
    });
    dlg.appendChild(form);
  });
}

function openImportTextModal() {
  openModal('导入文本', (dlg) => {
    const form = el('form', 'stack-gap');
    const ta = el('textarea', 'fluent-textarea');
    ta.placeholder = 'otpauth:// / otpauth-migration:// / JSON';
    ta.required = true;
    const err = el('div', 'field-error hidden');
    form.appendChild(ta);
    form.appendChild(err);

    const foot = el('div', 'modal-footer');
    const cancel = el('button', 'fluent-btn', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeModal);
    const ok = el('button', 'fluent-btn primary', '解析并预览');
    ok.type = 'submit';
    foot.appendChild(cancel);
    foot.appendChild(ok);
    form.appendChild(foot);

    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      err.classList.add('hidden');
      const parsed = parseAnyOtpText(ta.value);
      if (parsed.length === 0) {
        err.textContent = '未识别到有效的 2FA 账户数据';
        err.classList.remove('hidden');
        return;
      }
      openQrPreviewModal(parsed);
    });
    dlg.appendChild(form);
  });
}

// ============================================================================
// Global Event Bindings & Lifecycle
// ============================================================================

function bindGlobalEvents() {
  if (UI_MODE === 'sidepanel') document.body.classList.add('mode-sidepanel');
  if (UI_MODE === 'unlock') document.body.classList.add('mode-unlock');

  // Navigation tabs
  for (const btn of els.bottomNav.querySelectorAll('.nav-item')) {
    btn.addEventListener('click', () => setActiveTab(btn.dataset.tab));
  }

  // Search
  els.searchInput.addEventListener('input', () => {
    ui.searchQuery = els.searchInput.value;
    if (ui.activeTab !== 'all' && ui.activeTab !== 'favorites') {
      setActiveTab('all');
    } else {
      renderVaultView();
    }
  });

  // Ctrl+F shortcut to focus search
  document.addEventListener('keydown', (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'f') {
      ev.preventDefault();
      els.searchInput.focus();
      els.searchInput.select();
    } else if (ev.key === 'Escape' && !els.modalBackdrop.classList.contains('hidden')) {
      closeModal();
    }
  });

  // Quick Privacy Toggle
  els.btnPrivacy.addEventListener('click', async () => {
    const next = !Boolean(ui.settings?.hideCodes);
    clearAllTempReveals();
    await rpc({ type: 'SET_SETTINGS', patch: { hideCodes: next } });
    await reloadState();
  });

  // Topbar Scan Current Page QR
  els.btnScanQr.addEventListener('click', handleScanCurrentPageQr);

  // Topbar Manual Add
  els.btnAddManual.addEventListener('click', () => openAccountModal(null));

  // Topbar Lock Now
  els.btnLockNow.addEventListener('click', async () => {
    clearAllTempReveals();
    await rpc({ type: 'LOCK_VAULT' });
    await reloadState();
  });

  // Topbar Open Side Panel (call chrome.sidePanel.open synchronously inside click turn!)
  els.btnSidePanel.addEventListener('click', () => {
    const winId = ui.activeWindowId;
    if (typeof winId === 'number') {
      const openPromise = chrome.sidePanel.open({ windowId: winId });
      (async () => {
        try {
          await openPromise;
          window.close();
        } catch (err) {
          showToast(`无法打开侧边栏：${err?.message || ''}`, true);
        }
      })();
      return;
    }
    (async () => {
      try {
        const win = await chrome.windows.getCurrent();
        if (win?.id) {
          await chrome.sidePanel.open({ windowId: win.id });
          window.close();
        }
      } catch (err) {
        showToast(`无法打开侧边栏：${err?.message || ''}`, true);
      }
    })();
  });

  // Unlock form
  els.unlockForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    els.unlockError.classList.add('hidden');
    const res = await rpc({ type: 'UNLOCK_VAULT', password: els.unlockPassword.value });
    if (res?.ok) {
      if (UI_MODE === 'unlock') {
        window.close();
        return;
      }
      await reloadState();
    } else {
      els.unlockError.textContent = res?.error || '密码错误';
      els.unlockError.classList.remove('hidden');
      els.unlockPassword.select();
    }
  });

  // Forget password / reset all-platform app lock from Lock Screen
  els.btnForgetUnlock.addEventListener('click', async () => {
    await openForgetPage('sync');
  });

  // OAuth re-auth unlock after user completed /forget on web (synchronously requests host permission if self-hosted)
  els.btnRecoveryOAuthUnlock.addEventListener('click', () => {
    els.unlockError.classList.add('hidden');
    const isSelfHosted = (ui.settings?.syncProviderMode ?? 0) === 1;
    let permPromise = null;
    if (isSelfHosted) {
      const norm = normalizeServerUrl(ui.settings?.syncServerUrl || '');
      if (!norm.ok || !norm.originPattern.startsWith('https://')) {
        els.unlockError.textContent = norm.ok ? '自部署服务器必须为 HTTPS 地址' : norm.error;
        els.unlockError.classList.remove('hidden');
        return;
      }
      permPromise = chrome.permissions.request({ origins: [norm.originPattern] });
    }
    (async () => {
      els.btnRecoveryOAuthUnlock.disabled = true;
      els.btnRecoveryOAuthUnlock.textContent = '正在验证云端重置…';
      try {
        if (permPromise) {
          const granted = await permPromise;
          if (!granted) {
            els.unlockError.textContent = '未授予同步服务器网络权限';
            els.unlockError.classList.remove('hidden');
            return;
          }
        }
        const res = await rpc({ type: 'UNLOCK_VIA_OAUTH_RESET' });
        if (res?.ok) {
          showToast('已在其他端重置安全设置，全平台应用锁已关闭');
          await reloadState();
        } else {
          els.unlockError.textContent = res?.error || '未能通过云端重置解锁';
          els.unlockError.classList.remove('hidden');
        }
      } catch (err) {
        els.unlockError.textContent = err?.message || '验证发生异常';
        els.unlockError.classList.remove('hidden');
      } finally {
        els.btnRecoveryOAuthUnlock.disabled = false;
        els.btnRecoveryOAuthUnlock.textContent = '已完成网页重置？重新登录同步并解锁';
      }
    })();
  });

  // File input: Import .lanp
  els.fileImportLanp.addEventListener('change', async () => {
    const file = els.fileImportLanp.files?.[0];
    if (!file) return;
    if (file.size > 64 * 1024 * 1024) {
      showToast('备份文件体积超过 64MB 上限', true);
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    openImportLanpPasswordModal(bytesToBase64(buf), file.name);
  });

  // File input: Import QR Image
  els.fileImportQr.addEventListener('change', async () => {
    const file = els.fileImportQr.files?.[0];
    if (!file) return;
    try {
      const texts = await decodeQrFromFile(file);
      const parsed = [];
      for (const t of texts) parsed.push(...parseAnyOtpText(t));
      if (parsed.length === 0) {
        showToast('未在图片中识别到有效的 2FA 二维码', true);
        return;
      }
      openQrPreviewModal(parsed);
    } catch (err) {
      showToast(`识别图片失败：${err?.message || ''}`, true);
    }
  });

  // Paste QR image directly into Popup / Side Panel (Ctrl+V)
  document.addEventListener('paste', async (ev) => {
    if (ui.locked) return;
    const items = ev.clipboardData?.items;
    if (!items) return;
    for (const item of items) {
      if (item.type.startsWith('image/')) {
        const file = item.getAsFile();
        if (file) {
          ev.preventDefault();
          const texts = await decodeQrFromFile(file);
          const parsed = [];
          for (const t of texts) parsed.push(...parseAnyOtpText(t));
          if (parsed.length > 0) openQrPreviewModal(parsed);
          else showToast('剪贴板图片中未识别到 2FA 二维码', true);
          return;
        }
      }
    }
  });

  // Close modal on backdrop click
  els.modalBackdrop.addEventListener('click', (ev) => {
    if (ev.target === els.modalBackdrop) closeModal();
  });

  // Privacy guard: immediately re-hide temporary reveals on blur or visibility loss
  window.addEventListener('blur', clearAllTempReveals);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearAllTempReveals();
  });

  // Live theme switch when OS color scheme toggles
  if (window.matchMedia) {
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
      if ((ui.settings?.theme || 'system') === 'system') {
        applyTheme();
        if (!ui.locked && (ui.activeTab === 'all' || ui.activeTab === 'favorites')) {
          renderVaultView();
        }
      }
    });
  }

  // Listen for background state changes (lock/sync) and active tab changes (for Side Panel!)
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender?.id !== chrome.runtime.id || sender?.tab) return false;
    if (msg?.type === 'VAULT_STATE_CHANGED') {
      if (msg.lockResetNotice) {
        ui.syncNeedVerifyMode = null;
        closeModal();
        showToast('已在其他端重置安全设置，全平台应用锁已关闭');
      }
      reloadState();
    }
    return false;
  });

  if (UI_MODE === 'sidepanel') {
    chrome.tabs.onActivated.addListener(() => reloadState());
    chrome.tabs.onUpdated.addListener((_tabId, changeInfo) => {
      if (changeInfo.url || changeInfo.status === 'complete') {
        reloadState();
      }
    });
  }

  // 250ms smooth countdown ring & OTP boundary tick
  ui.tickTimer = setInterval(() => {
    refreshVisibleCodes(false);
  }, 250);
}

// Bootstrap
(async () => {
  bindGlobalEvents();
  await reloadState();
})();
