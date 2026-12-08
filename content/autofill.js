/**
 * Lan2FA Content Script — High-Accuracy 2FA Input Detector & Anti-Phishing Autofill Engine.
 *
 * Architecture & Security Guarantees:
 * - Runs UI strictly inside a Closed Shadow DOM (100% CSS & DOM isolation from host pages).
 * - Zero innerHTML (all DOM nodes created via document.createElement / createElementNS + textContent).
 * - Never auto-fills on page load; strictly click / shortcut / context-menu triggered
 *   (or explicit user-whitelisted trusted-site focus-only autofill when enabled).
 * - Never receives Base32 secrets from Service Worker; live codes are requested on demand.
 * - Batched rAF scanning + lightweight MutationObserver so page main thread stays smooth.
 * - 100% compatible with React, Vue, Angular, Web Components, and multi-box split OTP inputs.
 */

(() => {
  'use strict';

  // Prevent double injection
  if (globalThis.__LAN2FA_CONTENT_INITIALIZED__) return;
  globalThis.__LAN2FA_CONTENT_INITIALIZED__ = true;

  // Ignore tiny/hidden subframes immediately
  if (window.top !== window && (window.innerWidth < 80 || window.innerHeight < 40)) {
    return;
  }

  const SVG_NS = 'http://www.w3.org/2000/svg';

  const EXCLUDED_TYPES = new Set([
    'password',
    'email',
    'hidden',
    'search',
    'date',
    'datetime-local',
    'month',
    'week',
    'time',
    'url',
    'checkbox',
    'radio',
    'file',
    'submit',
    'button',
    'reset',
    'range',
    'color',
    'image'
  ]);

  const NON_FILLABLE_INPUT_TYPES = new Set([
    'hidden',
    'checkbox',
    'radio',
    'file',
    'submit',
    'button',
    'reset',
    'range',
    'color',
    'image',
    'date',
    'datetime-local',
    'month',
    'week',
    'time'
  ]);

  const HARD_EXCLUDE_RE =
    /\b(captcha|recaptcha|hcaptcha|turnstile|zip|zipcode|postal|postcode|card|credit|debit|cvv|cvc|csc|iban|routing|account\s*num|amount|price|money|salary|quantity|qty|year|month|day|birth|birthday|dob|age|phone|mobile|telephone|tel\s*num|username|userid|coupon|promo|voucher|discount|invite|referral|search|query)\b|图形验证码|图片验证码|人机验证|邮编|邮政编码|银行卡|信用卡|安全码cvv|金额|价格|数量|年份|月份|日期|生日|年龄|手机号|电话号码|联系电话|优惠码|邀请码|推荐码/i;

  const STRONG_2FA_RE =
    /\b(totp|hotp|2fa|mfa|otc|two\s*factor|twofactor|authenticator|google\s*auth|otp|one\s*time|onetime|passcode|security\s*code|auth\s*code|authcode|app\s*code|mfa\s*code|steam\s*guard|idv\s*pin|totp\s*pin)\b|动态码|动态口令|两步验证|双重验证|身份验证器|验证器代码|动态密码|谷歌验证|安全码/i;

  const MEDIUM_VERIFY_RE =
    /\b(verification|verify|verif|token|code|pin)\b|验证码|校验码|认证码/i;

  const SMS_EMAIL_ONLY_RE =
    /\b(sms|text\s*message|email\s*code|mail\s*code)\b|短信验证码|手机验证码|邮箱验证码|邮件验证码/i;

  const URL_2FA_PATH_RE =
    /(?:^|[/\-_?=&])(totp|2fa|mfa|otp|two[-_]?factor|twofactor|authenticator|challenge\/totp|challenge\/az)(?:$|[/\-_?=&])/i;

  const NUMERIC_PATTERN_RE = /^(?:\^)?(?:\[0-9\\s\- ]+\]|\\d)(?:\{\d+(?:,\d*)?\}|[*+])?(?:\$)?$/;

  /**
   * Split camelCase / PascalCase / snake_case / kebab-case so word-boundary regexes
   * reliably match identifiers like totpPin, mfaCode, app_totp, idTxtBx_SAOTCC_OTC.
   */
  function normalizeForKeywordMatch(str) {
    return String(str || '')
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
      .replace(/[_\-]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  // Tracked detected targets: Array<{ id, kind: 'single'|'group', inputs: HTMLInputElement[], anchor: HTMLInputElement, score: number }>
  let activeTargets = [];
  let badgeMap = new Map(); // anchor element -> { target, badgeBtn }
  let activePopover = null; // { target, el, timerId, showAll, filterText }
  let lastFocusedTarget = null;
  let lastFocusedEditable = null;
  let scanScheduled = false;
  let repositionScheduled = false;
  let shadowRoot = null;
  let overlayHost = null;
  let badgeLayer = null;
  let popoverLayer = null;
  let toastLayer = null;
  let cachedPageMeta = null; // { locked, theme, host, isTrustedSite, autoSubmit, matchedCount }
  let cachedPageHref = '';
  const trustedAutoFilledSteps = new Map(); // accountId -> last TOTP step filled
  const boundInputs = new WeakSet();
  let lastFocusReportAt = 0;
  let lastTrustedFocusAt = 0;
  let lastReportedFrameFocus = false;
  let suppressedAutoPopoverAnchor = null;
  let suppressAutoPopoverUntil = 0;
  let popoverRequestSeq = 0;
  let autoFocusCheckSeq = 0;

  // ==========================================================================
  // Safe Message Helper
  // ==========================================================================

  async function sendRuntimeMessage(payload) {
    try {
      return await chrome.runtime.sendMessage(payload);
    } catch {
      return null;
    }
  }

  function isSystemDark() {
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  }

  function resolveIsDark(themeSetting) {
    if (themeSetting === 'dark') return true;
    if (themeSetting === 'light') return false;
    return isSystemDark();
  }

  // ==========================================================================
  // Visibility & Anti-Phishing Red Line
  // ==========================================================================

  const HOST_INLINE_CSS =
    'position:fixed !important;inset:0 !important;width:0 !important;height:0 !important;' +
    'overflow:visible !important;z-index:2147483647 !important;pointer-events:none !important;' +
    'opacity:1 !important;visibility:visible !important;display:block !important;' +
    'transform:none !important;filter:none !important;clip-path:none !important;clip:auto !important;';

  function isSameOriginTopFrame() {
    if (window === window.top) return true;
    try {
      return window.top.location.origin === window.location.origin;
    } catch {
      return false;
    }
  }

  function isOverlayHostTampered() {
    if (!overlayHost || !overlayHost.isConnected) return true;
    const cs = window.getComputedStyle(overlayHost);
    if (!cs) return true;
    if (
      cs.display === 'none' ||
      cs.visibility !== 'visible' ||
      parseFloat(cs.opacity) < 0.99 ||
      (cs.transform && cs.transform !== 'none') ||
      (cs.filter && cs.filter !== 'none') ||
      (cs.clipPath && cs.clipPath !== 'none') ||
      cs.zIndex !== '2147483647'
    ) {
      return true;
    }
    return false;
  }

  function isElementTrulyVisible(el) {
    if (!el || !el.isConnected || el.disabled || el.readOnly) return false;
    if (el.getAttribute('aria-hidden') === 'true') return false;

    const rect = el.getBoundingClientRect();
    if (rect.width < 12 || rect.height < 12) return false;
    if (rect.right < -20 || rect.bottom < -20) return false;
    if (rect.left > window.innerWidth + 40 || rect.top > window.innerHeight + 100) return false;

    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse') {
      return false;
    }
    if (parseFloat(style.opacity) < 0.5) return false;
    if (style.clipPath && style.clipPath !== 'none') return false;
    if (style.clip && style.clip !== 'auto') return false;

    // Walk up ancestors (crossing shadow boundaries) to verify no hidden/clipped/transparent wrapper
    let cur = el.parentNode;
    let depth = 0;
    while (cur && depth < 40) {
      if (cur instanceof ShadowRoot) {
        cur = cur.host;
        continue;
      }
      if (cur instanceof Element) {
        const cs = window.getComputedStyle(cur);
        if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse' || parseFloat(cs.opacity) < 0.5) {
          return false;
        }
        if (cs.clipPath && cs.clipPath !== 'none') {
          return false;
        }
        if (cs.clip && cs.clip !== 'auto') {
          return false;
        }
        if ((cs.overflow === 'hidden' || cs.overflow === 'clip') && cur.tagName !== 'BODY' && cur.tagName !== 'HTML') {
          const cr = cur.getBoundingClientRect();
          if (cr.width < 12 || cr.height < 12) return false;
        }
      }
      cur = cur.parentNode;
      depth++;
    }

    return true;
  }

  function isAssociatedLabel(node, input) {
    if (!(node instanceof Element)) return false;
    const lbl = node instanceof HTMLLabelElement ? node : node.closest ? node.closest('label') : null;
    if (!lbl) return false;
    if (lbl.control === input) return true;
    if (input.id && lbl.htmlFor === input.id) return true;
    if (input.labels) {
      for (let i = 0; i < input.labels.length; i++) {
        if (input.labels[i] === lbl) return true;
      }
    }
    return false;
  }

  function getDeepActiveElement() {
    let el = document.activeElement;
    while (el && el.shadowRoot && el.shadowRoot.activeElement) {
      el = el.shadowRoot.activeElement;
    }
    return el;
  }

  function isEditableTextInput(el) {
    if (!(el instanceof HTMLInputElement)) return false;
    const rawType = (el.getAttribute('type') || 'text').trim().toLowerCase();
    return !NON_FILLABLE_INPUT_TYPES.has(rawType);
  }

  /**
   * Verify the input's visual center is not occluded by another opaque/interactive element.
   */
  function isElementUnoccluded(el) {
    if (!el || !el.isConnected) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width < 12 || rect.height < 12) return false;
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    if (cx < 0 || cy < 0 || cx > window.innerWidth || cy > window.innerHeight) return false;
    if (typeof document.elementsFromPoint !== 'function') return true;

    const hits = document.elementsFromPoint(cx, cy);
    if (!hits || hits.length === 0) return false;
    const elRoot = el.getRootNode();
    const elHost = elRoot instanceof ShadowRoot ? elRoot.host : null;

    for (const hit of hits) {
      if (hit === overlayHost) continue;
      if (hit === el || hit === elHost || el.contains(hit) || (hit.contains && hit.contains(el))) {
        return true;
      }
      const cs = window.getComputedStyle(hit);
      if (cs && cs.pointerEvents === 'none') continue;
      if (isAssociatedLabel(hit, el)) continue;
      return false;
    }
    return false;
  }

  // ==========================================================================
  // DOM & Open Shadow DOM Input Discovery + Heuristic Scoring
  // ==========================================================================

  function collectAllInputs(rootNode) {
    const results = [];
    const stack = [rootNode];
    const visited = new Set();

    while (stack.length > 0 && results.length < 400) {
      const node = stack.pop();
      if (!node || visited.has(node)) continue;
      visited.add(node);

      if (node.querySelectorAll) {
        const inputs = node.querySelectorAll('input');
        for (let i = 0; i < inputs.length; i++) {
          results.push(inputs[i]);
        }
        // Traverse elements that host open shadow roots
        const allEls = node.querySelectorAll('*');
        for (let i = 0; i < allEls.length; i++) {
          const sr = allEls[i].shadowRoot;
          if (sr) stack.push(sr);
        }
      }
    }
    return results;
  }

  function getAssociatedLabelText(input) {
    const parts = [];
    if (input.labels && input.labels.length > 0) {
      for (const lbl of input.labels) {
        parts.push(lbl.textContent || '');
      }
    }
    const id = input.getAttribute('id');
    if (id) {
      const root = input.getRootNode();
      if (root && root.querySelector) {
        try {
          const found = root.querySelector(`label[for="${CSS.escape(id)}"]`);
          if (found) parts.push(found.textContent || '');
        } catch {
          // Ignore invalid selector
        }
      }
    }
    const describedBy = input.getAttribute('aria-describedby');
    if (describedBy) {
      const root = input.getRootNode();
      if (root && root.getElementById) {
        for (const refId of describedBy.split(/\s+/)) {
          const ref = root.getElementById(refId);
          if (ref) parts.push(ref.textContent || '');
        }
      }
    }
    const labelledBy = input.getAttribute('aria-labelledby');
    if (labelledBy) {
      const root = input.getRootNode();
      if (root && root.getElementById) {
        for (const refId of labelledBy.split(/\s+/)) {
          const ref = root.getElementById(refId);
          if (ref) parts.push(ref.textContent || '');
        }
      }
    }
    return parts.join(' ').trim().slice(0, 260);
  }

  function getNearbyContextText(el) {
    const parts = [];
    const scope = el.closest ? el.closest('[role="dialog"], dialog, form, section, main, [role="main"]') : null;
    if (scope) {
      const headings = scope.querySelectorAll('h1, h2, h3, h4, legend, [role="heading"]');
      for (let i = 0; i < Math.min(3, headings.length); i++) {
        parts.push(headings[i].textContent || '');
      }
    }
    // If <form> didn't contain headings (e.g. Google accounts.google.com places <h1> above <form>),
    // also inspect enclosing main/dialog container headings.
    if (parts.length === 0 && el.closest) {
      const outer = el.closest('[role="dialog"], dialog, main, [role="main"]');
      if (outer && outer !== scope) {
        const headings = outer.querySelectorAll('h1, h2, h3, [role="heading"]');
        for (let i = 0; i < Math.min(3, headings.length); i++) {
          parts.push(headings[i].textContent || '');
        }
      }
    }
    let parent = el.parentElement;
    for (let depth = 0; depth < 3 && parent; depth++) {
      const txt = (parent.textContent || '').replace(/\s+/g, ' ').trim();
      if (txt.length > 0 && txt.length <= 240) {
        parts.push(txt);
        break;
      }
      parent = parent.parentElement;
    }
    return parts.join(' ').replace(/\s+/g, ' ').trim().slice(0, 360);
  }

  function getInputOwnSignalText(input) {
    const attrs = [
      input.getAttribute('name'),
      input.getAttribute('id'),
      input.getAttribute('placeholder'),
      input.getAttribute('aria-label'),
      input.getAttribute('data-testid'),
      input.getAttribute('data-test')
    ];
    return attrs.filter(Boolean).join(' ').trim();
  }

  function isCandidateInputType(input) {
    const rawType = (input.getAttribute('type') || 'text').trim().toLowerCase();
    if (EXCLUDED_TYPES.has(rawType)) return false;
    if (rawType === 'tel') {
      const ac = (input.getAttribute('autocomplete') || '').trim().toLowerCase();
      if (ac.startsWith('tel')) return false;
    }
    return true;
  }

  function scoreSingleOtpInput(input) {
    if (!isCandidateInputType(input)) return -100;
    if (!isElementTrulyVisible(input)) return -100;

    const rawType = (input.getAttribute('type') || 'text').trim().toLowerCase();
    const ac = (input.getAttribute('autocomplete') || '').trim().toLowerCase();
    const inputMode = (input.getAttribute('inputmode') || '').trim().toLowerCase();
    const maxLenAttr = input.getAttribute('maxlength');
    const maxLen = maxLenAttr !== null ? parseInt(maxLenAttr, 10) : -1;
    const pattern = (input.getAttribute('pattern') || '').trim();

    const ownText = normalizeForKeywordMatch(getInputOwnSignalText(input));
    const labelText = normalizeForKeywordMatch(getAssociatedLabelText(input));
    const directMeta = `${ownText} ${labelText}`.trim();

    // Strict negative exclusion on direct input metadata
    if (HARD_EXCLUDE_RE.test(directMeta)) {
      return -100;
    }

    // Single-character boxes belong to the multi-box detector, not single-box
    if (maxLen === 1) return -100;

    const contextText = normalizeForKeywordMatch(getNearbyContextText(input));
    const hasUrl2faSignal = URL_2FA_PATH_RE.test(`${window.location.pathname}${window.location.search}`);

    const hasDirectStrong = STRONG_2FA_RE.test(directMeta);
    const hasDirectMedium = MEDIUM_VERIFY_RE.test(directMeta);
    const hasContextStrong = STRONG_2FA_RE.test(contextText);
    const hasContextMedium = MEDIUM_VERIFY_RE.test(contextText);

    // For type="tel" (used by Google totpPin, Microsoft otc, etc.): strictly reject phone fields
    // unless explicit OTP/2FA signals are present.
    if (rawType === 'tel') {
      if (ac.startsWith('tel') || HARD_EXCLUDE_RE.test(`${directMeta} ${contextText}`)) {
        // Still allow if the input itself is explicitly named totp/otp/2fa/mfa/otc (e.g. page footer mentions phone)
        if (!hasDirectStrong && ac !== 'one-time-code') {
          return -100;
        }
      }
      const hasExplicitOtpCue =
        ac === 'one-time-code' ||
        hasDirectStrong ||
        (hasDirectMedium && (hasContextStrong || hasUrl2faSignal || (maxLen >= 5 && maxLen <= 8) || (pattern && NUMERIC_PATTERN_RE.test(pattern)))) ||
        (hasUrl2faSignal && (maxLen >= 5 && maxLen <= 8 || (pattern && NUMERIC_PATTERN_RE.test(pattern))));
      if (!hasExplicitOtpCue) {
        return -100;
      }
    }

    let score = 0;

    // 1. Strong HTML standard signals
    if (ac === 'one-time-code') score += 65;
    if (maxLen >= 5 && maxLen <= 8) score += 20;
    if (inputMode === 'numeric' || inputMode === 'decimal') score += 15;
    if (pattern && NUMERIC_PATTERN_RE.test(pattern)) score += 15;
    if (hasUrl2faSignal) score += 25;

    // 2. Semantic signals on direct input attributes / labels
    if (hasDirectStrong) score += 45;
    else if (hasDirectMedium) score += 22;

    // 3. Form / nearby heading semantic signals
    if (hasContextStrong) score += 25;
    else if (hasContextMedium && ((maxLen >= 5 && maxLen <= 8) || inputMode === 'numeric' || (pattern && NUMERIC_PATTERN_RE.test(pattern)))) {
      score += 15;
    }

    // 4. Placeholder numeric hint like "000000" or "123456" or "6位验证码"
    const ph = (input.getAttribute('placeholder') || '').trim();
    if (/^[0-9•*·\- ]{5,9}$/.test(ph) || /[5678]\s*(位|digits?)/i.test(ph)) {
      score += 18;
    }

    // 5. De-prioritize pure SMS / Email verification codes unless strong 2FA app cues exist
    const combinedAll = `${directMeta} ${contextText}`;
    if (
      SMS_EMAIL_ONLY_RE.test(combinedAll) &&
      !hasDirectStrong &&
      !hasContextStrong &&
      !hasUrl2faSignal &&
      ac !== 'one-time-code'
    ) {
      score -= 40;
    }

    // 6. Guard against wide search/textarea-like inputs with huge maxlength
    if (maxLen > 16) score -= 25;
    const rect = input.getBoundingClientRect();
    if (rect.width > 560 && ac !== 'one-time-code' && !hasDirectStrong) {
      score -= 20;
    }

    return score;
  }

  /**
   * Detect 5 / 6 / 7 / 8 adjacent maxlength="1" (or compact square) split OTP input groups.
   */
  function detectSplitOtpGroups(allInputs) {
    const groups = [];
    const consumed = new Set();

    const isSplitBox = (el) => {
      if (!isCandidateInputType(el)) return false;
      if (!isElementTrulyVisible(el)) return false;
      const maxLen = parseInt(el.getAttribute('maxlength') || '', 10);
      const sizeAttr = parseInt(el.getAttribute('size') || '', 10);
      const rect = el.getBoundingClientRect();
      const compactSquare = rect.width >= 18 && rect.width <= 76 && rect.height >= 20 && rect.height <= 84;
      if (maxLen === 1) return true;
      if (sizeAttr === 1 && compactSquare) return true;
      const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
      if (compactSquare && (ac === 'one-time-code' || el.getAttribute('inputmode') === 'numeric')) {
        return true;
      }
      return false;
    };

    const splitCandidates = allInputs.filter(isSplitBox);
    if (splitCandidates.length < 5) return { groups, consumed };

    // Bucket split candidates by common ancestor within 3 levels
    const byContainer = new Map();
    for (const el of splitCandidates) {
      let ancestor = el.parentElement;
      // Climb up to find an ancestor holding >= 5 split inputs
      let bestContainer = ancestor;
      for (let d = 0; d < 3 && ancestor; d++) {
        const countInside = ancestor.querySelectorAll('input').length;
        if (countInside >= 5 && countInside <= 10) {
          bestContainer = ancestor;
          break;
        }
        ancestor = ancestor.parentElement;
      }
      if (!bestContainer) continue;
      if (!byContainer.has(bestContainer)) byContainer.set(bestContainer, []);
      byContainer.get(bestContainer).push(el);
    }

    for (const [container, boxes] of byContainer.entries()) {
      if (boxes.length < 5 || boxes.length > 8) continue;

      // Sort left-to-right (visual order)
      boxes.sort((a, b) => {
        const ra = a.getBoundingClientRect();
        const rb = b.getBoundingClientRect();
        if (Math.abs(ra.top - rb.top) > 16) return ra.top - rb.top;
        return ra.left - rb.left;
      });

      // Verify boxes sit roughly on the same row and have consistent geometry
      const firstRect = boxes[0].getBoundingClientRect();
      const aligned = boxes.every((b) => {
        const r = b.getBoundingClientRect();
        return Math.abs(r.top - firstRect.top) < 28 && Math.abs(r.width - firstRect.width) < 24;
      });
      if (!aligned) continue;

      const metaText = normalizeForKeywordMatch(
        `${getInputOwnSignalText(boxes[0])} ${getAssociatedLabelText(boxes[0])} ${getNearbyContextText(container)}`
      );
      if (HARD_EXCLUDE_RE.test(metaText)) continue;

      for (const b of boxes) consumed.add(b);
      groups.push({
        kind: 'group',
        inputs: boxes,
        firstInput: boxes[0],
        anchor: boxes[boxes.length - 1],
        score: 85
      });
    }

    return { groups, consumed };
  }

  // ==========================================================================
  // Closed Shadow DOM Overlay Setup (Badges + Fluent 2 Popover + Fluent Toast)
  // ==========================================================================

  function createLan2faLogoSvg(size = 18) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 512 512');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('aria-hidden', 'true');

    const defs = document.createElementNS(SVG_NS, 'defs');
    const gradId = `lan2faBlue_${Math.random().toString(36).slice(2, 7)}`;
    const lg = document.createElementNS(SVG_NS, 'linearGradient');
    lg.setAttribute('id', gradId);
    lg.setAttribute('x1', '120');
    lg.setAttribute('y1', '90');
    lg.setAttribute('x2', '390');
    lg.setAttribute('y2', '440');
    lg.setAttribute('gradientUnits', 'userSpaceOnUse');

    const stops = [
      ['0%', '#1A94FF'],
      ['48%', '#0078D4'],
      ['100%', '#00529B']
    ];
    for (const [offset, color] of stops) {
      const stop = document.createElementNS(SVG_NS, 'stop');
      stop.setAttribute('offset', offset);
      stop.setAttribute('stop-color', color);
      lg.appendChild(stop);
    }
    defs.appendChild(lg);
    svg.appendChild(defs);

    const g = document.createElementNS(SVG_NS, 'g');
    g.setAttribute('transform', 'translate(256 256) scale(1.22) translate(-256 -262)');
    g.setAttribute('fill', `url(#${gradId})`);

    const rects = [
      { x: '232', y: '274', width: '48', height: '162', rx: '22' },
      { x: '266', y: '336', width: '68', height: '34', rx: '16' },
      { x: '266', y: '388', width: '52', height: '32', rx: '15' }
    ];
    for (const r of rects) {
      const rect = document.createElementNS(SVG_NS, 'rect');
      for (const [k, v] of Object.entries(r)) rect.setAttribute(k, v);
      g.appendChild(rect);
    }

    const cloud = document.createElementNS(SVG_NS, 'path');
    cloud.setAttribute(
      'd',
      'M 154 294 C 114 294 84 264 84 226 C 84 191 110 163 144 159 C 155 118 193 88 238 88 C 286 88 326 121 334 166 C 341 164 349 162 358 162 C 397 162 428 192 428 228 C 428 265 398 294 360 294 Z'
    );
    g.appendChild(cloud);
    svg.appendChild(g);
    return svg;
  }

  function createCountdownSvg(remaining, period) {
    const r = 9;
    const circ = 2 * Math.PI * r;
    const ratio = Math.max(0, Math.min(1, remaining / Math.max(1, period)));
    const offset = circ * (1 - ratio);

    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', '22');
    svg.setAttribute('height', '22');
    svg.setAttribute('class', 'ring-svg');

    const bg = document.createElementNS(SVG_NS, 'circle');
    bg.setAttribute('cx', '12');
    bg.setAttribute('cy', '12');
    bg.setAttribute('r', String(r));
    bg.setAttribute('class', 'ring-track');
    svg.appendChild(bg);

    const fg = document.createElementNS(SVG_NS, 'circle');
    fg.setAttribute('cx', '12');
    fg.setAttribute('cy', '12');
    fg.setAttribute('r', String(r));
    fg.setAttribute('stroke-dasharray', circ.toFixed(2));
    fg.setAttribute('stroke-dashoffset', offset.toFixed(2));
    fg.setAttribute(
      'class',
      `ring-progress ${remaining <= 3 ? 'danger' : remaining <= 7 ? 'warn' : ''}`
    );
    svg.appendChild(fg);

    const txt = document.createElementNS(SVG_NS, 'text');
    txt.setAttribute('x', '12');
    txt.setAttribute('y', '12.5');
    txt.setAttribute('class', 'ring-text');
    txt.textContent = String(Math.ceil(remaining));
    svg.appendChild(txt);

    return svg;
  }

  function ensureOverlayHost() {
    if (shadowRoot && overlayHost && overlayHost.isConnected) {
      if (isOverlayHostTampered()) {
        overlayHost.style.cssText = HOST_INLINE_CSS;
      }
      return;
    }

    const host = document.createElement('div');
    host.style.cssText = HOST_INLINE_CSS;
    overlayHost = host;
    shadowRoot = host.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      :host {
        all: initial;
        font-family: "Segoe UI Variable", "Segoe UI", "Microsoft YaHei UI", -apple-system, BlinkMacSystemFont, sans-serif;
        color-scheme: light dark;
      }
      * { box-sizing: border-box; }
      .layer {
        position: fixed;
        inset: 0;
        pointer-events: none;
      }
      .lan2fa-badge {
        position: fixed;
        pointer-events: auto;
        width: 24px;
        height: 24px;
        padding: 0;
        margin: 0;
        border: 1px solid rgba(0, 120, 212, 0.22);
        border-radius: 6px;
        background: rgba(255, 255, 255, 0.92);
        backdrop-filter: blur(8px);
        display: inline-flex;
        align-items: center;
        justify-content: center;
        cursor: pointer;
        box-shadow: 0 2px 6px rgba(0, 0, 0, 0.12);
        transition: transform 0.14s ease, box-shadow 0.14s ease, border-color 0.14s ease;
        z-index: 2147483646;
      }
      .lan2fa-badge.dark {
        background: rgba(40, 40, 40, 0.92);
        border-color: rgba(96, 205, 255, 0.3);
        box-shadow: 0 2px 8px rgba(0, 0, 0, 0.36);
      }
      .lan2fa-badge:hover {
        transform: scale(1.08);
        border-color: #0078D4;
        box-shadow: 0 4px 12px rgba(0, 120, 212, 0.28);
      }
      .lan2fa-badge:focus-visible {
        outline: 2px solid #0078D4;
        outline-offset: 1px;
      }
      .popover {
        position: fixed;
        pointer-events: auto;
        width: 316px;
        max-height: 360px;
        display: flex;
        flex-direction: column;
        border-radius: 12px;
        border: 1px solid rgba(0, 0, 0, 0.09);
        background: rgba(250, 250, 250, 0.96);
        backdrop-filter: blur(20px) saturate(140%);
        color: #1B1B1B;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.16), 0 2px 6px rgba(0, 0, 0, 0.08);
        overflow: hidden;
        animation: popIn 0.14s cubic-bezier(0.16, 1, 0.3, 1);
      }
      .popover.dark {
        background: rgba(38, 38, 38, 0.96);
        border-color: rgba(255, 255, 255, 0.1);
        color: #F3F3F3;
        box-shadow: 0 14px 36px rgba(0, 0, 0, 0.48), 0 2px 8px rgba(0, 0, 0, 0.3);
      }
      @keyframes popIn {
        from { opacity: 0; transform: translateY(-4px) scale(0.98); }
        to { opacity: 1; transform: translateY(0) scale(1); }
      }
      .pop-head {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 10px 12px 8px;
        border-bottom: 1px solid rgba(0, 0, 0, 0.06);
      }
      .popover.dark .pop-head {
        border-bottom-color: rgba(255, 255, 255, 0.08);
      }
      .pop-title {
        font-size: 13px;
        font-weight: 600;
        flex: 1;
        min-width: 0;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .pop-host {
        font-size: 11px;
        color: #5E5E5E;
        background: rgba(0, 0, 0, 0.05);
        padding: 2px 7px;
        border-radius: 99px;
        max-width: 140px;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .popover.dark .pop-host {
        color: #B8B8B8;
        background: rgba(255, 255, 255, 0.08);
      }
      .pop-search-wrap {
        padding: 8px 10px 4px;
      }
      .pop-search {
        width: 100%;
        height: 30px;
        padding: 0 10px;
        font-size: 12px;
        border-radius: 6px;
        border: 1px solid rgba(0, 0, 0, 0.12);
        background: #FFFFFF;
        color: #1B1B1B;
        outline: none;
        font-family: inherit;
      }
      .popover.dark .pop-search {
        background: rgba(255, 255, 255, 0.06);
        border-color: rgba(255, 255, 255, 0.12);
        color: #F3F3F3;
      }
      .pop-search:focus {
        border-color: #0078D4;
      }
      .pop-list {
        overflow-y: auto;
        padding: 6px;
        display: flex;
        flex-direction: column;
        gap: 4px;
        max-height: 248px;
      }
      .pop-section {
        font-size: 11px;
        font-weight: 600;
        color: #5E5E5E;
        padding: 4px 8px 2px;
      }
      .popover.dark .pop-section { color: #A6A6A6; }
      .pop-item {
        display: flex;
        align-items: center;
        gap: 10px;
        width: 100%;
        padding: 8px 10px;
        border: 1px solid transparent;
        border-radius: 8px;
        background: transparent;
        color: inherit;
        cursor: pointer;
        text-align: left;
        font-family: inherit;
        transition: background 0.12s ease, border-color 0.12s ease;
      }
      .pop-item:hover, .pop-item:focus-visible {
        background: rgba(0, 120, 212, 0.09);
        border-color: rgba(0, 120, 212, 0.22);
        outline: none;
      }
      .popover.dark .pop-item:hover, .popover.dark .pop-item:focus-visible {
        background: rgba(96, 205, 255, 0.12);
        border-color: rgba(96, 205, 255, 0.25);
      }
      .icon-chip {
        width: 30px;
        height: 30px;
        border-radius: 8px;
        background: #F6F7F9;
        border: 1px solid rgba(0, 0, 0, 0.06);
        display: inline-flex;
        align-items: center;
        justify-content: center;
        flex-shrink: 0;
        overflow: hidden;
      }
      .popover.dark .icon-chip {
        background: rgba(255, 255, 255, 0.08);
        border-color: rgba(255, 255, 255, 0.09);
      }
      .icon-chip img {
        width: 20px;
        height: 20px;
        object-fit: contain;
      }
      .icon-fallback {
        width: 100%;
        height: 100%;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        color: #FFFFFF;
        font-size: 13px;
        font-weight: 600;
      }
      .item-meta {
        flex: 1;
        min-width: 0;
      }
      .item-issuer {
        font-size: 13px;
        font-weight: 600;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .item-account {
        font-size: 11px;
        color: #5E5E5E;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .popover.dark .item-account { color: #A6A6A6; }
      .item-right {
        display: flex;
        align-items: center;
        gap: 6px;
        flex-shrink: 0;
      }
      .item-code {
        font-size: 14px;
        font-weight: 600;
        font-variant-numeric: tabular-nums;
        letter-spacing: 0.4px;
        color: #0067C0;
      }
      .popover.dark .item-code { color: #60CDFF; }
      .ring-svg { display: block; flex-shrink: 0; }
      .ring-track {
        fill: none;
        stroke: rgba(0, 0, 0, 0.1);
        stroke-width: 2.2;
      }
      .popover.dark .ring-track { stroke: rgba(255, 255, 255, 0.14); }
      .ring-progress {
        fill: none;
        stroke: #0078D4;
        stroke-width: 2.2;
        stroke-linecap: round;
        transform: rotate(-90deg);
        transform-origin: 12px 12px;
        transition: stroke-dashoffset 0.35s linear, stroke 0.2s ease;
      }
      .popover.dark .ring-progress { stroke: #60CDFF; }
      .ring-progress.warn { stroke: #D83B01; }
      .popover.dark .ring-progress.warn { stroke: #FCE100; }
      .ring-progress.danger { stroke: #D13438; }
      .popover.dark .ring-progress.danger { stroke: #FF99A4; }
      .ring-text {
        fill: #5E5E5E;
        font-size: 8px;
        font-weight: 600;
        text-anchor: middle;
        dominant-baseline: central;
        font-variant-numeric: tabular-nums;
      }
      .popover.dark .ring-text { fill: #C8C8C8; }
      .pop-footer {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 6px 10px 8px;
        border-top: 1px solid rgba(0, 0, 0, 0.06);
      }
      .popover.dark .pop-footer { border-top-color: rgba(255, 255, 255, 0.08); }
      .pop-link {
        border: none;
        background: transparent;
        color: #0067C0;
        font-size: 12px;
        font-weight: 500;
        cursor: pointer;
        padding: 3px 6px;
        border-radius: 5px;
        font-family: inherit;
      }
      .popover.dark .pop-link { color: #60CDFF; }
      .pop-link:hover { background: rgba(0, 120, 212, 0.1); }
      .pop-empty {
        padding: 18px 14px;
        text-align: center;
        font-size: 12px;
        color: #5E5E5E;
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 10px;
      }
      .popover.dark .pop-empty { color: #A6A6A6; }
      .accent-btn {
        border: none;
        border-radius: 6px;
        background: #0078D4;
        color: #FFFFFF;
        font-size: 12px;
        font-weight: 600;
        padding: 7px 14px;
        cursor: pointer;
        font-family: inherit;
      }
      .accent-btn:hover { background: #0067C0; }
      .toast-wrap {
        position: fixed;
        right: 20px;
        bottom: 20px;
        display: flex;
        flex-direction: column;
        gap: 8px;
        pointer-events: none;
      }
      .toast {
        pointer-events: auto;
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 10px 14px;
        border-radius: 10px;
        background: rgba(255, 255, 255, 0.96);
        color: #1B1B1B;
        border: 1px solid rgba(0, 0, 0, 0.09);
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.16);
        font-size: 13px;
        font-weight: 500;
        animation: toastIn 0.18s ease forwards;
      }
      .toast.dark {
        background: rgba(43, 43, 43, 0.96);
        color: #F3F3F3;
        border-color: rgba(255, 255, 255, 0.12);
        box-shadow: 0 10px 28px rgba(0, 0, 0, 0.45);
      }
      .toast.fade-out {
        animation: toastOut 0.22s ease forwards;
      }
      @keyframes toastIn {
        from { opacity: 0; transform: translateY(8px); }
        to { opacity: 1; transform: translateY(0); }
      }
      @keyframes toastOut {
        from { opacity: 1; transform: translateY(0); }
        to { opacity: 0; transform: translateY(6px); }
      }
      @media (prefers-reduced-motion: reduce) {
        .lan2fa-badge, .popover, .toast, .ring-progress {
          animation: none !important;
          transition: none !important;
        }
      }
    `;

    badgeLayer = document.createElement('div');
    badgeLayer.className = 'layer';
    popoverLayer = document.createElement('div');
    popoverLayer.className = 'layer';
    toastLayer = document.createElement('div');
    toastLayer.className = 'toast-wrap';

    shadowRoot.appendChild(style);
    shadowRoot.appendChild(badgeLayer);
    shadowRoot.appendChild(popoverLayer);
    shadowRoot.appendChild(toastLayer);

    (document.documentElement || document.body).appendChild(host);
  }

  function showFluentToast(message, isError = false) {
    ensureOverlayHost();
    const dark = resolveIsDark(cachedPageMeta?.theme);
    const toast = document.createElement('div');
    toast.className = `toast ${dark ? 'dark' : ''}`;
    toast.setAttribute('role', 'status');

    toast.appendChild(createLan2faLogoSvg(16));
    const span = document.createElement('span');
    span.textContent = message;
    if (isError) {
      span.style.color = dark ? '#FF99A4' : '#C42B1C';
    }
    toast.appendChild(span);
    toastLayer.appendChild(toast);

    setTimeout(() => {
      toast.classList.add('fade-out');
      setTimeout(() => toast.remove(), 240);
    }, 2000);
  }

  // ==========================================================================
  // Framework-Compatible OTP Writer (React / Vue / Angular / Web Components)
  // ==========================================================================

  function setNativeInputValue(input, value) {
    const proto = Object.getPrototypeOf(input);
    const desc =
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value') ||
      Object.getOwnPropertyDescriptor(proto, 'value');
    const tracker = input._valueTracker;
    if (tracker && typeof tracker.setValue === 'function') {
      tracker.setValue('');
    }
    if (desc && typeof desc.set === 'function') {
      desc.set.call(input, value);
    } else {
      input.value = value;
    }
  }

  function dispatchInputEvents(el, dataStr) {
    try {
      el.dispatchEvent(
        new InputEvent('beforeinput', {
          bubbles: true,
          cancelable: true,
          composed: true,
          inputType: 'insertText',
          data: dataStr
        })
      );
    } catch {
      el.dispatchEvent(new Event('beforeinput', { bubbles: true, cancelable: true, composed: true }));
    }
    try {
      el.dispatchEvent(
        new InputEvent('input', {
          bubbles: true,
          composed: true,
          inputType: 'insertText',
          data: dataStr
        })
      );
    } catch {
      el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    }
    el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  }

  function tryAutoSubmit(inputEl) {
    requestAnimationFrame(() => {
      const form = inputEl.closest ? inputEl.closest('form') : null;
      const submitBtn =
        (form &&
          form.querySelector(
            'button[type="submit"]:not([disabled]), input[type="submit"]:not([disabled])'
          )) ||
        document.querySelector('#totpNext button:not([disabled])');
      if (submitBtn && isElementTrulyVisible(submitBtn)) {
        submitBtn.click();
      } else if (form && typeof form.requestSubmit === 'function') {
        try {
          form.requestSubmit();
        } catch {
          // Ignore validation refusal
        }
      }
    });
  }

  function fillTargetWithCode(target, code, autoSubmit = false) {
    const cleanCode = String(code || '').replace(/\s+/g, '');
    if (!cleanCode) return false;

    if (target.kind === 'group' && target.inputs.length > 1) {
      const boxes = target.inputs.filter((el) => isElementTrulyVisible(el));
      if (boxes.length === 0) return false;

      // Strategy 1: Synthetic ClipboardEvent('paste') on first box (modern React/Vue OTP libs)
      boxes[0].focus();
      let pastedOk = false;
      try {
        const dt = new DataTransfer();
        dt.setData('text/plain', cleanCode);
        const pasteEvt = new ClipboardEvent('paste', {
          bubbles: true,
          cancelable: true,
          composed: true,
          clipboardData: dt
        });
        boxes[0].dispatchEvent(pasteEvt);
        const countToCheck = Math.min(boxes.length, cleanCode.length);
        pastedOk = true;
        for (let i = 0; i < countToCheck; i++) {
          if (boxes[i].value !== cleanCode[i]) {
            pastedOk = false;
            break;
          }
        }
      } catch {
        pastedOk = false;
      }

      // Strategy 2: Sequential per-box native setter + keyboard/input events
      if (!pastedOk) {
        const len = Math.min(boxes.length, cleanCode.length);
        for (let i = 0; i < len; i++) {
          const box = boxes[i];
          const ch = cleanCode[i];
          box.focus();
          box.dispatchEvent(
            new KeyboardEvent('keydown', { key: ch, bubbles: true, cancelable: true, composed: true })
          );
          setNativeInputValue(box, ch);
          dispatchInputEvents(box, ch);
          box.dispatchEvent(
            new KeyboardEvent('keyup', { key: ch, bubbles: true, composed: true })
          );
        }
      }

      if (autoSubmit) tryAutoSubmit(boxes[boxes.length - 1]);
      return true;
    }

    const el = target.anchor || target.inputs?.[0];
    if (!el || !isElementTrulyVisible(el)) return false;

    el.focus();
    setNativeInputValue(el, cleanCode);
    dispatchInputEvents(el, cleanCode);
    el.dispatchEvent(new KeyboardEvent('keyup', { key: cleanCode[cleanCode.length - 1] || '0', bubbles: true, composed: true }));

    if (autoSubmit) tryAutoSubmit(el);
    return true;
  }

  // ==========================================================================
  // Fluent 2 Popover Menu
  // ==========================================================================

  function suppressAutoPopoverFor(anchor, ms = 250) {
    suppressedAutoPopoverAnchor = anchor || null;
    suppressAutoPopoverUntil = Date.now() + ms;
  }

  function clearAutoPopoverSuppression() {
    suppressedAutoPopoverAnchor = null;
    suppressAutoPopoverUntil = 0;
  }

  function closePopover(suppressCurrentAnchor = false) {
    popoverRequestSeq++;
    if (!activePopover) return;
    if (suppressCurrentAnchor && activePopover.target?.anchor) {
      suppressedAutoPopoverAnchor = activePopover.target.anchor;
    }
    if (activePopover.timerId) clearInterval(activePopover.timerId);
    if (activePopover.el) activePopover.el.remove();
    activePopover = null;
  }

  function positionPopover(popEl, anchorEl) {
    const rect = anchorEl.getBoundingClientRect();
    const popW = 316;
    const popH = Math.min(360, popEl.offsetHeight || 260);

    let left = rect.left;
    if (left + popW > window.innerWidth - 10) {
      left = Math.max(10, rect.right - popW);
    }
    let top = rect.bottom + 6;
    if (top + popH > window.innerHeight - 10 && rect.top - popH - 6 > 10) {
      top = rect.top - popH - 6;
    }
    popEl.style.left = `${Math.round(left)}px`;
    popEl.style.top = `${Math.round(top)}px`;
  }

  async function openPopoverForTarget(target, { prefetchedData = null } = {}) {
    if (!target || !target.anchor || !isElementTrulyVisible(target.anchor)) return;
    ensureOverlayHost();
    if (isOverlayHostTampered()) {
      overlayHost.style.cssText = HOST_INLINE_CSS;
      if (isOverlayHostTampered()) return;
    }
    closePopover(false);
    const reqSeq = ++popoverRequestSeq;

    let resp = prefetchedData;
    if (!resp) {
      const initialDark = resolveIsDark(cachedPageMeta?.theme);
      resp = await sendRuntimeMessage({
        type: 'CS_GET_LIVE_CODES',
        isDark: initialDark
      });
    }
    if (reqSeq !== popoverRequestSeq) return;
    if (!resp || !resp.ok) {
      showFluentToast('无法连接到 Lan2FA 扩展', true);
      return;
    }
    if (!target.anchor.isConnected || !isElementTrulyVisible(target.anchor)) return;

    cachedPageMeta = {
      locked: Boolean(resp.locked),
      theme: resp.theme,
      host: resp.host,
      isTrustedSite: Boolean(resp.isTrustedSite),
      autoSubmit: Boolean(resp.autoSubmit),
      matchedCount: (resp.matched || []).length
    };

    const dark = resolveIsDark(resp.theme);
    const pop = document.createElement('div');
    pop.className = `popover ${dark ? 'dark' : ''}`;
    pop.setAttribute('role', 'dialog');
    pop.setAttribute('aria-label', 'Lan2FA 验证码填充');

    const state = {
      target,
      el: pop,
      timerId: null,
      filterText: '',
      data: resp,
      dark
    };
    activePopover = state;

    const renderBody = () => {
      while (pop.firstChild) pop.removeChild(pop.firstChild);

      // Header
      const head = document.createElement('div');
      head.className = 'pop-head';
      head.appendChild(createLan2faLogoSvg(18));
      const title = document.createElement('div');
      title.className = 'pop-title';
      title.textContent = 'Lan2FA';
      head.appendChild(title);

      if (state.data.host) {
        const hostPill = document.createElement('span');
        hostPill.className = 'pop-host';
        hostPill.textContent = state.data.host;
        head.appendChild(hostPill);
      }
      pop.appendChild(head);

      // Locked view
      if (state.data.locked) {
        const lockedWrap = document.createElement('div');
        lockedWrap.className = 'pop-empty';
        const msg = document.createElement('div');
        msg.textContent = 'Lan2FA 已锁定';
        lockedWrap.appendChild(msg);

        const unlockBtn = document.createElement('button');
        unlockBtn.type = 'button';
        unlockBtn.className = 'accent-btn';
        unlockBtn.textContent = '解锁 Lan2FA';
        unlockBtn.addEventListener('click', async (ev) => {
          if (!ev.isTrusted) return;
          ev.stopPropagation();
          closePopover();
          await sendRuntimeMessage({ type: 'CS_OPEN_UNLOCK' });
        });
        lockedWrap.appendChild(unlockBtn);
        pop.appendChild(lockedWrap);
        positionPopover(pop, target.anchor);
        return;
      }

      // Search box when current site has multiple matched accounts
      if ((state.data.matched || []).length > 3) {
        const sw = document.createElement('div');
        sw.className = 'pop-search-wrap';
        const sInput = document.createElement('input');
        sInput.type = 'text';
        sInput.className = 'pop-search';
        sInput.placeholder = '筛选当前网站账户…';
        sInput.value = state.filterText;
        sInput.addEventListener('input', () => {
          state.filterText = sInput.value;
          renderListOnly();
        });
        sw.appendChild(sInput);
        pop.appendChild(sw);
      }

      const listEl = document.createElement('div');
      listEl.className = 'pop-list';
      pop.appendChild(listEl);

      const renderListOnly = () => {
        while (listEl.firstChild) listEl.removeChild(listEl.firstChild);
        const q = state.filterText.trim().toLowerCase();
        const matchesFilter = (item) =>
          !q ||
          item.issuer.toLowerCase().includes(q) ||
          item.account.toLowerCase().includes(q);

        const matched = (state.data.matched || []).filter(matchesFilter);

        const buildItemRow = (item) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'pop-item';

          const chip = document.createElement('span');
          chip.className = 'icon-chip';
          if (item.iconPath) {
            const img = document.createElement('img');
            img.src = chrome.runtime.getURL(item.iconPath);
            img.alt = '';
            chip.appendChild(img);
          } else {
            const fb = document.createElement('span');
            fb.className = 'icon-fallback';
            fb.style.backgroundColor = item.colorHex || '#0078D4';
            fb.textContent = (item.issuer || '?').slice(0, 1).toUpperCase();
            chip.appendChild(fb);
          }
          btn.appendChild(chip);

          const meta = document.createElement('span');
          meta.className = 'item-meta';
          const iss = document.createElement('div');
          iss.className = 'item-issuer';
          iss.textContent = item.issuer;
          meta.appendChild(iss);
          if (item.account) {
            const acc = document.createElement('div');
            acc.className = 'item-account';
            acc.textContent = item.account;
            meta.appendChild(acc);
          }
          btn.appendChild(meta);

          const right = document.createElement('span');
          right.className = 'item-right';
          const codeEl = document.createElement('span');
          codeEl.className = 'item-code';
          codeEl.textContent = item.displayCode || item.code || '------';
          right.appendChild(codeEl);

          if (item.type === 'totp' && typeof item.remaining === 'number') {
            right.appendChild(createCountdownSvg(item.remaining, item.period || 30));
          }
          btn.appendChild(right);

          btn.addEventListener('mousedown', (ev) => {
            ev.preventDefault();
            ev.stopPropagation();
          });

          btn.addEventListener('click', async (ev) => {
            if (!ev.isTrusted) return;
            ev.preventDefault();
            ev.stopPropagation();
            if (isOverlayHostTampered()) {
              closePopover();
              showFluentToast('检测到页面样式异常，已阻止自动填充', true);
              return;
            }
            if (!isElementTrulyVisible(target.anchor) || !isElementUnoccluded(target.anchor)) {
              closePopover(true);
              showFluentToast('输入框不可见或被遮挡，已阻止填充', true);
              return;
            }
            const res = await sendRuntimeMessage({ type: 'CS_CONSUME_FILL', accountId: item.id });
            suppressAutoPopoverFor(target.anchor, 250);
            closePopover(true);
            if (res?.ok && res.code) {
              const filled = fillTargetWithCode(target, res.code, Boolean(res.autoSubmit));
              if (filled) {
                showFluentToast(`已填入 ${res.displayTitle} 验证码`);
              } else {
                showFluentToast('输入框不可用，请点击输入框后重试', true);
              }
            } else {
              showFluentToast(res?.error || '获取验证码失败', true);
            }
          });
          return btn;
        };

        if (matched.length > 0) {
          const sec = document.createElement('div');
          sec.className = 'pop-section';
          sec.textContent = '当前网站匹配';
          listEl.appendChild(sec);
          for (const m of matched) listEl.appendChild(buildItemRow(m));
        } else {
          const empty = document.createElement('div');
          empty.className = 'pop-empty';
          const line1 = document.createElement('div');
          line1.textContent = q ? '无匹配账户' : '暂无匹配账户';
          empty.appendChild(line1);
          listEl.appendChild(empty);
        }
      };

      renderListOnly();
      positionPopover(pop, target.anchor);
    };

    popoverLayer.appendChild(pop);
    renderBody();

    // Refresh live matched codes & countdown rings every 1 second while popover is open
    state.timerId = setInterval(async () => {
      if (!activePopover || activePopover !== state) return;
      if (isOverlayHostTampered()) {
        closePopover();
        return;
      }
      const fresh = await sendRuntimeMessage({
        type: 'CS_GET_LIVE_CODES',
        isDark: state.dark
      });
      if (fresh?.ok && activePopover === state) {
        state.data = fresh;
        // Preserve search input focus if user is typing
        const activeInside = shadowRoot.activeElement;
        if (activeInside && activeInside.classList.contains('pop-search')) {
          const list = pop.querySelector('.pop-list');
          if (list) {
            renderBody();
            const newSearch = pop.querySelector('.pop-search');
            if (newSearch) {
              newSearch.focus();
              newSearch.setSelectionRange(newSearch.value.length, newSearch.value.length);
            }
          }
        } else {
          renderBody();
        }
      }
    }, 1000);
  }

  // ==========================================================================
  // Badge Positioning & Trusted-Site Focus Autofill
  // ==========================================================================

  function positionBadge(badgeBtn, anchor) {
    if (!isElementTrulyVisible(anchor)) {
      badgeBtn.style.display = 'none';
      return;
    }
    const rect = anchor.getBoundingClientRect();
    badgeBtn.style.display = 'inline-flex';
    const top = rect.top + (rect.height - 24) / 2;
    // If single box is wide enough, place snugly inside right edge; for compact split box, place right beside it
    const left = rect.width >= 90 ? rect.right - 30 : rect.right + 6;
    badgeBtn.style.top = `${Math.round(Math.max(4, top))}px`;
    badgeBtn.style.left = `${Math.round(Math.min(window.innerWidth - 28, Math.max(4, left)))}px`;
  }

  function scheduleReposition() {
    if (repositionScheduled) return;
    repositionScheduled = true;
    requestAnimationFrame(() => {
      repositionScheduled = false;
      for (const [anchor, entry] of badgeMap.entries()) {
        if (!anchor.isConnected) {
          entry.badgeBtn.remove();
          badgeMap.delete(anchor);
          continue;
        }
        positionBadge(entry.badgeBtn, anchor);
      }
      if (activePopover && activePopover.target?.anchor?.isConnected) {
        positionPopover(activePopover.el, activePopover.target.anchor);
      }
    });
  }

  async function maybeHandleTargetFocus(
    target,
    { fromTrustedEvent = false, hasUserActivation = false } = {}
  ) {
    if (!target?.anchor || !isElementTrulyVisible(target.anchor) || !isElementUnoccluded(target.anchor)) {
      return;
    }
    if (activePopover && activePopover.target.anchor === target.anchor) {
      return;
    }
    if (Date.now() < suppressAutoPopoverUntil || suppressedAutoPopoverAnchor === target.anchor) {
      return;
    }
    if (!isSameOriginTopFrame() && !document.hasFocus()) {
      return;
    }

    const reqSeq = ++autoFocusCheckSeq;
    const dark = resolveIsDark(cachedPageMeta?.theme);
    const resp = await sendRuntimeMessage({
      type: 'CS_GET_LIVE_CODES',
      isDark: dark
    });
    if (reqSeq !== autoFocusCheckSeq) return;
    if (!resp?.ok) return;

    cachedPageMeta = {
      locked: Boolean(resp.locked),
      theme: resp.theme,
      host: resp.host,
      isTrustedSite: Boolean(resp.isTrustedSite),
      autoSubmit: Boolean(resp.autoSubmit),
      matchedCount: (resp.matched || []).length
    };

    if (resp.locked || !Array.isArray(resp.matched) || resp.matched.length === 0) {
      return;
    }

    // Ensure the target is still focused & unoccluded after async IPC
    const deepActive = getDeepActiveElement();
    if (!target.inputs.includes(deepActive)) return;
    if (!isElementTrulyVisible(target.anchor) || !isElementUnoccluded(target.anchor)) return;

    // 1. Optional Trusted-Site Focus Auto-Fill (when enabled & uniquely matched)
    if (
      isSameOriginTopFrame() &&
      fromTrustedEvent &&
      hasUserActivation &&
      resp.isTrustedSite &&
      resp.matched.length === 1
    ) {
      const acc = resp.matched[0];
      if (acc.type !== 'hotp') {
        const currentStep = Math.floor(Date.now() / 1000 / (acc.period || 30));
        const isEmpty = target.inputs.every((el) => !el.value);
        if (trustedAutoFilledSteps.get(acc.id) !== currentStep && isEmpty) {
          const filledRes = await sendRuntimeMessage({ type: 'CS_CONSUME_FILL', accountId: acc.id });
          if (filledRes?.ok && filledRes.code) {
            trustedAutoFilledSteps.set(acc.id, currentStep);
            suppressAutoPopoverFor(target.anchor, 250);
            if (fillTargetWithCode(target, filledRes.code, Boolean(filledRes.autoSubmit))) {
              showFluentToast(`已自动填入 ${filledRes.displayTitle} 验证码`);
            }
            return;
          }
        }
      }
    }

    // 2. Recognized 2FA input in focus with matching account(s) -> show floating popover directly
    await openPopoverForTarget(target, { prefetchedData: resp });
  }

  function bindTargetListeners(target) {
    for (const input of target.inputs) {
      if (boundInputs.has(input)) continue;
      boundInputs.add(input);
      input.addEventListener(
        'focus',
        (ev) => {
          lastFocusedTarget = target;
          lastFocusedEditable = input;
          if (ev.isTrusted) lastTrustedFocusAt = Date.now();
          const hasActivation =
            ev.isTrusted && (!navigator.userActivation || navigator.userActivation.isActive);
          maybeHandleTargetFocus(target, {
            fromTrustedEvent: Boolean(ev.isTrusted),
            hasUserActivation: hasActivation
          });
        },
        { passive: true }
      );
    }
  }

  async function syncBadges(targets) {
    if (targets.length === 0) {
      for (const entry of badgeMap.values()) entry.badgeBtn.remove();
      badgeMap.clear();
      return;
    }

    ensureOverlayHost();
    const dark = resolveIsDark(cachedPageMeta?.theme);
    const keepAnchors = new Set(targets.map((t) => t.anchor));

    for (const [anchor, entry] of badgeMap.entries()) {
      if (!keepAnchors.has(anchor)) {
        entry.badgeBtn.remove();
        badgeMap.delete(anchor);
      }
    }

    const applyBatch = (slice) => {
      for (const target of slice) {
        bindTargetListeners(target);
        let entry = badgeMap.get(target.anchor);
        if (!entry) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = `lan2fa-badge ${dark ? 'dark' : ''}`;
          btn.title = '使用 Lan2FA 填入验证码';
          btn.setAttribute('aria-label', '使用 Lan2FA 填入验证码');
          btn.appendChild(createLan2faLogoSvg(16));
          btn.addEventListener('mousedown', (ev) => {
            // Prevent input blur before click triggers
            ev.preventDefault();
            ev.stopPropagation();
          });
          btn.addEventListener('click', (ev) => {
            if (!ev.isTrusted) return;
            ev.preventDefault();
            ev.stopPropagation();
            if (isOverlayHostTampered()) {
              overlayHost.style.cssText = HOST_INLINE_CSS;
              if (isOverlayHostTampered()) return;
            }
            if (activePopover && activePopover.target.anchor === target.anchor) {
              closePopover(true);
            } else {
              clearAutoPopoverSuppression();
              openPopoverForTarget(target);
            }
          });
          badgeLayer.appendChild(btn);
          entry = { target, badgeBtn: btn };
          badgeMap.set(target.anchor, entry);
        } else {
          entry.target = target;
          entry.badgeBtn.className = `lan2fa-badge ${dark ? 'dark' : ''}`;
        }
        positionBadge(entry.badgeBtn, target.anchor);
      }
    };

    // Batch badge DOM updates with requestAnimationFrame yield between batches
    const BATCH = 20;
    for (let i = 0; i < targets.length; i += BATCH) {
      const slice = targets.slice(i, i + BATCH);
      if (i === 0) {
        applyBatch(slice);
      } else {
        await new Promise((resolve) => {
          requestAnimationFrame(() => {
            applyBatch(slice);
            resolve();
          });
        });
        if (globalThis.scheduler && typeof globalThis.scheduler.yield === 'function') {
          await globalThis.scheduler.yield();
        }
      }
    }

    if (!cachedPageMeta || cachedPageHref !== window.location.href) {
      cachedPageHref = window.location.href;
      const meta = await sendRuntimeMessage({ type: 'CS_GET_MATCHES', isDark: isSystemDark() });
      if (meta?.ok) {
        cachedPageMeta = {
          locked: Boolean(meta.locked),
          theme: meta.theme,
          host: meta.host,
          isTrustedSite: Boolean(meta.isTrustedSite),
          autoSubmit: Boolean(meta.autoSubmit),
          matchedCount: (meta.matched || []).length
        };
        const nextDark = resolveIsDark(cachedPageMeta.theme);
        if (nextDark !== dark) {
          for (const entry of badgeMap.values()) {
            entry.badgeBtn.className = `lan2fa-badge ${nextDark ? 'dark' : ''}`;
          }
        }
      }
    }
  }

  // ==========================================================================
  // Batched Page Scanner & Lightweight MutationObserver
  // ==========================================================================

  async function scanPageForOtpInputs() {
    const allInputs = collectAllInputs(document);
    if (allInputs.length === 0) {
      activeTargets = [];
      await syncBadges([]);
      return;
    }

    const { groups, consumed } = detectSplitOtpGroups(allInputs);
    const detected = [...groups];

    // Score remaining single inputs in batches, yielding via rAF when page has many inputs
    const remaining = allInputs.filter((el) => !consumed.has(el));
    const scoreBatch = (slice) => {
      for (const input of slice) {
        const score = scoreSingleOtpInput(input);
        if (score >= 45) {
          detected.push({
            kind: 'single',
            inputs: [input],
            firstInput: input,
            anchor: input,
            score
          });
        }
      }
    };
    const BATCH = 20;
    for (let i = 0; i < remaining.length; i += BATCH) {
      const slice = remaining.slice(i, i + BATCH);
      if (i === 0) {
        scoreBatch(slice);
      } else {
        await new Promise((resolve) => {
          requestAnimationFrame(() => {
            scoreBatch(slice);
            resolve();
          });
        });
        if (globalThis.scheduler && typeof globalThis.scheduler.yield === 'function') {
          await globalThis.scheduler.yield();
        }
      }
    }

    detected.sort((a, b) => b.score - a.score);
    activeTargets = detected;
    const deepActive = getDeepActiveElement();
    let focusedHit = null;
    if (isEditableTextInput(deepActive) && isElementTrulyVisible(deepActive)) {
      lastFocusedEditable = deepActive;
      if (document.hasFocus()) {
        lastTrustedFocusAt = lastTrustedFocusAt || Date.now();
        if (!lastReportedFrameFocus) {
          lastReportedFrameFocus = true;
          sendRuntimeMessage({ type: 'CS_REPORT_FOCUS' });
        }
      }
      focusedHit = detected.find((t) => t.inputs.includes(deepActive)) || null;
      if (focusedHit) lastFocusedTarget = focusedHit;
    }
    await syncBadges(detected);

    // If a recognized 2FA input is already focused (e.g. Google/GitHub SPA autofocus), show popover directly
    if (
      focusedHit &&
      document.hasFocus() &&
      !activePopover &&
      Date.now() >= suppressAutoPopoverUntil &&
      suppressedAutoPopoverAnchor !== focusedHit.anchor &&
      focusedHit.inputs.every((el) => !el.value)
    ) {
      const hasActivation = !navigator.userActivation || navigator.userActivation.isActive;
      maybeHandleTargetFocus(focusedHit, {
        fromTrustedEvent: false,
        hasUserActivation: hasActivation
      });
    }
  }

  let settleTimerId = null;

  function scheduleScan(delayMs = 140, withSettle = false) {
    if (!scanScheduled) {
      scanScheduled = true;
      setTimeout(() => {
        requestAnimationFrame(async () => {
          scanScheduled = false;
          await scanPageForOtpInputs();
        });
      }, delayMs);
    }
    // Follow-up scan after SPA slide-in transitions settle (e.g. Google/Microsoft login step animation)
    if (withSettle) {
      if (settleTimerId) clearTimeout(settleTimerId);
      settleTimerId = setTimeout(() => {
        settleTimerId = null;
        requestAnimationFrame(async () => {
          await scanPageForOtpInputs();
        });
      }, 650);
    }
  }

  function mutationTouchesInputs(mutations) {
    for (let i = 0; i < mutations.length; i++) {
      const m = mutations[i];
      if (m.type === 'childList') {
        for (const node of m.addedNodes) {
          if (node.nodeType !== Node.ELEMENT_NODE) continue;
          if (node.tagName === 'INPUT' || node.shadowRoot) return true;
          if (node.querySelector && node.querySelector('input')) return true;
        }
        for (const node of m.removedNodes) {
          if (node.nodeType !== Node.ELEMENT_NODE) continue;
          if (node.tagName === 'INPUT' || (node.querySelector && node.querySelector('input'))) {
            return true;
          }
        }
      }
    }
    return false;
  }

  const observer = new MutationObserver((mutations) => {
    if (mutationTouchesInputs(mutations)) {
      scheduleScan(160, true);
    }
  });

  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }

  // Track last focused editable element for context menu / shortcut / popup fallback,
  // and immediately scan if an untracked candidate input receives focus (e.g. after Google SPA transition)
  document.addEventListener(
    'focusin',
    (ev) => {
      const el = ev.composedPath ? ev.composedPath()[0] : ev.target;
      if (suppressedAutoPopoverAnchor) {
        const prevTarget = activeTargets.find((t) => t.anchor === suppressedAutoPopoverAnchor);
        if (!prevTarget || !prevTarget.inputs.includes(el)) {
          clearAutoPopoverSuppression();
        }
      }
      if (isEditableTextInput(el) && isElementTrulyVisible(el)) {
        lastFocusedEditable = el;
        if (ev.isTrusted) {
          lastTrustedFocusAt = Date.now();
        }
        const hit = activeTargets.find((t) => t.inputs.includes(el));
        if (hit) {
          lastFocusedTarget = hit;
        } else if (isCandidateInputType(el)) {
          scheduleScan(40, false);
        }
        // Report genuine user focus to Service Worker for safe single-frame targeting
        if (ev.isTrusted) {
          const now = Date.now();
          if (!lastReportedFrameFocus || now - lastFocusReportAt >= 50) {
            lastFocusReportAt = now;
            lastReportedFrameFocus = true;
            sendRuntimeMessage({ type: 'CS_REPORT_FOCUS' });
          }
        }
      }
    },
    true
  );

  // Clear stale lastFocusedEditable ONLY when user moves focus inside the same page (not to Popup/SidePanel)
  document.addEventListener(
    'focusout',
    (ev) => {
      const el = ev.composedPath ? ev.composedPath()[0] : ev.target;
      const rel = ev.relatedTarget;
      if (overlayHost && rel === overlayHost) return;
      setTimeout(() => {
        if (!document.hasFocus()) return;
        const activeEl = getDeepActiveElement();
        if (!isEditableTextInput(activeEl)) {
          if (el === lastFocusedEditable) lastFocusedEditable = null;
          clearAutoPopoverSuppression();
        } else if (suppressedAutoPopoverAnchor) {
          const prevTarget = activeTargets.find((t) => t.anchor === suppressedAutoPopoverAnchor);
          if (!prevTarget || !prevTarget.inputs.includes(activeEl)) {
            clearAutoPopoverSuppression();
          }
        }
      }, 0);
    },
    true
  );

  window.addEventListener('popstate', () => scheduleScan(200, true), { passive: true });
  document.addEventListener('transitionend', scheduleReposition, { passive: true, capture: true });

  // Close popover on outside click or Escape
  document.addEventListener(
    'mousedown',
    (ev) => {
      if (!activePopover) {
        popoverRequestSeq++;
        autoFocusCheckSeq++;
        return;
      }
      const path = ev.composedPath ? ev.composedPath() : [ev.target];
      if (shadowRoot && path.includes(shadowRoot.host)) return;
      closePopover(true);
    },
    true
  );

  document.addEventListener(
    'keydown',
    (ev) => {
      if (ev.key === 'Escape' && activePopover) {
        closePopover(true);
      }
    },
    true
  );

  window.addEventListener('scroll', scheduleReposition, { passive: true, capture: true });
  window.addEventListener('resize', scheduleReposition, { passive: true });

  // ==========================================================================
  // Service Worker Commands (Context Menu, Alt+Shift+2 Shortcut, Popup Fill)
  // ==========================================================================

  function resolveBestTargetForCommand({ allowFocusedFallback = false } = {}) {
    const visibleTargets = activeTargets.filter(
      (t) => t.anchor?.isConnected && isElementTrulyVisible(t.anchor)
    );

    const activeEl = getDeepActiveElement();
    const focusedEl =
      isEditableTextInput(activeEl) && isElementTrulyVisible(activeEl)
        ? activeEl
        : isEditableTextInput(lastFocusedEditable) &&
            lastFocusedEditable.isConnected &&
            isElementTrulyVisible(lastFocusedEditable)
          ? lastFocusedEditable
          : null;

    if (focusedEl) {
      const focusedHit = visibleTargets.find((t) => t.inputs.includes(focusedEl));
      if (focusedHit) return focusedHit;

      // User actively focused an input box and clicked Fill under this account's domain:
      // allow filling that focused input even if the detector could not classify it as 2FA.
      if (allowFocusedFallback) {
        return {
          kind: 'single',
          inputs: [focusedEl],
          firstInput: focusedEl,
          anchor: focusedEl,
          score: 0,
          isFallbackFocused: true
        };
      }
    }

    if (
      lastFocusedTarget &&
      lastFocusedTarget.anchor?.isConnected &&
      isElementTrulyVisible(lastFocusedTarget.anchor)
    ) {
      return lastFocusedTarget;
    }
    if (visibleTargets.length > 0) return visibleTargets[0];

    return null;
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || typeof message.type !== 'string') return false;
    if (sender?.id && sender.id !== chrome.runtime.id) return false;

    if (message.type === 'CS_DIRECT_FILL') {
      (async () => {
        // Defense-in-depth: subframes must have active focus or a verified user focusin event
        if (window !== window.top && !document.hasFocus() && !lastTrustedFocusAt) {
          sendResponse({ filled: false, error: '子框架未获得焦点' });
          return;
        }
        if (activeTargets.length === 0) {
          await scanPageForOtpInputs();
        }
        const target = resolveBestTargetForCommand({
          allowFocusedFallback: Boolean(message.allowFocusedFallback)
        });
        if (!target || !isElementUnoccluded(target.anchor)) {
          showFluentToast('未在当前页面找到可见的 2FA 输入框', true);
          sendResponse({ filled: false, error: '当前页面未找到可见的 2FA 输入框' });
          return;
        }
        suppressAutoPopoverFor(target.anchor, 250);
        closePopover(true);
        const ok = fillTargetWithCode(target, message.code, Boolean(message.autoSubmit));
        if (ok) {
          showFluentToast(`已填入 ${message.title || 'Lan2FA'} 验证码`);
          sendResponse({ filled: true });
        } else {
          showFluentToast('填入验证码失败，请点击输入框后重试', true);
          sendResponse({ filled: false, error: '输入框不可写入' });
        }
      })();
      return true;
    }

    if (message.type === 'CS_OPEN_PICKER') {
      (async () => {
        if (window !== window.top && !document.hasFocus() && !lastTrustedFocusAt) {
          sendResponse({ ok: false });
          return;
        }
        if (activeTargets.length === 0) {
          await scanPageForOtpInputs();
        }
        const target = resolveBestTargetForCommand({
          allowFocusedFallback: Boolean(message.allowFocusedFallback)
        });
        if (!target) {
          showFluentToast('请先点击一个 2FA 验证码输入框', true);
          sendResponse({ ok: false });
          return;
        }
        clearAutoPopoverSuppression();
        await openPopoverForTarget(target);
        sendResponse({ ok: true });
      })();
      return true;
    }

    if (message.type === 'CS_SHOW_UNLOCK_PROMPT') {
      (async () => {
        const target = resolveBestTargetForCommand();
        if (target) {
          await openPopoverForTarget(target);
        } else {
          showFluentToast('Lan2FA 已锁定，请点击扩展图标解锁', true);
        }
        sendResponse({ ok: true });
      })();
      return true;
    }

    return false;
  });

  // Initial scan on document_idle
  scheduleScan(80);
})();
