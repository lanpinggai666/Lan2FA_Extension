# Chrome Web Store Listing — Lan2FA

> Last Updated: 2026-12-08

---

## Store Listing (中文)

**Extension Name** [REQUIRED]
Lan2FA

**Short Description** [REQUIRED]
Lan2FA 两步验证器扩展，支持本地生成 2FA 验证码、网页 2FA 输入框填充、页面二维码识别与加密云同步。

**Detailed Description** [REQUIRED]
Lan2FA 浏览器扩展用于在浏览器中管理两步验证（2FA）账户、离线生成验证码并将其填入网页验证输入框。

功能
支持 TOTP、HOTP 与 Steam Guard 验证码本地计算
检测网页单框与多格 2FA 输入框，按当前网站域名匹配对应账户
支持通过输入框旁图标、快捷键 Alt+Shift+2 或右键菜单填入验证码
支持截取当前标签页离线识别 2FA 与 Google 迁移二维码
提供弹窗与侧边栏视图，支持浅色、深色与跟随系统主题
支持隐私遮罩显示模式、57 家服务商图标与 .lanp 加密备份导入导出
支持连接 Lan2FA 官方同步服务（https://2fa.lanpinggai.top）或自部署 HTTPS 服务器进行端到端加密同步

数据与隐私
2FA 密钥在本地加密存储，验证码在本地计算。启用云同步时仅上传本地加密后的密文（开启应用锁或同步密码后采用零知识端到端加密；免密模式下使用同步服务端托管密钥加密），不含第三方统计或广告。

主页：https://2fa.lanpinggai.top

---

## Store Listing (English)

**Extension Name** [REQUIRED]
Lan2FA

**Short Description** [REQUIRED]
2FA authenticator extension for local TOTP/HOTP/Steam codes, OTP input autofill, QR scanning, and encrypted sync.

**Detailed Description** [REQUIRED]
Lan2FA manages two-factor authentication (2FA) accounts in the browser, computes verification codes locally, and fills them into website 2FA inputs.

Features
Local TOTP, HOTP, and Steam Guard code generation
Detects single-field and multi-box 2FA inputs and matches accounts by website domain
On-demand code filling via field icon, Alt+Shift+2 shortcut, or context menu
Offline QR code scanning from the current tab, including Google migration QR codes
Popup and side panel views with light, dark, and system themes
Privacy mask mode, 57 built-in service icons, and encrypted .lanp backup import/export
Optional end-to-end encrypted sync with https://2fa.lanpinggai.top or a self-hosted HTTPS server

Privacy
Secrets are encrypted locally and codes are generated offline. When sync is enabled, only locally encrypted vault data is uploaded (zero-knowledge end-to-end encryption when App Lock or Sync Password is enabled; server-managed key encryption in passwordless mode). No analytics or ads.

Website: https://2fa.lanpinggai.top

---

**Category** [REQUIRED]
Productivity

**Single Purpose** [REQUIRED]
Generate two-factor authentication (2FA) verification codes locally, scan on-page 2FA QR codes, and securely fill matching codes into website 2FA inputs with optional end-to-end encrypted sync.

**Primary Language** [REQUIRED]
Chinese (Simplified) / English

---

## Graphics & Assets

| Asset | Dimensions | Status | Filename |
|-------|-----------|--------|----------|
| Store Icon [REQUIRED] | 128×128 PNG | ✅ Ready | `icons/icon-128.png` |
| Toolbar Icons | 16 / 32 / 48 PNG | ✅ Ready | `icons/icon-16.png`, `icons/icon-32.png`, `icons/icon-48.png` |
| Screenshot 1 [REQUIRED] | 1280×800 | ⬜ Capture before upload | Popup with current-site matched 2FA card & countdown ring |
| Screenshot 2 [RECOMMENDED] | 1280×800 | ⬜ Capture before upload | Inline 2FA badge & Fluent popover on a 6-digit login page |
| Screenshot 3 [RECOMMENDED] | 1280×800 | ⬜ Capture before upload | Side Panel view in dark theme with Privacy Mask enabled |
| Screenshot 4 | 1280×800 | ⬜ Capture before upload | One-click page QR scan preview confirmation modal |
| Screenshot 5 | 1280×800 | ⬜ Capture before upload | End-to-end encrypted Cloud Sync tab |
| Small Promo Tile [RECOMMENDED] | 440×280 | ⬜ Create before upload | — |

---

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| `storage` | permissions | Stores the user's locally encrypted 2FA vault (`.lanp` / AES-256-GCM ciphertext), encrypted sync tokens, and extension preferences in `chrome.storage.local`, and stores transient unlocked session state in memory-only `chrome.storage.session` so the extension clears unlock state when locked or when the browser closes. |
| `tabs` | permissions | Reads the active tab's URL (`tab.url`) to match and prioritize 2FA accounts belonging to the current website inside the Popup and Side Panel, and sends explicit fill commands to the active tab when the user clicks "Fill" or triggers the shortcut. |
| `alarms` | permissions | Schedules idle auto-lock checks (clearing session keys after the user-configured timeout) and optional 15-minute background encrypted cloud sync without keeping background timers running continuously. |
| `contextMenus` | permissions | Adds three right-click actions: filling a 2FA code into an editable input (`editable`), scanning a 2FA QR code on the current page (`page`/`image`), and opening the Lan2FA Side Panel (`page`). |
| `identity` | permissions | Launches the standard OAuth 2.0 + PKCE web sign-in flow (`chrome.identity.launchWebAuthFlow`) with an isolated extension callback URL so users can optionally authenticate with Lan2FA Cloud or their self-hosted sync server without entering account passwords into the extension. |
| `clipboardWrite` | permissions | Copies a generated 2FA verification code to the system clipboard when the user explicitly clicks the Copy button or code area. |
| `sidePanel` | permissions | Provides a persistent side panel view of Lan2FA accessible via the popup's top-bar Side Panel button and the page context menu. |
| `activeTab` | permissions | Grants temporary user-gesture access to capture the visible tab screenshot solely when the user clicks the QR Scan button in the popup or chooses "Scan QR on this page" from the context menu, avoiding any broad `<all_urls>` host permission. |
| `https://2fa.lanpinggai.top/*` | host_permissions | Connects to the official Lan2FA encrypted cloud sync API (`/api/v1/health`, `/api/v1/oauth/token`, `/api/v1/auth/verify`, `/api/v1/vault`, `/api/v1/auth/revoke`) when the user enables official cloud sync. |
| `https://*/*` | optional_host_permissions | Requested dynamically at runtime for a single user-specified origin ONLY when the user configures a self-hosted HTTPS sync server and clicks Connect, adhering to least-privilege host access. |
| `https://*/*`, `http://localhost/*`, `http://127.0.0.1/*` | content_scripts | Injects the lightweight 2FA input detector so Lan2FA can recognize single-field and split multi-box OTP inputs on any HTTPS login page (and local development sites) and display the click-triggered inline fill badge. No page content is ever collected or transmitted off-device. |

---

## Privacy & Data Use

### Data Collection

**Does the extension collect user data?** Yes (only when optional Cloud Sync is enabled by the user; zero data is sent when used offline).

| Data Type | Collected? | Transmitted Off-Device? | Purpose | Shared with Third Parties? |
|-----------|-----------|------------------------|---------|---------------------------|
| Personally identifiable info | No | No | — | No |
| Health info | No | No | — | No |
| Financial info | No | No | — | No |
| Authentication info | Yes | Optional (E2EE ciphertext only) | Local 2FA code generation & optional user-initiated end-to-end encrypted vault sync (`.lanp` AES-256-GCM ciphertext + OAuth/API credentials strictly with the user's chosen sync server). | No |
| Personal communications | No | No | — | No |
| Location | No | No | — | No |
| Web history | No | No | Current tab hostname is inspected locally in memory only to match saved 2FA accounts; never stored or transmitted. | No |
| User activity | No | No | — | No |
| Website content | No | No | Page inputs and on-demand QR screenshots are processed strictly locally in the browser and discarded immediately. | No |

### Data Use Certification
- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

---

## Privacy Policy

**Privacy Policy URL** [REQUIRED]
`https://2fa.lanpinggai.top/privacy` (ensure this URL is live and returns HTTP 200 before submission)

### Privacy Policy Text (Ready to Publish)

**Lan2FA Browser Extension Privacy Policy**
Last updated: 2026-12-07

1. **Local-First Architecture**
   Lan2FA generates all TOTP, HOTP, and Steam Guard verification codes locally on your device. Your 2FA secrets are stored locally in encrypted form inside browser extension storage.

2. **Website Access & QR Scanning**
   To detect 2FA verification code inputs and match saved accounts to the website you are visiting, Lan2FA inspects the active page's hostname and form inputs locally in your browser. When you click the QR Scan button, Lan2FA captures the visible tab image locally in memory to decode QR codes offline and immediately discards the image. Neither browsing history, page contents, nor captured screenshots are ever stored or transmitted to any server.

3. **Optional Encrypted Cloud Sync**
   Cloud sync is disabled by default. If you choose to sign in to Lan2FA Cloud (`https://2fa.lanpinggai.top`) or connect your own self-hosted HTTPS server:
   - Your vault is encrypted locally on your device using `.lanp` v1 (PBKDF2-HMAC-SHA256 + AES-256-GCM) before leaving your browser.
   - When App Lock or a Sync Password is enabled, the encryption key is derived solely from your password (zero-knowledge end-to-end encryption) and is never sent to the server. When using passwordless sync mode, the encryption key (`vault_key`) is managed by your selected sync server.
   - Only the encrypted ciphertext, integrity hash, sync revision, and random device identifier are transmitted to the server you selected.
   - Authentication uses OAuth 2.0 with PKCE or a user-supplied API Key; tokens are stored locally in encrypted form (protected by your App Lock password when enabled) and revoked on the server when you disconnect.

4. **No Third-Party Tracking or Data Sharing**
   Lan2FA does not use third-party analytics, advertising SDKs, or telemetry, and never sells or shares user data with third parties.

5. **User Control & Deletion**
   You may export an encrypted `.lanp` backup, disconnect cloud sync (revoking device tokens), or delete accounts and uninstall the extension at any time to remove all local data.

6. **Contact**
   For privacy inquiries, contact: `support@lanpinggai.top` (or the support contact listed on `https://2fa.lanpinggai.top`).

---

## `chrome.identity` Extension ID & OAuth Redirect URI Notes (重要注意事项)

`chrome.identity.getRedirectURL('callback')` returns:

```text
https://<extension-id>.chromiumapp.org/callback
```

Because Chrome assigns different Extension IDs in development vs. production:

1. **Unpacked Local Development**:
   - The Extension ID is derived from the unpacked folder path (and changes if the folder moves).
   - To keep a stable Extension ID during development, pack the extension once (`chrome://extensions` → Pack Extension), extract the public `"key"` from the `.crx`, and temporarily place `"key": "MIIBIjAN..."` in your local `manifest.json` (remove `"key"` before uploading to the Chrome Web Store).
   - Register your development `https://<dev-extension-id>.chromiumapp.org/callback` under `client_id = "lan2fa-extension"` on your OAuth server (`https://2fa.lanpinggai.top` or self-hosted server).
2. **After Publishing to the Chrome Web Store (and Edge Add-ons)**:
   - The Chrome Web Store assigns a permanent Extension ID upon first upload (visible in the Chrome Developer Dashboard).
   - **You MUST update the OAuth client (`client_id = "lan2fa-extension"`) redirect URI whitelist on `https://2fa.lanpinggai.top` (and any self-hosted server) to include `https://<store-extension-id>.chromiumapp.org/callback`** (and the Edge Add-ons extension ID callback if publishing separately to Microsoft Edge Add-ons).

---

## Pre-Publish Packaging Checklist

- [ ] Exclude `.git/`, `scripts/`, `CHROMEWEBSTORE.md`, and any local dev `"key"` from the submission ZIP.
- [ ] Verify `icons/icon-16.png`, `icon-32.png`, `icon-48.png`, `icon-128.png` exist with exact pixel dimensions and transparent background.
- [ ] Verify `https://2fa.lanpinggai.top/privacy` is publicly reachable.
- [ ] Capture at least 1 screenshot at `1280×800` and upload via Chrome Developer Dashboard.
- [ ] After obtaining the Chrome Web Store Extension ID, add `https://<store-extension-id>.chromiumapp.org/callback` to the `lan2fa-extension` OAuth client allowlist on `https://2fa.lanpinggai.top`.

---

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| 1.0.0 | 2026-12-07 | Initial Manifest V3 release: smart single/multi-box 2FA detection & autofill, offline page QR scanner, Fluent 2 Popup & Side Panel, `.lanp` v1 E2EE backup & three-state cloud sync | Draft |
