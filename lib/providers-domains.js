/**
 * Lan2FA Official 57-Provider Catalog & Smart Domain Matching Engine.
 * 1:1 aligned with Lan2FA Windows ProviderCatalog.cpp + Assets/Providers/[dark/]<id>.svg.
 */

export const DARK_VARIANT_IDS = new Set([
  'aws',
  'ea',
  'epicgames',
  'gitee',
  'github',
  'hotp_token',
  'notion',
  'okta',
  'okx',
  'openai',
  'oracle',
  'paypal',
  'playstation',
  'riotgames',
  'roblox',
  'steam',
  'stripe',
  'synology',
  'twitch',
  'ubisoft',
  'vercel',
  'x',
  'xbox'
]);

/**
 * All 57 verified providers with complete login & primary domain mappings.
 */
export const PROVIDERS = [
  // 国内主流云服务与平台
  {
    id: 'aliyun',
    displayName: '阿里云',
    aliases: ['aliyun', 'alibaba', 'alibabacloud', '阿里云', '阿里巴巴'],
    colorHex: '#FF6A00',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: [
      'account.aliyun.com',
      'signin.aliyun.com',
      'ram.console.aliyun.com',
      'passport.aliyun.com',
      'aliyun.com',
      'alibabacloud.com'
    ]
  },
  {
    id: 'tencentcloud',
    displayName: '腾讯云',
    aliases: ['tencentcloud', 'qcloud', '腾讯云'],
    colorHex: '#0052D9',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: [
      'cloud.tencent.com',
      'console.cloud.tencent.com',
      'intl.cloud.tencent.com',
      'qcloud.com'
    ]
  },
  {
    id: 'huaweicloud',
    displayName: '华为云',
    aliases: ['huawei', 'huaweicloud', '华为云'],
    colorHex: '#CF0A2C',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: [
      'auth.huaweicloud.com',
      'console.huaweicloud.com',
      'huaweicloud.com',
      'id1.cloud.huawei.com'
    ]
  },
  {
    id: 'baiducloud',
    displayName: '百度智能云',
    aliases: ['baiducloud', 'bce', '百度智能云', '百度云'],
    colorHex: '#2932E1',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: [
      'login.bce.baidu.com',
      'console.bce.baidu.com',
      'cloud.baidu.com',
      'bce.baidu.com'
    ]
  },
  {
    id: 'feishu',
    displayName: '飞书',
    aliases: ['feishu', 'lark', 'larksuite', '飞书'],
    colorHex: '#3370FF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '办公',
    domains: [
      'passport.feishu.cn',
      'accounts.feishu.cn',
      'feishu.cn',
      'accounts.larksuite.com',
      'passport.larksuite.com',
      'larksuite.com',
      'larkoffice.com'
    ]
  },
  {
    id: 'gitee',
    displayName: 'Gitee 码云',
    aliases: ['gitee', '码云'],
    colorHex: '#C71D23',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['gitee.com']
  },
  {
    id: 'synology',
    displayName: '群晖 Synology',
    aliases: ['synology', '群晖', 'dsm'],
    colorHex: '#0066CC',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: ['account.synology.com', 'synology.com']
  },

  // 国际主流账号与云平台
  {
    id: 'github',
    displayName: 'GitHub',
    aliases: ['github'],
    colorHex: '#24292F',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['github.com', 'gist.github.com']
  },
  {
    id: 'google',
    displayName: 'Google',
    aliases: ['google', 'gmail', 'gcp', 'youtube'],
    colorHex: '#1A73E8',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '办公',
    domains: [
      'accounts.google.com',
      'myaccount.google.com',
      'google.com',
      'mail.google.com',
      'console.cloud.google.com',
      'youtube.com'
    ]
  },
  {
    id: 'microsoft',
    displayName: 'Microsoft',
    aliases: ['microsoft', 'outlook', 'office', 'live', 'hotmail', 'entra'],
    colorHex: '#0078D4',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '办公',
    domains: [
      'login.microsoftonline.com',
      'login.live.com',
      'account.live.com',
      'account.microsoft.com',
      'login.microsoft.com',
      'mysignins.microsoft.com',
      'microsoft.com',
      'live.com',
      'outlook.com',
      'office.com'
    ]
  },
  {
    id: 'azure',
    displayName: 'Microsoft Azure',
    aliases: ['azure', 'microsoftazure'],
    colorHex: '#0078D4',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: ['portal.azure.com', 'azure.com', 'dev.azure.com', 'login.microsoftonline.com']
  },
  {
    id: 'cloudflare',
    displayName: 'Cloudflare',
    aliases: ['cloudflare'],
    colorHex: '#F38020',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: ['dash.cloudflare.com', 'cloudflare.com']
  },
  {
    id: 'aws',
    displayName: 'AWS',
    aliases: ['aws', 'amazon', 'amazonwebservices'],
    colorHex: '#FF9900',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: [
      'signin.aws.amazon.com',
      'console.aws.amazon.com',
      'aws.amazon.com',
      'signin.amazonaws.cn',
      'console.amazonaws.cn',
      'amazon.com'
    ]
  },
  {
    id: 'oracle',
    displayName: 'Oracle Cloud',
    aliases: ['oracle', 'oci'],
    colorHex: '#F80000',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: [
      'login.oracle.com',
      'cloud.oracle.com',
      'identity.oraclecloud.com',
      'oraclecloud.com',
      'oracle.com'
    ]
  },
  {
    id: 'digitalocean',
    displayName: 'DigitalOcean',
    aliases: ['digitalocean'],
    colorHex: '#0080FF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: ['cloud.digitalocean.com', 'digitalocean.com']
  },
  {
    id: 'hetzner',
    displayName: 'Hetzner',
    aliases: ['hetzner'],
    colorHex: '#D50C2D',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: ['accounts.hetzner.com', 'console.hetzner.cloud', 'hetzner.com', 'hetzner.cloud', 'hetzner.de']
  },
  {
    id: 'namecheap',
    displayName: 'Namecheap',
    aliases: ['namecheap'],
    colorHex: '#DE3723',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '云服务',
    domains: ['ap.www.namecheap.com', 'namecheap.com']
  },

  // 开发与 AI 平台
  {
    id: 'gitlab',
    displayName: 'GitLab',
    aliases: ['gitlab'],
    colorHex: '#FC6D26',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['gitlab.com']
  },
  {
    id: 'bitbucket',
    displayName: 'Bitbucket',
    aliases: ['bitbucket', 'atlassian', 'jira'],
    colorHex: '#0052CC',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['id.atlassian.com', 'bitbucket.org', 'atlassian.com']
  },
  {
    id: 'docker',
    displayName: 'Docker',
    aliases: ['docker', 'dockerhub'],
    colorHex: '#2496ED',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['login.docker.com', 'hub.docker.com', 'app.docker.com', 'docker.com']
  },
  {
    id: 'npm',
    displayName: 'npm',
    aliases: ['npm', 'npmjs'],
    colorHex: '#CB3837',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['npmjs.com']
  },
  {
    id: 'pypi',
    displayName: 'PyPI',
    aliases: ['pypi'],
    colorHex: '#3775A9',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['pypi.org', 'test.pypi.org']
  },
  {
    id: 'vercel',
    displayName: 'Vercel',
    aliases: ['vercel'],
    colorHex: '#171717',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['vercel.com']
  },
  {
    id: 'supabase',
    displayName: 'Supabase',
    aliases: ['supabase'],
    colorHex: '#3ECF8E',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['supabase.com', 'app.supabase.com']
  },
  {
    id: 'jetbrains',
    displayName: 'JetBrains',
    aliases: ['jetbrains'],
    colorHex: '#000000',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['account.jetbrains.com', 'jetbrains.com']
  },
  {
    id: 'openai',
    displayName: 'OpenAI',
    aliases: ['openai', 'chatgpt'],
    colorHex: '#10A37F',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '开发',
    domains: ['auth.openai.com', 'auth0.openai.com', 'platform.openai.com', 'openai.com', 'chatgpt.com']
  },

  // 办公与效率
  {
    id: 'notion',
    displayName: 'Notion',
    aliases: ['notion'],
    colorHex: '#191919',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '办公',
    domains: ['notion.so', 'notion.com']
  },
  {
    id: 'slack',
    displayName: 'Slack',
    aliases: ['slack'],
    colorHex: '#4A154B',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '办公',
    domains: ['slack.com', 'app.slack.com']
  },
  {
    id: 'figma',
    displayName: 'Figma',
    aliases: ['figma'],
    colorHex: '#F24E1E',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '办公',
    domains: ['figma.com']
  },
  {
    id: 'zoom',
    displayName: 'Zoom',
    aliases: ['zoom'],
    colorHex: '#0B5CFF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '办公',
    domains: ['zoom.us', 'zoom.com']
  },
  {
    id: 'dropbox',
    displayName: 'Dropbox',
    aliases: ['dropbox'],
    colorHex: '#0061FF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '办公',
    domains: ['dropbox.com']
  },
  {
    id: 'linkedin',
    displayName: 'LinkedIn',
    aliases: ['linkedin', '领英'],
    colorHex: '#0A66C2',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '办公',
    domains: ['linkedin.com', 'linkedin.cn']
  },

  // 安全与密码管理
  {
    id: 'bitwarden',
    displayName: 'Bitwarden',
    aliases: ['bitwarden', 'vaultwarden'],
    colorHex: '#175DDC',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '安全',
    domains: ['vault.bitwarden.com', 'vault.bitwarden.eu', 'bitwarden.com', 'bitwarden.eu']
  },
  {
    id: '1password',
    displayName: '1Password',
    aliases: ['1password'],
    colorHex: '#0A2D4D',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '安全',
    domains: ['my.1password.com', 'my.1password.eu', 'my.1password.ca', '1password.com', '1password.eu', '1password.ca']
  },
  {
    id: 'proton',
    displayName: 'Proton',
    aliases: ['proton', 'protonmail'],
    colorHex: '#6D4AFF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '安全',
    domains: ['account.proton.me', 'mail.proton.me', 'proton.me', 'protonmail.com']
  },
  {
    id: 'okta',
    displayName: 'Okta',
    aliases: ['okta'],
    colorHex: '#007DC1',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '安全',
    domains: ['login.okta.com']
  },
  {
    id: 'hotp_token',
    displayName: 'HOTP 硬件令牌',
    aliases: ['hotp', 'yubikey', '硬件令牌'],
    colorHex: '#008272',
    type: 'hotp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '安全',
    domains: ['yubico.com']
  },

  // 社交与社区
  {
    id: 'discord',
    displayName: 'Discord',
    aliases: ['discord'],
    colorHex: '#5865F2',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '社交',
    domains: ['discord.com', 'discordapp.com']
  },
  {
    id: 'x',
    displayName: 'X (Twitter)',
    aliases: ['twitter', 'x.com', 'x (twitter)'],
    colorHex: '#0F1419',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '社交',
    domains: ['x.com', 'twitter.com', 'api.twitter.com']
  },
  {
    id: 'reddit',
    displayName: 'Reddit',
    aliases: ['reddit'],
    colorHex: '#FF4500',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '社交',
    domains: ['reddit.com', 'old.reddit.com']
  },
  {
    id: 'facebook',
    displayName: 'Facebook',
    aliases: ['facebook', 'meta', 'instagram'],
    colorHex: '#0866FF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '社交',
    domains: ['facebook.com', 'accountscenter.facebook.com', 'meta.com', 'auth.meta.com', 'instagram.com']
  },
  {
    id: 'twitch',
    displayName: 'Twitch',
    aliases: ['twitch'],
    colorHex: '#9146FF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '社交',
    domains: ['twitch.tv', 'id.twitch.tv']
  },

  // 金融与交易所
  {
    id: 'paypal',
    displayName: 'PayPal',
    aliases: ['paypal'],
    colorHex: '#003087',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '金融',
    domains: ['paypal.com']
  },
  {
    id: 'stripe',
    displayName: 'Stripe',
    aliases: ['stripe'],
    colorHex: '#635BFF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '金融',
    domains: ['dashboard.stripe.com', 'stripe.com']
  },
  {
    id: 'binance',
    displayName: 'Binance (币安)',
    aliases: ['binance', '币安'],
    colorHex: '#D4A017',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '金融',
    domains: ['accounts.binance.com', 'binance.com', 'binance.us']
  },
  {
    id: 'okx',
    displayName: 'OKX (欧易)',
    aliases: ['okx', 'okex', '欧易'],
    colorHex: '#121212',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '金融',
    domains: ['okx.com', 'okex.com']
  },
  {
    id: 'coinbase',
    displayName: 'Coinbase',
    aliases: ['coinbase'],
    colorHex: '#0052FF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '金融',
    domains: ['login.coinbase.com', 'coinbase.com']
  },
  {
    id: 'kraken',
    displayName: 'Kraken',
    aliases: ['kraken'],
    colorHex: '#5741D9',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '金融',
    domains: ['id.kraken.com', 'pro.kraken.com', 'kraken.com']
  },

  // 游戏平台
  {
    id: 'steam',
    displayName: 'Steam',
    aliases: ['steam', 'steampowered'],
    colorHex: '#1B2838',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 5,
    period: 30,
    isSteam: true,
    group: '游戏',
    domains: ['steamcommunity.com', 'store.steampowered.com', 'steampowered.com', 'help.steampowered.com']
  },
  {
    id: 'epicgames',
    displayName: 'Epic Games',
    aliases: ['epic', 'epicgames'],
    colorHex: '#2A2A2A',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '游戏',
    domains: ['epicgames.com', 'store.epicgames.com', 'accounts.epicgames.com']
  },
  {
    id: 'playstation',
    displayName: 'PlayStation',
    aliases: ['playstation', 'psn'],
    colorHex: '#003791',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '游戏',
    domains: [
      'id.sonyentertainmentnetwork.com',
      'ca.account.sony.com',
      'playstation.com',
      'sonyentertainmentnetwork.com'
    ]
  },
  {
    id: 'xbox',
    displayName: 'Xbox',
    aliases: ['xbox'],
    colorHex: '#107C10',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '游戏',
    domains: ['xbox.com', 'login.live.com']
  },
  {
    id: 'nintendo',
    displayName: 'Nintendo',
    aliases: ['nintendo', '任天堂'],
    colorHex: '#E60012',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '游戏',
    domains: ['accounts.nintendo.com', 'nintendo.com', 'nintendo.co.jp', 'nintendo.co.uk']
  },
  {
    id: 'riotgames',
    displayName: 'Riot Games',
    aliases: ['riot', 'riotgames', '拳头'],
    colorHex: '#D13639',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '游戏',
    domains: ['auth.riotgames.com', 'account.riotgames.com', 'riotgames.com']
  },
  {
    id: 'roblox',
    displayName: 'Roblox',
    aliases: ['roblox'],
    colorHex: '#232527',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '游戏',
    domains: ['roblox.com']
  },
  {
    id: 'ea',
    displayName: 'EA',
    aliases: ['ea.com', 'electronic arts'],
    colorHex: '#FF4747',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '游戏',
    domains: ['signin.ea.com', 'myaccount.ea.com', 'ea.com']
  },
  {
    id: 'ubisoft',
    displayName: 'Ubisoft (育碧)',
    aliases: ['ubisoft', 'uplay', '育碧'],
    colorHex: '#0070FF',
    type: 'totp',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    isSteam: false,
    group: '游戏',
    domains: ['connect.ubisoft.com', 'account.ubisoft.com', 'ubisoft.com']
  }
];

const PROVIDER_BY_ID = new Map(PROVIDERS.map((p) => [p.id, p]));

/**
 * Public Suffixes (ICANN multi-part ccTLDs + common multi-tenant / shared-hosting suffixes).
 * Prevents cross-tenant and sibling-subdomain matching on shared domains (e.g. *.vercel.app, *.github.io).
 */
const PUBLIC_SUFFIXES = new Set([
  // ICANN multi-part TLDs
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'ac.cn', 'mil.cn',
  'bj.cn', 'sh.cn', 'tj.cn', 'cq.cn', 'he.cn', 'sx.cn', 'nm.cn', 'ln.cn', 'jl.cn', 'hl.cn',
  'js.cn', 'zj.cn', 'ah.cn', 'fj.cn', 'jx.cn', 'sd.cn', 'ha.cn', 'hb.cn', 'hn.cn', 'gd.cn',
  'gx.cn', 'hi.cn', 'sc.cn', 'gz.cn', 'yn.cn', 'xz.cn', 'sn.cn', 'gs.cn', 'qh.cn', 'nx.cn', 'xj.cn',
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'sch.uk', 'nhs.uk',
  'com.hk', 'org.hk', 'edu.hk', 'net.hk', 'gov.hk', 'idv.hk',
  'com.tw', 'org.tw', 'edu.tw', 'net.tw', 'gov.tw', 'idv.tw',
  'co.jp', 'ne.jp', 'or.jp', 'go.jp', 'ac.jp', 'ed.jp', 'gr.jp', 'lg.jp',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au',
  'com.sg', 'net.sg', 'org.sg', 'edu.sg', 'gov.sg',
  'com.my', 'net.my', 'org.my', 'edu.my', 'gov.my',
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br',
  'com.mx', 'org.mx', 'gob.mx', 'edu.mx',
  'co.kr', 'or.kr', 'ne.kr', 'go.kr', 'ac.kr', 're.kr',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz', 'ac.nz',
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'nic.in',
  'co.za', 'org.za', 'gov.za', 'ac.za', 'net.za',
  'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr', 'gen.tr', 'biz.tr', 'web.tr',
  'com.vn', 'net.vn', 'org.vn', 'gov.vn', 'edu.vn',
  'co.id', 'or.id', 'ac.id', 'go.id', 'web.id', 'my.id',
  'co.th', 'ac.th', 'go.th', 'or.th', 'in.th',
  'com.ua', 'net.ua', 'org.ua', 'gov.ua', 'edu.ua', 'in.ua', 'kiev.ua',
  'com.ar', 'net.ar', 'org.ar', 'gob.ar', 'edu.ar',
  'com.ph', 'net.ph', 'org.ph', 'gov.ph', 'edu.ph',
  'com.pk', 'net.pk', 'org.pk', 'gov.pk', 'edu.pk',
  'com.eg', 'net.eg', 'org.eg', 'gov.eg', 'edu.eg',
  'com.ng', 'net.ng', 'org.ng', 'gov.ng', 'edu.ng',
  'com.sa', 'net.sa', 'org.sa', 'gov.sa', 'edu.sa',
  'com.pl', 'net.pl', 'org.pl', 'gov.pl', 'edu.pl',
  'co.il', 'org.il', 'gov.il', 'ac.il', 'net.il',
  'com.co', 'net.co', 'org.co', 'gov.co', 'edu.co',
  'com.pe', 'net.pe', 'org.pe', 'gob.pe', 'edu.pe',
  'com.uy', 'com.ve', 'com.ec', 'com.bo', 'com.py', 'com.do', 'com.gt', 'com.pa',
  'com.bd', 'com.np', 'co.ke', 'co.tz', 'co.ug', 'co.zw', 'co.cr', 'co.ve',
  'com.ru', 'spb.ru', 'msk.ru', 'com.kz', 'com.gr', 'com.ro', 'com.pt', 'com.es', 'eu.org',

  // Shared hosting, PaaS, CDN & multi-tenant private public suffixes
  'github.io', 'gitlab.io', 'bitbucket.io', 'codeberg.page',
  'pages.dev', 'workers.dev', 'r2.dev', 'trycloudflare.com',
  'vercel.app', 'now.sh', 'netlify.app', 'netlify.com',
  'web.app', 'firebaseapp.com', 'appspot.com', 'cloudfunctions.net', 'run.app',
  'herokuapp.com', 'herokudns.com',
  'azurewebsites.net', 'azurestaticapps.net', 'cloudapp.net', 'blob.core.windows.net',
  'amazonaws.com', 's3.amazonaws.com', 'cloudfront.net', 'amplifyapp.com', 'awsapps.com',
  'fly.dev', 'onrender.com', 'railway.app', 'up.railway.app', 'surge.sh',
  'glitch.me', 'repl.co', 'replit.app', 'replit.dev', 'deno.dev', 'pythonanywhere.com',
  'notion.site', 'quickconnect.to', 'quickconnect.cn', 'atlassian.net',
  'okta.com', 'oktapreview.com', 'okta-emea.com', 'auth0.com',
  'myshopify.com', 'blogspot.com', 'wordpress.com', 'tumblr.com',
  'wixsite.com', 'webflow.io', 'squarespace.com', 'carrd.co', 'neocities.org',
  'ngrok.io', 'ngrok-free.app', 'loca.lt', 'duckdns.org', 'ddns.net',
  'no-ip.org', 'hopto.org', 'zapto.org', 'sytes.net'
]);

export function isPublicSuffix(hostname) {
  const host = normalizeHostname(hostname);
  if (!host) return true;
  if (!host.includes('.')) return true;
  return PUBLIC_SUFFIXES.has(host);
}

/**
 * Extract normalized lowercase ASCII/punycode hostname from a URL or bare host string.
 * Returns empty string on malformed inputs.
 */
export function normalizeHostname(input) {
  if (!input || typeof input !== 'string') return '';
  let raw = input.trim().toLowerCase();
  if (!raw || /[\s\u0000-\u001f]/.test(raw)) return '';
  try {
    if (!raw.includes('://')) raw = 'https://' + raw;
    const url = new URL(raw);
    const host = url.hostname.replace(/\.$/, '').replace(/^www\./, '');
    if (!host || host.length > 253) return '';
    return host;
  } catch {
    return '';
  }
}

/**
 * Compute approximate eTLD+1 (registrable domain) for a normalized hostname,
 * respecting multi-part ICANN TLDs and shared multi-tenant private suffixes.
 */
export function getEtldPlusOne(hostname) {
  const host = normalizeHostname(hostname);
  if (!host) return '';
  if (host === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) {
    return host;
  }
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  if (parts.length >= 4) {
    const lastThree = `${parts[parts.length - 3]}.${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (PUBLIC_SUFFIXES.has(lastThree)) {
      return `${parts[parts.length - 4]}.${lastThree}`;
    }
  }
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

export function findProviderById(id) {
  if (!id) return null;
  return PROVIDER_BY_ID.get(String(id).toLowerCase()) || null;
}

export function matchProviderByIssuer(issuerOrName) {
  if (!issuerOrName) return null;
  const q = String(issuerOrName).trim().toLowerCase();
  if (!q) return null;

  for (const p of PROVIDERS) {
    if (q === p.id || q === p.displayName.toLowerCase()) return p;
  }

  let best = null;
  let bestLen = 0;
  for (const p of PROVIDERS) {
    for (const tok of p.aliases) {
      const matched = tok.length <= 2 ? q === tok : q.includes(tok);
      if (matched && tok.length > bestLen) {
        best = p;
        bestLen = tok.length;
      }
    }
  }
  return best;
}

/**
 * Find all provider IDs matching a hostname (supports shared login domains like login.live.com -> microsoft, xbox).
 */
export function matchProvidersByHostname(hostname) {
  const host = normalizeHostname(hostname);
  if (!host) return [];

  const hits = [];
  for (const p of PROVIDERS) {
    let score = 0;
    for (const d of p.domains) {
      const normD = normalizeHostname(d);
      if (!normD) continue;
      if (host === normD) {
        score = Math.max(score, 620);
      } else if (!isPublicSuffix(normD) && host.endsWith('.' + normD)) {
        score = Math.max(score, 580);
      }
    }
    if (score > 0) {
      hits.push({ provider: p, score });
    }
  }
  hits.sort((a, b) => b.score - a.score);
  return hits;
}

/**
 * Resolve the official SVG icon path for an account, respecting light/dark variants.
 * Returns relative extension path like "assets/providers/github.svg" or "assets/providers/dark/github.svg", or "".
 */
export function resolveProviderIdForAccount(account) {
  if (!account) return '';
  if (account.iconType === 'builtin' && account.iconValue) {
    const p = findProviderById(account.iconValue);
    if (p) return p.id;
  }
  const byIssuer = matchProviderByIssuer(account.issuer || account.account || '');
  return byIssuer ? byIssuer.id : '';
}

export function getProviderIconRelativePath(account, isDark = false) {
  const pid = resolveProviderIdForAccount(account);
  if (!pid) return '';
  if (isDark && DARK_VARIANT_IDS.has(pid)) {
    return `assets/providers/dark/${pid}.svg`;
  }
  return `assets/providers/${pid}.svg`;
}

/**
 * Parse explicit custom bound domains from account.domains (array or comma/newline string).
 * Intentionally ignores iconSourceUrl to prevent untrusted CDN / favicon hosts from binding accounts.
 */
export function extractAccountCustomDomains(account) {
  const set = new Set();
  const addRaw = (val) => {
    if (!val || typeof val !== 'string') return;
    for (const part of val.split(/[\s,;]+/)) {
      const h = normalizeHostname(part);
      if (h && (h === 'localhost' || (h.includes('.') && !isPublicSuffix(h)))) {
        set.add(h);
      }
    }
  };
  if (Array.isArray(account?.domains)) {
    for (const d of account.domains) addRaw(d);
  } else if (typeof account?.domains === 'string') {
    addRaw(account.domains);
  }
  return Array.from(set);
}

const TRUSTED_MATCH_TIERS = new Set([
  'exact_custom',
  'subdomain_custom',
  'provider_map',
  'issuer_domain'
]);

export function isTrustedDomainMatchTier(tier) {
  return TRUSTED_MATCH_TIERS.has(tier);
}

/**
 * Score how well an account matches a page URL / hostname (strict anti-phishing rules).
 * Priority:
 *   1. Account explicitly bound exact domain / subdomain (1000 / 900)
 *   2. Built-in 57-provider verified domain mapping (620 / 580)
 *   3. Exact full-domain issuer (ONLY when no custom domain or built-in provider applies) (420)
 *
 * Fuzzy stem / substring matching is intentionally disabled to prevent phishing bypasses
 * (e.g. github.evil.com or github-login.xyz matching a GitHub account).
 */
export function scoreAccountForHostname(account, pageUrlOrHost) {
  const host = normalizeHostname(pageUrlOrHost);
  if (!host) return { score: 0, tier: 'none' };

  // Tier 1: Account custom bound domains (strict exact or subdomain match; no sibling eTLD+1 match)
  const customDomains = extractAccountCustomDomains(account);
  for (const cd of customDomains) {
    if (host === cd) return { score: 1000, tier: 'exact_custom' };
    if (!isPublicSuffix(cd) && host.endsWith('.' + cd)) {
      return { score: 900, tier: 'subdomain_custom' };
    }
  }

  // Tier 2: Built-in 57-provider verified domain mapping
  const providerHits = matchProvidersByHostname(host);
  const accProviderId = resolveProviderIdForAccount(account);
  if (accProviderId && providerHits.length > 0) {
    for (const hit of providerHits) {
      if (hit.provider.id === accProviderId) {
        return { score: hit.score, tier: 'provider_map' };
      }
    }
  }

  // Tier 3: Full-domain issuer fallback ONLY for unmapped custom services (never override known providers)
  if (!accProviderId && customDomains.length === 0) {
    const issuerRaw = (account.issuer || '').trim().toLowerCase();
    if (issuerRaw && /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(issuerRaw)) {
      const issuerHost = normalizeHostname(issuerRaw);
      if (issuerHost && !isPublicSuffix(issuerHost)) {
        if (issuerHost === host || host.endsWith('.' + issuerHost)) {
          return { score: 420, tier: 'issuer_domain' };
        }
      }
    }
  }

  return { score: 0, tier: 'none' };
}

/**
 * Rank accounts for a given page URL/hostname.
 * Returns { matched: Array<{account, score, tier}>, others: Array<account> }.
 */
export function rankAccountsForUrl(accounts, pageUrlOrHost) {
  const matched = [];
  const others = [];
  for (const acc of accounts) {
    const { score, tier } = scoreAccountForHostname(acc, pageUrlOrHost);
    if (score > 0) {
      matched.push({ account: acc, score, tier });
    } else {
      others.push(acc);
    }
  }
  matched.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    if (Boolean(b.account.isFavorite) !== Boolean(a.account.isFavorite)) {
      return b.account.isFavorite ? 1 : -1;
    }
    return (a.account.issuer || '').localeCompare(b.account.issuer || '');
  });
  return { matched, others };
}

/**
 * Pick default Fluent accent color matching Windows PickDefaultAccentHex.
 */
export function pickDefaultAccentHex(seed) {
  const prov = matchProviderByIssuer(seed);
  if (prov && prov.colorHex) return prov.colorHex;

  const palette = [
    '#0078D4',
    '#008272',
    '#5C2D91',
    '#C239B3',
    '#CA5010',
    '#107C10',
    '#038387',
    '#8764B8',
    '#D13438',
    '#4F6BED'
  ];
  const lower = String(seed || '').toLowerCase();
  let hash = 2166136261 >>> 0;
  for (let i = 0; i < lower.length; i++) {
    hash ^= lower.charCodeAt(i) & 0xff;
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  return palette[hash % palette.length];
}
