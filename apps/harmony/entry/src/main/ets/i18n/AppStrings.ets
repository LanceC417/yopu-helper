export interface AppStrings {
  appName: string;
  appSubtitle: string;
  settings: string;
  back: string;
  settingsTitle: string;
  flowTitle: string;
  hdcEngineReady: string;
  hdcEngineUnavailable: string;
  hdcEngineReadyDesc: string;
  hdcEngineUnavailableDesc: string;
  accountStatus: string;
  accountStatusValue: string;
  accountStatusLoggedIn: string;
  accountStatusLoggedOut: string;
  homeHuaweiId: string;
  homeHuaweiSetupHint: string;
  homeHuaweiGoSetup: string;
  accountSetupHint: string;
  oauthClientIdLabel: string;
  oauthClientIdPlaceholder: string;
  oauthRedirectLabel: string;
  oauthRedirectPlaceholder: string;
  saveConfig: string;
  configSaved: string;
  ideLoginNotice: string;
  signInHuawei: string;
  signingInWaiting: string;
  cancel: string;
  manualCodeLabel: string;
  manualCodePlaceholder: string;
  confirmLogin: string;
  manualCodeHint: string;
  developerOptions: string;
  signOutHint: string;
  signOutToConfigure: string;
  signOut: string;
  loginDone: string;
  logoutDone: string;
  configMissing: string;
  signingReadyImported: string;
  signingReadyServiceAccount: string;
  authModeTitle: string;
  authModeService: string;
  authModeOauth: string;
  saStatusConfigured: string;
  saStatusNotConfigured: string;
  saHint: string;
  saKeyId: string;
  saSubAccount: string;
  saAppIdLabel: string;
  saAppIdPlaceholder: string;
  saPickJson: string;
  saImport: string;
  saClear: string;
  saImportDone: string;
  saPickFileFailed: string;
  oauthClientSecretLabel: string;
  oauthClientSecretPlaceholder: string;
  oauthClearSecret: string;
  saveAppId: string;
  importSigningTitle: string;
  importSigningHint: string;
  importSigningStatus: string;
  importSigningPickP12: string;
  importSigningPickP7b: string;
  importSigningPasswordLabel: string;
  importSigningPasswordPlaceholder: string;
  importSigningButton: string;
  importSigningClear: string;
  importSigningDone: string;
  importSigningMissing: string;
  importSigningSelected: string;
  signingSourceOnlineLabel: string;
  signingSourceImportedLabel: string;
  useOnlineKeepImported: string;
  useImportedKeepOnline: string;
  sourceSwitchedOnline: string;
  sourceSwitchedImported: string;
  renewalDue: string;
  renewalExpired: string;
  renewalHintImported: string;
  renewNow: string;
  renewGoSettings: string;
  renewNotReady: string;
  renewDone: string;
  signingReady: string;
  signingNeedLogin: string;
  refreshDone: string;
  refreshFailed: string;
  appearance: string;
  theme: string;
  themeSystem: string;
  themeLight: string;
  themeDark: string;
  language: string;
  languageSystem: string;
  languageZh: string;
  languageEn: string;
  accountSection: string;
  about: string;
  projectSupport: string;
  githubLabel: string;
  githubHint: string;
  donateLabel: string;
  donateHint: string;
  version: string;
  license: string;
  licenseValue: string;
  techStack: string;
  techStackValue: string;
  aboutDesc: string;
  notices: string;
  hdcUnavailableTitle: string;
  hdcUnavailableBody: string;
  profileValidUntil: string;
  stepConnect: string;
  stepPick: string;
  stepInstall: string;
  connectTitle: string;
  connectDesc: string;
  addressPlaceholder: string;
  connect: string;
  reconnect: string;
  connected: string;
  pickTitle: string;
  pickButton: string;
  installTitle: string;
  installHintConnect: string;
  installHintPick: string;
  installHintReady: string;
  installStart: string;
  signAndInstall: string;
  directInstall: string;
  installDone: string;
  logsTitle: string;
  noLogs: string;
  footer: string;
  readHapFailed: string;
  connectFailed: string;
  installFailed: string;
  signInstallFailed: string;
  signInstallDone: string;
  logSelected: string;
  logConnecting: string;
  logConnected: string;
  logInstalling: string;
  logInstallDone: string;
  logReadingUdid: string;
  logParsingBundle: string;
  logUdid: string;
  logBundle: string;
  logRequestDevice: string;
  logRequestCert: string;
  logRequestProfile: string;
  logProfileReady: string;
  logProfileCached: string;
  logSigning: string;
  logSigned: string;
  targetStaleHint: string;
  oauthAppIdHint: string;
  legacyRebindTitle: string;
  legacyRebindDescription: string;
  legacyRebindIdentityLabel: string;
  legacyRebindPreviousLabel: string;
  legacyRebindSafetyNote: string;
  legacyRebindAppIdLabel: string;
  legacyRebindAppIdPlaceholder: string;
  legacyRebindConfirm: string;
  legacyRebindRequired: string;
  legacyRebindFailed: string;
  legacyRebindSuccess: string;
  hapCopying: string;
  hapVerifying: string;
}

const ZH: AppStrings = {
  appName: '有谱助手',
  appSubtitle: '鸿蒙 HAP 侧载安装',
  settings: '设置',
  back: '返回',
  settingsTitle: '设置',
  flowTitle: '安装流程',
  hdcEngineReady: '内置 hdc 已就绪',
  hdcEngineUnavailable: '内置 hdc 不可用',
  hdcEngineReadyDesc: '连接与安装均在应用内完成，无需外部工具。',
  hdcEngineUnavailableDesc: '内置 hdc 模块加载失败，连接与安装已禁用。',
  accountStatus: '账号状态',
  accountStatusValue: '已登录',
  accountStatusLoggedIn: '已登录华为账号',
  accountStatusLoggedOut: '未登录华为账号',
  homeHuaweiId: '华为账号',
  homeHuaweiSetupHint: '此版本暂未开通华为登录，暂时无法安装应用。',
  homeHuaweiGoSetup: '去配置',
  accountSetupHint: '仅开发者需要配置已获授权的华为登录客户端。',
  oauthClientIdLabel: 'client_id',
  oauthClientIdPlaceholder: '华为 OAuth 应用 client_id',
  oauthRedirectLabel: '回调地址',
  oauthRedirectPlaceholder: 'http://127.0.0.1:17840/callback',
  saveConfig: '保存配置',
  configSaved: '配置已保存',
  ideLoginNotice: '华为授权页可能显示 DevEco Studio。登录后，有谱助手会在本机保存授权，用于申请和续签调试签名。',
  signInHuawei: '使用华为账号登录',
  signingInWaiting: '请在浏览器中确认授权，完成后返回有谱助手。',
  cancel: '取消',
  manualCodeLabel: '授权码',
  manualCodePlaceholder: '粘贴浏览器回调中的 code',
  confirmLogin: '确认登录',
  manualCodeHint: '当前回调地址不是本机回环地址，请手动粘贴浏览器回调中的授权码。',
  developerOptions: '开发者选项',
  signOutHint: '退出华为账号后，安装和续签需要重新登录。',
  signOutToConfigure: '如需更改登录配置，请先在设置中退出华为账号。',
  signOut: '退出登录',
  loginDone: '登录成功',
  logoutDone: '已退出登录',
  configMissing: '请先填写并保存 client_id 与回调地址。',
  signingReadyImported: '正在使用本地签名',
  signingReadyServiceAccount: '正在使用服务账号',
  authModeTitle: '认证方式',
  authModeService: 'Service Account',
  authModeOauth: 'OAuth 登录',
  saStatusConfigured: '已配置 AGC Service Account',
  saStatusNotConfigured: '尚未配置 Service Account',
  saHint: '高级设置适用于已有服务账号和应用 ID 的开发者。',
  saKeyId: 'key_id',
  saSubAccount: 'sub_account',
  saAppIdLabel: 'AGC 应用 App ID（appId）',
  saAppIdPlaceholder: '例如 123456789',
  saPickJson: '选择 Service Account JSON',
  saImport: '导入 Service Account',
  saClear: '清除 Service Account',
  saImportDone: 'Service Account 已导入，JWT 签名校验通过',
  saPickFileFailed: '读取所选文件失败',
  oauthClientSecretLabel: 'client_secret（可选）',
  oauthClientSecretPlaceholder: '无 client_secret 的公共客户端可留空',
  oauthClearSecret: '清除密钥',
  saveAppId: '保存 App ID',
  importSigningTitle: '导入签名材料（降级路径）',
  importSigningHint: '登录华为账号后，可使用从 DevEco Studio 导入的 p12 和 p7b 在本机签名。',
  importSigningStatus: '已导入签名材料，Profile 有效期至 {0}',
  importSigningPickP12: '选择 .p12 文件',
  importSigningPickP7b: '选择 .p7b Profile',
  importSigningPasswordLabel: 'p12 密码',
  importSigningPasswordPlaceholder: '输入 p12 密码',
  importSigningButton: '导入并使用',
  importSigningClear: '清除已导入材料',
  importSigningDone: '签名材料已导入',
  importSigningMissing: '请先选择 p12 与 p7b 文件并填写密码。',
  importSigningSelected: '已选择：{0}',
  signingSourceOnlineLabel: '当前签名来源：在线自动申请',
  signingSourceImportedLabel: '当前签名来源：使用导入的本地材料（离线）',
  useOnlineKeepImported: '切回在线自动申请（保留导入材料）',
  useImportedKeepOnline: '使用导入的本地材料（保留在线材料）',
  sourceSwitchedOnline: '已切换到在线自动申请；导入材料仍然保留。',
  sourceSwitchedImported: '已切换到导入的本地材料；在线材料仍然保留。',
  renewalDue: 'Profile 将在 {0} 天后过期，请及时续签。',
  renewalExpired: 'Profile 已过期，请续签后重新签名安装。',
  renewalHintImported: '已导入的 Profile 需要在设置中重新导入新的 p7b。',
  renewNow: '立即续签',
  renewGoSettings: '去设置续签',
  renewNotReady: '连接目标设备并选择安装包 后可直接续签。',
  renewDone: 'Profile 已续签，请重新签名安装。',
  signingReady: '已登录，可为本机申请调试证书并签名 HAP。',
  signingNeedLogin: '登录后可为账号有权限的应用申请签名。',
  refreshDone: '已刷新',
  refreshFailed: '刷新失败，请重试',
  appearance: '外观',
  theme: '主题',
  themeSystem: '跟随系统',
  themeLight: '浅色',
  themeDark: '深色',
  language: '语言',
  languageSystem: '跟随系统',
  languageZh: '简体中文',
  languageEn: 'English',
  accountSection: '账号',
  about: '关于',
  projectSupport: '项目与支持',
  githubLabel: 'GitHub 仓库',
  githubHint: '源码、问题反馈与版本发布',
  donateLabel: '捐赠支持',
  donateHint: '通过 GitHub Sponsors 支持',
  version: '版本',
  license: '开源协议',
  licenseValue: 'GPL-3.0-only',
  techStack: '技术栈',
  techStackValue: 'ArkTS · ArkUI',
  aboutDesc: '开源的鸿蒙 HAP 侧载安装工具，用于向其他鸿蒙设备安装 HAP。非华为官方工具。',
  notices: '第三方声明见 THIRD_PARTY_NOTICES.md。',
  hdcUnavailableTitle: '内置 hdc 不可用',
  hdcUnavailableBody: '内置 hdc 模块加载失败，连接与安装已禁用。',
  profileValidUntil: '调试 Profile 有效期至 {0}',
  stepConnect: '连接',
  stepPick: '选包',
  stepInstall: '安装',
  connectTitle: '连接目标设备',
  connectDesc: '开启开发者模式与无线调试，并允许本机连接。',
  addressPlaceholder: '192.168.1.10:8710',
  connect: '连接',
  reconnect: '重新连接',
  connected: '已连接 {0}',
  pickTitle: '选择安装包',
  pickButton: '选择 .hap 文件',
  installTitle: '安装',
  installHintConnect: '请连接要安装到的设备。',
  installHintPick: '请选择安装包。',
  installHintReady: '将 {0} 安装到 {1}。',
  installStart: '开始安装',
  signAndInstall: '确认安装',
  directInstall: '直接安装已签名 HAP',
  installDone: '安装完成',
  logsTitle: '日志',
  noLogs: '暂无日志',
  footer: '非华为官方工具。签名证书与 Profile 需使用个人华为账号，仅用于个人设备调试。',
  readHapFailed: '读取 HAP 失败',
  connectFailed: '连接失败',
  installFailed: '安装失败',
  signInstallFailed: '签名或安装失败',
  signInstallDone: '安装完成',
  logSelected: '已选择 {0}（{1}）',
  logConnecting: '正在连接 {0}…',
  logConnected: '已连接 {0}',
  logInstalling: '开始安装 {0}…',
  logInstallDone: '安装完成',
  logReadingUdid: '正在读取目标设备 UDID…',
  logParsingBundle: '正在解析 {0} 的包名…',
  logUdid: '目标设备 UDID：{0}',
  logBundle: '包名：{0}',
  logRequestDevice: '正在注册调试设备…',
  logRequestCert: '正在申请调试证书…',
  logRequestProfile: '正在申请调试 Profile…',
  logProfileReady: '已取得调试证书与 Profile（有效期至 {0}）',
  logProfileCached: '复用已有调试 Profile',
  logSigning: '正在签名 {0}…',
  logSigned: '签名完成',
  targetStaleHint: '设备已断开或发生变化，请重新连接。',
  oauthAppIdHint: 'OAuth 模式同样需要 AGC App ID，请先保存后再登录申请。',
  legacyRebindTitle: '确认旧账号的应用归属',
  legacyRebindDescription: '安全存储中的 Service Account 与旧版偏好记录的主体不一致，该旧账号的 App ID 归属尚未确认。请核对实际凭据主体，并输入它在 AGC 使用的应用 App ID。',
  legacyRebindIdentityLabel: '安全存储中的实际 Service Account 主体',
  legacyRebindPreviousLabel: '旧偏好记录的 App ID（仅供参考，不会自动提交）',
  legacyRebindSafetyNote: '原凭据与签名材料均未被删除。确认只会把该实际账号绑定到你输入并核实的 AGC 应用。',
  legacyRebindAppIdLabel: '该账号在 AGC 使用的应用 App ID',
  legacyRebindAppIdPlaceholder: '请输入实际使用的 AGC App ID',
  legacyRebindConfirm: '确认归属并恢复账号',
  legacyRebindRequired: '请输入该 Service Account 实际使用的 AGC App ID。',
  legacyRebindFailed: '确认失败，原凭据与签名材料均已保留；请核对 App ID 后重试。',
  legacyRebindSuccess: '应用归属已确认，账号存储已恢复，可以继续使用签名功能。',
  hapCopying: '正在复制 HAP，请稍候…',
  hapVerifying: '正在校验 HAP…',
};

const EN: AppStrings = {
  appName: 'YHelper',
  appSubtitle: 'HarmonyOS HAP sideloading',
  settings: 'Settings',
  back: 'Back',
  settingsTitle: 'Settings',
  flowTitle: 'Install flow',
  hdcEngineReady: 'Built-in hdc ready',
  hdcEngineUnavailable: 'Built-in hdc unavailable',
  hdcEngineReadyDesc: 'Connecting and installing run in-app; no external tools.',
  hdcEngineUnavailableDesc: 'Built-in hdc failed to load; connecting and installing are disabled.',
  accountStatus: 'Account status',
  accountStatusValue: 'Signed in',
  accountStatusLoggedIn: 'Signed in to Huawei',
  accountStatusLoggedOut: 'Not signed in',
  homeHuaweiId: 'Huawei ID',
  homeHuaweiSetupHint: 'Huawei sign-in is unavailable in this build. Installation requires sign-in.',
  homeHuaweiGoSetup: 'Go to setup',
  accountSetupHint: 'For developers with an approved Huawei sign-in client.',
  oauthClientIdLabel: 'client_id',
  oauthClientIdPlaceholder: 'Huawei OAuth app client_id',
  oauthRedirectLabel: 'Redirect URI',
  oauthRedirectPlaceholder: 'http://127.0.0.1:17840/callback',
  saveConfig: 'Save settings',
  configSaved: 'Settings saved',
  ideLoginNotice: 'Huawei may show DevEco Studio. Yopu Helper stores this session on this device to request and renew debug signatures.',
  signInHuawei: 'Sign in with Huawei',
  signingInWaiting: 'Confirm in your browser, then return to Yopu Helper.',
  cancel: 'Cancel',
  manualCodeLabel: 'Authorization code',
  manualCodePlaceholder: 'Paste the code from the callback URL',
  confirmLogin: 'Confirm sign-in',
  manualCodeHint: 'The redirect URI is not loopback. Paste the authorization code from the browser manually.',
  developerOptions: 'Developer options',
  signOutHint: 'You’ll need to sign in again to install or renew apps.',
  signOutToConfigure: 'Sign out in Settings before changing the sign-in configuration.',
  signOut: 'Sign out',
  loginDone: 'Signed in',
  logoutDone: 'Signed out',
  configMissing: 'Save a client_id and redirect URI first.',
  signingReadyImported: 'Signing materials imported. Offline signing is available for this device.',
  signingReadyServiceAccount: 'Service Account configured. You can request debug certificates and sign HAPs.',
  authModeTitle: 'Authentication',
  authModeService: 'Service Account',
  authModeOauth: 'OAuth sign-in',
  saStatusConfigured: 'AGC Service Account configured',
  saStatusNotConfigured: 'Service Account not configured',
  saHint: 'Download the service account private key JSON from AGC and use it with your app ID. Recommended; no browser sign-in needed.',
  saKeyId: 'key_id',
  saSubAccount: 'sub_account',
  saAppIdLabel: 'AGC app ID (appId)',
  saAppIdPlaceholder: 'e.g. 123456789',
  saPickJson: 'Choose Service Account JSON',
  saImport: 'Import Service Account',
  saClear: 'Clear Service Account',
  saImportDone: 'Service Account imported; JWT signing validated',
  saPickFileFailed: 'Failed to read the selected file',
  oauthClientSecretLabel: 'client_secret (optional)',
  oauthClientSecretPlaceholder: 'Leave empty for public clients without a secret',
  oauthClearSecret: 'Clear secret',
  saveAppId: 'Save app ID',
  importSigningTitle: 'Import signing materials (fallback)',
  importSigningHint: 'Sign in with Huawei to use your imported DevEco Studio p12 and p7b files for local signing.',
  importSigningStatus: 'Signing materials imported. Profile valid until {0}',
  importSigningPickP12: 'Choose .p12 file',
  importSigningPickP7b: 'Choose .p7b Profile',
  importSigningPasswordLabel: 'p12 password',
  importSigningPasswordPlaceholder: 'Enter the p12 password',
  importSigningButton: 'Import and use',
  importSigningClear: 'Clear imported materials',
  importSigningDone: 'Signing materials imported',
  importSigningMissing: 'Choose both p12 and p7b files and enter the password first.',
  importSigningSelected: 'Selected: {0}',
  signingSourceOnlineLabel: 'Current signing source: online provisioning',
  signingSourceImportedLabel: 'Current signing source: imported local materials (offline)',
  useOnlineKeepImported: 'Switch back to online provisioning (keep imported materials)',
  useImportedKeepOnline: 'Use imported local materials (keep online materials)',
  sourceSwitchedOnline: 'Switched to online provisioning. Imported materials are still kept.',
  sourceSwitchedImported: 'Switched to imported local materials. Online materials are still kept.',
  renewalDue: 'Profile expires in {0} days. Renew it soon.',
  renewalExpired: 'Profile expired. Renew it before signing and installing again.',
  renewalHintImported: 'Re-import a new p7b in Settings to renew the imported Profile.',
  renewNow: 'Renew now',
  renewGoSettings: 'Renew in Settings',
  renewNotReady: 'Connect the target device and choose a HAP to renew directly.',
  renewDone: 'Profile renewed. Install again.',
  signingReady: 'Signed in. You can request debug certificates and sign HAPs on this device.',
  signingNeedLogin: 'Sign in to sign apps you manage.',
  refreshDone: 'Refreshed',
  refreshFailed: 'Refresh failed, please try again',
  appearance: 'Appearance',
  theme: 'Theme',
  themeSystem: 'System',
  themeLight: 'Light',
  themeDark: 'Dark',
  language: 'Language',
  languageSystem: 'System',
  languageZh: '简体中文',
  languageEn: 'English',
  accountSection: 'Account',
  about: 'About',
  projectSupport: 'Project & support',
  githubLabel: 'GitHub repository',
  githubHint: 'Source, issues, and releases',
  donateLabel: 'Donate',
  donateHint: 'Support via GitHub Sponsors',
  version: 'Version',
  license: 'License',
  licenseValue: 'GPL-3.0-only',
  techStack: 'Tech stack',
  techStackValue: 'ArkTS · ArkUI',
  aboutDesc: 'Open-source HarmonyOS HAP sideloading tool for installing HAPs on other HarmonyOS devices. Not affiliated with Huawei.',
  notices: 'Third-party notices: THIRD_PARTY_NOTICES.md.',
  hdcUnavailableTitle: 'Built-in hdc is unavailable',
  hdcUnavailableBody: 'Built-in hdc failed to load; connecting and installing are disabled.',
  profileValidUntil: 'Debug Profile valid until {0}',
  stepConnect: 'Connect',
  stepPick: 'Pick HAP',
  stepInstall: 'Install',
  connectTitle: 'Connect target device',
  connectDesc: 'Enable Developer mode and wireless debugging, and allow this device to connect.',
  addressPlaceholder: '192.168.1.10:8710',
  connect: 'Connect',
  reconnect: 'Reconnect',
  connected: 'Connected to {0}',
  pickTitle: 'Choose HAP',
  pickButton: 'Choose .hap file',
  installTitle: 'Install',
  installHintConnect: 'Connect a target device first.',
  installHintPick: 'Then choose a HAP file.',
  installHintReady: 'Install {0} on {1}.',
  installStart: 'Start install',
  signAndInstall: 'Install',
  directInstall: 'Install already-signed HAP',
  installDone: 'Installation complete',
  logsTitle: 'Logs',
  noLogs: 'No logs yet',
  footer: 'Not an official Huawei tool. Certificates and Profiles must use a personal Huawei account and are for personal devices only.',
  readHapFailed: 'Failed to read HAP',
  connectFailed: 'Connection failed',
  installFailed: 'Installation failed',
  signInstallFailed: 'Signing or installation failed',
  signInstallDone: 'Signed and installed',
  logSelected: 'Selected {0} ({1})',
  logConnecting: 'Connecting to {0}…',
  logConnected: 'Connected to {0}',
  logInstalling: 'Installing {0}…',
  logInstallDone: 'Installation complete',
  logReadingUdid: 'Reading target device UDID…',
  logParsingBundle: 'Reading bundle name of {0}…',
  logUdid: 'Target UDID: {0}',
  logBundle: 'Bundle: {0}',
  logRequestDevice: 'Registering debug device…',
  logRequestCert: 'Requesting debug certificate…',
  logRequestProfile: 'Requesting debug Profile…',
  logProfileReady: 'Debug certificate and Profile ready (valid until {0})',
  logProfileCached: 'Reusing existing debug Profile',
  logSigning: 'Signing {0}…',
  logSigned: 'Signing complete',
  targetStaleHint: 'The device changed or disconnected. Reconnect to continue.',
  oauthAppIdHint: 'OAuth mode also requires the AGC App ID. Save it before signing in.',
  legacyRebindTitle: 'Confirm legacy account app ownership',
  legacyRebindDescription: 'The Service Account in secure storage does not match the subject in the legacy preference record, so this legacy account\'s App ID ownership is unconfirmed. Check the actual credential subject and enter the AGC App ID it uses.',
  legacyRebindIdentityLabel: 'Actual Service Account in secure storage',
  legacyRebindPreviousLabel: 'App ID from the legacy preference (reference only; never submitted automatically)',
  legacyRebindSafetyNote: 'Original credentials and signing materials are not deleted. Confirming only binds this actual account to the AGC app you enter and verify.',
  legacyRebindAppIdLabel: 'AGC App ID used by this account',
  legacyRebindAppIdPlaceholder: 'Enter the actual AGC App ID',
  legacyRebindConfirm: 'Confirm ownership and recover',
  legacyRebindRequired: 'Enter the AGC App ID actually used by this Service Account.',
  legacyRebindFailed: 'Confirmation failed. The original credentials and signing materials are kept; check the App ID and try again.',
  legacyRebindSuccess: 'App ownership confirmed. Account storage has recovered and signing is available again.',
  hapCopying: 'Copying HAP…',
  hapVerifying: 'Verifying HAP…',
};

export function getStrings(locale: string): AppStrings {
  return locale === 'en' ? EN : ZH;
}

export function formatString(template: string, values: string[]): string {
  let result: string = template;
  for (let i = 0; i < values.length; i++) {
    result = result.replace(`{${i}}`, values[i]);
  }
  return result;
}
