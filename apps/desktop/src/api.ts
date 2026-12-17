// 后端 commands 的类型化封装。字段与 Rust 侧 serde 结构一一对应（camelCase）。
import { invoke } from "@tauri-apps/api/core";

export interface DeviceInfo {
  /** hdc target 标识（USB 序列号或 ip:port） */
  target: string;
  /** 设备 UDID，注册到 AGC 用 */
  udid: string;
  model: string;
  /** 系统版本，如 HarmonyOS 6.0.0 */
  osVersion: string;
  connection: "usb" | "wireless";
}

export interface HapInfo {
  path: string;
  bundleName: string;
  versionName: string;
  versionCode: number;
  moduleName: string;
  deviceTypes: string[];
  fileSize: number;
}

export interface SigningMaterial {
  certPath: string;
  profilePath: string;
  /** Profile 到期时间（Unix 秒） */
  profileExpiresAt: number;
  /** 是否实名（用于展示账号状态与续期提醒阈值） */
  verified: boolean;
  /** 签名材料来源：oauth（华为账号自动申请）或 imported（导入本地材料） */
  source: "oauth" | "imported";
}

export interface RenewalStatus {
  profileExpiresAt: number | null;
  daysLeft: number | null;
  needsRenewal: boolean;
  source: "oauth" | "imported";
  /** 实名状态：true 已实名 / false 未实名 / null 未知（无可靠实名来源时必须为 null，UI 标“未知”）。
   * 四端统一：续期判断以 Profile 有效期为准，不依赖实名推断；后端缺失时前端按未知处理。 */
  verified?: boolean | null;
}

/** 本机可恢复的已保存离线版本；legacy 表示旧版 signing/imported.* 材料。 */
export interface SavedImportedVersion {
  version: string | null;
  alias: string | null;
  profileExpiresAt: number | null;
  legacy: boolean;
}

/** 切回离线成功后后端实际使用的材料与续期状态。 */
export interface ImportedSourceView {
  material: SigningMaterial;
  renewal: RenewalStatus;
}

export interface HdcConfigView {
  configuredPath: string | null;
  effectivePath: string | null;
  available: boolean;
  error: string | null;
}

export interface ImportSigningInput {
  keystorePath: string;
  certPath: string;
  profilePath: string;
  keyAlias: string;
  keyPassword: string;
}

export interface InstallResult {
  signedHapPath: string;
  message: string;
}

/** OAuth 应用配置视图；client_id 是公共标识，不是秘密。 */
export interface OAuthConfigView {
  clientId: string | null;
  redirectUri: string;
  configured: boolean;
  hasClientSecret: boolean;
  source: "env" | "settings" | "unset";
}

export interface ServiceAccountView {
  configured: boolean;
  keyId: string | null;
  subAccount: string | null;
  appId: string | null;
  authMode: "oauth" | "service_account";
}

/** 启动华为 OAuth 登录的结果；autoCallback 为 true 时结果通过事件推送。 */
export interface OAuthStartResult {
  autoCallback: boolean;
}

/** 后端完成本机回跳授权后推送的登录结果 */
export interface OAuthLoginEvent {
  ok: boolean;
  error?: string | null;
}

/** 进度事件 payload，后端通过 "install-progress" 事件推送 */
export interface ProgressEvent {
  stage: string;
  percent: number;
  message: string;
}

export const api = {
  /** 探测 hdc 并列出已连接设备 */
  discoverDevices: (hdcPath?: string) =>
    invoke<DeviceInfo[]>("discover_devices", { hdcPath: hdcPath ?? null }),

  /** 无线调试连接，address 形如 192.168.1.10:12345 */
  connectWireless: (address: string) =>
    invoke<DeviceInfo>("connect_wireless", { address }),

  /** 读取 hdc 路径配置与当前可用状态 */
  getHdcConfig: () => invoke<HdcConfigView>("get_hdc_config"),

  /** 保存手动指定的 hdc 路径；空字符串表示恢复自动探测 */
  saveHdcPath: (path: string | null) =>
    invoke<HdcConfigView>("save_hdc_path", { path }),

  /** 导入 DevEco 生成的 p12 / cer / p7b 作为签名降级路径 */
  importSigningMaterials: (input: ImportSigningInput) =>
    invoke<SigningMaterial>("import_signing_materials", { ...input }),

  /** 读取 OAuth 应用配置（默认值 / 应用内设置 / 环境变量） */
  getOauthConfig: () => invoke<OAuthConfigView>("get_oauth_config"),

  /** 保存 OAuth 应用配置；clientId 为空表示清除 */
  saveOauthConfig: (
    clientId: string,
    redirectUri?: string,
    clientSecret?: string,
    clearClientSecret?: boolean,
  ) =>
    invoke<OAuthConfigView>("save_oauth_config", {
      clientId,
      redirectUri: redirectUri ?? null,
      clientSecret: clientSecret ?? null,
      clearClientSecret: clearClientSecret ?? null,
    }),

  /** 读取 AGC Service Account 配置视图 */
  getServiceAccount: () => invoke<ServiceAccountView>("get_service_account"),

  /** 导入 AGC 服务账号私有密钥 JSON（文件路径或文本）并保存 App ID */
  importServiceAccount: (jsonPath: string | null, jsonText: string | null, appId: string) =>
    invoke<ServiceAccountView>("import_service_account", {
      jsonPath,
      jsonText,
      appId,
    }),

  /** 清除已保存的 Service Account 凭据 */
  clearServiceAccount: () => invoke<ServiceAccountView>("clear_service_account"),

  /** 切换认证方式：oauth | service_account */
  setAuthMode: (mode: "oauth" | "service_account") =>
    invoke<ServiceAccountView>("set_auth_mode", { mode }),

  /** 退出 OAuth 登录（清除本机保存的 OAuth 令牌） */
  logoutOauth: () => invoke<void>("logout_oauth"),

  /** 在系统浏览器打开华为 OAuth 授权页（本工具不经手密码） */
  openOauthPage: () => invoke<OAuthStartResult>("open_oauth_page"),

  /** 在系统浏览器打开华为开发者联盟控制台 */
  openHuaweiConsole: (url?: string) =>
    invoke<void>("open_huawei_console", { url: url ?? null }),

  /** 在系统浏览器打开项目 GitHub 仓库或捐赠页面 */
  openProjectLink: (url: string) =>
    invoke<void>("open_project_link", { url }),

  /** 用授权回调 code 换 token，token 存入系统钥匙串 */
  exchangeOauthCode: (code: string) =>
    invoke<void>("exchange_oauth_code", { code }),

  /** 是否已有有效登录态 */
  hasSession: () => invoke<boolean>("has_session"),

  /** 注册设备 + 申请调试证书 + 申请 Profile */
  /// forceRefresh=true 仅在用户明确续期时使用：跳过缓存，重新申请 Profile，
  /// 但仍可复用同账号/应用的证书与密钥；失败不会删除旧材料。
  prepareSigning: (device: DeviceInfo, forceRefresh = false) =>
    invoke<SigningMaterial>("prepare_signing", { device, forceRefresh }),

  /** 保存 AGC 应用 ID（在线签名的独立入口配置，不产生远程调用） */
  saveAgcAppId: (appId: string) =>
    invoke<ServiceAccountView>("save_agc_app_id", { appId }),

  /** 切回在线申请入口：只切换来源，不删除已导入材料 */
  switchToOnlineSource: () => invoke<RenewalStatus>("switch_to_online_source"),

  /** 读取本机已保存且可恢复的离线版本；不返回口令或私钥。 */
  getSavedImportedVersion: () => invoke<SavedImportedVersion | null>("get_saved_imported_version"),

  /** 切回本机已保存的离线版本：version 来自上一步，legacy 传 null。
   * 后端核验口令、私钥、证书、Profile 与有效期后原子切换来源；失败保留在线状态。 */
  switchToImportedSource: (version: string | null) =>
    invoke<ImportedSourceView>("switch_to_imported_source", { version }),

  /** 明确清除导入的签名材料（含钥匙串口令，不可恢复，调用前必须让用户确认） */
  clearImportedSigning: () => invoke<RenewalStatus>("clear_imported_signing"),

  /** 解析 .hap 包信息 */
  parseHap: (path: string) => invoke<HapInfo>("parse_hap", { path }),

  /** 签名并安装到设备 */
  signAndInstall: (device: DeviceInfo, hapPath: string) =>
    invoke<InstallResult>("sign_and_install", { device, hapPath }),

  /** 续期状态检查 */
  checkRenewal: () => invoke<RenewalStatus>("check_renewal"),
};
