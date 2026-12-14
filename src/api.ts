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
  /** 是否实名（决定 180 天 / 14 天有效期） */
  verified: boolean;
}

export interface RenewalStatus {
  profileExpiresAt: number | null;
  daysLeft: number | null;
  needsRenewal: boolean;
}

export interface InstallResult {
  signedHapPath: string;
  message: string;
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

  /** 拿到华为 OAuth 授权页 URL（系统浏览器打开，用户自行登录，本工具不经手密码） */
  getOauthUrl: () => invoke<string>("get_oauth_url"),

  /** 用授权回调 code 换 token，token 存入系统钥匙串 */
  exchangeOauthCode: (code: string) =>
    invoke<void>("exchange_oauth_code", { code }),

  /** 是否已有有效登录态 */
  hasSession: () => invoke<boolean>("has_session"),

  /** 注册设备 + 申请调试证书 + 申请 Profile */
  prepareSigning: (device: DeviceInfo) =>
    invoke<SigningMaterial>("prepare_signing", { device }),

  /** 解析 .hap 包信息 */
  parseHap: (path: string) => invoke<HapInfo>("parse_hap", { path }),

  /** 签名并安装到设备 */
  signAndInstall: (device: DeviceInfo, hapPath: string) =>
    invoke<InstallResult>("sign_and_install", { device, hapPath }),

  /** 续期状态检查 */
  checkRenewal: () => invoke<RenewalStatus>("check_renewal"),
};
