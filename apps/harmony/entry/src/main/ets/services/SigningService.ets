import { common } from '@kit.AbilityKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import { http } from '@kit.NetworkKit';
import { HdcTransport } from '../hdc/HdcTransport';
import { AgcError, AUTH_MODE_SERVICE_ACCOUNT, AuthService } from './AuthService';

const META_CERT_ID: string = 'signing_cert_id';
const META_PROFILE_BUNDLE: string = 'signing_profile_bundle';
const META_PROFILE_UDID: string = 'signing_profile_udid';
const META_PROFILE_EXPIRES_AT: string = 'signing_profile_expires_at';
const META_PROFILE_VERIFIED: string = 'signing_profile_verified';
const META_SOURCE: string = 'signing_source';
const SOURCE_ONLINE: string = 'online';
const SOURCE_IMPORTED: string = 'imported';
const FALLBACK_PROFILE_DAYS: number = 14;

export type EventLog = (event: string, detail: string) => void;

export interface SignResult {
  signedPath: string;
  bundleName: string;
  expiresAt: number;
}

export interface RenewalStatus {
  status: string;
  daysLeft: number;
  expiresAt: number;
  verified: boolean;
  source: string;
}

interface DeviceEntry {
  deviceName: string;
  udid: string;
  deviceType: number;
}

interface DeviceBody {
  deviceList: DeviceEntry[];
}

interface DeviceIdItem {
  id?: number | string;
  udid?: string;
}

interface DeviceListResponse {
  deviceList?: DeviceIdItem[];
  totalCount?: number;
}

interface CertRequest {
  csr: string;
  certName: string;
  certType: number;
}

interface CertInfo {
  id?: number | string;
  certDownloadUrl?: string;
}

interface CertResponse {
  certInfo?: CertInfo;
}

interface ProvisionRequest {
  provisionName: string;
  provisionType: number;
  certId: number | string;
  appId: string;
  deviceIdList: Array<number | string>;
}

interface ProvisionInfo {
  provisionDownloadUrl?: string;
  expireTime?: number | string;
}

interface ProvisionResponse {
  provisionInfo?: ProvisionInfo;
}

interface SigningPaths {
  dir: string;
  keyPath: string;
  csrPath: string;
  certPath: string;
  profilePath: string;
  signedDir: string;
}

function nowUnix(): number {
  return Math.floor(Date.now() / 1000);
}

function ensureDir(path: string): void {
  if (!fs.accessSync(path)) {
    fs.mkdirSync(path, true);
  }
}

function pathExists(path: string): boolean {
  try {
    return fs.accessSync(path);
  } catch (err) {
    return false;
  }
}

function removeIfExists(path: string): void {
  try {
    if (fs.accessSync(path)) {
      fs.unlinkSync(path);
    }
  } catch (err) {
    // 文件不存在时忽略
  }
}

function writeBytes(path: string, data: Uint8Array): void {
  const file: fs.File = fs.openSync(path, fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE | fs.OpenMode.TRUNC);
  try {
    const buffer: ArrayBuffer = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
    fs.writeSync(file.fd, buffer);
  } finally {
    fs.closeSync(file);
  }
}

function sanitizeFileName(name: string): string {
  return name.replace(/[\\/]/g, '_');
}

function truncate(text: string, max: number): string {
  return text.length <= max ? text : text.substring(0, max);
}

function maybeNumber(input: string): number | string {
  const trimmed: string = input.trim();
  if (trimmed !== '' && /^[0-9]+$/.test(trimmed)) {
    const value: number = Number.parseInt(trimmed, 10);
    if (Number.isFinite(value) && value <= 9007199254740991) {
      return value;
    }
  }
  return trimmed;
}

function normalizeCsrPem(csr: string): string {
  return csr.trim()
    .replace('BEGIN CERTIFICATE REQUEST', 'BEGIN NEW CERTIFICATE REQUEST')
    .replace('END CERTIFICATE REQUEST', 'END NEW CERTIFICATE REQUEST');
}

function normalizeUnix(raw: number): number {
  return raw > 10000000000 ? Math.floor(raw / 1000) : raw;
}

export class SigningService {
  private ctx: common.UIAbilityContext;
  private transport: HdcTransport;
  private auth: AuthService;

  constructor(ctx: common.UIAbilityContext, transport: HdcTransport, auth: AuthService) {
    this.ctx = ctx;
    this.transport = transport;
    this.auth = auth;
  }

  private paths(): SigningPaths {
    const base: string = `${this.ctx.filesDir}/signing`;
    return {
      dir: base,
      keyPath: `${base}/key.pem`,
      csrPath: `${base}/csr.pem`,
      certPath: `${base}/cert.cer`,
      profilePath: `${base}/profile.p7b`,
      signedDir: `${this.ctx.filesDir}/signed`
    };
  }

  profileExpiresAt(): number {
    const raw: string = this.auth.getMeta(META_PROFILE_EXPIRES_AT, '0');
    const value: number = Number.parseInt(raw, 10);
    return Number.isFinite(value) ? value : 0;
  }

  isImportedReady(): boolean {
    if (this.auth.getMeta(META_SOURCE, '') !== SOURCE_IMPORTED) {
      return false;
    }
    const paths: SigningPaths = this.paths();
    return pathExists(paths.keyPath) && pathExists(paths.certPath) && pathExists(paths.profilePath);
  }

  hasCredentials(): boolean {
    return this.isImportedReady() || this.auth.isLoggedIn();
  }

  currentSource(): string {
    return this.isImportedReady() ? SOURCE_IMPORTED : this.auth.getAuthMode();
  }

  renewalStatus(): RenewalStatus {
    const expiresAt: number = this.profileExpiresAt();
    const source: string = this.currentSource();
    const verified: boolean = this.auth.getMeta(META_PROFILE_VERIFIED, '0') === '1';
    if (expiresAt <= 0) {
      return { status: 'none', daysLeft: 0, expiresAt: 0, verified: verified, source: source };
    }
    const now: number = nowUnix();
    const diff: number = expiresAt - now;
    const daysLeft: number = Math.floor(diff / 86400);
    const threshold: number = verified ? 7 : 3;
    let status: string = 'ok';
    if (diff <= 0) {
      status = 'expired';
    } else if (daysLeft <= threshold) {
      status = 'due';
    }
    return {
      status: status,
      daysLeft: daysLeft,
      expiresAt: expiresAt,
      verified: verified,
      source: source
    };
  }

  /** 导入 DevEco 生成的 p12（私钥+证书）与 p7b Profile，作为离线降级签名路径。 */
  async importMaterials(p12Path: string, password: string, profilePath: string): Promise<void> {
    const paths: SigningPaths = this.paths();
    ensureDir(paths.dir);
    ensureDir(paths.signedDir);
    if (!pathExists(p12Path)) {
      throw new Error('请先选择 .p12 文件。');
    }
    if (!pathExists(profilePath)) {
      throw new Error('请先选择 .p7b Profile 文件。');
    }
    if (password === '') {
      throw new Error('请输入 p12 密码。');
    }
    try {
      await this.transport.importP12(p12Path, password, paths.keyPath, paths.certPath);
      removeIfExists(paths.profilePath);
      fs.copyFileSync(profilePath, paths.profilePath);
      const expiry: number = await this.transport.profileExpiry(paths.profilePath);
      if (expiry <= 0) {
        throw new Error('未能解析 Profile 有效期。');
      }
      removeIfExists(paths.csrPath);
      await this.auth.setMeta(META_SOURCE, SOURCE_IMPORTED);
      await this.auth.setMeta(META_CERT_ID, '');
      await this.auth.setMeta(META_PROFILE_BUNDLE, '');
      await this.auth.setMeta(META_PROFILE_UDID, '');
      await this.auth.setMeta(META_PROFILE_EXPIRES_AT, `${expiry}`);
      await this.auth.setMeta(META_PROFILE_VERIFIED, '0');
    } catch (err) {
      removeIfExists(paths.keyPath);
      removeIfExists(paths.certPath);
      removeIfExists(paths.profilePath);
      throw err as Error;
    }
  }

  async clearImported(): Promise<void> {
    const paths: SigningPaths = this.paths();
    removeIfExists(paths.keyPath);
    removeIfExists(paths.csrPath);
    removeIfExists(paths.certPath);
    removeIfExists(paths.profilePath);
    await this.auth.setMeta(META_SOURCE, '');
    await this.auth.setMeta(META_CERT_ID, '');
    await this.auth.setMeta(META_PROFILE_BUNDLE, '');
    await this.auth.setMeta(META_PROFILE_UDID, '');
    await this.auth.setMeta(META_PROFILE_EXPIRES_AT, '0');
    await this.auth.setMeta(META_PROFILE_VERIFIED, '0');
  }

  /** 让本地缓存的在线 Profile 失效，下次签名时重新申请（用于续签）。 */
  invalidateProfile(): void {
    if (this.isImportedReady()) {
      throw new Error('已导入的 Profile 需要重新导入新的 p7b 才能续签，请前往设置更新签名材料。');
    }
    removeIfExists(this.paths().profilePath);
    this.auth.setMeta(META_PROFILE_EXPIRES_AT, '0').catch(() => {});
    this.auth.setMeta(META_PROFILE_VERIFIED, '0').catch(() => {});
  }

  private async ensureOnlineReady(): Promise<void> {
    if (this.auth.getAuthMode() === AUTH_MODE_SERVICE_ACCOUNT) {
      const configured: boolean = await this.auth.isServiceAccountConfigured();
      if (!configured) {
        throw new Error('尚未导入 Service Account 凭据，请在设置中导入。');
      }
      if (this.auth.getAppId() === '') {
        throw new Error('缺少 AGC 应用 ID（appId），请在设置中填写后再申请 Profile。');
      }
    } else {
      await this.auth.ensureToken();
    }
  }

  private async requestCert(paths: SigningPaths, refreshKey: boolean, log: EventLog): Promise<string> {
    log('request_cert', '');
    if (refreshKey) {
      removeIfExists(paths.keyPath);
      removeIfExists(paths.csrPath);
      removeIfExists(paths.certPath);
    }
    let csr: string = '';
    if (!pathExists(paths.keyPath) || !pathExists(paths.csrPath)) {
      csr = await this.transport.generateKeypair(paths.keyPath, paths.csrPath);
    } else {
      try {
        csr = fs.readTextSync(paths.csrPath).trim();
      } catch (err) {
        csr = '';
      }
      if (csr === '') {
        removeIfExists(paths.csrPath);
        csr = await this.transport.generateKeypair(paths.keyPath, paths.csrPath);
      }
    }
    if (csr === '') {
      throw new Error('本地 CSR 为空，无法申请调试证书。');
    }
    const request: CertRequest = {
      csr: normalizeCsrPem(csr),
      certName: `youpu-helper-debug-${nowUnix()}`,
      certType: 1
    };
    const text: string = await this.auth.agcSend(
      http.RequestMethod.POST, '/publish/v3/cert', JSON.stringify(request));
    const parsed: CertResponse = JSON.parse(text) as CertResponse;
    if (parsed.certInfo === undefined) {
      throw new Error('证书接口响应缺少 certInfo。');
    }
    const info: CertInfo = parsed.certInfo;
    const certId: string = info.id !== undefined ? String(info.id).trim() : '';
    if (certId === '') {
      throw new Error('证书接口响应缺少证书 ID。');
    }
    const downloadUrl: string = info.certDownloadUrl !== undefined ? info.certDownloadUrl : '';
    const bytes: Uint8Array = await this.auth.agcDownload(downloadUrl, '调试证书');
    writeBytes(paths.certPath, bytes);
    await this.auth.setMeta(META_CERT_ID, certId);
    return certId;
  }

  private async findDeviceId(udid: string): Promise<string> {
    const target: string = udid.trim();
    let from: number = 0;
    for (let round = 0; round < 20; round++) {
      const text: string = await this.auth.agcSend(
        http.RequestMethod.GET,
        `/publish/v2/device/list?fromRecCount=${from}&maxReqCount=100`);
      const parsed: DeviceListResponse = JSON.parse(text) as DeviceListResponse;
      const list: DeviceIdItem[] = parsed.deviceList !== undefined ? parsed.deviceList : [];
      for (let i = 0; i < list.length; i++) {
        const item: DeviceIdItem = list[i];
        const itemUdid: string = item.udid !== undefined ? item.udid.trim() : '';
        if (itemUdid === target && item.id !== undefined) {
          const id: string = String(item.id).trim();
          if (id !== '') {
            return id;
          }
        }
      }
      if (list.length < 100) {
        break;
      }
      from += list.length;
    }
    throw new Error('设备已注册但未在 AGC 设备列表中找到，请稍后重试。');
  }

  private async requestProfile(paths: SigningPaths, certId: string, deviceId: string,
    bundleName: string, udid: string, log: EventLog): Promise<number> {
    log('request_profile', '');
    const appId: string = this.auth.getAppId().trim();
    if (appId === '') {
      throw new Error('缺少 AGC 应用 ID（appId），请先在设置中填写后再申请 Profile。');
    }
    const request: ProvisionRequest = {
      provisionName: `youpu-helper-debug-${nowUnix()}`,
      provisionType: 1,
      certId: maybeNumber(certId),
      appId: appId,
      deviceIdList: [maybeNumber(deviceId)]
    };
    const text: string = await this.auth.agcSend(
      http.RequestMethod.POST, '/publish/v3/provision', JSON.stringify(request));
    const parsed: ProvisionResponse = JSON.parse(text) as ProvisionResponse;
    if (parsed.provisionInfo === undefined) {
      throw new Error('Profile 接口响应缺少 provisionInfo。');
    }
    const info: ProvisionInfo = parsed.provisionInfo;
    const downloadUrl: string = info.provisionDownloadUrl !== undefined ? info.provisionDownloadUrl : '';
    const bytes: Uint8Array = await this.auth.agcDownload(downloadUrl, '调试 Profile');
    writeBytes(paths.profilePath, bytes);

    let expiresAt: number = 0;
    if (info.expireTime !== undefined) {
      if (typeof info.expireTime === 'number') {
        expiresAt = normalizeUnix(info.expireTime);
      } else {
        const raw: number = Number.parseInt(info.expireTime, 10);
        if (Number.isFinite(raw)) {
          expiresAt = normalizeUnix(raw);
        }
      }
    }
    if (expiresAt <= 0) {
      try {
        expiresAt = await this.transport.profileExpiry(paths.profilePath);
      } catch (err) {
        expiresAt = 0;
      }
    }
    if (expiresAt <= 0) {
      expiresAt = nowUnix() + FALLBACK_PROFILE_DAYS * 86400;
    }

    await this.auth.setMeta(META_PROFILE_BUNDLE, bundleName);
    await this.auth.setMeta(META_PROFILE_UDID, udid);
    await this.auth.setMeta(META_PROFILE_EXPIRES_AT, `${expiresAt}`);
    await this.auth.setMeta(META_PROFILE_VERIFIED, '0');
    await this.auth.setMeta(META_SOURCE, SOURCE_ONLINE);
    return expiresAt;
  }

  private async ensureMaterials(deviceModel: string, bundleName: string, udid: string,
    log: EventLog): Promise<SigningPaths> {
    await this.ensureOnlineReady();
    const paths: SigningPaths = this.paths();
    ensureDir(paths.dir);
    ensureDir(paths.signedDir);

    const cachedUdid: string = this.auth.getMeta(META_PROFILE_UDID, '');
    const cachedBundle: string = this.auth.getMeta(META_PROFILE_BUNDLE, '');
    const cachedCertId: string = this.auth.getMeta(META_CERT_ID, '');
    const expiresAt: number = this.profileExpiresAt();
    const keyReady: boolean = pathExists(paths.keyPath) && pathExists(paths.csrPath) &&
      pathExists(paths.certPath);

    if (this.auth.getMeta(META_SOURCE, '') === SOURCE_ONLINE && keyReady &&
      pathExists(paths.profilePath) && cachedCertId !== '' &&
      cachedBundle === bundleName && cachedUdid === udid && expiresAt > nowUnix()) {
      log('profile_cached', '');
      return paths;
    }

    log('request_device', '');
    const device: DeviceBody = {
      deviceList: [{
        deviceName: truncate(deviceModel.trim(), 100),
        udid: udid.trim(),
        deviceType: 4
      }]
    };
    try {
      await this.auth.agcSend(http.RequestMethod.POST, '/publish/v2/device', JSON.stringify(device));
    } catch (err) {
      const code: string = err instanceof AgcError ? (err as AgcError).code : '';
      if (code !== '204144772') {
        throw err as Error;
      }
    }

    const deviceId: string = await this.findDeviceId(udid);

    let certId: string = '';
    if (keyReady && cachedCertId !== '' && pathExists(paths.certPath)) {
      certId = cachedCertId;
    } else {
      certId = await this.requestCert(paths, false, log);
    }

    let expires: number;
    try {
      expires = await this.requestProfile(paths, certId, deviceId, bundleName, udid, log);
    } catch (err) {
      if (certId === cachedCertId && cachedCertId !== '') {
        // 已有证书可能已过期或失效，重新生成密钥并申请证书后再试一次
        const freshCertId: string = await this.requestCert(paths, true, log);
        expires = await this.requestProfile(paths, freshCertId, deviceId, bundleName, udid, log);
      } else {
        throw err as Error;
      }
    }
    log('profile_ready', new Date(expires * 1000).toISOString().substring(0, 10));
    return paths;
  }

  async signAndInstall(target: string, deviceModel: string, hapPath: string, hapName: string,
    log: EventLog): Promise<SignResult> {
    const imported: boolean = this.isImportedReady();
    if (!imported) {
      await this.ensureOnlineReady();
    }
    const paths: SigningPaths = this.paths();
    ensureDir(paths.dir);
    ensureDir(paths.signedDir);

    let udidValue: string = '';
    if (!imported) {
      log('reading_udid', '');
      udidValue = await this.transport.udid(target);
      const masked: string = udidValue.length > 8 ?
        `${udidValue.substring(0, 4)}…${udidValue.substring(udidValue.length - 4)}` : udidValue;
      log('udid', masked);
    }

    log('parsing_bundle', hapName);
    const bundleName: string = await this.transport.hapBundleName(hapPath);
    if (bundleName === '') {
      throw new Error('未能解析 HAP 的 bundleName。');
    }
    log('bundle', bundleName);

    const materialPaths: SigningPaths = imported ? paths :
      await this.ensureMaterials(deviceModel, bundleName, udidValue, log);
    const baseName: string = sanitizeFileName(hapName.endsWith('.hap') ? hapName : `${hapName}.hap`);
    const signedName: string = baseName.endsWith('.hap') ?
      `${baseName.substring(0, baseName.length - 4)}-signed.hap` : `${baseName}-signed.hap`;
    const signedPath: string = `${paths.signedDir}/${signedName}`;

    log('signing', hapName);
    await this.transport.signHap(hapPath, signedPath, materialPaths.keyPath, materialPaths.certPath,
      materialPaths.profilePath);
    log('signed', '');

    const output: string = await this.transport.install(target, signedPath);
    if (output !== '') {
      log('output', output);
    }
    return { signedPath: signedPath, bundleName: bundleName, expiresAt: this.profileExpiresAt() };
  }
}
