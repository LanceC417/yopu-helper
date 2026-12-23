import { common } from '@kit.AbilityKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import { hapSha256, assertHapSha256 } from '../hap/HapStore';
import { http } from '@kit.NetworkKit';
import { HdcTransport, VerifiedCandidateReceipt } from '../hdc/HdcTransport';
import { AgcError, AUTH_MODE_SERVICE_ACCOUNT, AuthService, sha256Hex } from './AuthService';

const META_CERT_ID: string = 'signing_cert_id';
const META_PROFILE_BUNDLE: string = 'signing_profile_bundle';
const META_PROFILE_UDID: string = 'signing_profile_udid';
const META_PROFILE_EXPIRES_AT: string = 'signing_profile_expires_at';
const META_PROFILE_VERIFIED: string = 'signing_profile_verified';
const META_SOURCE: string = 'signing_source';
const SOURCE_ONLINE: string = 'online';
const SOURCE_IMPORTED: string = 'imported';

// 在线缓存独立元数据（清除导入不删在线，导入不覆盖在线缓存）。
const META_ONLINE_CERT_ID: string = 'signing_online_cert_id';
const META_ONLINE_BUNDLE: string = 'signing_online_bundle';
const META_ONLINE_UDID: string = 'signing_online_udid';
const META_ONLINE_EXPIRES_AT: string = 'signing_online_expires_at';
const META_ONLINE_VERIFIED: string = 'signing_online_verified';
const META_CACHE_PRINCIPAL: string = 'signing_cache_principal';
const META_CACHE_APPID: string = 'signing_cache_appid';
// 生效版本指针（单个可恢复提交点）。
const META_ONLINE_VERSION: string = 'signing_online_version';
const META_IMPORTED_VERSION: string = 'signing_imported_version';
// 显式清除导入的持久墓碑：只有已提交清除且指针为空时才可回收残留镜像/旧根文件。
const META_IMPORTED_CLEARED: string = 'signing_imported_cleared';

export type SigningErrorCategory = 'network' | 'timeout' | 'cancel' | 'unauthorized' |
  'forbidden' | 'quota' | 'param' | 'server' | 'unknown';

/** P0-03：错误分类。仅用于决策是否重试/换证，不吞错。 */
export function classifySigningError(err: Object): SigningErrorCategory {
  const message: string = err instanceof Error ? err.message : String(err);
  const lower: string = message.toLowerCase();
  const code: string = err instanceof AgcError ? (err as AgcError).code.trim() : '';
  if (lower.includes('cancel') || lower.includes('abort') || message.includes('取消')) {
    return 'cancel';
  }
  if (lower.includes('timeout') || lower.includes('timed out') || lower.includes('etimedout') ||
    message.includes('超时')) {
    return 'timeout';
  }
  if (code === '401' || lower.includes('unauthorized') || message.includes('登录已失效') ||
    message.includes('登录已过期')) {
    return 'unauthorized';
  }
  if (code === '204144765' || code === '204144764' || code === '429' ||
    lower.includes('quota') || message.includes('配额') || message.includes('过于频繁')) {
    return 'quota';
  }
  if (code === '403' || lower.includes('forbidden') || message.includes('权限不足') ||
    message.includes('请求被拒绝')) {
    return 'forbidden';
  }
  if (lower.includes('failed to connect') || lower.includes('enotfound') ||
    lower.includes('econnrefused') || lower.includes('network') || message.includes('无法连接') ||
    message.includes('网络')) {
    return 'network';
  }
  if (code === '400' || code === '422' || lower.includes('invalid') || lower.includes('missing') ||
    message.includes('参数') || message.includes('不能为空') || message.includes('格式')) {
    return 'param';
  }
  if (code.startsWith('5') || lower.includes('http 5') || message.includes('HTTP 5') ||
    lower.includes('internal error') || lower.includes('bad gateway') ||
    lower.includes('service unavailable')) {
    return 'server';
  }
  if (code !== '' && code !== '0') {
    return 'unknown';
  }
  if (lower.includes('http 4')) {
    return 'param';
  }
  return 'unknown';
}

/** P0-03：仅明确证书失效才允许换证重试一次。 */
export function isCertificateInvalidError(err: Object): boolean {
  const message: string = err instanceof Error ? err.message : String(err);
  const lower: string = message.toLowerCase();
  if (err instanceof AgcError) {
    const code: string = (err as AgcError).code.trim().toLowerCase();
    if (code.includes('cert')) {
      return true;
    }
  }
  const certHints: string[] = ['证书过期', '证书失效', '证书无效', '证书已吊销', '证书吊销',
    'cert expired', 'cert invalid', 'certificate expired', 'certificate invalid',
    'certificate revoked', 'unknown cert', 'cert not found'];
  for (let i = 0; i < certHints.length; i++) {
    if (lower.includes(certHints[i])) {
      return true;
    }
  }
  return false;
}

export const SIGN_INSTALL_CANCELLED: string = 'YHELPER_INSTALL_CANCELLED';

export type EventLog = (event: string, detail: string) => void;

export interface SignResult {
  deviceId: string;
  signedPath: string;
  bundleName: string;
  expiresAt: number;
  inputSha256: string;
  sourceBinding: string;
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
  certName?: string;
  certType?: number | string;
  certDownloadUrl?: string;
}

interface CertListResponse {
  certList?: CertInfo[];
}

interface PendingCertificate {
  scope: string;
  name: string;
  csrSha256: string;
}

interface CertResponse {
  certInfo?: CertInfo;
}

interface ProvisionRequest {
  provisionName: string;
  provisionType: number;
  certId: string;
  appId: string;
  deviceIdList: string[];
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

interface VersionMeta {
  expiry: string;
  certId: string;
  bundle: string;
  udid: string;
  principal: string;
  appId: string;
  createdAt: string;
  candidatePolicy: string;
  profileSha256: string;
  certificateSha256: string;
}

interface MetaUpdate {
  key: string;
  value: string;
}

interface JournalRecord {
  newVersion: string;
  oldFiles: string[];
  oldMetas: MetaUpdate[];
}

const KEY_FILE: string = 'key.pem';
const CSR_FILE: string = 'csr.pem';
const CERT_FILE: string = 'cert.cer';
const PROFILE_FILE: string = 'profile.p7b';
const VERSION_META_FILE: string = 'meta.txt';
const JOURNAL_FILE: string = 'commit.journal';
let versionSequence: number = 0;

function nowUnix(): number {
  return Math.floor(Date.now() / 1000);
}

function ensureDir(path: string): void {
  try {
    if (!fs.accessSync(path)) {
      fs.mkdirSync(path, true);
    }
  } catch (error) {
    throw error as Error;
  }
}

// Preserve original file errors for the transaction owner to roll back.
function copyFileStrict(src: string, dst: string): void {
  try {
    fs.copyFileSync(src, dst);
  } catch (error) {
    throw error as Error;
  }
}

function readTextStrict(path: string): string {
  try {
    return fs.readTextSync(path);
  } catch (error) {
    throw error as Error;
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

/** 仅返回直接子项名（真实文件系统与测试用内存文件系统均适用）。 */
function listImmediateNames(dir: string): string[] {
  let raw: string[] = [];
  try {
    raw = fs.listFileSync(dir);
  } catch (err) {
    return [];
  }
  if (raw === undefined || raw === null) {
    return [];
  }
  const out: string[] = [];
  for (let i = 0; i < raw.length; i++) {
    const name: string = raw[i];
    if (name.indexOf('/') === -1 && name !== '') {
      out.push(name);
    }
  }
  return out;
}

function statIsDirectory(path: string): boolean {
  try {
    const st: fs.Stat = fs.statSync(path);
    if (st.isDirectory !== undefined) {
      return st.isDirectory();
    }
    return true;
  } catch (err) {
    return false;
  }
}

function removeTree(path: string): void {
  if (!pathExists(path)) {
    return;
  }
  try {
    if (statIsDirectory(path)) {
      const names: string[] = listImmediateNames(path);
      for (let i = 0; i < names.length; i++) {
        removeTree(path + '/' + names[i]);
      }
      if (pathExists(path)) {
        fs.rmdirSync(path);
      }
    } else {
      removeIfExists(path);
    }
  } catch (err) {
    // 清理失败不阻断主流程；残留由下次启动回收
  }
}

function fileNonEmpty(path: string): boolean {
  if (!pathExists(path)) {
    return false;
  }
  try {
    return fs.statSync(path).size > 0;
  } catch (err) {
    return false;
  }
}

function removeLegacyDirIfEmpty(dir: string): void {
  try {
    if (!fs.accessSync(dir)) {
      return;
    }
    if (listImmediateNames(dir).length !== 0) {
      return;
    }
    fs.rmdirSync(dir);
  } catch (err) {
    // 忽略
  }
}

function parentOf(path: string): string {
  const slash: number = path.lastIndexOf('/');
  return slash > 0 ? path.substring(0, slash) : '';
}

/** 写入新目录（目标应不存在）；任何失败由调用方清理整个新目录。 */
function copyToNewPath(src: string, dst: string): void {
  const parent: string = parentOf(dst);
  if (parent !== '') {
    ensureDir(parent);
  }
  removeIfExists(dst);
  copyFileStrict(src, dst);
}

/** 覆盖既有目标文件：不预先删除目标，失败时旧字节仍在（配合 journal/备份恢复）。 */
function overwriteFromSource(src: string, dst: string): void {
  const parent: string = parentOf(dst);
  if (parent !== '') {
    ensureDir(parent);
  }
  copyFileStrict(src, dst);
}

function utf8Encode(input: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    let code: number = input.charCodeAt(i);
    if (code >= 0xD800 && code <= 0xDBFF && i + 1 < input.length) {
      const low: number = input.charCodeAt(i + 1);
      if (low >= 0xDC00 && low <= 0xDFFF) {
        code = ((code - 0xD800) << 10) + (low - 0xDC00) + 0x10000;
        i++;
      }
    }
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xC0 | (code >> 6));
      bytes.push(0x80 | (code & 0x3F));
    } else if (code < 0x10000) {
      bytes.push(0xE0 | (code >> 12));
      bytes.push(0x80 | ((code >> 6) & 0x3F));
      bytes.push(0x80 | (code & 0x3F));
    } else {
      bytes.push(0xF0 | (code >> 18));
      bytes.push(0x80 | ((code >> 12) & 0x3F));
      bytes.push(0x80 | ((code >> 6) & 0x3F));
      bytes.push(0x80 | (code & 0x3F));
    }
  }
  return new Uint8Array(bytes);
}

function writeBytes(path: string, data: Uint8Array): void {
  const parent: string = parentOf(path);
  if (parent !== '') {
    ensureDir(parent);
  }
  try {
    const file: fs.File = fs.openSync(path, fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE | fs.OpenMode.TRUNC);
    try {
      const buffer: ArrayBuffer = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
      fs.writeSync(file.fd, buffer);
    } finally {
      fs.closeSync(file);
    }
  } catch (error) {
    throw error as Error;
  }
}

function writeTextFile(path: string, text: string): void {
  writeBytes(path, utf8Encode(text));
  if (!fileNonEmpty(path)) {
    throw new Error('写入文件失败：内容为空。');
  }
}

function sanitizeMetaValue(value: string): string {
  return value.replace(/[\r\n=]/g, '_');
}

function emptyVersionMeta(): VersionMeta {
  return { expiry: '', certId: '', bundle: '', udid: '', principal: '', appId: '', createdAt: '', candidatePolicy: '', profileSha256: '', certificateSha256: '' };
}

function truncate(text: string, max: number): string {
  return text.length <= max ? text : text.substring(0, max);
}

function normalizeCsrPem(csr: string): string {
  return csr.trim()
    .replace('BEGIN CERTIFICATE REQUEST', 'BEGIN NEW CERTIFICATE REQUEST')
    .replace('END CERTIFICATE REQUEST', 'END NEW CERTIFICATE REQUEST');
}

function normalizeUnix(raw: number): number {
  return raw > 10000000000 ? Math.floor(raw / 1000) : raw;
}

function parseUnix(raw: string): number {
  const value: number = Number.parseInt(raw, 10);
  return Number.isFinite(value) && value > 0 ? value : 0;
}

function nextVersionId(prefix: string): string {
  versionSequence += 1;
  const rand: number = Math.floor(Math.random() * 100000000);
  return prefix + '-' + Date.now().toString(36) + '-' + rand.toString(36) + '-' + versionSequence.toString(36);
}

export class SigningService {
  private ctx: common.UIAbilityContext;
  private transport: HdcTransport;
  private auth: AuthService;
  private forceRefresh: boolean = false;
  private opChain: Promise<void> = Promise.resolve();

  constructor(ctx: common.UIAbilityContext, transport: HdcTransport, auth: AuthService) {
    this.ctx = ctx;
    this.transport = transport;
    this.auth = auth;
    // 只有认证存储已确认就绪时才允许尽力镜像旧版根目录；存储未就绪时绝不复用旧文件。
    if (this.auth.isStorageReady()) {
      this.mirrorLegacyRootBestEffort();
    }
    this.auth.whenStorageReady(() => {
      this.mirrorLegacyRootBestEffort();
    });
  }

  /**
   * 兼容旧版仅把材料放在 signing 根目录的安装：只复制到 imported 镜像，不删除原件、不改元数据。
   * 仅在偏好可读、没有版本指针且来源仍为导入时生效；新布局与存储故障路径不触碰文件。
   */
  private mirrorLegacyRootBestEffort(): void {
    try {
      if (this.getMeta(META_SOURCE, '') !== SOURCE_IMPORTED) {
        return;
      }
      if (this.getMeta(META_IMPORTED_CLEARED, '0') === '1') {
        return;
      }
      if (this.activeVersionId(SOURCE_IMPORTED) !== '') {
        return;
      }
      const mirror: string = this.kindDir(SOURCE_IMPORTED);
      const names: string[] = this.mirrorNames(SOURCE_IMPORTED);
      for (let i = 0; i < names.length; i++) {
        const src: string = this.baseDir() + '/' + names[i];
        const dst: string = mirror + '/' + names[i];
        if (!fileNonEmpty(dst) && fileNonEmpty(src)) {
          ensureDir(mirror);
          copyToNewPath(src, dst);
        }
      }
    } catch (err) {
      // 尽力而为的兼容镜像；失败不产生偏好/指针变化，之后的显式操作会再次校验存储与副本。
    }
  }

  /**
   * 页面/冷启动公开的初始化恢复入口：在同一串行队列内完成提交日志恢复、旧布局迁移、
   * 已提交清除残留回收与元数据同步。失败直接拒绝，不吞掉日志/备份/存储故障；
   * 后续重试仍可重新进入队列，普通签装入口也保留自己的恢复前检。
   */
  async initializeRecovery(): Promise<void> {
    return await this.runExclusive(async (): Promise<void> => {
      if (!this.auth.isStorageReady()) {
        throw new Error('账号偏好存储尚未就绪，无法恢复签名材料。');
      }
      await this.prepareStorage();
    });
  }

  /** 所有会改动材料/元数据的操作在单进程内串行执行，避免并发提交互相覆盖。 */
  private runExclusive<T>(task: () => Promise<T>): Promise<T> {
    const next: Promise<T> = this.opChain.then((): Promise<T> => task());
    this.opChain = next.then((): void => {}, (): void => {});
    return next;
  }

  private baseDir(): string {
    return this.ctx.filesDir + '/signing';
  }

  private kindDir(kind: string): string {
    return this.baseDir() + '/' + kind;
  }

  private mirrorNames(kind: string): string[] {
    if (kind === SOURCE_IMPORTED) {
      return [KEY_FILE, CERT_FILE, PROFILE_FILE];
    }
    return [KEY_FILE, CSR_FILE, CERT_FILE, PROFILE_FILE];
  }

  private pointerKey(kind: string): string {
    return kind === SOURCE_IMPORTED ? META_IMPORTED_VERSION : META_ONLINE_VERSION;
  }

  private versionsRoot(kind: string): string {
    return this.kindDir(kind) + '/versions';
  }

  private versionDir(kind: string, versionId: string): string {
    return this.versionsRoot(kind) + '/' + versionId;
  }

  private onlinePaths(): SigningPaths {
    const dir: string = this.kindDir(SOURCE_ONLINE);
    return {
      dir: dir,
      keyPath: dir + '/' + KEY_FILE,
      csrPath: dir + '/' + CSR_FILE,
      certPath: dir + '/' + CERT_FILE,
      profilePath: dir + '/' + PROFILE_FILE,
      signedDir: this.ctx.filesDir + '/signed'
    };
  }

  private importedPaths(): SigningPaths {
    const dir: string = this.kindDir(SOURCE_IMPORTED);
    return {
      dir: dir,
      keyPath: dir + '/' + KEY_FILE,
      csrPath: dir + '/' + CSR_FILE,
      certPath: dir + '/' + CERT_FILE,
      profilePath: dir + '/' + PROFILE_FILE,
      signedDir: this.ctx.filesDir + '/signed'
    };
  }

  private getMeta(key: string, fallback: string = ''): string {
    return this.auth.getMeta(key, fallback);
  }

  private async setMeta(key: string, value: string): Promise<void> {
    await this.auth.setMeta(key, value);
  }

  private writeVersionMeta(dir: string, meta: VersionMeta): void {
    const text: string = 'expiry=' + sanitizeMetaValue(meta.expiry) + '\n' +
      'certId=' + sanitizeMetaValue(meta.certId) + '\n' +
      'bundle=' + sanitizeMetaValue(meta.bundle) + '\n' +
      'udid=' + sanitizeMetaValue(meta.udid) + '\n' +
      'principal=' + sanitizeMetaValue(meta.principal) + '\n' +
      'appId=' + sanitizeMetaValue(meta.appId) + '\n' +
      'createdAt=' + sanitizeMetaValue(meta.createdAt) + '\n' +
      'candidatePolicy=' + sanitizeMetaValue(meta.candidatePolicy) + '\n' +
      'profileSha256=' + sanitizeMetaValue(meta.profileSha256) + '\n' +
      'certificateSha256=' + sanitizeMetaValue(meta.certificateSha256) + '\n';
    writeTextFile(dir + '/' + VERSION_META_FILE, text);
  }

  private readVersionMeta(dir: string): VersionMeta {
    const meta: VersionMeta = emptyVersionMeta();
    let text: string = '';
    try {
      text = fs.readTextSync(dir + '/' + VERSION_META_FILE);
    } catch (err) {
      return meta;
    }
    if (text === undefined || text === null || text === '') {
      return meta;
    }
    const lines: string[] = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line: string = lines[i];
      const eq: number = line.indexOf('=');
      if (eq <= 0) {
        continue;
      }
      const key: string = line.substring(0, eq).trim();
      const value: string = line.substring(eq + 1).trim();
      if (key === 'expiry') {
        meta.expiry = value;
      } else if (key === 'certId') {
        meta.certId = value;
      } else if (key === 'bundle') {
        meta.bundle = value;
      } else if (key === 'udid') {
        meta.udid = value;
      } else if (key === 'principal') {
        meta.principal = value;
      } else if (key === 'appId') {
        meta.appId = value;
      } else if (key === 'createdAt') {
        meta.createdAt = value;
      } else if (key === 'candidatePolicy') {
        meta.candidatePolicy = value;
      } else if (key === 'profileSha256') {
        meta.profileSha256 = value;
      } else if (key === 'certificateSha256') {
        meta.certificateSha256 = value;
      }
    }
    return meta;
  }

  private versionComplete(kind: string, dir: string): boolean {
    if (dir === '' || !pathExists(dir)) {
      return false;
    }
    const names: string[] = this.mirrorNames(kind);
    for (let i = 0; i < names.length; i++) {
      if (!fileNonEmpty(dir + '/' + names[i])) {
        return false;
      }
    }
    return fileNonEmpty(dir + '/' + VERSION_META_FILE);
  }

  private mirrorComplete(kind: string): boolean {
    const dir: string = this.kindDir(kind);
    const names: string[] = this.mirrorNames(kind);
    for (let i = 0; i < names.length; i++) {
      if (!fileNonEmpty(dir + '/' + names[i])) {
        return false;
      }
    }
    return true;
  }

  private activeVersionId(kind: string): string {
    // 偏好不可读时不能伪装成“尚无版本”，否则后续初始化/恢复会越过存储故障。
    return this.getMeta(this.pointerKey(kind), '').trim();
  }

  private activeVersionDir(kind: string): string {
    const id: string = this.activeVersionId(kind);
    if (id === '') {
      return '';
    }
    const dir: string = this.versionDir(kind, id);
    return this.versionComplete(kind, dir) ? dir : '';
  }

  /** 把生效版本的元数据同步到共享键（崩溃恢复与首次迁移时使用）。 */
  private async syncMetasFromVersion(kind: string, dir: string): Promise<void> {
    const meta: VersionMeta = this.readVersionMeta(dir);
    if (kind === SOURCE_IMPORTED) {
      await this.setMeta(META_SOURCE, SOURCE_IMPORTED);
      await this.setMeta(META_CERT_ID, '');
      await this.setMeta(META_PROFILE_BUNDLE, '');
      await this.setMeta(META_PROFILE_UDID, '');
      if (meta.expiry !== '') {
        await this.setMeta(META_PROFILE_EXPIRES_AT, meta.expiry);
      }
      await this.setMeta(META_PROFILE_VERIFIED, '0');
      return;
    }
    await this.setMeta(META_SOURCE, SOURCE_ONLINE);
    if (meta.certId !== '') {
      await this.setMeta(META_ONLINE_CERT_ID, meta.certId);
      await this.setMeta(META_CERT_ID, meta.certId);
    }
    if (meta.bundle !== '') {
      await this.setMeta(META_ONLINE_BUNDLE, meta.bundle);
      await this.setMeta(META_PROFILE_BUNDLE, meta.bundle);
    }
    if (meta.udid !== '') {
      await this.setMeta(META_ONLINE_UDID, meta.udid);
      await this.setMeta(META_PROFILE_UDID, meta.udid);
    }
    if (meta.expiry !== '') {
      await this.setMeta(META_ONLINE_EXPIRES_AT, meta.expiry);
      await this.setMeta(META_PROFILE_EXPIRES_AT, meta.expiry);
    }
    await this.setMeta(META_ONLINE_VERIFIED, '0');
    await this.setMeta(META_PROFILE_VERIFIED, '0');
    if (meta.principal !== '') {
      await this.setMeta(META_CACHE_PRINCIPAL, meta.principal);
    }
    if (meta.appId !== '') {
      await this.setMeta(META_CACHE_APPID, meta.appId);
    }
  }

  private cleanupUnreferencedVersions(kind: string, keepId: string): void {
    // 只有完整且确实由生效指针引用的版本才能作为保留目标；空指针/损坏状态绝不批量清空历史版本。
    if (keepId === '' || this.activeVersionDir(kind) !== this.versionDir(kind, keepId)) {
      return;
    }
    const root: string = this.versionsRoot(kind);
    const names: string[] = listImmediateNames(root);
    for (let i = 0; i < names.length; i++) {
      if (names[i] !== keepId) {
        removeTree(root + '/' + names[i]);
      }
    }
  }

  private lastFailedMirrorFile: string = '';

  /** 元数据事务：不更换版本，只原子提交来源/展示归属；失败保留 journal 与备份供回滚恢复。 */
  private async commitMetadata(kind: string, updates: MetaUpdate[]): Promise<void> {
    const mirror: string = this.kindDir(kind);
    const names: string[] = this.mirrorNames(kind);
    const oldFiles: string[] = [];
    for (let i = 0; i < names.length; i++) {
      if (pathExists(mirror + '/' + names[i])) {
        oldFiles.push(names[i]);
      }
    }
    const rec: JournalRecord = { newVersion: nextVersionId('meta'), oldFiles: oldFiles, oldMetas: [] };
    for (let i = 0; i < updates.length; i++) {
      rec.oldMetas.push({ key: updates[i].key, value: this.getMeta(updates[i].key, '') });
    }
    const backupDir: string = mirror + '/rollback-' + rec.newVersion;
    ensureDir(backupDir);
    for (let i = 0; i < oldFiles.length; i++) {
      copyToNewPath(mirror + '/' + oldFiles[i], backupDir + '/' + oldFiles[i]);
    }
    const journal: string = mirror + '/' + JOURNAL_FILE;
    let text: string = 'newVersion=' + sanitizeMetaValue(rec.newVersion) + '\noldFiles=' + oldFiles.join(',') + '\n';
    for (let i = 0; i < rec.oldMetas.length; i++) {
      text += 'oldMeta.' + encodeURIComponent(rec.oldMetas[i].key) + '=' +
        encodeURIComponent(rec.oldMetas[i].value) + '\n';
    }
    writeTextFile(journal, text);
    try {
      for (let i = 0; i < updates.length; i++) {
        await this.setMeta(updates[i].key, updates[i].value);
      }
    } catch (err) {
      try {
        await this.restoreRollback(kind, rec);
      } catch (rollbackErr) {
        // 回滚未完成：必须保留 journal 与备份，原始错误继续上抛。
      }
      throw err as Error;
    }
    removeIfExists(journal);
    removeTree(backupDir);
  }

  /** 事务提交：新版本已完整写入 versions/<id>；先备份旧生效镜像，写 journal，再物化镜像，最后切换指针与元数据。 */
  private async commitVersion(kind: string, versionId: string, updates: MetaUpdate[]): Promise<void> {
    const vDir: string = this.versionDir(kind, versionId);
    const mirror: string = this.kindDir(kind);
    const names: string[] = this.mirrorNames(kind);
    const oldFiles: string[] = [];
    for (let i = 0; i < names.length; i++) {
      if (pathExists(mirror + '/' + names[i])) {
        oldFiles.push(names[i]);
      }
    }
    // 在触碰任何生效文件之前读取全部旧元数据：偏好读取失败直接终止，不产生备份/日志残留。
    const oldValues: string[] = [];
    const rec: JournalRecord = { newVersion: versionId, oldFiles: oldFiles, oldMetas: [] };
    for (let i = 0; i < updates.length; i++) {
      oldValues.push(this.getMeta(updates[i].key, ''));
      rec.oldMetas.push({ key: updates[i].key, value: oldValues[i] });
    }
    const backupDir: string = mirror + '/rollback-' + versionId;
    ensureDir(backupDir);
    for (let i = 0; i < oldFiles.length; i++) {
      copyToNewPath(mirror + '/' + oldFiles[i], backupDir + '/' + oldFiles[i]);
    }
    let journalText: string = 'newVersion=' + sanitizeMetaValue(versionId) + '\noldFiles=' + oldFiles.join(',') + '\n';
    for (let i = 0; i < rec.oldMetas.length; i++) {
      journalText += 'oldMeta.' + encodeURIComponent(rec.oldMetas[i].key) + '=' +
        encodeURIComponent(rec.oldMetas[i].value) + '\n';
    }
    const journal: string = mirror + '/' + JOURNAL_FILE;
    writeTextFile(journal, journalText);
    let attempted: number = 0;
    this.lastFailedMirrorFile = '';
    try {
      for (let i = 0; i < names.length; i++) {
        this.lastFailedMirrorFile = names[i];
        overwriteFromSource(vDir + '/' + names[i], mirror + '/' + names[i]);
      }
      this.lastFailedMirrorFile = '';
      for (let i = 0; i < updates.length; i++) {
        attempted = i + 1;
        await this.setMeta(updates[i].key, updates[i].value);
      }
    } catch (err) {
      // 只有旧文件与旧元数据均完整恢复才清理日志和备份；否则保留两者供下次启动继续恢复。
      try {
        await this.restoreRollback(kind, rec);
      } catch (rollbackErr) {
        // 保留 journal/backup，绝不丢弃唯一可恢复副本；原始提交错误仍向上传递。
      }
      throw err as Error;
    }
    removeIfExists(journal);
    removeTree(backupDir);
  }

  private parseJournal(text: string): JournalRecord {
    const rec: JournalRecord = { newVersion: '', oldFiles: [], oldMetas: [] };
    const lines: string[] = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line: string = lines[i];
      const eq: number = line.indexOf('=');
      if (eq <= 0) {
        continue;
      }
      const key: string = line.substring(0, eq).trim();
      const value: string = line.substring(eq + 1).trim();
      if (key === 'newVersion') {
        rec.newVersion = value;
      } else if (key === 'oldFiles' && value !== '') {
        rec.oldFiles = value.split(',');
      } else if (key.startsWith('oldMeta.')) {
        try {
          rec.oldMetas.push({
            key: decodeURIComponent(key.substring('oldMeta.'.length)),
            value: decodeURIComponent(value)
          });
        } catch (err) {
          throw new Error('签名材料更新日志损坏，已停止操作以保护原有材料。');
        }
      }
    }
    return rec;
  }

  /** 回滚一次未提交更新：恢复旧文件及全部旧元数据后才清理日志/备份。任一步失败都保留恢复材料。 */
  private async restoreRollback(kind: string, rec: JournalRecord): Promise<void> {
    const mirror: string = this.kindDir(kind);
    const names: string[] = this.mirrorNames(kind);
    const backupDir: string = mirror + '/rollback-' + rec.newVersion;
    const journalPath: string = mirror + '/' + JOURNAL_FILE;
    const vDir: string = this.versionDir(kind, rec.newVersion);
    for (let i = 0; i < names.length; i++) {
      const name: string = names[i];
      if (rec.oldFiles.includes(name)) {
        if (!fileNonEmpty(backupDir + '/' + name)) {
          throw new Error('旧签名材料备份不完整，已停止操作并保留恢复文件。');
        }
        overwriteFromSource(backupDir + '/' + name, mirror + '/' + name);
      } else {
        removeIfExists(mirror + '/' + name);
      }
    }
    // 逆序恢复本次可能写入的全部旧值（含旧来源、旧有效期与旧缓存归属）。
    // 旧版本代码生成的日志没有 oldMetas，当时元数据尚未改写，保留现状即可。
    for (let i = rec.oldMetas.length - 1; i >= 0; i--) {
      await this.setMeta(rec.oldMetas[i].key, rec.oldMetas[i].value);
    }
    const pointer: string = this.activeVersionId(kind);
    if (pointer !== rec.newVersion) {
      removeTree(vDir);
    }
    removeIfExists(journalPath);
    removeTree(backupDir);
  }

  /** 启动恢复：按 journal 与已持久化指针决定回滚未提交更新或前滚已过提交点的更新。 */
  private async recoverPendingCommits(): Promise<void> {
    const kinds: string[] = [SOURCE_IMPORTED, SOURCE_ONLINE];
    for (let k = 0; k < kinds.length; k++) {
      const kind: string = kinds[k];
      const mirror: string = this.kindDir(kind);
      const journalPath: string = mirror + '/' + JOURNAL_FILE;
      if (!pathExists(journalPath)) {
        continue;
      }
      let text: string = '';
      try {
        text = fs.readTextSync(journalPath);
      } catch (err) {
        throw new Error('读取签名材料更新日志失败，已停止操作以保护原有材料。');
      }
      let rec: JournalRecord;
      try {
        rec = this.parseJournal(text);
      } catch (parseErr) {
        throw parseErr as Error;
      }
      if (rec.newVersion === '' || rec.newVersion.indexOf('/') !== -1 || rec.newVersion.indexOf('..') !== -1) {
        throw new Error('签名材料更新日志缺少有效版本标识，已停止操作以保护原有材料。');
      }
      const names: string[] = this.mirrorNames(kind);
      const backupDir: string = mirror + '/rollback-' + rec.newVersion;
      const vDir: string = this.versionDir(kind, rec.newVersion);
      const pointer: string = this.activeVersionId(kind);
      if (pointer === rec.newVersion && this.versionComplete(kind, vDir)) {
        // 已过提交点：前滚镜像并补齐元数据。
        for (let i = 0; i < names.length; i++) {
          if (!fileNonEmpty(vDir + '/' + names[i])) {
            throw new Error('待恢复的新签名材料不完整，已保留更新日志与备份。');
          }
          overwriteFromSource(vDir + '/' + names[i], mirror + '/' + names[i]);
        }
        await this.syncMetasFromVersion(kind, vDir);
      } else {
        // 未到提交点：恢复旧镜像与旧来源/旧有效期等整套元数据，任何失败保留日志与备份并停止。
        await this.restoreRollback(kind, rec);
        continue;
      }
      removeIfExists(journalPath);
      removeTree(backupDir);
      if (pointer !== rec.newVersion) {
        removeTree(vDir);
      }
    }
  }

  /** 从旧版目录（imported/ 或 signing 根）建立基线版本；只复制不删除原件。 */
  private async bootstrapIfNeeded(): Promise<void> {
    await this.bootstrapImported();
    await this.bootstrapOnline();
  }

  private async bootstrapImported(): Promise<void> {
    if (this.activeVersionId(SOURCE_IMPORTED) !== '') {
      return;
    }
    // 来源尚未加载或非导入态：保留旧文件原样，不猜测、不迁移。
    if (this.getMeta(META_SOURCE, '') !== SOURCE_IMPORTED) {
      return;
    }
    const mirror: string = this.kindDir(SOURCE_IMPORTED);
    let sourceDir: string = '';
    if (fileNonEmpty(mirror + '/' + KEY_FILE) && fileNonEmpty(mirror + '/' + CERT_FILE) &&
      fileNonEmpty(mirror + '/' + PROFILE_FILE)) {
      sourceDir = mirror;
    } else if (fileNonEmpty(this.baseDir() + '/' + KEY_FILE) && fileNonEmpty(this.baseDir() + '/' + CERT_FILE) &&
      fileNonEmpty(this.baseDir() + '/' + PROFILE_FILE)) {
      sourceDir = this.baseDir();
    } else {
      return;
    }
    const bootstrapId: string = 'v-imported-bootstrap';
    const bDir: string = this.versionDir(SOURCE_IMPORTED, bootstrapId);
    removeTree(bDir);
    ensureDir(bDir);
    const names: string[] = this.mirrorNames(SOURCE_IMPORTED);
    for (let i = 0; i < names.length; i++) {
      copyToNewPath(sourceDir + '/' + names[i], bDir + '/' + names[i]);
    }
    const meta: VersionMeta = emptyVersionMeta();
    meta.expiry = this.getMeta(META_PROFILE_EXPIRES_AT, '0');
    meta.createdAt = String(nowUnix());
    this.writeVersionMeta(bDir, meta);
    const updates: MetaUpdate[] = [
      { key: META_IMPORTED_VERSION, value: bootstrapId }
    ];
    await this.commitVersion(SOURCE_IMPORTED, bootstrapId, updates);
  }

  private async bootstrapOnline(): Promise<void> {
    if (this.activeVersionId(SOURCE_ONLINE) !== '') {
      return;
    }
    const mirror: string = this.kindDir(SOURCE_ONLINE);
    if (this.getMeta(META_ONLINE_CERT_ID, '') === '' || !this.mirrorComplete(SOURCE_ONLINE)) {
      return;
    }
    const bootstrapId: string = 'v-online-bootstrap';
    const bDir: string = this.versionDir(SOURCE_ONLINE, bootstrapId);
    removeTree(bDir);
    ensureDir(bDir);
    const names: string[] = this.mirrorNames(SOURCE_ONLINE);
    for (let i = 0; i < names.length; i++) {
      copyToNewPath(mirror + '/' + names[i], bDir + '/' + names[i]);
    }
    const meta: VersionMeta = emptyVersionMeta();
    meta.expiry = this.getMeta(META_ONLINE_EXPIRES_AT, '0');
    meta.certId = this.getMeta(META_ONLINE_CERT_ID, '');
    meta.bundle = this.getMeta(META_ONLINE_BUNDLE, '');
    meta.udid = this.getMeta(META_ONLINE_UDID, '');
    meta.principal = this.getMeta(META_CACHE_PRINCIPAL, '');
    meta.appId = this.getMeta(META_CACHE_APPID, '');
    meta.createdAt = String(nowUnix());
    this.writeVersionMeta(bDir, meta);
    const updates: MetaUpdate[] = [
      { key: META_ONLINE_VERSION, value: bootstrapId }
    ];
    await this.commitVersion(SOURCE_ONLINE, bootstrapId, updates);
  }

  /**
   * 清除导入的事务已提交（墓碑=1 且指针为空、来源非导入）但进程在删文件前中断时，
   * 回收残留的导入镜像、版本和旧根文件。绝不触碰在线目录/在线版本/在线元数据。
   */
  private purgeClearedImportedOrphans(): void {
    if (this.getMeta(META_IMPORTED_CLEARED, '') !== '1') {
      return;
    }
    if (this.activeVersionId(SOURCE_IMPORTED) !== '') {
      return;
    }
    if (this.getMeta(META_SOURCE, '') === SOURCE_IMPORTED) {
      return;
    }
    removeTree(this.kindDir(SOURCE_IMPORTED));
    const names: string[] = this.mirrorNames(SOURCE_IMPORTED);
    for (let i = 0; i < names.length; i++) {
      removeIfExists(this.baseDir() + '/' + names[i]);
    }
  }

  /** 目录准备、残留回收、崩溃恢复与旧布局基线迁移（仅异步操作内部在互斥锁中调用）。 */
  private async prepareStorage(): Promise<void> {
    // 先验证偏好确实可读且已就绪；存储故障时在任何目录清理/恢复/迁移之前停止。
    this.getMeta(META_SOURCE, '');
    const base: string = this.baseDir();
    ensureDir(base);
    ensureDir(this.kindDir(SOURCE_ONLINE));
    ensureDir(this.kindDir(SOURCE_IMPORTED));
    ensureDir(this.versionsRoot(SOURCE_ONLINE));
    ensureDir(this.versionsRoot(SOURCE_IMPORTED));
    const baseNames: string[] = listImmediateNames(base);
    for (let i = 0; i < baseNames.length; i++) {
      if (baseNames[i].startsWith('tmp-')) {
        removeTree(base + '/' + baseNames[i]);
      }
    }
    await this.recoverPendingCommits();
    await this.bootstrapIfNeeded();
    this.purgeClearedImportedOrphans();
    this.cleanupUnreferencedVersions(SOURCE_IMPORTED, this.activeVersionId(SOURCE_IMPORTED));
    this.cleanupUnreferencedVersions(SOURCE_ONLINE, this.activeVersionId(SOURCE_ONLINE));
    // 清理崩溃在 journal 写入之前遗留的孤立备份目录（有 journal 的备份已在恢复中处理）。
    const kinds: string[] = [SOURCE_IMPORTED, SOURCE_ONLINE];
    for (let k = 0; k < kinds.length; k++) {
      const mirror: string = this.kindDir(kinds[k]);
      const names: string[] = listImmediateNames(mirror);
      for (let i = 0; i < names.length; i++) {
        if (names[i].startsWith('rollback-') && !pathExists(mirror + '/' + JOURNAL_FILE)) {
          removeTree(mirror + '/' + names[i]);
        }
      }
    }
  }

  /** 在线版本只有与当前登录主体、应用匹配且镜像完整时才能代表当前账号的有效期。 */
  private ownedOnlineVersionDir(): string {
    const dir: string = this.activeVersionDir(SOURCE_ONLINE);
    if (dir === '' || !this.mirrorComplete(SOURCE_ONLINE)) {
      return '';
    }
    const principal: string = this.auth.principalId().trim();
    const appId: string = this.auth.getSigningAppId().trim();
    const meta: VersionMeta = this.readVersionMeta(dir);
    if (principal === '' || appId === '' || meta.principal !== principal || meta.appId !== appId) {
      return '';
    }
    return dir;
  }

  // 显示/提醒/缓存必须共用归属判断；偏好读取失败显式传播，不返回伪造的 0 掩盖故障。
  profileExpiresAt(): number {
    const source: string = this.resolveSource();
    if (source === SOURCE_IMPORTED) {
      const importedDir: string = this.activeVersionDir(SOURCE_IMPORTED);
      if (importedDir !== '') {
        return parseUnix(this.readVersionMeta(importedDir).expiry);
      }
      return parseUnix(this.getMeta(META_PROFILE_EXPIRES_AT, '0'));
    }
    const onlineDir: string = this.ownedOnlineVersionDir();
    if (onlineDir !== '') {
      return parseUnix(this.readVersionMeta(onlineDir).expiry);
    }
    // 无归属当前账号的在线版本时，只认可同样归属当前账号的共享展示元数据。
    const principal: string = this.auth.principalId().trim();
    const appId: string = this.auth.getSigningAppId().trim();
    if (principal !== '' && appId !== '' &&
      this.getMeta(META_CACHE_PRINCIPAL, '') === principal && this.getMeta(META_CACHE_APPID, '') === appId) {
      return parseUnix(this.getMeta(META_ONLINE_EXPIRES_AT, '0'));
    }
    return 0;
  }

  private importedMaterialExists(): boolean {
    const id: string = this.activeVersionId(SOURCE_IMPORTED);
    if (id !== '') {
      return this.versionComplete(SOURCE_IMPORTED, this.versionDir(SOURCE_IMPORTED, id));
    }
    // 指针为空时只有“仍选择导入且未提交清除”的旧版根材料可回退；已清除的残留不算可用，
    // 避免 clearImported 提交后崩溃留下文件被误判为可切回，或旧在线目录被当成导入。
    if (this.getMeta(META_SOURCE, '') !== SOURCE_IMPORTED ||
      this.getMeta(META_IMPORTED_CLEARED, '0') === '1') {
      return false;
    }
    const mirror: string = this.kindDir(SOURCE_IMPORTED);
    if (fileNonEmpty(mirror + '/' + KEY_FILE) && fileNonEmpty(mirror + '/' + CERT_FILE) &&
      fileNonEmpty(mirror + '/' + PROFILE_FILE)) {
      return true;
    }
    return fileNonEmpty(this.baseDir() + '/' + KEY_FILE) && fileNonEmpty(this.baseDir() + '/' + CERT_FILE) &&
      fileNonEmpty(this.baseDir() + '/' + PROFILE_FILE);
  }

  private onlineMaterialExists(): boolean {
    const id: string = this.activeVersionId(SOURCE_ONLINE);
    return id !== '' && this.versionComplete(SOURCE_ONLINE, this.versionDir(SOURCE_ONLINE, id)) &&
      this.mirrorComplete(SOURCE_ONLINE);
  }

  /** 签名来源偏好与材料存在性独立：显式 online 时优先在线申请（即使尚无缓存），导入材料仍完整保留。 */
  private resolveSource(): string {
    const preferred: string = this.getMeta(META_SOURCE, '');
    if (preferred === SOURCE_ONLINE) {
      return SOURCE_ONLINE;
    }
    if (preferred === SOURCE_IMPORTED) {
      return this.importedMaterialExists() ? SOURCE_IMPORTED : this.auth.getAuthMode();
    }
    // 历史无偏好记录：沿用旧版导入优先的展示/使用习惯，但调用方必须已确认材料存在。
    if (this.importedMaterialExists()) {
      return SOURCE_IMPORTED;
    }
    if (this.onlineMaterialExists()) {
      return SOURCE_ONLINE;
    }
    return this.auth.getAuthMode();
  }

  /** 导入材料是否完整存在（用于管理与切换入口），不表示当前一定优先使用导入来源。 */
  isImportedReady(): boolean {
    // 旧版根目录惰性兼容镜像，仅在已确认存储就绪时尽力复制；不改变来源、有效期或指针。
    try {
      if (this.auth.isStorageReady()) {
        this.mirrorLegacyRootBestEffort();
      }
    } catch (err) {
      // 只读探测不得因兼容复制失败改变状态；真正导入/签名会继续校验材料。
    }
    return this.importedMaterialExists();
  }

  hasCredentials(): boolean {
    if (this.resolveSource() === SOURCE_IMPORTED) {
      return this.importedMaterialExists();
    }
    return this.auth.isLoggedIn();
  }

  currentSource(): string {
    return this.resolveSource();
  }

  renewalStatus(): RenewalStatus {
    const expiresAt: number = this.profileExpiresAt();
    const source: string = this.currentSource();
    const verified: boolean = expiresAt > 0 && this.getMeta(META_PROFILE_VERIFIED, '0') === '1';
    if (expiresAt <= 0) {
      return { status: 'none', daysLeft: 0, expiresAt: 0, verified: false, source: source };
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
    return { status: status, daysLeft: daysLeft, expiresAt: expiresAt, verified: verified, source: source };
  }

  private async readTempText(path: string, label: string): Promise<string> {
    let text: string = '';
    try {
      text = fs.readTextSync(path);
    } catch (err) {
      throw new Error(label + '读取失败：' + (err as Error).message);
    }
    if (text === undefined || text === null || text.trim() === '') {
      throw new Error(label + '内容为空。');
    }
    return text;
  }

  /** 原生绑定校验：私钥必须与下载/导入的叶证书公钥匹配。旧测试替身未提供原生能力时跳过。 */
  private async bindingIsValid(keyPath: string, certPath: string): Promise<boolean> {
    if (this.transport.verifyMaterial === undefined) {
      return true;
    }
    try {
      await this.transport.verifyMaterial(keyPath, certPath);
      return true;
    } catch (err) {
      return false;
    }
  }

  private async verifyMaterialBinding(keyPath: string, certPath: string, label: string): Promise<void> {
    if (this.transport.verifyMaterial === undefined) {
      return;
    }
    try {
      await this.transport.verifyMaterial(keyPath, certPath);
    } catch (err) {
      const msg: string = err instanceof Error ? err.message : String(err);
      throw new Error(label + '私钥与证书不匹配或材料损坏（' + msg + '）。原有签名材料保持不变。');
    }
  }

  /** 使用前最后防线：重新解析实际 Profile 文件，期限未知、损坏或到达边界都拒绝签名。 */
  private async verifyMaterialAtUse(kind: string, paths: SigningPaths, expectedExpiry: number): Promise<void> {
    const retry: string = kind === SOURCE_IMPORTED ? '请在设置中重新导入有效材料。' : '请重新申请有效的在线签名材料。';
    if (!fileNonEmpty(paths.keyPath) || !fileNonEmpty(paths.certPath) || !fileNonEmpty(paths.profilePath)) {
      throw new Error('当前签名材料不完整，已停止签名和安装。' + retry);
    }
    let actualExpiry: number = 0;
    try {
      actualExpiry = normalizeUnix(await this.transport.profileExpiry(paths.profilePath));
    } catch (err) {
      const msg: string = err instanceof Error ? err.message : String(err);
      throw new Error('当前 Profile 损坏或无法解析（' + msg + '），已停止签名和安装。' + retry);
    }
    const now: number = nowUnix();
    if (!Number.isFinite(actualExpiry) || actualExpiry <= 0) {
      throw new Error('当前 Profile 无法确认有效期，已停止签名和安装。' + retry);
    }
    if (actualExpiry <= now || !Number.isFinite(expectedExpiry) || expectedExpiry <= 0 || expectedExpiry <= now) {
      throw new Error('当前 Profile 已过期或到达有效期边界，已停止签名和安装。' + retry);
    }
    await this.verifyMaterialBinding(paths.keyPath, paths.certPath, '当前签名');
  }

  // Policy 1 binds a newly issued online Profile to its explicit single-device
  // request; the current public request never grants or asks for any ACL.
  // Legacy imports and legacy caches intentionally retain their existing contract.
  private async verifyNewCandidate(paths: SigningPaths, bundle: string, device: string): Promise<VerifiedCandidateReceipt> {
    if (this.transport.verifyCandidate === undefined) {
      throw new Error('当前原生校验模块不可用，未启用本次候选签名材料。');
    }
    const receipt: VerifiedCandidateReceipt = await this.transport.verifyCandidate(
      paths.keyPath, paths.certPath, paths.profilePath, bundle, device, []);
    if (receipt === undefined || receipt === null ||
      !Number.isSafeInteger(receipt.expiresAt) || !Number.isSafeInteger(receipt.certificateNotAfter) ||
      receipt.expiresAt <= nowUnix() || receipt.certificateNotAfter < receipt.expiresAt ||
      !/^[a-f0-9]{64}$/.test(receipt.profileSha256) || !/^[a-f0-9]{64}$/.test(receipt.certificateSha256)) {
      throw new Error('候选签名可信链校验失败，未启用本次材料。');
    }
    return receipt;
  }

  private async verifyBoundCandidate(paths: SigningPaths, meta: VersionMeta,
    bundle: string, device: string): Promise<void> {
    if (meta.candidatePolicy === '' && meta.profileSha256 === '' && meta.certificateSha256 === '') {
      return; // backward compatibility: not a newly issued candidate
    }
    if (meta.candidatePolicy !== '1' || meta.bundle !== bundle || meta.udid !== device ||
      !/^[a-f0-9]{64}$/.test(meta.profileSha256) || !/^[a-f0-9]{64}$/.test(meta.certificateSha256)) {
      throw new Error('候选签名绑定不一致，已停止签名和安装。');
    }
    const receipt: VerifiedCandidateReceipt = await this.verifyNewCandidate(paths, bundle, device);
    if (receipt.profileSha256 !== meta.profileSha256 || receipt.certificateSha256 !== meta.certificateSha256 ||
      receipt.expiresAt < parseUnix(meta.expiry) || parseUnix(meta.expiry) <= nowUnix()) {
      throw new Error('候选签名材料已变化或失效，已停止签名和安装。');
    }
  }

  /** P0-1/P0-2：事务性导入离线材料。旧材料、旧元数据在提交成功前保持不变。 */
  async importMaterials(p12Path: string, password: string, profilePath: string): Promise<void> {
    return await this.runExclusive(async (): Promise<void> => {
      await this.importMaterialsLocked(p12Path, password, profilePath);
    });
  }

  private async importMaterialsLocked(p12Path: string, password: string, profilePath: string): Promise<void> {
    await this.prepareStorage();
    if (!pathExists(p12Path)) {
      throw new Error('请先选择 .p12 文件。');
    }
    if (!pathExists(profilePath)) {
      throw new Error('请先选择 .p7b Profile 文件。');
    }
    if (password === '') {
      throw new Error('请输入 p12 密码。');
    }
    const stageDir: string = this.baseDir() + '/tmp-import-' + nextVersionId('s');
    let candidateId: string = '';
    try {
      ensureDir(stageDir);
      const stageKey: string = stageDir + '/' + KEY_FILE;
      const stageCert: string = stageDir + '/' + CERT_FILE;
      const stageProfile: string = stageDir + '/' + PROFILE_FILE;
      try {
        await this.transport.importP12(p12Path, password, stageKey, stageCert);
      } catch (err) {
        const msg: string = err instanceof Error ? err.message : String(err);
        const lower: string = msg.toLowerCase();
        if (lower.includes('password') || lower.includes('passwd') || lower.includes('口令') ||
          lower.includes('密码') || lower.includes('decrypt') || lower.includes('mac')) {
          throw new Error('p12 口令错误或文件损坏：' + msg);
        }
        throw err as Error;
      }
      const keyText: string = await this.readTempText(stageKey, '私钥');
      if (!keyText.includes('PRIVATE KEY')) {
        throw new Error('私钥格式无效：缺少 PRIVATE KEY 标识。');
      }
      const certText: string = await this.readTempText(stageCert, '证书');
      if (!certText.includes('CERTIFICATE')) {
        throw new Error('证书格式无效：缺少 CERTIFICATE 标识。');
      }
      await this.verifyMaterialBinding(stageKey, stageCert, '导入的签名材料');
      copyFileStrict(profilePath, stageProfile);
      if (!fileNonEmpty(stageProfile)) {
        throw new Error('Profile 文件为空。');
      }
      let expiry: number = 0;
      try {
        expiry = await this.transport.profileExpiry(stageProfile);
        await this.transport.verifyProfile(stageKey, stageCert, stageProfile);
      } catch (err) {
        throw new Error('Profile 解析失败：' + (err as Error).message);
      }
      if (!Number.isFinite(expiry) || expiry <= 0) {
        throw new Error('未能解析 Profile 有效期。');
      }
      if (expiry <= nowUnix()) {
        throw new Error('Profile 已过期，请重新导出新的 .p7b 后再导入。');
      }
      // 完整写入独立新版本目录（不触碰生效目录）。
      candidateId = nextVersionId('v');
      const candDir: string = this.versionDir(SOURCE_IMPORTED, candidateId);
      ensureDir(candDir);
      const names: string[] = this.mirrorNames(SOURCE_IMPORTED);
      for (let i = 0; i < names.length; i++) {
        copyToNewPath(stageDir + '/' + names[i], candDir + '/' + names[i]);
        if (!fileNonEmpty(candDir + '/' + names[i])) {
          throw new Error('写入签名材料失败：' + names[i] + ' 内容为空。');
        }
      }
      const meta: VersionMeta = emptyVersionMeta();
      meta.expiry = String(expiry);
      meta.createdAt = String(nowUnix());
      this.writeVersionMeta(candDir, meta);
      const updates: MetaUpdate[] = [
        { key: META_SOURCE, value: SOURCE_IMPORTED },
        { key: META_CERT_ID, value: '' },
        { key: META_PROFILE_BUNDLE, value: '' },
        { key: META_PROFILE_UDID, value: '' },
        { key: META_PROFILE_EXPIRES_AT, value: String(expiry) },
        { key: META_PROFILE_VERIFIED, value: '0' },
        { key: META_IMPORTED_VERSION, value: candidateId },
        { key: META_IMPORTED_CLEARED, value: '0' }
      ];
      await this.commitVersion(SOURCE_IMPORTED, candidateId, updates);
      this.cleanupUnreferencedVersions(SOURCE_IMPORTED, candidateId);
    } finally {
      removeTree(stageDir);
    }
  }

  /** 清除导入材料：只删导入版本/镜像/遗留根文件，在线目录与在线缓存保持不变。 */
  async clearImported(): Promise<void> {
    return await this.runExclusive(async (): Promise<void> => {
      await this.clearImportedLocked();
    });
  }

  private async clearImportedLocked(): Promise<void> {
    await this.prepareStorage();
    // 先以 journal 事务提交指针/来源/展示元数据，持久化成功后才删除导入文件。
    const onlineDir: string = this.ownedOnlineVersionDir();
    let onlineMeta: VersionMeta = emptyVersionMeta();
    if (onlineDir !== '') {
      onlineMeta = this.readVersionMeta(onlineDir);
    }
    const updates: MetaUpdate[] = [];
    if (onlineDir !== '') {
      updates.push({ key: META_SOURCE, value: SOURCE_ONLINE });
      updates.push({ key: META_CERT_ID, value: onlineMeta.certId });
      updates.push({ key: META_PROFILE_BUNDLE, value: onlineMeta.bundle });
      updates.push({ key: META_PROFILE_UDID, value: onlineMeta.udid });
      updates.push({ key: META_PROFILE_EXPIRES_AT, value: onlineMeta.expiry !== '' ? onlineMeta.expiry : '0' });
      updates.push({ key: META_PROFILE_VERIFIED, value: this.getMeta(META_ONLINE_VERIFIED, '0') });
    } else {
      updates.push({ key: META_SOURCE, value: '' });
      updates.push({ key: META_CERT_ID, value: '' });
      updates.push({ key: META_PROFILE_BUNDLE, value: '' });
      updates.push({ key: META_PROFILE_UDID, value: '' });
      updates.push({ key: META_PROFILE_EXPIRES_AT, value: '0' });
      updates.push({ key: META_PROFILE_VERIFIED, value: '0' });
    }
    updates.push({ key: META_IMPORTED_VERSION, value: '' });
    updates.push({ key: META_IMPORTED_CLEARED, value: '1' });
    await this.commitMetadata(SOURCE_IMPORTED, updates);
    // 元数据已确认落盘，以下仅回收不再被引用的导入目录/文件，不触碰在线材料。
    const mirror: string = this.kindDir(SOURCE_IMPORTED);
    removeTree(this.versionsRoot(SOURCE_IMPORTED));
    const names: string[] = this.mirrorNames(SOURCE_IMPORTED);
    for (let i = 0; i < names.length; i++) {
      removeIfExists(mirror + '/' + names[i]);
      removeIfExists(this.baseDir() + '/' + names[i]);
    }
    removeTree(mirror);
  }

  /** 主动续签仅让下一次申请跳过缓存读取；不删除、不清零任何旧文件、有效期和来源。 */
  invalidateProfile(): void {
    if (this.resolveSource() === SOURCE_IMPORTED) {
      throw new Error('已导入的 Profile 需要重新导入新的 p7b 才能续签，请前往设置更新签名材料。');
    }
    this.forceRefresh = true;
  }

  /** 显式切到在线：保留导入版本与在线缓存；无当前账号缓存时仅清空生效展示，不伪造有效期。 */
  async switchToOnline(): Promise<void> {
    return await this.runExclusive(async (): Promise<void> => {
      await this.prepareStorage();
      const activeDir: string = this.ownedOnlineVersionDir();
      const updates: MetaUpdate[] = [{ key: META_SOURCE, value: SOURCE_ONLINE }];
      if (activeDir !== '') {
        const meta: VersionMeta = this.readVersionMeta(activeDir);
        updates.push({ key: META_CERT_ID, value: meta.certId });
        updates.push({ key: META_PROFILE_BUNDLE, value: meta.bundle });
        updates.push({ key: META_PROFILE_UDID, value: meta.udid });
        updates.push({ key: META_PROFILE_EXPIRES_AT, value: meta.expiry !== '' ? meta.expiry : '0' });
        updates.push({ key: META_PROFILE_VERIFIED, value: '0' });
        updates.push({ key: META_ONLINE_CERT_ID, value: meta.certId });
        updates.push({ key: META_ONLINE_BUNDLE, value: meta.bundle });
        updates.push({ key: META_ONLINE_UDID, value: meta.udid });
        updates.push({ key: META_ONLINE_EXPIRES_AT, value: meta.expiry !== '' ? meta.expiry : '0' });
        updates.push({ key: META_ONLINE_VERIFIED, value: '0' });
        updates.push({ key: META_CACHE_PRINCIPAL, value: meta.principal });
        updates.push({ key: META_CACHE_APPID, value: meta.appId });
      } else {
        updates.push({ key: META_CERT_ID, value: '' });
        updates.push({ key: META_PROFILE_BUNDLE, value: '' });
        updates.push({ key: META_PROFILE_UDID, value: '' });
        updates.push({ key: META_PROFILE_EXPIRES_AT, value: '0' });
        updates.push({ key: META_PROFILE_VERIFIED, value: '0' });
      }
      await this.commitMetadata(SOURCE_ONLINE, updates);
    });
  }

  /** 非破坏性切回导入材料：不删除在线版本、在线元数据或任何密钥。 */
  async switchToImported(): Promise<void> {
    return await this.runExclusive(async (): Promise<void> => {
      await this.prepareStorage();
      const activeDir: string = this.activeVersionDir(SOURCE_IMPORTED);
      if (activeDir === '' || !this.mirrorComplete(SOURCE_IMPORTED)) {
        throw new Error('当前没有完整可用的导入签名材料，请先重新导入。');
      }
      const meta: VersionMeta = this.readVersionMeta(activeDir);
      const updates: MetaUpdate[] = [
        { key: META_SOURCE, value: SOURCE_IMPORTED },
        { key: META_CERT_ID, value: '' },
        { key: META_PROFILE_BUNDLE, value: '' },
        { key: META_PROFILE_UDID, value: '' },
        { key: META_PROFILE_EXPIRES_AT, value: meta.expiry },
        { key: META_PROFILE_VERIFIED, value: '0' }
      ];
      await this.commitMetadata(SOURCE_IMPORTED, updates);
    });
  }

  private async ensureOnlineReady(): Promise<void> {
    // P1-1：任何认证模式都必须在联网或生成密钥前校验独立 appId。
    if (this.auth.getSigningAppId().trim() === '') {
      throw new Error('缺少 AGC 应用 ID（appId），请在设置中填写后再申请签名材料。');
    }
    if (this.auth.getAuthMode() === AUTH_MODE_SERVICE_ACCOUNT) {
      const configured: boolean = await this.auth.isServiceAccountConfigured();
      if (!configured) {
        throw new Error('尚未导入 Service Account 凭据，请在设置中导入。');
      }
      if (this.auth.principalId().trim() === '') {
        throw new Error('Service Account 认证主体信息不完整，请重新导入服务账号 JSON。');
      }
    } else {
      await this.auth.ensureToken();
      if (this.auth.principalId().trim() === '') {
        throw new Error('尚未登录或登录已过期，请重新登录华为账号。');
      }
    }
  }

  /** 纯缓存查找：按当前认证主体/应用/包名/UDID/有效期与版本完整性判断。 */
  private lookupCachedOnline(principal: string, appId: string, bundleName: string, udid: string,
    bypassCache: boolean, log: EventLog): SigningPaths | null {
    if (bypassCache || principal === '' || appId === '') {
      return null;
    }
    if (this.getMeta(META_SOURCE, '') !== SOURCE_ONLINE) {
      return null;
    }
    if (this.getMeta(META_CACHE_PRINCIPAL, '') !== principal || this.getMeta(META_CACHE_APPID, '') !== appId) {
      return null;
    }
    const versionId: string = this.activeVersionId(SOURCE_ONLINE);
    const vDir: string = this.activeVersionDir(SOURCE_ONLINE);
    if (versionId === '' || vDir === '' || !this.mirrorComplete(SOURCE_ONLINE)) {
      return null;
    }
    const certId: string = this.getMeta(META_ONLINE_CERT_ID, '').trim();
    if (certId === '') {
      return null;
    }
    if (this.getMeta(META_ONLINE_BUNDLE, '') !== bundleName || this.getMeta(META_ONLINE_UDID, '') !== udid) {
      return null;
    }
    const expiresAt: number = parseUnix(this.getMeta(META_ONLINE_EXPIRES_AT, '0'));
    if (expiresAt <= nowUnix()) {
      return null;
    }
    const meta: VersionMeta = this.readVersionMeta(vDir);
    if (meta.certId !== '' && meta.certId !== certId) {
      return null;
    }
    if (meta.principal !== '' && meta.principal !== principal) {
      return null;
    }
    if (meta.appId !== '' && meta.appId !== appId) {
      return null;
    }
    if (meta.bundle !== '' && meta.bundle !== bundleName) {
      return null;
    }
    if (meta.udid !== '' && meta.udid !== udid) {
      return null;
    }
    log('profile_cached', '');
    return this.onlinePaths();
  }

  private async findDeviceId(udid: string, allowMissing: boolean = false): Promise<string> {
    const target: string = udid.trim();
    let from: number = 0;
    let selected: string = '';
    const seenIds: string[] = [];
    for (let round = 0; round < 20; round++) {
      const text: string = await this.auth.agcSend(http.RequestMethod.GET,
        '/publish/v2/device/list?fromRecCount=' + from + '&maxReqCount=100');
      const parsed: DeviceListResponse = JSON.parse(text) as DeviceListResponse;
      if (!Array.isArray(parsed.deviceList) || parsed.deviceList.length > 100) {
        throw new Error('AGC 设备列表返回无效，已停止签装。');
      }
      const list: DeviceIdItem[] = parsed.deviceList;
      for (let i = 0; i < list.length; i++) {
        const item: DeviceIdItem = list[i];
        const itemUdid: string = item.udid !== undefined && typeof item.udid === 'string' ? item.udid.trim() : '';
        const id: string = item.id !== undefined ? String(item.id).trim() : '';
        if (itemUdid === '' || id === '' || seenIds.indexOf(id) !== -1) {
          throw new Error('AGC 设备列表不完整或存在重复 ID，已停止签装。');
        }
        seenIds.push(id);
        if (itemUdid === target) {
          if (selected !== '') { throw new Error('AGC 设备对应记录不唯一，已停止签装。'); }
          selected = id;
        }
      }
      from += list.length;
      if (parsed.totalCount !== undefined && (!Number.isSafeInteger(parsed.totalCount) ||
        parsed.totalCount < from || (list.length < 100 && parsed.totalCount !== from))) {
        throw new Error('AGC 设备列表分页信息不完整，已停止签装。');
      }
      if (list.length < 100 || (typeof parsed.totalCount === 'number' && from === parsed.totalCount)) {
        if (selected !== '' || allowMissing) { return selected; }
        throw new Error('设备已注册但未在 AGC 设备列表中找到，请稍后重试。');
      }
    }
    throw new Error('AGC 设备列表超出安全查询范围，已停止签装。');
  }

  /** Pending issuance lives outside version cleanup. A failed cloud response must not burn a new key/slot on the next tap. */
  private certificateAttemptScope(owner: string, appId: string, authMode: string): string {
    return sha256Hex(JSON.stringify([owner, appId, authMode]));
  }

  private checkCertificateOwner(scope: string, principal: string): void {
    if (this.auth.principalId().trim() !== principal || scope !== this.certificateAttemptScope(this.auth.certificateOwner(),
      this.auth.getSigningAppId().trim(), this.auth.getAuthMode())) {
      throw new Error('签名账号或应用配置已变更，已停止证书申请。');
    }
  }

  private pendingCertificateDir(scope: string): string {
    return this.baseDir() + '/pending-certificates/' + scope;
  }

  private async debugCertificates(): Promise<CertInfo[]> {
    const text: string = await this.auth.agcSend(http.RequestMethod.POST,
      '/publish/v3/cert/list', '{"certType":1}');
    const listed: CertListResponse = JSON.parse(text) as CertListResponse;
    if (!Array.isArray(listed.certList) || listed.certList.length > 1000) {
      throw new Error('调试证书列表返回无效，已停止申请。');
    }
    const ids: string[] = [];
    for (let i = 0; i < listed.certList.length; i++) {
      const c: CertInfo = listed.certList[i];
      const id: string = c.id !== undefined ? String(c.id).trim() : '';
      if (id === '' || ids.indexOf(id) !== -1 || typeof c.certName !== 'string' || c.certName === '' ||
        (c.certType !== 1 && c.certType !== '1')) {
        throw new Error('调试证书列表不完整或记录不唯一，已停止申请。');
      }
      ids.push(id);
    }
    return listed.certList;
  }

  private async issueCertificate(candDir: string, log: EventLog): Promise<string> {
    log('request_cert', '');
    ensureDir(candDir);
    const principal: string = this.auth.principalId().trim();
    const scope: string = this.certificateAttemptScope(this.auth.certificateOwner(),
      this.auth.getSigningAppId().trim(), this.auth.getAuthMode());
    this.checkCertificateOwner(scope, principal);
    const pendingDir: string = this.pendingCertificateDir(scope);
    const keyPath: string = pendingDir + '/' + KEY_FILE;
    const csrPath: string = pendingDir + '/' + CSR_FILE;
    const certPath: string = pendingDir + '/' + CERT_FILE;
    const claimPath: string = pendingDir + '/claim.json';
    const idPath: string = pendingDir + '/cert-id.txt';
    let info: CertInfo;
    if (pathExists(pendingDir)) {
      // A partially persisted claim is ambiguous. Fail closed instead of generating a second key.
      if (!fileNonEmpty(claimPath) || !fileNonEmpty(keyPath) || !fileNonEmpty(csrPath)) {
        throw new Error('上次证书申请需要核对，本次不会重复申请。');
      }
      const claim: PendingCertificate = JSON.parse(readTextStrict(claimPath)) as PendingCertificate;
      if (claim.scope !== scope || !/^yopu-helper-debug-[a-f0-9]{32}$/.test(claim.name) ||
        claim.csrSha256 !== sha256Hex(normalizeCsrPem(readTextStrict(csrPath)))) {
        throw new Error('本地证书申请记录不匹配，已停止重复申请。');
      }
      // A downloaded, key-bound certificate is reusable even when Profile acquisition had failed.
      if (fileNonEmpty(idPath) && fileNonEmpty(certPath)) {
        const certId: string = readTextStrict(idPath).trim();
        if (certId === '') { throw new Error('上次证书申请记录不完整。'); }
        await this.verifyMaterialBinding(keyPath, certPath, '待恢复的调试证书');
        this.checkCertificateOwner(scope, principal);
        copyToNewPath(keyPath, candDir + '/' + KEY_FILE);
        copyToNewPath(csrPath, candDir + '/' + CSR_FILE);
        copyToNewPath(certPath, candDir + '/' + CERT_FILE);
        return certId;
      }
      // Query only the official certificate list; an absent/ambiguous match is not permission to issue again.
      this.checkCertificateOwner(scope, principal);
      const listed: CertInfo[] = await this.debugCertificates();
      const matches: CertInfo[] = listed.filter((c: CertInfo): boolean => c.certName === claim.name);
      if (matches.length !== 1) {
        throw new Error('上次证书申请需要核对，请在华为开发者中心确认调试证书 ' + claim.name + '，本次不会重复申请。');
      }
      info = matches[0];
    } else {
      // The official account supports up to three debug certificates. Do not consume a key/claim if already full.
      const currentCerts: CertInfo[] = await this.debugCertificates();
      this.checkCertificateOwner(scope, principal);
      if (currentCerts.length >= 3) {
        throw new Error('调试证书名额已满（3 张）。请在华为开发者中心核对证书，本应用不会撤销任何证书。');
      }
      // No network write has happened yet. Discard only this attempt on local
      // preparation failure. Once POST starts, preserve the evidence even on timeout.
      let request: CertRequest;
      try {
        ensureDir(pendingDir);
        let csr: string = await this.transport.generateKeypair(keyPath, csrPath);
        if (csr === undefined || csr === null || csr.trim() === '') {
          csr = fs.readTextSync(csrPath);
        }
        if (csr === undefined || csr === null || csr.trim() === '' || !fileNonEmpty(keyPath) || !fileNonEmpty(csrPath)) {
          throw new Error('本地 CSR 为空，无法申请调试证书。');
        }
        const normalized: string = normalizeCsrPem(csr);
        const onDisk: string = normalizeCsrPem(fs.readTextSync(csrPath));
        if (normalized !== onDisk) { throw new Error('本地 CSR 不匹配，已停止申请。'); }
        const name: string = 'yopu-helper-debug-' + sha256Hex(scope + '|' + normalized).substring(0, 32);
        const claim: PendingCertificate = { scope: scope, name: name, csrSha256: sha256Hex(normalized) };
        const claimText: string = JSON.stringify(claim);
        writeTextFile(claimPath, claimText);
        if (fs.readTextSync(claimPath) !== claimText) { throw new Error('无法保存证书申请记录。'); }
        this.checkCertificateOwner(scope, principal);
        request = { csr: normalized, certName: name, certType: 1 };
      } catch (err) {
        removeTree(pendingDir);
        throw err as Error;
      }
      const text: string = await this.auth.agcSend(http.RequestMethod.POST, '/publish/v3/cert', JSON.stringify(request));
      const parsed: CertResponse = JSON.parse(text) as CertResponse;
      if (parsed.certInfo === undefined) { throw new Error('证书接口响应缺少 certInfo。'); }
      info = parsed.certInfo;
    }
    this.checkCertificateOwner(scope, principal);
    const certId: string = info.id !== undefined ? String(info.id).trim() : '';
    if (certId === '') { throw new Error('证书接口响应缺少证书 ID。'); }
    const downloadUrl: string = info.certDownloadUrl !== undefined ? info.certDownloadUrl : '';
    const bytes: Uint8Array = await this.auth.agcDownload(downloadUrl, '调试证书');
    if (bytes === undefined || bytes === null || bytes.byteLength === 0) { throw new Error('下载调试证书内容为空。'); }
    writeBytes(certPath, bytes);
    await this.verifyMaterialBinding(keyPath, certPath, '下载的调试证书');
    this.checkCertificateOwner(scope, principal);
    writeTextFile(idPath, certId);
    copyToNewPath(keyPath, candDir + '/' + KEY_FILE);
    copyToNewPath(csrPath, candDir + '/' + CSR_FILE);
    copyToNewPath(certPath, candDir + '/' + CERT_FILE);
    return certId;
  }

  /** 在候选版本目录内申请 Profile；失败不修改任何生效材料。 */
  private async requestProfileTo(candDir: string, certId: string, deviceId: string,
    bundleName: string, udid: string, appId: string, log: EventLog): Promise<number> {
    log('request_profile', '');
    const request: ProvisionRequest = {
      provisionName: 'yopu-helper-debug-' + nowUnix(),
      provisionType: 1,
      certId: certId.trim(),
      appId: appId,
      deviceIdList: [deviceId.trim()]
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
    if (bytes === undefined || bytes === null || bytes.byteLength === 0) {
      throw new Error('下载调试 Profile 内容为空。');
    }
    const profilePath: string = candDir + '/' + PROFILE_FILE;
    writeBytes(profilePath, bytes);
    if (!fileNonEmpty(profilePath)) {
      throw new Error('写入调试 Profile 失败：内容为空。');
    }
    // 无论接口是否返回时间，都必须独立解析刚下载的 Profile 文件（严格 CMS/JSON 结构与到期字段）。
    // 解析失败、期限未知或已过期一律拒绝本候选，不覆盖旧材料，也不以“默认有效期”放行。
    const now: number = nowUnix();
    let parsedExpiry: number = 0;
    try {
      parsedExpiry = normalizeUnix(await this.transport.profileExpiry(profilePath));
    } catch (err) {
      const msg: string = err instanceof Error ? err.message : String(err);
      throw new Error('下载的 Profile 无法解析，未启用本次材料：' + msg);
    }
    if (!Number.isFinite(parsedExpiry) || parsedExpiry <= 0) {
      throw new Error('下载的 Profile 内容无效或缺少有效期，未启用本次材料。');
    }
    if (parsedExpiry <= now) {
      throw new Error('下载的 Profile 已过期或到达有效期边界，未启用本次材料。');
    }
    let apiExpiry: number = 0;
    if (info.expireTime !== undefined) {
      if (typeof info.expireTime === 'number') {
        const normalizedNumber: number = normalizeUnix(info.expireTime);
        if (Number.isFinite(normalizedNumber) && normalizedNumber > 0) {
          apiExpiry = normalizedNumber;
        }
      } else {
        const raw: number = Number.parseInt(info.expireTime, 10);
        if (Number.isFinite(raw)) {
          const normalizedRaw: number = normalizeUnix(raw);
          if (normalizedRaw > 0) {
            apiExpiry = normalizedRaw;
          }
        }
      }
    }
    // 接口时间与文件时间都可用时取较早值；接口声称尚未到期不能掩盖文件已过期。
    const effectiveExpiry: number = apiExpiry > 0 ? Math.min(apiExpiry, parsedExpiry) : parsedExpiry;
    if (effectiveExpiry <= now) {
      throw new Error('调试 Profile 的接口有效期或文件有效期已过期，未启用本次材料。');
    }
    return effectiveExpiry;
  }

  private async ensureMaterialsLocked(deviceModel: string, bundleName: string, udid: string,
    log: EventLog): Promise<SigningPaths> {
    await this.ensureOnlineReady();
    await this.prepareStorage();
    const principal: string = this.auth.principalId().trim();
    const appId: string = this.auth.getSigningAppId().trim();
    const bundle: string = bundleName.trim();
    const targetUdid: string = udid.trim();
    const authMode: string = this.auth.getAuthMode();
    const certOwner: string = this.auth.certificateOwner();
    const bypass: boolean = this.forceRefresh;
    this.forceRefresh = false;
    const cached: SigningPaths | null = this.lookupCachedOnline(principal, appId, bundle, targetUdid, bypass, log);
    if (cached !== null) {
      // 元数据读取故障必须显式上抛；只有真实材料失效才降级为重新申请。
      const cachedExpectedExpiry: number = this.profileExpiresAt();
      const cachedMeta: VersionMeta = this.readVersionMeta(this.activeVersionDir(SOURCE_ONLINE));
      try {
        // 命中索引也必须重新解析真实 Profile 并核对密钥/证书；失效缓存不作为可用材料返回。
        await this.verifyMaterialAtUse(SOURCE_ONLINE, cached, cachedExpectedExpiry);
        await this.verifyBoundCandidate(cached, cachedMeta, bundle, targetUdid);
        return cached;
      } catch (err) {
        log('cache_unusable', err instanceof Error ? err.message : String(err));
      }
    }
    log('request_device', '');
    let deviceId: string = await this.findDeviceId(targetUdid, true);
    if (deviceId === '') {
      // Only register the currently selected, verified device when the read-only list proves it absent.
      const device: DeviceBody = { deviceList: [{ deviceName: truncate(deviceModel.trim(), 100), udid: targetUdid, deviceType: 4 }] };
      if (this.auth.principalId().trim() !== principal || this.auth.getSigningAppId().trim() !== appId ||
        this.auth.getAuthMode() !== authMode) {
        throw new Error('签名账号或应用配置已变更，已停止登记设备。');
      }
      try {
        await this.auth.agcSend(http.RequestMethod.POST, '/publish/v2/device', JSON.stringify(device));
      } catch (err) {
        const code: string = err instanceof AgcError ? (err as AgcError).code : '';
        if (code !== '204144772') { throw err as Error; }
      }
      deviceId = await this.findDeviceId(targetUdid);
    }
    const activeDir: string = this.activeVersionDir(SOURCE_ONLINE);
    const cachedCertId: string = this.getMeta(META_ONLINE_CERT_ID, '').trim();
    const previousApp: string = this.getMeta(META_CACHE_APPID, '');
    const sameTeam: boolean = principal.startsWith('oauth:deveco.') &&
      /^ide:[0-9]{1,64}:[A-Za-z0-9_.]+$/.test(previousApp) && /^ide:[0-9]{1,64}:[A-Za-z0-9_.]+$/.test(appId) &&
      previousApp.split(':')[1] === appId.split(':')[1];
    const bindingOk: boolean = principal !== '' && appId !== '' &&
      this.getMeta(META_CACHE_PRINCIPAL, '') === principal && (previousApp === appId || sameTeam);
    const reusableCert: boolean = bindingOk && activeDir !== '' && cachedCertId !== '' &&
      fileNonEmpty(activeDir + '/' + KEY_FILE) && fileNonEmpty(activeDir + '/' + CSR_FILE) &&
      fileNonEmpty(activeDir + '/' + CERT_FILE) && await this.bindingIsValid(activeDir + '/' + KEY_FILE,
      activeDir + '/' + CERT_FILE);
    let versionId: string = nextVersionId('v');
    let candDir: string = this.versionDir(SOURCE_ONLINE, versionId);
    let committed: boolean = false;
    try {
      ensureDir(candDir);
      let certId: string = '';
      let reused: boolean = false;
      if (reusableCert) {
        copyToNewPath(activeDir + '/' + KEY_FILE, candDir + '/' + KEY_FILE);
        copyToNewPath(activeDir + '/' + CSR_FILE, candDir + '/' + CSR_FILE);
        copyToNewPath(activeDir + '/' + CERT_FILE, candDir + '/' + CERT_FILE);
        certId = cachedCertId;
        reused = true;
      } else {
        certId = await this.issueCertificate(candDir, log);
      }
      let expires: number = 0;
      try {
        expires = await this.requestProfileTo(candDir, certId, deviceId, bundle, targetUdid, appId, log);
      } catch (err) {
        // 仅当复用了旧证书且明确证书失效时，才在独立候选目录中换证并重试一次。
        if (reused && isCertificateInvalidError(err)) {
          removeTree(candDir);
          versionId = nextVersionId('v');
          candDir = this.versionDir(SOURCE_ONLINE, versionId);
          ensureDir(candDir);
          reused = false;
          certId = await this.issueCertificate(candDir, log);
          expires = await this.requestProfileTo(candDir, certId, deviceId, bundle, targetUdid, appId, log);
        } else {
          throw err as Error;
        }
      }
      // 提交前复核身份/应用快照：请求期间切换账号、认证方式或 appId 则丢弃本次结果。
      const currentPrincipal: string = this.auth.principalId().trim();
      const currentAppId: string = this.auth.getSigningAppId().trim();
      if (currentPrincipal !== principal || currentAppId !== appId ||
        this.auth.getAuthMode() !== authMode) {
        throw new Error('签名账号或应用配置已变更，本次申请结果已丢弃，原有材料保持不变。');
      }
      const candidatePaths: SigningPaths = {
        dir: candDir, keyPath: candDir + '/' + KEY_FILE, csrPath: candDir + '/' + CSR_FILE,
        certPath: candDir + '/' + CERT_FILE, profilePath: candDir + '/' + PROFILE_FILE,
        signedDir: this.onlinePaths().signedDir
      };
      const receipt: VerifiedCandidateReceipt = await this.verifyNewCandidate(candidatePaths, bundle, targetUdid);
      expires = Math.min(expires, receipt.expiresAt);
      const meta: VersionMeta = emptyVersionMeta();
      meta.expiry = String(expires);
      meta.candidatePolicy = '1';
      meta.profileSha256 = receipt.profileSha256;
      meta.certificateSha256 = receipt.certificateSha256;
      meta.certId = certId;
      meta.bundle = bundle;
      meta.udid = targetUdid;
      meta.principal = principal;
      meta.appId = appId;
      meta.createdAt = String(nowUnix());
      this.writeVersionMeta(candDir, meta);
      // 提交前对候选实际文件做最后的结构、期限和密钥/证书绑定校验；失败仅清本次候选。
      await this.verifyMaterialAtUse(SOURCE_ONLINE, candidatePaths, expires);
      await this.verifyBoundCandidate(candidatePaths, meta, bundle, targetUdid);
      if (this.auth.principalId().trim() !== principal || this.auth.getSigningAppId().trim() !== appId ||
        this.auth.getAuthMode() !== authMode) {
        throw new Error('候选校验期间账号或应用配置已变更，未启用本次材料。');
      }
      const updates: MetaUpdate[] = [
        { key: META_ONLINE_VERSION, value: versionId },
        { key: META_SOURCE, value: SOURCE_ONLINE },
        { key: META_CERT_ID, value: certId },
        { key: META_PROFILE_BUNDLE, value: bundle },
        { key: META_PROFILE_UDID, value: targetUdid },
        { key: META_PROFILE_EXPIRES_AT, value: String(expires) },
        { key: META_PROFILE_VERIFIED, value: '0' },
        { key: META_ONLINE_CERT_ID, value: certId },
        { key: META_ONLINE_BUNDLE, value: bundle },
        { key: META_ONLINE_UDID, value: targetUdid },
        { key: META_ONLINE_EXPIRES_AT, value: String(expires) },
        { key: META_ONLINE_VERIFIED, value: '0' },
        { key: META_CACHE_PRINCIPAL, value: principal },
        { key: META_CACHE_APPID, value: appId }
      ];
      await this.commitVersion(SOURCE_ONLINE, versionId, updates);
      committed = true;
      if (!reused) {
        const pendingDir: string = this.pendingCertificateDir(this.certificateAttemptScope(certOwner, appId, authMode));
        if (fileNonEmpty(pendingDir + '/cert-id.txt') &&
          readTextStrict(pendingDir + '/cert-id.txt').trim() === certId) {
          removeTree(pendingDir);
        }
      }
      this.cleanupUnreferencedVersions(SOURCE_ONLINE, versionId);
      log('profile_ready', new Date(expires * 1000).toISOString().substring(0, 10));
      const committedPaths: SigningPaths = this.onlinePaths();
      await this.verifyMaterialAtUse(SOURCE_ONLINE, committedPaths, expires);
      await this.verifyBoundCandidate(committedPaths, meta, bundle, targetUdid);
      return committedPaths;
    } finally {
      if (!committed) {
        // 若提交失败且回滚也未完成，journal 仍可能引用该候选版本供前滚；不得删除恢复所需文件。
        let keepForRecovery: boolean = false;
        const journalPath: string = this.kindDir(SOURCE_ONLINE) + '/' + JOURNAL_FILE;
        if (pathExists(journalPath)) {
          try {
            const rec: JournalRecord = this.parseJournal(fs.readTextSync(journalPath));
            keepForRecovery = rec.newVersion === versionId;
          } catch (journalErr) {
            keepForRecovery = true;
          }
        }
        if (!keepForRecovery) {
          removeTree(candDir);
        }
      }
    }
  }

  /** 在线材料申请入口：固定账号/appId/设备/包名快照，串行执行，失败保留整套旧材料。 */
  private async ensureMaterials(deviceModel: string, bundleName: string, udid: string,
    log: EventLog): Promise<SigningPaths> {
    return await this.runExclusive(async (): Promise<SigningPaths> => {
      return await this.ensureMaterialsLocked(deviceModel, bundleName, udid, log);
    });
  }

  /** Non-secret stable history binding. Tokens and display names are deliberately excluded. */
  private async historySourceBinding(imported: boolean): Promise<string> {
    if (imported) {
      const paths: SigningPaths = this.importedPaths();
      return sha256Hex('history-v1|imported|' + await hapSha256(paths.certPath) + '|' +
        await hapSha256(paths.profilePath));
    }
    const owner: string = this.auth.certificateOwner().trim();
    const mode: string = this.auth.getAuthMode();
    if (owner === '' || (mode !== AUTH_MODE_SERVICE_ACCOUNT && !owner.startsWith('team:'))) {
      throw new Error('账号身份尚未确认，无法绑定安装记录。');
    }
    return sha256Hex('history-v1|online|' + mode + '|' + owner + '|' + this.auth.getSigningAppId());
  }

  async signAndInstall(target: string, deviceModel: string, hapPath: string, hapName: string,
    log: EventLog, expectedSource: string = '', expectedDevice: string = '', expectedBundle: string = '',
    cancelled?: () => boolean, expectedInputSha256: string = '', expectedSourceBinding: string = ''): Promise<SignResult> {
    return await this.runExclusive(async (): Promise<SignResult> => {
      try {
        return await this.signAndInstallLocked(target, deviceModel, hapPath, hapName, log, expectedSource, expectedDevice, expectedBundle, cancelled, expectedInputSha256, expectedSourceBinding);
      } finally {
        this.forceRefresh = false;
      }
    });
  }

  private checkInstallCancellation(cancelled?: () => boolean): void {
    if (cancelled !== undefined && cancelled()) { throw new Error(SIGN_INSTALL_CANCELLED); }
  }

  private async signAndInstallLocked(target: string, deviceModel: string, hapPath: string, hapName: string,
    log: EventLog, expectedSource: string = '', expectedDevice: string = '', expectedBundle: string = '',
    cancelled?: () => boolean, expectedInputSha256: string = '', expectedSourceBinding: string = ''): Promise<SignResult> {
    this.checkInstallCancellation(cancelled);
    const session: string = await this.auth.requireHuaweiSession();
    log('prepare', '');
    // 公开入口第一步完成恢复/持久化校验，再读取来源；崩溃前未提交的导入不得误导首次在线签装。
    await this.prepareStorage();
    this.checkInstallCancellation(cancelled);
    const imported: boolean = this.resolveSource() === SOURCE_IMPORTED;
    const actualSource: string = imported ? SOURCE_IMPORTED : SOURCE_ONLINE;
    // 页面确认的来源在排队期间被其他操作改变时不得静默改用另一套材料。
    if (expectedSource !== '' && expectedSource !== actualSource) {
      throw new Error('签名材料来源已发生变化，请先确认当前来源后再重新发起签装。');
    }
    if (expectedDevice !== '' && (!/^[a-f0-9]{64}$/.test(expectedInputSha256) ||
      !/^[a-f0-9]{64}$/.test(expectedSourceBinding))) {
      throw new Error('旧记录缺少原包或账号绑定，请重新选择原包。');
    }
    const inputSha256: string = await hapSha256(hapPath);
    if (expectedInputSha256 !== '' && inputSha256 !== expectedInputSha256) {
      throw new Error('原 HAP 已变化，请重新选择原包。');
    }
    let sourceBinding: string = '';
    let materialPaths: SigningPaths;
    log('reading_udid', '');
    const udidValue: string = (await this.transport.udid(target)).trim();
    if (udidValue === '' || udidValue.length > 512) { throw new Error('无法读取设备信息，请重新连接。'); }
    this.checkInstallCancellation(cancelled);
    const deviceId: string = sha256Hex(udidValue);
    if (!this.forceRefresh && expectedDevice === '' && expectedSourceBinding === '') {
      const route: string = await this.transport.installRoute(hapPath, udidValue);
      if (route === 'original') {
        await assertHapSha256(hapPath, inputSha256);
        if (await this.auth.requireHuaweiSession() !== session ||
          (await this.transport.udid(target)).trim() !== udidValue) {
          throw new Error('账号或设备已变化，请重新连接。');
        }
        this.checkInstallCancellation(cancelled);
        log('installing', '');
        await this.transport.install(target, hapPath);
        log('installed', '');
        return { signedPath: hapPath, deviceId: '', bundleName: '', expiresAt: 0,
          inputSha256: inputSha256, sourceBinding: '' };
      }
      if (route !== 'sign') { throw new Error('无法判断安装包签名。'); }
    }
    let operationPrincipal: string = '';
    let operationAppId: string = '';
    if (imported && expectedDevice !== '') {
      throw new Error('请先切回在线签名。');
    }
    if (imported) {
      sourceBinding = await this.historySourceBinding(true);
      if (expectedSourceBinding !== '' && sourceBinding !== expectedSourceBinding) {
        throw new Error('当前签名材料与安装记录不一致，请重新选择原包并确认。');
      }
      materialPaths = this.importedPaths();
      await this.verifyMaterialAtUse(SOURCE_IMPORTED, materialPaths, this.profileExpiresAt());
    } else {

      if (expectedDevice !== '' && deviceId !== expectedDevice) {
        throw new Error('请连接上次安装这个应用的设备。');
      }
      const masked: string = udidValue.length > 8 ?
        udidValue.substring(0, 4) + '…' + udidValue.substring(udidValue.length - 4) : udidValue;
      log('udid', masked);
      log('parsing_bundle', hapName);
      const bundleNameOnline: string = await this.transport.hapBundleName(hapPath);
      if (bundleNameOnline === '') {
        throw new Error('未能解析 HAP 的 bundleName。');
      }
      log('bundle', bundleNameOnline);
      if (expectedBundle !== '' && expectedBundle !== bundleNameOnline) {
        throw new Error('应用与原记录不匹配，请重新选择安装包。');
      }
      await this.auth.resolveSigningApp(bundleNameOnline);
      this.checkInstallCancellation(cancelled);
      sourceBinding = await this.historySourceBinding(false);
      if (expectedSourceBinding !== '' && sourceBinding !== expectedSourceBinding) {
        throw new Error('当前签名账号与安装记录不一致，请重新选择原包并确认。');
      }
      operationPrincipal = this.auth.principalId().trim();
      operationAppId = this.auth.getSigningAppId().trim();
      // Material acquisition remains one coherent transaction: a cancel waits
      // for its safe commit/rollback, preserving the certificate/private key.
      materialPaths = await this.ensureMaterialsLocked(deviceModel, bundleNameOnline, udidValue, log);
      await this.verifyMaterialAtUse(SOURCE_ONLINE, materialPaths, this.profileExpiresAt());
    }
    let bundleName: string = '';
    if (imported) {
      log('parsing_bundle', hapName);
      bundleName = await this.transport.hapBundleName(hapPath);
      if (bundleName === '') {
        throw new Error('未能解析 HAP 的 bundleName。');
      }
      log('bundle', bundleName);
    } else {
      bundleName = await this.transport.hapBundleName(hapPath);
      if (bundleName === '') {
        throw new Error('未能解析 HAP 的 bundleName。');
      }
    }
    const online: SigningPaths = this.onlinePaths();
    ensureDir(online.signedDir);
    // P1-07：签名产物从内部无空格 ID 派生，每次调用唯一，绝不复用上次输出或用户展示名。
    const inputName: string = hapPath.substring(hapPath.lastIndexOf('/') + 1);
    const inputStem: string = inputName.replace(/\.hap$/i, '').replace(/[^A-Za-z0-9_-]/g, '_') || 'app';
    const signedName: string = inputStem + '-signed-' + Date.now() + '-' +
      Math.floor(Math.random() * 1000000) + '.hap';
    const signedPath: string = online.signedDir + '/' + signedName;
    const activeMeta: VersionMeta = imported ? emptyVersionMeta() :
      this.readVersionMeta(this.activeVersionDir(SOURCE_ONLINE));
    const strictCandidate: boolean = !imported && (activeMeta.candidatePolicy !== '' ||
      activeMeta.profileSha256 !== '' || activeMeta.certificateSha256 !== '');
    if (strictCandidate) {
      if ((await this.transport.udid(target)).trim() !== udidValue.trim()) {
        throw new Error('连接设备已变化，已停止签名。');
      }
      await this.verifyBoundCandidate(materialPaths, activeMeta, bundleName, udidValue.trim());
      if (this.auth.principalId().trim() !== activeMeta.principal ||
        this.auth.getSigningAppId().trim() !== activeMeta.appId) {
        throw new Error('签名前账号或应用配置已变化。');
      }
    }
    this.checkInstallCancellation(cancelled);
    if ((await this.transport.udid(target)).trim() !== udidValue ||
      (!imported && (this.auth.principalId().trim() !== operationPrincipal || this.auth.getSigningAppId().trim() !== operationAppId))) {
      throw new Error('签名前设备或账号已变化，已停止。');
    }
    await assertHapSha256(hapPath, inputSha256);
    if (await this.historySourceBinding(imported) !== sourceBinding) {
      throw new Error('签名前账号或材料已变化，已停止。');
    }
    this.checkInstallCancellation(cancelled);
    log('signing', hapName);
    await this.transport.signHap(hapPath, signedPath, materialPaths.keyPath, materialPaths.certPath,
      materialPaths.profilePath);
    log('signed', '');
    if (strictCandidate) {
      if ((await this.transport.udid(target)).trim() !== udidValue.trim() ||
        await this.transport.hapBundleName(hapPath) !== bundleName ||
        this.auth.principalId().trim() !== activeMeta.principal ||
        this.auth.getSigningAppId().trim() !== activeMeta.appId) {
        throw new Error('签名期间目标设备、原包或账号已变化，已停止安装。');
      }
      await this.verifyBoundCandidate(materialPaths, activeMeta, bundleName, udidValue.trim());
      if (this.auth.principalId().trim() !== activeMeta.principal ||
        this.auth.getSigningAppId().trim() !== activeMeta.appId) {
        throw new Error('安装前账号或应用配置已变化。');
      }
    }
    this.checkInstallCancellation(cancelled);
    if ((await this.transport.udid(target)).trim() !== udidValue ||
      (!imported && (this.auth.principalId().trim() !== operationPrincipal || this.auth.getSigningAppId().trim() !== operationAppId))) {
      throw new Error('安装前设备或账号已变化，已停止。');
    }
    this.checkInstallCancellation(cancelled);
    await assertHapSha256(hapPath, inputSha256);
    if (await this.historySourceBinding(imported) !== sourceBinding ||
      (await this.transport.udid(target)).trim() !== udidValue) {
      throw new Error('安装前原包、设备或账号已变化，已停止。');
    }
    this.checkInstallCancellation(cancelled);
    if (this.resolveSource() !== actualSource || (!imported &&
      (this.auth.principalId().trim() !== operationPrincipal || this.auth.getSigningAppId().trim() !== operationAppId))) {
      throw new Error('安装前账号或签名来源已变化，已停止。');
    }
    if (await this.auth.requireHuaweiSession() !== session) {
      throw new Error('登录账号已变化，请重新确认。');
    }
    this.checkInstallCancellation(cancelled);
    log('installing', '');
    const output: string = await this.transport.install(target, signedPath);
    log('installed', '');
    if (output !== '') {
      log('output', output);
    }
    return { signedPath: signedPath, deviceId: deviceId, bundleName: bundleName, expiresAt: this.profileExpiresAt(),
      inputSha256: inputSha256, sourceBinding: sourceBinding };
  }
}
