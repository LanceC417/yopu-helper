import { common } from '@kit.AbilityKit';
import { preferences } from '@kit.ArkData';
import { asset } from '@kit.AssetStoreKit';
import { http } from '@kit.NetworkKit';
import { util } from '@kit.ArkTS';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { HdcTransport } from '../hdc/HdcTransport';

export const DEFAULT_REDIRECT_URI: string = 'http://127.0.0.1:17840/callback';
export const AUTH_MODE_OAUTH: string = 'oauth';
export const AUTH_MODE_SERVICE_ACCOUNT: string = 'service_account';
const OAUTH_AUTHORIZE_URL: string = 'https://oauth-login.cloud.huawei.com/oauth2/v3/authorize';
const OAUTH_TOKEN_URL: string = 'https://oauth-login.cloud.huawei.com/oauth2/v3/token';
const AGC_BASE_URL: string = 'https://connect-api.cloud.huawei.com/api';
const STORE_NAME: string = 'yopu_settings';
const TOKEN_ALIAS: string = 'yopu_huawei_oauth_token';
const SECRET_ALIAS: string = 'yopu_huawei_client_secret';
const SA_ALIAS: string = 'yopu_huawei_service_account';
const KEY_CLIENT_ID: string = 'oauth_client_id';
const KEY_REDIRECT_URI: string = 'oauth_redirect_uri';
const KEY_AUTH_MODE: string = 'auth_mode';
const KEY_APP_ID: string = 'agc_app_id';
const KEY_SA_KEY_ID: string = 'service_account_key_id';
const KEY_SA_SUB_ACCOUNT: string = 'service_account_sub_account';
// 凭据绑定记录只保存版本、代际、非敏感账号字段与域分离 SHA-256 指纹；
// 明文凭据只存在 AssetStore，恢复日志也只存于 AssetStore 的安全别名。
const AUTH_BINDING_KEY: string = 'auth_binding_v1';
const AUTH_BINDING_SCHEMA: number = 1;
const AUTH_BACKUP_ALIAS: string = 'yopu_auth_tx_backup_v1';
const AUTH_BACKUP_SCHEMA: string = 'yopu.auth.tx.v1';
const RAW_BACKUP_PREFIX: string = 'yopu.auth.tx.raw.v1\n';
const AUTH_LOCK_MESSAGE: string = '账号凭据与偏好绑定不一致或回滚未能确认，已锁定账号存储；请重新初始化，或重新导入 Service Account／重新登录 OAuth 以重新绑定凭据。';
// P1-01：AssetStore 单条 SECRET 物理上限为 1..1024 UTF-8 字节。短值保持旧明文单条格式；
// 超长或占用保留前缀的值使用带 SHA-256 清单与代际分片的逻辑记录，恢复日志同样遵守物理上限。
export const AUTH_ASSET_INLINE_MAX_BYTES: number = 1024;
export const AUTH_ASSET_CHUNK_BYTES: number = 720;
export const AUTH_ACTIVE_MAX_BYTES: number = 32768;
export const AUTH_BACKUP_MAX_BYTES: number = 57344;
export const AUTH_ASSET_CHUNK_ALIAS_MAX: number = 64;
const AUTH_ASSET_MANIFEST_PREFIX: string = '{"schema":"yopu.auth.asset.';
const AUTH_ASSET_RESERVED_VALUE_PREFIX: string = 'yopu.auth.asset.';
const AUTH_ASSET_MANIFEST_SCHEMA: string = 'yopu.auth.asset.manifest.v1';
const AUTH_ASSET_TOMBSTONE_SCHEMA: string = 'yopu.auth.asset.tombstone.v1';
const AUTH_ASSET_MAX_CHUNKS: number = 80;
const AUTH_ASSET_GEN_PATTERN: string = '^[0-9a-z]{1,10}$';
const LEGACY_CONFLICT_GUIDE: string = '请核对 AGC 应用并调用 confirmLegacyServiceAccountAppId 确认 AppID 后重新绑定，或重新导入 Service Account／重新登录 OAuth。';

export interface LegacyAppIdConflict {
  required: boolean;
  keyId: string;
  subAccount: string;
  previousAppId: string;
}

export interface TokenData {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
}

export interface PollOutcome {
  kind: string;
  message: string;
}

interface StoredToken {
  accessToken?: string;
  refreshToken?: string;
  expiresAt?: number;
}

interface TokenResponse {
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  error?: string;
  error_description?: string;
}

interface AgcRet {
  code?: number | string;
  msg?: string;
  message?: string;
}

interface AgcEnvelope {
  ret?: AgcRet | string;
  code?: string | number;
  message?: string;
  msg?: string;
  data?: Object;
}

interface ServiceAccountJson {
  key_id?: string;
  private_key?: string;
  sub_account?: string;
}

interface HttpHeader {
  Authorization?: string;
  uid?: string;
  jwtToken?: string;
  refresh?: string;
  oauth2Token?: string;
  teamId?: string;
  userID?: string;
  'Content-Type'?: string;
  Accept?: string;
}

interface IdeInput {
  client: string;
  path: string;
  code?: string;
  access?: string;
  ticket?: string;
  team?: string;
  body?: string;
  reply?: string;
  next?: string;
}

interface IdePlan {
  url: string;
  headers: HttpHeader;
  body?: string;
  next: string;
  value?: string;
}

interface IdeObject { object: string; }
interface IdeDownload { url: string; }

interface TeamEntry { id: string; }
interface TeamResponse { teams?: TeamEntry[]; }
interface AppPair { key: string; value: string; }
interface BriefEntry { appID: string; teamId: string; packageName: string; }
interface BriefResponse { appInfos?: BriefEntry[]; }
interface AppResponse { appids?: AppPair[]; }
const TEAM_PATH: string = '/ups/user-permission-service/v1/user-team-list';

interface HttpResult {
  status: number;
  text: string;
}

interface LoopbackCallback {
  port: number;
  path: string;
}

/** 安全存储异常的 code 字段（P1-05 不存在判定）。可选字段缺失时视为未知错误。 */
interface AssetErrorInfo {
  code?: number | string;
}

interface StoredStringEntry {
  key: string;
  value: string;
}

interface PrefSnapshot {
  missingMark: string;
  entries: StoredStringEntry[];
}

interface CredentialRef {
  present: boolean;
  digest: string;
}

interface AuthBindingRecord {
  schema: number;
  seq: number;
  nonce: string;
  mode: string;
  clientId: string;
  redirectUri: string;
  saKeyId: string;
  saSubAccount: string;
  appId: string;
  secret: CredentialRef;
  sa: CredentialRef;
  token: CredentialRef;
}

interface AuthAssetBackup {
  alias: string;
  oldValue: string;
}

interface AuthTxEnvelope {
  schema: string;
  txId: string;
  oldRecord: AuthBindingRecord;
  newRecord: AuthBindingRecord;
  assets: AuthAssetBackup[];
}

interface AuthAssetChange {
  alias: string;
  nextValue: string;
}

interface AuthPrefsFields {
  clientId: string;
  redirectUri: string;
  authMode: string;
  saKeyId: string;
  saSubAccount: string;
  appId: string;
}

interface AuthActiveAssets {
  token: string;
  secret: string;
  sa: string;
}

interface AuthAssetManifest {
  schema: string;
  version: number;
  alias: string;
  gen: string;
  count: number;
  totalBytes: number;
  digest: string;
}

interface ParsedAssetHeader {
  kind: string;
  manifest: AuthAssetManifest | null;
  gen: string;
}

function hex8(value: number): string {
  const text: string = (value >>> 0).toString(16);
  return '00000000'.substring(text.length) + text;
}

/** 纯 TS SHA-256（UTF-8），不依赖运行环境 Crypto API；用于凭据内容指纹，不用于加密或签名。 */
function utf8Bytes(text: string): Uint8Array {
  const out: number[] = [];
  let i: number = 0;
  while (i < text.length) {
    const c: number = text.charCodeAt(i);
    if (c < 0x80) {
      out.push(c);
      i += 1;
    } else if (c < 0x800) {
      out.push(0xc0 | (c >> 6));
      out.push(0x80 | (c & 0x3f));
      i += 1;
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const low: number = text.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        const cp: number = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
        out.push(0xf0 | (cp >> 18));
        out.push(0x80 | ((cp >> 12) & 0x3f));
        out.push(0x80 | ((cp >> 6) & 0x3f));
        out.push(0x80 | (cp & 0x3f));
        i += 2;
        continue;
      }
      out.push(0xe0 | (c >> 12));
      out.push(0x80 | ((c >> 6) & 0x3f));
      out.push(0x80 | (c & 0x3f));
      i += 1;
    } else {
      out.push(0xe0 | (c >> 12));
      out.push(0x80 | ((c >> 6) & 0x3f));
      out.push(0x80 | (c & 0x3f));
      i += 1;
    }
  }
  return new Uint8Array(out);
}

export function sha256Hex(text: string): string {
  const bytes: Uint8Array = utf8Bytes(text);
  const k: number[] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  let h0: number = 0x6a09e667;
  let h1: number = 0xbb67ae85;
  let h2: number = 0x3c6ef372;
  let h3: number = 0xa54ff53a;
  let h4: number = 0x510e527f;
  let h5: number = 0x9b05688c;
  let h6: number = 0x1f83d9ab;
  let h7: number = 0x5be0cd19;
  const paddedLength: number = (((bytes.length + 9 + 63) >> 6) << 6);
  const data: Uint8Array = new Uint8Array(paddedLength);
  data.set(bytes);
  data[bytes.length] = 0x80;
  const bitHigh: number = Math.floor((bytes.length * 8) / 0x100000000);
  const bitLow: number = (bytes.length * 8) >>> 0;
  data[paddedLength - 8] = (bitHigh >>> 24) & 0xff;
  data[paddedLength - 7] = (bitHigh >>> 16) & 0xff;
  data[paddedLength - 6] = (bitHigh >>> 8) & 0xff;
  data[paddedLength - 5] = bitHigh & 0xff;
  data[paddedLength - 4] = (bitLow >>> 24) & 0xff;
  data[paddedLength - 3] = (bitLow >>> 16) & 0xff;
  data[paddedLength - 2] = (bitLow >>> 8) & 0xff;
  data[paddedLength - 1] = bitLow & 0xff;
  const w: number[] = [];
  for (let i = 0; i < 64; i++) {
    w.push(0);
  }
  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let i = 0; i < 16; i++) {
      const p: number = offset + i * 4;
      w[i] = ((data[p] << 24) | (data[p + 1] << 16) | (data[p + 2] << 8) | data[p + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const x: number = w[i - 15];
      const y: number = w[i - 2];
      const s0: number = (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) >>> 0;
      const s1: number = (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a: number = h0;
    let b: number = h1;
    let c: number = h2;
    let d: number = h3;
    let e: number = h4;
    let f: number = h5;
    let g: number = h6;
    let hh: number = h7;
    for (let i = 0; i < 64; i++) {
      const bigS1: number = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch: number = ((e & f) ^ ((~e) & g)) >>> 0;
      const temp1: number = (hh + bigS1 + ch + k[i] + w[i]) >>> 0;
      const bigS0: number = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj: number = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2: number = (bigS0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + hh) >>> 0;
  }
  return hex8(h0) + hex8(h1) + hex8(h2) + hex8(h3) + hex8(h4) + hex8(h5) + hex8(h6) + hex8(h7);
}

function credentialDigest(aliasText: string, value: string): string {
  return sha256Hex(`yopu.auth.credential.v1\u0000${aliasText}\u0000${value}`);
}

function absentCredential(): CredentialRef {
  return { present: false, digest: '' };
}

function credentialRefFor(aliasText: string, value: string): CredentialRef {
  if (value === '') {
    return absentCredential();
  }
  return { present: true, digest: credentialDigest(aliasText, value) };
}

function cloneCredentialRef(ref: CredentialRef): CredentialRef {
  return { present: ref.present, digest: ref.digest };
}

function cloneBindingRecord(record: AuthBindingRecord): AuthBindingRecord {
  return {
    schema: AUTH_BINDING_SCHEMA,
    seq: record.seq,
    nonce: record.nonce,
    mode: record.mode,
    clientId: record.clientId,
    redirectUri: record.redirectUri,
    saKeyId: record.saKeyId,
    saSubAccount: record.saSubAccount,
    appId: record.appId,
    secret: cloneCredentialRef(record.secret),
    sa: cloneCredentialRef(record.sa),
    token: cloneCredentialRef(record.token)
  };
}

function serializeBindingRecord(record: AuthBindingRecord): string {
  return JSON.stringify(cloneBindingRecord(record));
}

function validCredentialRef(ref: CredentialRef): boolean {
  if (ref === null || ref === undefined || typeof ref !== 'object') {
    return false;
  }
  if (typeof ref.present !== 'boolean' || typeof ref.digest !== 'string') {
    return false;
  }
  if (!ref.present) {
    return ref.digest === '';
  }
  return /^[0-9a-f]{64}$/.test(ref.digest);
}

function normalizeBindingRecord(value: AuthBindingRecord): AuthBindingRecord | null {
  if (value === null || value === undefined || typeof value !== 'object') {
    return null;
  }
  if (value.schema !== AUTH_BINDING_SCHEMA || typeof value.seq !== 'number' ||
    !Number.isInteger(value.seq) || value.seq < 0 || value.seq > 9007199254740991) {
    return null;
  }
  if (typeof value.nonce !== 'string' || typeof value.mode !== 'string' ||
    typeof value.clientId !== 'string' || typeof value.redirectUri !== 'string' ||
    typeof value.saKeyId !== 'string' || typeof value.saSubAccount !== 'string' ||
    typeof value.appId !== 'string') {
    return null;
  }
  if (value.mode !== AUTH_MODE_OAUTH && value.mode !== AUTH_MODE_SERVICE_ACCOUNT) {
    return null;
  }
  if (!validCredentialRef(value.secret) || !validCredentialRef(value.sa) || !validCredentialRef(value.token)) {
    return null;
  }
  const saPresent: boolean = value.sa.present;
  const saFieldsPresent: boolean = value.saKeyId !== '' && value.saSubAccount !== '';
  if (saPresent !== saFieldsPresent) {
    return null;
  }
  return cloneBindingRecord(value);
}

function parseBindingRecord(raw: string): AuthBindingRecord | null {
  if (raw === '') {
    return null;
  }
  try {
    const parsed: AuthBindingRecord = JSON.parse(raw) as AuthBindingRecord;
    return normalizeBindingRecord(parsed);
  } catch (err) {
    return null;
  }
}

function baseAliasOf(record: AuthBindingRecord, aliasText: string): CredentialRef {
  if (aliasText === SECRET_ALIAS) {
    return record.secret;
  }
  if (aliasText === SA_ALIAS) {
    return record.sa;
  }
  return record.token;
}

function changedAliases(oldRecord: AuthBindingRecord, newRecord: AuthBindingRecord): string[] {
  const aliases: string[] = [TOKEN_ALIAS, SECRET_ALIAS, SA_ALIAS];
  const changed: string[] = [];
  for (let i = 0; i < aliases.length; i++) {
    const aliasText: string = aliases[i];
    const before: CredentialRef = baseAliasOf(oldRecord, aliasText);
    const after: CredentialRef = baseAliasOf(newRecord, aliasText);
    if (before.present !== after.present || before.digest !== after.digest) {
      changed.push(aliasText);
    }
  }
  return changed;
}

// 单项撤销必须容纳原值。普通日志保持兼容；仅在 JSON 转义导致超限时，
// 将原值放在单行元数据之后，按第一个换行分隔，正文允许任意换行和引号。
function encodeTxEnvelope(envelope: AuthTxEnvelope): string {
  const json: string = JSON.stringify(envelope);
  if (envelope.assets.length !== 1 ||
    new util.TextEncoder().encodeInto(json).byteLength <= AUTH_BACKUP_MAX_BYTES) {
    return json;
  }
  const item: AuthAssetBackup = envelope.assets[0];
  const header: AuthTxEnvelope = {
    schema: envelope.schema, txId: envelope.txId,
    oldRecord: envelope.oldRecord, newRecord: envelope.newRecord,
    assets: [{ alias: item.alias, oldValue: '' }]
  };
  return RAW_BACKUP_PREFIX + JSON.stringify(header) + '\n' + item.oldValue;
}

function parseTxEnvelope(raw: string): AuthTxEnvelope | null {
  if (raw === '') {
    return null;
  }
  let parsed: AuthTxEnvelope;
  try {
    if (raw.startsWith(RAW_BACKUP_PREFIX)) {
      const end: number = raw.indexOf('\n', RAW_BACKUP_PREFIX.length);
      if (end < 0) {
        return null;
      }
      parsed = JSON.parse(raw.substring(RAW_BACKUP_PREFIX.length, end)) as AuthTxEnvelope;
      if (!Array.isArray(parsed.assets) || parsed.assets.length !== 1 || parsed.assets[0].oldValue !== '') {
        return null;
      }
      // 原值仍须通过下方旧绑定中的凭据摘要校验。
      parsed.assets[0].oldValue = raw.substring(end + 1);
    } else {
      parsed = JSON.parse(raw) as AuthTxEnvelope;
    }
  } catch (err) {
    return null;
  }
  if (parsed === null || parsed === undefined || typeof parsed !== 'object' ||
    parsed.schema !== AUTH_BACKUP_SCHEMA || typeof parsed.txId !== 'string' || parsed.txId === '') {
    return null;
  }
  const oldRecord: AuthBindingRecord | null = normalizeBindingRecord(parsed.oldRecord);
  const newRecord: AuthBindingRecord | null = normalizeBindingRecord(parsed.newRecord);
  if (oldRecord === null || newRecord === null) {
    return null;
  }
  if (newRecord.seq !== oldRecord.seq + 1 || newRecord.nonce !== parsed.txId) {
    return null;
  }
  if (!Array.isArray(parsed.assets)) {
    return null;
  }
  const expected: string[] = changedAliases(oldRecord, newRecord);
  if (parsed.assets.length !== expected.length) {
    return null;
  }
  const assets: AuthAssetBackup[] = [];
  const seen: string[] = [];
  for (let i = 0; i < parsed.assets.length; i++) {
    const entry: AuthAssetBackup = parsed.assets[i];
    if (entry === null || entry === undefined || typeof entry !== 'object' ||
      typeof entry.alias !== 'string' || typeof entry.oldValue !== 'string') {
      return null;
    }
    if (expected.indexOf(entry.alias) < 0 || seen.indexOf(entry.alias) >= 0) {
      return null;
    }
    seen.push(entry.alias);
    const oldRef: CredentialRef = baseAliasOf(oldRecord, entry.alias);
    if (oldRef.present) {
      if (entry.oldValue === '' || credentialDigest(entry.alias, entry.oldValue) !== oldRef.digest) {
        return null;
      }
    } else if (entry.oldValue !== '') {
      return null;
    }
    assets.push({ alias: entry.alias, oldValue: entry.oldValue });
  }
  return {
    schema: AUTH_BACKUP_SCHEMA,
    txId: parsed.txId,
    oldRecord: oldRecord,
    newRecord: newRecord,
    assets: assets
  };
}

function assetMaxBytesForAlias(aliasText: string): number {
  return aliasText === AUTH_BACKUP_ALIAS ? AUTH_BACKUP_MAX_BYTES : AUTH_ACTIVE_MAX_BYTES;
}

function validAssetGen(gen: string): boolean {
  return typeof gen === 'string' && /^[0-9a-z]{1,10}$/.test(gen);
}

const BASE36_DIGITS: string = '0123456789abcdefghijklmnopqrstuvwxyz';

function incrementAssetGen(gen: string): string {
  if (!validAssetGen(gen)) {
    throw new Error('安全凭据分片代际非法，已拒绝写入');
  }
  const chars: string[] = gen.split('');
  let carry: boolean = true;
  for (let i: number = chars.length - 1; i >= 0 && carry; i--) {
    const pos: number = BASE36_DIGITS.indexOf(chars[i]);
    if (pos < 0) {
      throw new Error('安全凭据分片代际非法，已拒绝写入');
    }
    if (pos === BASE36_DIGITS.length - 1) {
      chars[i] = '0';
    } else {
      chars[i] = BASE36_DIGITS.charAt(pos + 1);
      carry = false;
    }
  }
  if (carry) {
    chars.unshift('1');
  }
  const next: string = chars.join('');
  if (!validAssetGen(next)) {
    throw new Error('安全凭据分片代际超出上限，已拒绝写入');
  }
  return next;
}

/** 分片仅使用 0/1 两代交替，任意时刻只保留规范代与至多一代残留；清理失败也不会产生永不回收的旧代。 */
function nextAssetGen(gen: string): string {
  if (!validAssetGen(gen)) {
    throw new Error('安全凭据分片代际非法，已拒绝写入');
  }
  if (gen === '0') {
    return '1';
  }
  if (gen === '1') {
    return '0';
  }
  return incrementAssetGen(gen);
}

function assetChunkAlias(aliasText: string, gen: string, index: number): string {
  const padded: string = '000' + index.toString();
  return aliasText + '.g' + gen + '.p' + padded.substring(padded.length - 3);
}

function assetObjectHasOnlyKeys(value: Object, allowed: string[]): boolean {
  const keys: string[] = Object.keys(value);
  for (let i: number = 0; i < keys.length; i++) {
    if (allowed.indexOf(keys[i]) < 0) {
      return false;
    }
  }
  return true;
}

/** 严格解析保留前缀的物理记录；任何未知版本、多余字段、别名错绑或容量异常都抛出，不返回部分值。 */
function parseAssetHeader(aliasText: string, raw: string): ParsedAssetHeader {
  let parsed: AuthAssetManifest;
  try {
    parsed = JSON.parse(raw) as AuthAssetManifest;
  } catch (err) {
    throw new Error('安全凭据分片清单损坏（JSON 无法解析）：' + aliasText);
  }
  if (parsed === null || parsed === undefined || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('安全凭据分片清单类型异常：' + aliasText);
  }
  const schema: string = typeof parsed.schema === 'string' ? parsed.schema : '';
  if (schema !== AUTH_ASSET_MANIFEST_SCHEMA && schema !== AUTH_ASSET_TOMBSTONE_SCHEMA) {
    throw new Error('安全凭据分片清单版本不受支持：' + aliasText);
  }
  if (parsed.version !== 1) {
    throw new Error('安全凭据分片清单版本不受支持：' + aliasText);
  }
  if (typeof parsed.alias !== 'string' || parsed.alias !== aliasText) {
    throw new Error('安全凭据分片清单与别名不匹配：' + aliasText);
  }
  if (!validAssetGen(parsed.gen)) {
    throw new Error('安全凭据分片清单代际非法：' + aliasText);
  }
  if (schema === AUTH_ASSET_TOMBSTONE_SCHEMA) {
    if (!assetObjectHasOnlyKeys(parsed as Object, ['schema', 'version', 'alias', 'gen'])) {
      throw new Error('安全凭据清理标记包含未知字段：' + aliasText);
    }
    return { kind: 'tombstone', manifest: null, gen: parsed.gen };
  }
  if (!assetObjectHasOnlyKeys(parsed as Object, ['schema', 'version', 'alias', 'gen', 'count', 'totalBytes', 'digest'])) {
    throw new Error('安全凭据分片清单包含未知字段：' + aliasText);
  }
  const maxBytes: number = assetMaxBytesForAlias(aliasText);
  if (typeof parsed.count !== 'number' || !Number.isInteger(parsed.count) ||
    parsed.count < 1 || parsed.count > AUTH_ASSET_MAX_CHUNKS) {
    throw new Error('安全凭据分片数量非法：' + aliasText);
  }
  if (typeof parsed.totalBytes !== 'number' || !Number.isInteger(parsed.totalBytes) ||
    parsed.totalBytes < 1 || parsed.totalBytes > maxBytes) {
    throw new Error('安全凭据分片总长度非法或超过上限：' + aliasText);
  }
  // 非末片在 UTF-8 字符边界最多回退 3 字节，因此每片 717..720 字节、末片 1..720 字节。
  if (parsed.count * AUTH_ASSET_CHUNK_BYTES < parsed.totalBytes ||
    (parsed.count > 1 && (parsed.count - 1) * (AUTH_ASSET_CHUNK_BYTES - 3) + 1 > parsed.totalBytes)) {
    throw new Error('安全凭据分片数量与总长度不匹配：' + aliasText);
  }
  if (typeof parsed.digest !== 'string' || !/^[0-9a-f]{64}$/.test(parsed.digest)) {
    throw new Error('安全凭据分片摘要格式非法：' + aliasText);
  }
  return {
    kind: 'manifest',
    manifest: {
      schema: schema,
      version: 1,
      alias: parsed.alias,
      gen: parsed.gen,
      count: parsed.count,
      totalBytes: parsed.totalBytes,
      digest: parsed.digest
    },
    gen: parsed.gen
  };
}

export class AgcError extends Error {
  code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'AgcError';
    this.code = code;
  }
}

function nowUnix(): number {
  return Math.floor(Date.now() / 1000);
}

function encodeForm(value: string): string {
  return encodeURIComponent(value);
}

function truncate(text: string, max: number): string {
  return text.length <= max ? text : `${text.substring(0, max)}…`;
}

function mapAgcError(code: string, message: string): string {
  if (code === '401' || code === '403') {
    return `华为账号无权限执行此操作（${code}）：${message}`;
  }
  if (code === '204144765') {
    return `调试证书配额已满（${code}）：请在 AGC 控制台删除不再使用的调试证书后重试。`;
  }
  if (code === '204144764') {
    return `调试设备配额已满（${code}）：请在 AGC 控制台移除不再使用的调试设备后重试。`;
  }
  if (code === '204144776') {
    return `未在 AGC 找到已注册的调试设备（${code}）：请先将设备 UDID 添加到 AGC 调试设备。`;
  }
  if (code === '204144772') {
    return `该设备 UDID 已注册（${code}）：${message}`;
  }
  return `AGC 返回错误（${code}）：${message}`;
}

function parseLoopback(redirectUri: string): LoopbackCallback | null {
  if (!redirectUri.startsWith('http://')) {
    return null;
  }
  const rest: string = redirectUri.substring('http://'.length);
  const slash: number = rest.indexOf('/');
  const authority: string = slash >= 0 ? rest.substring(0, slash) : rest;
  let path: string = slash >= 0 ? rest.substring(slash) : '/';
  const query: number = path.indexOf('?');
  if (query >= 0) {
    path = path.substring(0, query);
  }
  if (path === '') {
    path = '/';
  }
  const colon: number = authority.indexOf(':');
  const host: string = colon >= 0 ? authority.substring(0, colon).toLowerCase() : authority.toLowerCase();
  if (host !== '127.0.0.1' && host !== 'localhost') {
    return null;
  }
  let port: number = 80;
  if (colon >= 0) {
    port = Number.parseInt(authority.substring(colon + 1), 10);
  }
  if (!Number.isFinite(port) || port <= 0 || port > 65535) {
    return null;
  }
  return { port, path };
}

async function requestText(url: string, method: http.RequestMethod, header: HttpHeader,
  body?: string): Promise<HttpResult> {
  const request: http.HttpRequest = http.createHttp();
  try {
    const options: http.HttpRequestOptions = {
      method: method,
      header: header,
      expectDataType: http.HttpDataType.STRING,
      maxRedirects: 0,
      connectTimeout: 30000,
      readTimeout: 30000,
      usingCache: false
    };
    if (body !== undefined) {
      options.extraData = body;
    }
    const response: http.HttpResponse = await request.request(url, options);
    let text: string = '';
    if (typeof response.result === 'string') {
      text = response.result;
    } else {
      text = JSON.stringify(response.result);
    }
    return { status: response.responseCode as number, text: text };
  } catch (error) {
    throw error as Error;
  } finally {
    request.destroy();
  }
}

function agcErrorMessage(status: number, text: string): string {
  if (status === 401) {
    return '登录已失效，请重新登录华为账号。';
  }
  if (status === 403) {
    return '请求被拒绝：账号未授权、权限不足或当前网络区域受限。';
  }
  if (status === 429) {
    return '请求过于频繁或配额不足，请稍后再试。';
  }
  if (text.length > 200) {
    return `服务返回 ${status}：${text.substring(0, 200)}…`;
  }
  return `服务返回 ${status}：${text}`;
}

let oauthSessionSequence: number = 0;

export class AuthService {
  private ctx: common.UIAbilityContext;
  private transport: HdcTransport;
  private _prefs: preferences.Preferences | null = null;
  private storageReadyCallbacks: Array<() => void> = [];
  private token: TokenData | null = null;
  private clientId: string = '';
  private redirectUri: string = DEFAULT_REDIRECT_URI;
  private clientSecret: string = '';
  private authMode: string = AUTH_MODE_OAUTH;
  private saKeyId: string = '';
  private saSubAccount: string = '';
  private appId: string = '';
  private metaCache: Map<string, string> = new Map<string, string>();
  // P0-3：OAuth 仅凭 clientId 无法区分用户；缓存主体绑定到“本次登录会话”的随机标识，
  // 不落盘、不含明文 token，进程重启或退出后必然变化，从而不会跨登录会话复用旧账号材料。
  private loginGeneration: number = 0;
  private loginCommitStarted: boolean = false;
  private oauthSessionId: string = '';
  private oauthSeenFingerprint: string = '';
  // 当前已接受提交的绑定记录；null 表示尚未 init 或存储已锁定。
  private binding: AuthBindingRecord | null = null;
  private txBusy: boolean = false;
  // P1-02：仅保存在内存中的旧版 AppID 待确认冲突；不含私钥或明文凭据，不落偏好/日志。
  private legacyConflict: LegacyAppIdConflict | null = null;

  constructor(ctx: common.UIAbilityContext, transport: HdcTransport) {
    this.ctx = ctx;
    this.transport = transport;
  }

  // 偏好存储是签名/账号状态的唯一持久化归属。初始化失败必须显式抛错，
  // 不得保留半初始化服务或假成功；恢复存储后允许再次调用 init 重试。
  async init(): Promise<void> {
    if (this.txBusy) {
      throw this.concurrencyError();
    }
    this.legacyConflict = null;
    this.resetRuntimeState();
    let loaded: preferences.Preferences;
    let fields: AuthPrefsFields = {
      clientId: '',
      redirectUri: DEFAULT_REDIRECT_URI,
      authMode: AUTH_MODE_OAUTH,
      saKeyId: '',
      saSubAccount: '',
      appId: ''
    };
    let rawRecord: string = '';
    try {
      loaded = await preferences.getPreferences(this.ctx, STORE_NAME);
      fields.clientId = String(loaded.getSync(KEY_CLIENT_ID, '')).trim();
      const savedRedirect: string = String(loaded.getSync(KEY_REDIRECT_URI, DEFAULT_REDIRECT_URI)).trim();
      fields.redirectUri = savedRedirect !== '' ? savedRedirect : DEFAULT_REDIRECT_URI;
      const savedMode: string = String(loaded.getSync(KEY_AUTH_MODE, AUTH_MODE_OAUTH)).trim();
      fields.authMode = savedMode === AUTH_MODE_SERVICE_ACCOUNT ? AUTH_MODE_SERVICE_ACCOUNT : AUTH_MODE_OAUTH;
      fields.saKeyId = String(loaded.getSync(KEY_SA_KEY_ID, '')).trim();
      fields.saSubAccount = String(loaded.getSync(KEY_SA_SUB_ACCOUNT, '')).trim();
      fields.appId = String(loaded.getSync(KEY_APP_ID, '')).trim();
      rawRecord = String(loaded.getSync(AUTH_BINDING_KEY, ''));
    } catch (err) {
      const detail: string = err instanceof Error ? err.message : String(err);
      this.resetRuntimeState();
      throw new Error('账号偏好存储初始化失败：' + detail);
    }
    let accepted: AuthBindingRecord;
    let active: AuthActiveAssets;
    try {
      accepted = await this.reconcileBindingOnInit(loaded, fields, rawRecord);
      active = await this.readActiveAssets();
      if (!this.recordMatchesAssets(accepted, active)) {
        throw this.lockedError('账号凭据在恢复后仍无法与已确认的提交绑定一致');
      }
    } catch (err) {
      this.resetRuntimeState();
      throw err as Error;
    }
    // 顺序：先完成所有严格读取与对账，再一次提交内存快照，最后挂载偏好并通知就绪。
    this.applyFieldsFromRecord(accepted);
    this.clientSecret = active.secret;
    this.token = this.parseStoredTokenText(active.token);
    this.binding = cloneBindingRecord(accepted);
    this.oauthSessionId = '';
    this.oauthSeenFingerprint = '';
    this.legacyConflict = null;
    this.prefs = loaded;
  }

  /** P1-02：返回仅内存的旧版 AppID 冲突（实际安全凭据主体与旧 AppID），不含私钥/明文凭据。 */
  getLegacyAppIdConflict(): LegacyAppIdConflict | null {
    const pending: LegacyAppIdConflict | null = this.legacyConflict;
    if (pending === null) {
      return null;
    }
    return {
      required: true,
      keyId: pending.keyId,
      subAccount: pending.subAccount,
      previousAppId: pending.previousAppId
    };
  }

  /** P1-02：人工确认旧版实际 Service Account 主体应使用的 AppID；只写版本化绑定与旧偏好镜像，
   *  不删除或改写任何安全凭据/签名材料。失败恢复旧偏好并保留待确认状态以便重试。 */
  async confirmLegacyServiceAccountAppId(appIdInput: string): Promise<void> {
    const pending: LegacyAppIdConflict | null = this.legacyConflict;
    if (pending === null) {
      throw new Error('当前没有待确认的旧版 Service Account AppID 冲突，无需确认。');
    }
    if (this.txBusy) {
      throw new Error('账号凭据更新正在进行中，请稍后重试。');
    }
    const appId: string = typeof appIdInput === 'string' ? appIdInput.trim() : '';
    if (appId === '') {
      throw new Error('AppID 不能为空，请输入要确认的 AGC AppID 后重试。');
    }
    this.txBusy = true;
    try {
      let loaded: preferences.Preferences;
      const fields: AuthPrefsFields = {
        clientId: '',
        redirectUri: DEFAULT_REDIRECT_URI,
        authMode: AUTH_MODE_OAUTH,
        saKeyId: '',
        saSubAccount: '',
        appId: ''
      };
      let rawRecord: string = '';
      try {
        loaded = await preferences.getPreferences(this.ctx, STORE_NAME);
        fields.clientId = String(loaded.getSync(KEY_CLIENT_ID, '')).trim();
        const savedRedirect: string = String(loaded.getSync(KEY_REDIRECT_URI, DEFAULT_REDIRECT_URI)).trim();
        fields.redirectUri = savedRedirect !== '' ? savedRedirect : DEFAULT_REDIRECT_URI;
        const savedMode: string = String(loaded.getSync(KEY_AUTH_MODE, AUTH_MODE_OAUTH)).trim();
        fields.authMode = savedMode === AUTH_MODE_SERVICE_ACCOUNT ? AUTH_MODE_SERVICE_ACCOUNT : AUTH_MODE_OAUTH;
        fields.saKeyId = String(loaded.getSync(KEY_SA_KEY_ID, '')).trim();
        fields.saSubAccount = String(loaded.getSync(KEY_SA_SUB_ACCOUNT, '')).trim();
        fields.appId = String(loaded.getSync(KEY_APP_ID, '')).trim();
        rawRecord = String(loaded.getSync(AUTH_BINDING_KEY, ''));
      } catch (err) {
        throw new Error('读取账号偏好失败，无法确认 AppID：' + this.errorDetail(err as Error));
      }
      if (rawRecord !== '') {
        throw new Error('账号绑定元数据已存在，当前待确认状态已过期；请重新初始化账号存储后再操作。');
      }
      let active: AuthActiveAssets;
      try {
        active = await this.readActiveAssets();
      } catch (err) {
        throw new Error('读取安全凭据失败，无法确认 AppID：' + this.errorDetail(err as Error));
      }
      const identity: ServiceAccountJson | null = this.parseServiceAccountIdentity(active.sa);
      const actualKeyId: string = identity !== null && identity.key_id !== undefined ? identity.key_id : '';
      const actualSubAccount: string = identity !== null && identity.sub_account !== undefined ? identity.sub_account : '';
      if (active.sa === '' || identity === null || actualKeyId === '' || actualSubAccount === '' ||
        actualKeyId !== pending.keyId || actualSubAccount !== pending.subAccount) {
        throw new Error('待确认的旧版 Service Account 安全凭据已变化，请重新初始化后核对实际凭据主体，再确认 AppID。');
      }
      const next: AuthBindingRecord = {
        schema: AUTH_BINDING_SCHEMA,
        seq: 1,
        nonce: this.newTxId(1),
        mode: fields.authMode,
        clientId: fields.clientId,
        redirectUri: fields.redirectUri,
        saKeyId: actualKeyId,
        saSubAccount: actualSubAccount,
        appId: appId,
        secret: credentialRefFor(SECRET_ALIAS, active.secret),
        sa: credentialRefFor(SA_ALIAS, active.sa),
        token: credentialRefFor(TOKEN_ALIAS, active.token)
      };
      const keys: string[] = [AUTH_BINDING_KEY, KEY_CLIENT_ID, KEY_REDIRECT_URI, KEY_AUTH_MODE,
        KEY_APP_ID, KEY_SA_KEY_ID, KEY_SA_SUB_ACCOUNT];
      let snapshot: PrefSnapshot;
      try {
        snapshot = this.snapshotPrefsOn(loaded, keys);
      } catch (err) {
        throw new Error('确认 AppID 前读取偏好快照失败，未写入任何设置：' + this.errorDetail(err as Error));
      }
      try {
        loaded.putSync(AUTH_BINDING_KEY, serializeBindingRecord(next));
        loaded.putSync(KEY_CLIENT_ID, next.clientId);
        loaded.putSync(KEY_REDIRECT_URI, next.redirectUri);
        loaded.putSync(KEY_AUTH_MODE, next.mode);
        loaded.putSync(KEY_APP_ID, next.appId);
        loaded.putSync(KEY_SA_KEY_ID, next.saKeyId);
        loaded.putSync(KEY_SA_SUB_ACCOUNT, next.saSubAccount);
        await loaded.flush();
      } catch (err) {
        const original: Error = err as Error;
        const restored: boolean = await this.restorePrefsOn(loaded, snapshot);
        if (!restored) {
          throw new Error('保存确认的 AppID 失败：' + original.message + '；旧偏好回滚未能确认，账号存储保持锁定且待确认状态保留；请重新初始化或再次确认 AppID。');
        }
        throw new Error('保存确认的 AppID 失败：' + original.message + '；已恢复旧偏好并保留待确认状态，请重试确认。');
      }
      let latest: AuthActiveAssets;
      try {
        latest = await this.readActiveAssets();
      } catch (err) {
        this.resetRuntimeState();
        throw new Error('确认 AppID 后复核安全凭据失败，账号存储保持锁定；请重新初始化。');
      }
      if (!this.recordMatchesAssets(next, latest)) {
        this.resetRuntimeState();
        throw new Error('确认 AppID 期间安全凭据发生变化，账号存储保持锁定；请重新初始化核对。');
      }
      this.applyFieldsFromRecord(next);
      this.clientSecret = latest.secret;
      this.token = this.parseStoredTokenText(latest.token);
      this.binding = cloneBindingRecord(next);
      this.oauthSessionId = '';
      this.oauthSeenFingerprint = '';
      this.legacyConflict = null;
      this.prefs = loaded;
    } finally {
      this.txBusy = false;
    }
  }

  private lockedError(detail: string): Error {
    this.resetRuntimeState();
    return new Error(detail + '；' + AUTH_LOCK_MESSAGE);
  }

  /** 乐观并发令牌：成功提交都会推进 seq 并生成新 nonce。异步操作不得用旧快照覆盖新一代绑定。 */
  private isSameBindingGeneration(record: AuthBindingRecord): boolean {
    const current: AuthBindingRecord | null = this.binding;
    return current !== null && current.seq === record.seq && current.nonce === record.nonce;
  }

  private concurrencyError(): Error {
    return new Error('账号配置在本次操作期间已变更，已保留最新配置；本次操作未写入，请重新发起。');
  }

  /** 仅当内存仍保存着本次操作使用的旧令牌对象时才失效，绝不清理其它提交刚写入的新令牌。 */
  private invalidateStaleTokenSnapshot(snapshot: TokenData | null): void {
    if (this.token === snapshot) {
      this.token = null;
      this.oauthSessionId = '';
      this.oauthSeenFingerprint = '';
    }
  }

  private applyFieldsFromRecord(record: AuthBindingRecord): void {
    this.clientId = record.clientId;
    this.redirectUri = record.redirectUri;
    this.authMode = record.mode;
    this.saKeyId = record.saKeyId;
    this.saSubAccount = record.saSubAccount;
    this.appId = record.appId;
  }

  private parseServiceAccountIdentity(raw: string): ServiceAccountJson | null {
    if (raw === '') {
      return null;
    }
    try {
      const parsed: ServiceAccountJson = JSON.parse(raw) as ServiceAccountJson;
      if (parsed === null || parsed === undefined || typeof parsed !== 'object') {
        return null;
      }
      const key: string = typeof parsed.key_id === 'string' ? parsed.key_id.trim() : '';
      const sub: string = typeof parsed.sub_account === 'string' ? parsed.sub_account.trim() : '';
      return { key_id: key, sub_account: sub };
    } catch (err) {
      return null;
    }
  }

  private refMatchesValue(aliasText: string, value: string, ref: CredentialRef): boolean {
    if (!ref.present) {
      return value === '';
    }
    return value !== '' && credentialDigest(aliasText, value) === ref.digest;
  }

  private recordMatchesAssets(record: AuthBindingRecord, active: AuthActiveAssets): boolean {
    if (!this.refMatchesValue(TOKEN_ALIAS, active.token, record.token) ||
      !this.refMatchesValue(SECRET_ALIAS, active.secret, record.secret) ||
      !this.refMatchesValue(SA_ALIAS, active.sa, record.sa)) {
      return false;
    }
    if (record.sa.present) {
      const identity: ServiceAccountJson | null = this.parseServiceAccountIdentity(active.sa);
      if (identity === null || identity.key_id !== record.saKeyId || identity.sub_account !== record.saSubAccount) {
        return false;
      }
    }
    return true;
  }

  private async readActiveAssets(): Promise<AuthActiveAssets> {
    const tokenRaw: string = await this.loadAsset(TOKEN_ALIAS);
    const secretRaw: string = await this.loadAsset(SECRET_ALIAS);
    const saRaw: string = await this.loadAsset(SA_ALIAS);
    return { token: tokenRaw, secret: secretRaw, sa: saRaw };
  }

  private recordFieldsMatchLegacy(record: AuthBindingRecord, fields: AuthPrefsFields): boolean {
    return record.clientId === fields.clientId && record.redirectUri === fields.redirectUri &&
      record.mode === fields.authMode && record.saKeyId === fields.saKeyId &&
      record.saSubAccount === fields.saSubAccount && record.appId === fields.appId;
  }

  private synthesizeLegacyRecord(fields: AuthPrefsFields, active: AuthActiveAssets): AuthBindingRecord {
    const identity: ServiceAccountJson | null = this.parseServiceAccountIdentity(active.sa);
    let saKeyId: string = fields.saKeyId;
    let saSubAccount: string = fields.saSubAccount;
    if (active.sa !== '') {
      const actualKeyId: string = identity !== null && identity.key_id !== undefined ? identity.key_id : '';
      const actualSubAccount: string = identity !== null && identity.sub_account !== undefined ? identity.sub_account : '';
      if (identity === null || actualKeyId === '' || actualSubAccount === '' ||
        fields.saKeyId === '' || fields.saSubAccount === '') {
        throw this.lockedError('旧版 Service Account 凭据与账号偏好归属不完整，无法确认唯一主体');
      }
      // P1-02：旧偏好声明的 key/sub 与实际安全凭据主体不一致时，不能自动把新主体与旧 AppID
      // 拼成可用账号。保留仅内存的非敏感待确认信息，拒绝初始化，等待显式人工确认。
      if (actualKeyId !== fields.saKeyId || actualSubAccount !== fields.saSubAccount) {
        this.legacyConflict = {
          required: true,
          keyId: actualKeyId,
          subAccount: actualSubAccount,
          previousAppId: fields.appId
        };
        throw this.lockedError('检测到旧版 Service Account 安全凭据主体与账号偏好不一致，已拒绝自动沿用旧 AppID；' + LEGACY_CONFLICT_GUIDE);
      }
      saKeyId = actualKeyId;
      saSubAccount = actualSubAccount;
    } else if (fields.saKeyId !== '' || fields.saSubAccount !== '') {
      throw this.lockedError('账号偏好声明已导入 Service Account，但安全存储凭据缺失，无法确认凭据主体');
    }
    return {
      schema: AUTH_BINDING_SCHEMA,
      seq: 0,
      nonce: 'legacy',
      mode: fields.authMode,
      clientId: fields.clientId,
      redirectUri: fields.redirectUri,
      saKeyId: saKeyId,
      saSubAccount: saSubAccount,
      appId: fields.appId,
      secret: credentialRefFor(SECRET_ALIAS, active.secret),
      sa: credentialRefFor(SA_ALIAS, active.sa),
      token: credentialRefFor(TOKEN_ALIAS, active.token)
    };
  }

  /** 将指定旧记录同时写回绑定键和旧版偏好镜像；恢复失败保持锁定与备份。 */
  private async writeMirrorRecord(prefs: preferences.Preferences, record: AuthBindingRecord): Promise<boolean> {
    try {
      if (record.seq === 0) {
        prefs.deleteSync(AUTH_BINDING_KEY);
      } else {
        prefs.putSync(AUTH_BINDING_KEY, serializeBindingRecord(record));
      }
      prefs.putSync(KEY_CLIENT_ID, record.clientId);
      prefs.putSync(KEY_REDIRECT_URI, record.redirectUri);
      prefs.putSync(KEY_AUTH_MODE, record.mode);
      prefs.putSync(KEY_APP_ID, record.appId);
      prefs.putSync(KEY_SA_KEY_ID, record.saKeyId);
      prefs.putSync(KEY_SA_SUB_ACCOUNT, record.saSubAccount);
      await prefs.flush();
      return true;
    } catch (err) {
      return false;
    }
  }

  // 兼容旧版本：提交后清日志失败，随后只改过 App ID 或认证模式。
  // 必须同时证明偏好镜像、主体、所有凭据和提交代际相符，不能仅凭序号丢弃日志。
  private isLaterPreferenceChange(record: AuthBindingRecord, committed: AuthBindingRecord,
    fields: AuthPrefsFields, active: AuthActiveAssets): boolean {
    if (record.seq <= committed.seq || !record.nonce.startsWith('tx' + record.seq.toString(36) + '-') ||
      !this.recordFieldsMatchLegacy(record, fields) || !this.recordMatchesAssets(record, active)) {
      return false;
    }
    const expected: AuthBindingRecord = cloneBindingRecord(committed);
    expected.seq = record.seq;
    expected.nonce = record.nonce;
    expected.mode = record.mode;
    expected.appId = record.appId;
    return serializeBindingRecord(record) === serializeBindingRecord(expected);
  }

  private async reconcileBindingOnInit(prefs: preferences.Preferences, fields: AuthPrefsFields,
    rawRecord: string): Promise<AuthBindingRecord> {
    let persisted: AuthBindingRecord | null = null;
    if (rawRecord !== '') {
      persisted = parseBindingRecord(rawRecord);
      if (persisted === null || persisted.seq < 1) {
        throw this.lockedError('账号凭据绑定记录损坏或版本不受支持，无法确认当前凭据主体');
      }
    }
    let backupRaw: string = '';
    let envelope: AuthTxEnvelope | null = null;
    try {
      // 清理只读取分片别名。账号能否使用仍由下方严格的逐条读取和绑定校验决定。
      const aliases: Set<string> = await this.listStoredAliases();
      await this.cleanupLogicalAssetResidue(AUTH_BACKUP_ALIAS, aliases);
      await this.cleanupLogicalAssetResidue(TOKEN_ALIAS, aliases);
      await this.cleanupLogicalAssetResidue(SECRET_ALIAS, aliases);
      await this.cleanupLogicalAssetResidue(SA_ALIAS, aliases);
      backupRaw = await this.loadAsset(AUTH_BACKUP_ALIAS);
      if (backupRaw !== '') {
        envelope = parseTxEnvelope(backupRaw);
      }
    } catch (err) {
      this.resetRuntimeState();
      throw err as Error;
    }
    let active: AuthActiveAssets = await this.readActiveAssets();
    if (persisted !== null) {
      const persistedText: string = serializeBindingRecord(persisted);
      if (envelope !== null) {
        const oldText: string = serializeBindingRecord(envelope.oldRecord);
        const newText: string = serializeBindingRecord(envelope.newRecord);
        if (persistedText !== oldText && persistedText !== newText &&
          !this.isLaterPreferenceChange(persisted, envelope.newRecord, fields, active)) {
          throw this.lockedError('账号偏好中的绑定代际与事务恢复日志不匹配');
        }
      }
      if (this.recordMatchesAssets(persisted, active)) {
        if (envelope !== null || backupRaw !== '') {
          // active 已与持久绑定整套一致；可能是已提交但未及清理备份，或是未进入资产写入的旧态。
          await this.removeBackupBestEffort();
        }
        return persisted;
      }
      if (envelope === null) {
        if (backupRaw !== '') {
          throw this.lockedError('账号凭据事务恢复日志损坏，且当前凭据与持久绑定不一致，无法确认应恢复的唯一版本');
        }
        throw this.lockedError('安全存储凭据与持久化绑定的内容版本不一致，且没有可验证的恢复日志');
      }
      const oldText: string = serializeBindingRecord(envelope.oldRecord);
      const newText: string = serializeBindingRecord(envelope.newRecord);
      if (persistedText === newText) {
        // 新偏好已落盘但资产只写了一部分：先将偏好退回到日志中的旧记录，再恢复整套旧资产。
        if (!(await this.writeMirrorRecord(prefs, envelope.oldRecord))) {
          throw this.lockedError('回滚账号偏好到旧绑定失败');
        }
      }
      // persisted 为旧记录但资产被部分改写，或上面已将新偏好退回旧记录，统一恢复旧资产。
      if (!(await this.restoreAllBackupAssets(envelope))) {
        throw this.lockedError('从可验证恢复日志还原安全凭据失败');
      }
      await this.removeBackupBestEffort();
      active = await this.readActiveAssets();
      if (!this.recordMatchesAssets(envelope.oldRecord, active)) {
        throw this.lockedError('恢复后的安全凭据仍无法与旧绑定记录核对');
      }
      return envelope.oldRecord;
    }
    // 旧版本没有 binding 元数据：不允许凭当前资产内容猜测主体，只按严格的旧版字段关系合成。
    if (backupRaw !== '' && envelope === null) {
      throw this.lockedError('旧版账号存在损坏的事务恢复日志，无法确认应恢复的唯一版本');
    }
    if (envelope !== null) {
      if (envelope.oldRecord.seq !== 0 || envelope.oldRecord.nonce !== 'legacy') {
        throw this.lockedError('缺少持久绑定元数据，但恢复日志属于版本化提交，无法确认状态来源');
      }
      if (!this.recordFieldsMatchLegacy(envelope.oldRecord, fields)) {
        throw this.lockedError('旧版账号偏好不属于该恢复日志的旧提交，无法确认应回滚的主体');
      }
      if (!this.recordMatchesAssets(envelope.oldRecord, active)) {
        if (!(await this.restoreAllBackupAssets(envelope))) {
          throw this.lockedError('旧版账号从可验证恢复日志还原安全凭据失败');
        }
        await this.removeBackupBestEffort();
        active = await this.readActiveAssets();
      } else {
        await this.removeBackupBestEffort();
      }
      if (!this.recordMatchesAssets(envelope.oldRecord, active)) {
        throw this.lockedError('旧版账号恢复后的安全凭据仍无法与旧绑定记录核对');
      }
      return envelope.oldRecord;
    }
    return this.synthesizeLegacyRecord(fields, active);
  }

  private get prefs(): preferences.Preferences | null {
    return this._prefs;
  }

  private set prefs(value: preferences.Preferences | null) {
    this._prefs = value;
    if (value === null) {
      return;
    }
    const callbacks: Array<() => void> = this.storageReadyCallbacks.slice();
    for (let i = 0; i < callbacks.length; i++) {
      try {
        callbacks[i]();
      } catch (err) {
        // 就绪通知仅用于幂等的存储就绪后维护，不得影响偏好初始化赋值。
      }
    }
  }

  isStorageReady(): boolean {
    return this._prefs !== null;
  }

  /** 注册存储就绪后的幂等维护；若已就绪立即通知，供构造早于偏好挂载的场景使用。 */
  whenStorageReady(callback: () => void): void {
    this.storageReadyCallbacks.push(callback);
    if (this._prefs !== null) {
      callback();
    }
  }

  private resetRuntimeState(): void {
    this.prefs = null;
    this.binding = null;
    this.metaCache.clear();
    this.token = null;
    this.clientId = '';
    this.redirectUri = DEFAULT_REDIRECT_URI;
    this.clientSecret = '';
    this.authMode = AUTH_MODE_OAUTH;
    this.saKeyId = '';
    this.saSubAccount = '';
    this.appId = '';
    this.oauthSessionId = '';
    this.oauthSeenFingerprint = '';
  }

  getClientId(): string {
    return this.clientId;
  }

  getRedirectUri(): string {
    return this.redirectUri;
  }

  hasClientSecret(): boolean {
    return this.clientSecret !== '';
  }

  getAuthMode(): string {
    return this.authMode;
  }

  // Keep the OAuth target separate from the user's saved Service Account binding.
  private teamOwner: string = '';
  private teamId: string = '';
  private resolvedApp: string = '';

  getSigningAppId(): string {
    if (this.authMode === AUTH_MODE_OAUTH && this.teamOwner !== '' && this.teamOwner === this.principalId()) {
      return this.resolvedApp;
    }
    return this.getAppId();
  }

  /** Stable verified owner for certificate reconciliation; not an access token or an authorization substitute. */
  certificateOwner(): string {
    const principal: string = this.principalId().trim();
    if (this.authMode === AUTH_MODE_OAUTH && principal !== '' && this.teamOwner === principal &&
      /^[0-9]{1,64}$/.test(this.teamId)) {
      return 'team:' + this.teamId + (this.clientId.startsWith('deveco.') ? ':' + principal : '');
    }
    return principal;
  }

  async resolveSigningApp(bundle: string): Promise<void> {
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      return;
    }
    if (!/^[A-Za-z0-9_.]{1,128}$/.test(bundle)) {
      throw new Error('安装包中的应用包名无效。');
    }
    await this.ensureToken();
    const owner: string = this.principalId();
    if (owner === '' || this.authMode !== AUTH_MODE_OAUTH) {
      throw new Error('请重新登录华为账号。');
    }
    const teams: TeamResponse = JSON.parse(await this.agcSend(http.RequestMethod.GET, TEAM_PATH)) as TeamResponse;
    if (!Array.isArray(teams.teams) || teams.teams.length !== 1 || !teams.teams[0] ||
      typeof teams.teams[0].id !== 'string' || !/^[0-9]{1,64}$/.test(teams.teams[0].id)) {
      throw new Error('无法确定唯一的华为开发者团队，请检查账号授权或使用指定团队的服务账号。');
    }
    if (this.principalId() !== owner) {
      throw this.concurrencyError();
    }
    this.teamId = teams.teams[0].id;
    this.teamOwner = owner;
    this.resolvedApp = '';
    if (this.clientId.startsWith('deveco.')) {
      this.resolvedApp = 'ide:' + this.teamId + ':' + bundle;
      return;
    }
    const path: string = '/publish/v2/appid-list?packageName=' + encodeURIComponent(bundle) + '&packageTypes=7';
    const apps: AppResponse = JSON.parse(await this.agcSend(http.RequestMethod.GET, path)) as AppResponse;
    if (this.principalId() !== owner || this.teamOwner !== owner) {
      throw this.concurrencyError();
    }
    if (!Array.isArray(apps.appids) || apps.appids.length !== 1 || !apps.appids[0] ||
      typeof apps.appids[0].value !== 'string' ||
      !/^[0-9]{1,20}$/.test(apps.appids[0].value)) {
      throw new Error('当前账号无法唯一匹配应用 ' + bundle + '。请确认此应用已在华为登记，并使用有管理权限的账号。');
    }
    const app: string = apps.appids[0].value;
    if (apps.appids[0].key !== bundle) {
      const query: string = '/cds/app-distirbution/v1/all/app-brief-info/list?appId=' + app;
      const brief: BriefResponse = JSON.parse(await this.agcSend(http.RequestMethod.GET, query)) as BriefResponse;
      if (this.principalId() !== owner || this.teamOwner !== owner || !Array.isArray(brief.appInfos) ||
        brief.appInfos.length !== 1 || !brief.appInfos[0] || brief.appInfos[0].teamId !== this.teamId ||
        brief.appInfos[0].packageName !== bundle || brief.appInfos[0].appID !== app) {
        throw new Error('华为返回的应用与所选安装包不匹配，请检查账号与应用登记信息。');
      }
    }
    this.resolvedApp = app;
  }

  getAppId(): string {
    return this.appId;
  }

  getServiceAccountKeyId(): string {
    return this.saKeyId;
  }

  getServiceAccountSubAccount(): string {
    return this.saSubAccount;
  }

  async isServiceAccountConfigured(): Promise<boolean> {
    if (!this.isStorageReady()) {
      return false;
    }
    if (this.saKeyId === '') {
      return false;
    }
    // 严格核对安全存储可读性：存储故障时抛出而非误报“未配置”。
    const raw: string = await this.loadAsset(SA_ALIAS);
    if (raw === '') {
      return false;
    }
    const record: AuthBindingRecord | null = this.binding;
    if (record === null) {
      return true;
    }
    const identity: ServiceAccountJson | null = this.parseServiceAccountIdentity(raw);
    return this.refMatchesValue(SA_ALIAS, raw, record.sa) && identity !== null &&
      identity.key_id === record.saKeyId && identity.sub_account === record.saSubAccount;
  }

  isConfigured(): boolean {
    return this.clientId.trim() !== '' && this.redirectUri.trim() !== '';
  }

  /** 当前认证主体稳定标识（不含明文 token）：P1-02 缓存绑定键。未知主体返回 ''。 */
  principalId(): string {
    if (!this.isStorageReady()) {
      return '';
    }
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      const key: string = this.saKeyId.trim();
      const sub: string = this.saSubAccount.trim();
      if (key === '' || sub === '') {
        return '';
      }
      const record: AuthBindingRecord | null = this.binding;
      if (record !== null && (!record.sa.present || key !== record.saKeyId || sub !== record.saSubAccount)) {
        return '';
      }
      return `sa:${key}:${sub}`;
    }
    const client: string = this.clientId.trim();
    if (client === '') {
      return '';
    }
    const current: TokenData | null = this.token;
    if (current === null) {
      return '';
    }
    const record: AuthBindingRecord | null = this.binding;
    if (record !== null && !record.token.present) {
      return '';
    }
    const fingerprint: string = this.tokenFingerprint(current);
    if (fingerprint !== this.oauthSeenFingerprint) {
      // 新的登录令牌（首次观察到或已被替换）视为新的登录会话。
      this.oauthSeenFingerprint = fingerprint;
      this.oauthSessionId = this.newOauthSessionId();
    }
    if (this.oauthSessionId === '') {
      return '';
    }
    if (client.startsWith('deveco.')) {
      if (!this.sessionMatches(current)) { return ''; }
      const uid: string = current.refreshToken.split(':')[2];
      return 'oauth:' + client + ':' + sha256Hex('ide-owner-v1:' + client + ':' + uid);
    }
    return `oauth:${client}:${this.oauthSessionId}`;
  }

  private tokenFingerprint(token: TokenData): string {
    // 仅用于内存中判断令牌是否被替换，不输出、不包含明文。
    const raw: string = `${token.accessToken}\u0000${token.refreshToken}\u0000${token.expiresAt}`;
    let h1: number = 2166136261;
    let h2: number = 5381;
    for (let i = 0; i < raw.length; i++) {
      const c: number = raw.charCodeAt(i);
      h1 = ((h1 ^ c) * 16777619) >>> 0;
      h2 = (((h2 << 5) + h2) + c) >>> 0;
    }
    return `${h1.toString(16)}-${h2.toString(16)}-${raw.length}`;
  }

  private newOauthSessionId(): string {
    oauthSessionSequence += 1;
    const rand: number = Math.floor(Math.random() * 0x7fffffff);
    return `${Date.now().toString(36)}-${rand.toString(36)}-${oauthSessionSequence.toString(36)}`;
  }

  private sessionMatches(value: TokenData): boolean {
    if (!this.clientId.startsWith('deveco.')) { return !value.refreshToken.startsWith('ide:'); }
    const prefix: string = 'ide:' + this.clientId + ':';
    return value.refreshToken.startsWith(prefix) &&
      /^[0-9]{1,64}:[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$/.test(value.refreshToken.substring(prefix.length));
  }

  hasHuaweiSession(): boolean {
    return this.authMode === AUTH_MODE_OAUTH && this.isLoggedIn() && this.token !== null && this.sessionMatches(this.token) && this.principalId() !== '';
  }

  async requireHuaweiSession(): Promise<string> {
    if (!this.hasHuaweiSession()) {
      throw new Error('请先登录华为账号。');
    }
    const active: TokenData = await this.ensureToken();
    const identity: string = this.principalId();
    if (this.authMode !== AUTH_MODE_OAUTH || identity === '' || this.token !== active ||
      active.accessToken === '' || active.expiresAt <= nowUnix()) {
      throw new Error('华为登录状态已变化，请重新登录。');
    }
    // Re-login while an install is running must stop it even for the same developer.
    return this.clientId.startsWith('deveco.') ? identity + ':' + this.oauthSessionId : identity;
  }

  isLoggedIn(): boolean {
    if (!this.isStorageReady()) {
      return false;
    }
    const record: AuthBindingRecord | null = this.binding;
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      if (record !== null && (!record.sa.present || this.saKeyId !== record.saKeyId || this.saSubAccount !== record.saSubAccount)) {
        return false;
      }
      return this.saKeyId !== '';
    }
    if (record !== null && !record.token.present) {
      return false;
    }
    return this.token !== null &&
      (this.token.expiresAt > nowUnix() || this.token.refreshToken !== '');
  }

  /** 异步核对安全存储中实际可读凭据（P1-05）。同步 isLoggedIn 仅为内存快照。 */
  async hasReadableCredentials(): Promise<boolean> {
    if (!this.isStorageReady()) {
      return false;
    }
    const record: AuthBindingRecord | null = this.binding;
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      if (this.saKeyId.trim() === '') {
        return false;
      }
      try {
        const raw: string = await this.loadAsset(SA_ALIAS);
        if (raw === '') {
          return false;
        }
        if (record === null) {
          return true;
        }
        const identity: ServiceAccountJson | null = this.parseServiceAccountIdentity(raw);
        return this.refMatchesValue(SA_ALIAS, raw, record.sa) && identity !== null &&
          identity.key_id === record.saKeyId && identity.sub_account === record.saSubAccount;
      } catch (err) {
        // 安全存储读取失败视为不可用，由调用方按失败处理而非静默降级。
        throw err as Error;
      }
    }
    if (this.token === null) {
      return false;
    }
    try {
      if (record !== null && !record.token.present) {
        return false;
      }
      const raw: string = await this.loadAsset(TOKEN_ALIAS);
      if (record !== null && !this.refMatchesValue(TOKEN_ALIAS, raw, record.token)) {
        return false;
      }
      const stored: TokenData | null = this.parseStoredTokenText(raw);
      if (stored === null) {
        return false;
      }
      return stored.accessToken !== '' || stored.refreshToken !== '';
    } catch (err) {
      throw err as Error;
    }
  }

  /** 重新从安全存储加载并刷新内存登录态；切换/退出后调用以重校验（P1-02）。 */
  async refreshLoginState(): Promise<boolean> {
    // 先完成全部严格读取再提交内存态：安全存储故障必须上抛并保留原登录态，
    // 不能把数据库错误误判成“未登录”，损坏的令牌载荷才按不存在处理。
    if (!this.isStorageReady()) {
      return false;
    }
    const record: AuthBindingRecord | null = this.binding;
    if (record !== null) {
      const tokenRaw: string = await this.loadAsset(TOKEN_ALIAS);
      const saRaw: string = await this.loadAsset(SA_ALIAS);
      if (!this.refMatchesValue(TOKEN_ALIAS, tokenRaw, record.token) ||
        !this.refMatchesValue(SA_ALIAS, saRaw, record.sa)) {
        throw this.lockedError('刷新登录态时发现安全存储凭据与已确认绑定不一致');
      }
      if (record.sa.present) {
        const identity: ServiceAccountJson | null = this.parseServiceAccountIdentity(saRaw);
        if (identity === null || identity.key_id !== record.saKeyId || identity.sub_account !== record.saSubAccount) {
          throw this.lockedError('刷新登录态时发现 Service Account 归属与已确认绑定不一致');
        }
      }
      this.token = this.parseStoredTokenText(tokenRaw);
      return this.isLoggedIn();
    }
    const nextToken: TokenData | null = await this.loadStoredTokenStrict();
    const saText: string = await this.loadAsset(SA_ALIAS);
    this.token = nextToken;
    if (saText === '' && this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      this.saKeyId = '';
      this.saSubAccount = '';
    }
    return this.isLoggedIn();
  }

  getTokenExpiresAt(): number {
    return this.token !== null ? this.token.expiresAt : 0;
  }

  /** 偏好写入前快照所需键；读取失败不修改任何存储或内存。 */
  private snapshotPrefs(keys: string[]): PrefSnapshot {
    const prefs: preferences.Preferences | null = this.prefs;
    if (prefs === null) {
      throw new Error('账号偏好存储尚未就绪，无法保存账号设置。');
    }
    return this.snapshotPrefsOn(prefs, keys);
  }

  private snapshotPrefsOn(target: preferences.Preferences, keys: string[]): PrefSnapshot {
    const missingMark: string = '\u0000__missing_pref__' + Date.now().toString(36) + Math.random().toString(36);
    const entries: StoredStringEntry[] = [];
    try {
      for (let i = 0; i < keys.length; i++) {
        entries.push({ key: keys[i], value: String(target.getSync(keys[i], missingMark)) });
      }
    } catch (err) {
      throw new Error('读取账号偏好设置失败，已中止写入：' + this.errorDetail(err as Error));
    }
    return { missingMark: missingMark, entries: entries };
  }

  /** 回滚内存偏好并 flush 验证；任一步失败返回 false，由调用方锁定存储待重新 init。 */
  private async restorePrefs(snapshot: PrefSnapshot): Promise<boolean> {
    const prefs: preferences.Preferences | null = this.prefs;
    if (prefs === null) {
      return false;
    }
    return this.restorePrefsOn(prefs, snapshot);
  }

  private async restorePrefsOn(target: preferences.Preferences, snapshot: PrefSnapshot): Promise<boolean> {
    try {
      for (let i = 0; i < snapshot.entries.length; i++) {
        const entry: StoredStringEntry = snapshot.entries[i];
        if (entry.value === snapshot.missingMark) {
          target.deleteSync(entry.key);
        } else {
          target.putSync(entry.key, entry.value);
        }
      }
      await target.flush();
      return true;
    } catch (err) {
      return false;
    }
  }

  /** 跨存储写入失败：可回滚则保留原状态与原始错误；否则清空内存并锁定，直到重新 init 对账。 */
  private failCrossStore(err: Error, restored: boolean): Error {
    if (restored) {
      return err;
    }
    this.resetRuntimeState();
    return new Error(err.message + '；存储回滚未能确认，已锁定账号存储；请重新初始化，或重新导入 Service Account／重新登录 OAuth 以重新绑定凭据。');
  }

  private ensureBindingReady(): AuthBindingRecord {
    if (this.prefs === null || this.binding === null) {
      throw new Error('账号凭据存储未就绪或已锁定，请重新初始化，或重新导入 Service Account／重新登录 OAuth 以重新绑定凭据。');
    }
    return this.binding;
  }

  private activeValueFor(aliasText: string, active: AuthActiveAssets): string {
    if (aliasText === SECRET_ALIAS) {
      return active.secret;
    }
    if (aliasText === SA_ALIAS) {
      return active.sa;
    }
    return active.token;
  }

  /** 低层物理查询：返回该物理别名单条 SECRET 原始文本；不存在返回 ''，其余错误上抛。 */
  private async loadPhysicalAsset(aliasText: string): Promise<string> {
    const query: asset.AssetMap = this.buildAssetQuery(aliasText);
    let results: Array<asset.AssetMap>;
    try {
      results = await asset.query(query);
    } catch (err) {
      if (this.isAssetNotFound(err)) {
        return '';
      }
      throw new Error(`读取安全存储失败：${(err as Error).message}`);
    }
    if (results.length === 0) {
      return '';
    }
    const secret: asset.Value | undefined = results[0].get(asset.Tag.SECRET);
    if (secret === undefined) {
      throw new Error(`安全存储缺失 SECRET 字段：${aliasText}`);
    }
    if (!(secret instanceof Uint8Array)) {
      throw new Error(`安全存储字段类型异常：${aliasText}`);
    }
    try {
      return new util.TextDecoder('utf-8').decodeToString(secret);
    } catch (err) {
      throw new Error(`安全存储解码失败：${(err as Error).message}`);
    }
  }

  /** 低层物理直写：单条 SECRET 必须为 1..1024 UTF-8 字节；写后按物理原文回读核对。 */
  private async writeAssetRaw(aliasText: string, value: string): Promise<void> {
    if (value === '') {
      throw new Error('安全凭据物理写入值不能为空');
    }
    const bytes: number = new util.TextEncoder().encodeInto(value).byteLength;
    if (bytes < 1 || bytes > AUTH_ASSET_INLINE_MAX_BYTES) {
      throw new Error(`安全凭据物理记录长度非法（${aliasText}：${bytes} 字节，单条上限 ${AUTH_ASSET_INLINE_MAX_BYTES} 字节）`);
    }
    const current: string = await this.loadPhysicalAsset(aliasText);
    if (current === value) {
      return;
    }
    // 覆盖分片规范记录前先校验旧清单；覆盖为短明文/墓碑后由下方清理旧分片。
    let previousHeader: ParsedAssetHeader | null = null;
    if (current.startsWith(AUTH_ASSET_MANIFEST_PREFIX)) {
      previousHeader = parseAssetHeader(aliasText, current);
    }
    try {
      if (current !== '') {
        await asset.update(this.buildAssetLocator(aliasText), this.buildAssetUpdateAttrs(value));
      } else {
        await asset.add(this.buildAssetAddAttrs(aliasText, value));
      }
    } catch (error) {
      throw error as Error;
    }
    const verified: string = await this.loadPhysicalAsset(aliasText);
    if (verified !== value) {
      throw new Error('安全凭据写后校验不一致');
    }
    if (previousHeader !== null && !value.startsWith(AUTH_ASSET_MANIFEST_PREFIX)) {
      // 规范记录已成功回到短明文：旧分片不再被逻辑读取，先删原代，再清理可能的另一代残留。
      const retiredGens: string[] = ['0', '1'];
      if (previousHeader.gen !== '0' && previousHeader.gen !== '1') {
        retiredGens.push(previousHeader.gen);
      }
      for (let g: number = 0; g < retiredGens.length; g++) {
        await this.removeChunkFamilyBestEffort(aliasText, retiredGens[g]);
      }
    }
  }

  private async removeAssetRaw(aliasText: string): Promise<void> {
    try {
      await asset.remove(this.buildAssetLocator(aliasText));
    } catch (err) {
      if (!this.isAssetNotFound(err as Object)) {
        throw err as Error;
      }
    }
  }

  /** 校验逻辑凭据容量，超限时在写任何 active/恢复日志之前给出可执行错误，不截断。 */
  private validateAssetValueCapacity(aliasText: string, value: string): void {
    if (value === '') {
      return;
    }
    const bytes: number = new util.TextEncoder().encodeInto(value).byteLength;
    const maxBytes: number = assetMaxBytesForAlias(aliasText);
    if (bytes > maxBytes) {
      if (aliasText === AUTH_BACKUP_ALIAS) {
        throw new Error(`账号凭据恢复日志过大（${bytes} 字节 UTF-8，上限 ${maxBytes} 字节），未写入任何偏好或安全凭据；请缩减待变更的账号配置后重试。`);
      }
      throw new Error(`安全凭据内容过大（${aliasText}：${bytes} 字节 UTF-8，上限 ${maxBytes} 字节），未写入任何偏好或安全凭据；请重新导入有效凭据。`);
    }
  }

  private splitAssetChunks(value: string): string[] {
    const encoder: util.TextEncoder = new util.TextEncoder();
    const decoder: util.TextDecoder = new util.TextDecoder('utf-8');
    const bytes: Uint8Array = encoder.encodeInto(value);
    const chunks: string[] = [];
    let start: number = 0;
    while (start < bytes.length) {
      let end: number = Math.min(start + AUTH_ASSET_CHUNK_BYTES, bytes.length);
      while (end < bytes.length && (bytes[end] & 0xc0) === 0x80) {
        end--;
      }
      if (end <= start) {
        throw new Error('安全凭据分片边界无法对齐 UTF-8 字符，已拒绝写入');
      }
      const part: string = decoder.decodeToString(bytes.slice(start, end));
      const partBytes: number = encoder.encodeInto(part).byteLength;
      if (partBytes < 1 || partBytes > AUTH_ASSET_CHUNK_BYTES) {
        throw new Error('安全凭据分片长度超出物理上限，已拒绝写入');
      }
      chunks.push(part);
      start = end;
    }
    const joined: string = chunks.join('');
    if (joined !== value || encoder.encodeInto(joined).byteLength !== bytes.length) {
      throw new Error('安全凭据包含无法无损编码的字符，已拒绝写入');
    }
    return chunks;
  }

  private async decodeChunkedAsset(aliasText: string, manifest: AuthAssetManifest): Promise<string> {
    const encoder: util.TextEncoder = new util.TextEncoder();
    const decoder: util.TextDecoder = new util.TextDecoder('utf-8');
    const allBytes: Uint8Array = new Uint8Array(manifest.totalBytes);
    let offset: number = 0;
    for (let i: number = 0; i < manifest.count; i++) {
      const chunkAlias: string = assetChunkAlias(aliasText, manifest.gen, i);
      const raw: string = await this.loadPhysicalAsset(chunkAlias);
      if (raw === '') {
        throw new Error(`安全凭据分片缺失：${aliasText}（第 ${i + 1}/${manifest.count} 片）`);
      }
      if (raw.startsWith(AUTH_ASSET_MANIFEST_PREFIX)) {
        // 合法凭据自身可以以保留前缀开头；仅当分片内容确为绑定该逻辑别名的规范清单/墓碑时判为嵌套。
        let nestedManifest: boolean = false;
        try {
          parseAssetHeader(aliasText, raw);
          nestedManifest = true;
        } catch (nestedErr) {
          nestedManifest = false;
        }
        if (nestedManifest) {
          throw new Error(`安全凭据分片内容异常（不得嵌套清单）：${aliasText}`);
        }
      }
      const bytes: Uint8Array = encoder.encodeInto(raw);
      const isLast: boolean = i === manifest.count - 1;
      if (isLast) {
        if (bytes.length < 1 || bytes.length > AUTH_ASSET_CHUNK_BYTES) {
          throw new Error(`安全凭据分片长度非法：${aliasText}（第 ${i + 1} 片）`);
        }
      } else if (bytes.length < AUTH_ASSET_CHUNK_BYTES - 3 || bytes.length > AUTH_ASSET_CHUNK_BYTES) {
        throw new Error(`安全凭据分片长度非法：${aliasText}（第 ${i + 1} 片）`);
      }
      if (offset + bytes.length > manifest.totalBytes) {
        throw new Error(`安全凭据分片总长度越界：${aliasText}`);
      }
      allBytes.set(bytes, offset);
      offset += bytes.length;
    }
    if (offset !== manifest.totalBytes) {
      throw new Error(`安全凭据分片总长度与清单不一致：${aliasText}`);
    }
    const extra: string = await this.loadPhysicalAsset(assetChunkAlias(aliasText, manifest.gen, manifest.count));
    if (extra !== '') {
      throw new Error(`安全凭据分片存在多余记录：${aliasText}`);
    }
    let text: string = '';
    try {
      text = decoder.decodeToString(allBytes);
    } catch (err) {
      throw new Error(`安全凭据分片解码失败：${aliasText}`);
    }
    if (encoder.encodeInto(text).byteLength !== manifest.totalBytes || sha256Hex(text) !== manifest.digest) {
      throw new Error(`安全凭据分片摘要或编码校验失败：${aliasText}`);
    }
    return text;
  }

  /** 逻辑读取：短旧明文保持原样；保留前缀清单严格校验分片完整性/顺序/摘要后返回完整值。 */
  private async loadAsset(aliasText: string): Promise<string> {
    const raw: string = await this.loadPhysicalAsset(aliasText);
    if (raw === '') {
      return '';
    }
    if (!raw.startsWith(AUTH_ASSET_MANIFEST_PREFIX)) {
      return raw;
    }
    const header: ParsedAssetHeader = parseAssetHeader(aliasText, raw);
    if (header.kind === 'tombstone') {
      return '';
    }
    if (header.manifest === null) {
      throw new Error('安全凭据分片清单缺失：' + aliasText);
    }
    return await this.decodeChunkedAsset(aliasText, header.manifest);
  }

  private async removeChunkFamilyBestEffort(aliasText: string, gen: string): Promise<void> {
    if (gen === '') {
      return;
    }
    for (let i: number = 0; i < AUTH_ASSET_MAX_CHUNKS; i++) {
      try {
        await this.removeAssetRaw(assetChunkAlias(aliasText, gen, i));
      } catch (err) {
        // 残留分片清理为尽力而为；当前逻辑记录由规范清单决定，不返回部分值。
      }
    }
  }

  /** 严格逻辑删除：短明文保持单次 remove；分片记录先写清理标记提交空值，再清分片并删规范清单。 */
  private async removeLogicalAssetStrict(aliasText: string): Promise<void> {
    const currentRaw: string = await this.loadPhysicalAsset(aliasText);
    if (currentRaw === '') {
      return;
    }
    if (!currentRaw.startsWith(AUTH_ASSET_MANIFEST_PREFIX)) {
      await this.removeAssetRaw(aliasText);
      return;
    }
    const header: ParsedAssetHeader = parseAssetHeader(aliasText, currentRaw);
    if (header.kind === 'tombstone') {
      const gens: string[] = ['0', '1'];
      if (header.gen !== '0' && header.gen !== '1') {
        gens.push(header.gen);
      }
      for (let g: number = 0; g < gens.length; g++) {
        for (let i: number = 0; i < AUTH_ASSET_MAX_CHUNKS; i++) {
          await this.removeAssetRaw(assetChunkAlias(aliasText, gens[g], i));
        }
      }
      await this.removeAssetRaw(aliasText);
      return;
    }
    const tombstoneRaw: string = JSON.stringify({
      schema: AUTH_ASSET_TOMBSTONE_SCHEMA,
      version: 1,
      alias: aliasText,
      gen: header.gen
    });
    await this.writeAssetRaw(aliasText, tombstoneRaw);
    const tombGens: string[] = ['0', '1'];
    if (header.gen !== '0' && header.gen !== '1') {
      tombGens.push(header.gen);
    }
    for (let g: number = 0; g < tombGens.length; g++) {
      for (let i: number = 0; i < AUTH_ASSET_MAX_CHUNKS; i++) {
        await this.removeAssetRaw(assetChunkAlias(aliasText, tombGens[g], i));
      }
    }
    await this.removeAssetRaw(aliasText);
  }

  private async writeChunkedAsset(aliasText: string, nextValue: string, gen: string): Promise<void> {
    const encoder: util.TextEncoder = new util.TextEncoder();
    const beforeRaw: string = await this.loadPhysicalAsset(aliasText);
    let oldGen: string = '';
    if (beforeRaw.startsWith(AUTH_ASSET_MANIFEST_PREFIX)) {
      oldGen = parseAssetHeader(aliasText, beforeRaw).gen;
    }
    const chunks: string[] = this.splitAssetChunks(nextValue);
    const totalBytes: number = encoder.encodeInto(nextValue).byteLength;
    if (chunks.length < 1 || chunks.length > AUTH_ASSET_MAX_CHUNKS) {
      throw new Error(`安全凭据分片数量超出上限（${chunks.length} 片，上限 ${AUTH_ASSET_MAX_CHUNKS} 片），已拒绝写入`);
    }
    const manifestRaw: string = JSON.stringify({
      schema: AUTH_ASSET_MANIFEST_SCHEMA,
      version: 1,
      alias: aliasText,
      gen: gen,
      count: chunks.length,
      totalBytes: totalBytes,
      digest: sha256Hex(nextValue)
    });
    if (encoder.encodeInto(manifestRaw).byteLength > AUTH_ASSET_INLINE_MAX_BYTES) {
      throw new Error('安全凭据分片清单超过单条物理上限，已拒绝写入');
    }
    // 提交前准备目标代的全部物理记录：先删不再引用的尾片，再写 0..count-1。
    // 任一删除失败都在规范清单切换前拒绝本次写入，旧清单仍指向另一代完整值。
    for (let i: number = chunks.length; i < AUTH_ASSET_MAX_CHUNKS; i++) {
      await this.removeAssetRaw(assetChunkAlias(aliasText, gen, i));
    }
    let committed: boolean = false;
    let canonicalAttempted: boolean = false;
    try {
      for (let i: number = 0; i < chunks.length; i++) {
        const chunkAlias: string = assetChunkAlias(aliasText, gen, i);
        if (chunkAlias.length > AUTH_ASSET_CHUNK_ALIAS_MAX) {
          throw new Error('安全凭据分片别名超过物理上限，已拒绝写入');
        }
        await this.writeAssetRaw(chunkAlias, chunks[i]);
      }
      canonicalAttempted = true;
      try {
        await this.writeAssetRaw(aliasText, manifestRaw);
        committed = true;
      } catch (err) {
        let after: string = '';
        let readable: boolean = true;
        try {
          after = await this.loadPhysicalAsset(aliasText);
        } catch (readErr) {
          readable = false;
        }
        if (readable && after === manifestRaw) {
          committed = true;
        } else {
          if (readable && after === beforeRaw) {
            for (let i: number = 0; i < chunks.length; i++) {
              try {
                await this.removeAssetRaw(assetChunkAlias(aliasText, gen, i));
              } catch (cleanupErr) {
                // 清理失败保留孤立暂存片，不改变旧规范清单。
              }
            }
          }
          throw err as Error;
        }
      }
    } catch (err) {
      if (!committed && !canonicalAttempted) {
        for (let i: number = 0; i < AUTH_ASSET_MAX_CHUNKS; i++) {
          try {
            await this.removeAssetRaw(assetChunkAlias(aliasText, gen, i));
          } catch (cleanupErr) {
            // 暂存片清理失败不影响旧逻辑记录。
          }
        }
      }
      throw err as Error;
    }
    if (!committed) {
      throw new Error('安全凭据分片清单提交未确认');
    }
    if (oldGen !== '' && oldGen !== gen) {
      await this.removeChunkFamilyBestEffort(aliasText, oldGen);
    }
  }

  // AssetStore 批量查询仅取属性，每页至多 40 条。在完整枚举前不删除，避免偏移发生变化。
  private async listStoredAliases(): Promise<Set<string>> {
    const names: Set<string> = new Set<string>();
    const limit: number = 40;
    try {
      const decoder: util.TextDecoder = new util.TextDecoder('utf-8');
      for (let offset: number = 0; offset < 65536; offset += limit) {
        const query: asset.AssetMap = new Map<asset.Tag, asset.Value>();
        query.set(asset.Tag.RETURN_TYPE, asset.ReturnType.ATTRIBUTES);
        query.set(asset.Tag.RETURN_LIMIT, limit);
        if (offset > 0) {
          query.set(asset.Tag.RETURN_OFFSET, offset);
        }
        const rows: Array<asset.AssetMap> = await asset.query(query);
        const before: number = names.size;
        for (let i: number = 0; i < rows.length; i++) {
          const alias: asset.Value | undefined = rows[i].get(asset.Tag.ALIAS);
          if (alias instanceof Uint8Array) {
            names.add(decoder.decodeToString(alias));
          }
        }
        if (rows.length < limit || names.size === before) {
          break;
        }
      }
    } catch (err) {
      // 空库、分页结束或枚举不可用时，仅处理已知别名。未知分片留给下一次启动。
    }
    return names;
  }

  private async cleanupLogicalAssetResidue(aliasText: string, aliases: Set<string>): Promise<void> {
    if (aliases.size === 0) {
      return;
    }
    try {
      // 不能从属性列表缺项推断清单不存在。严格读取失败时保留该凭据的全部分片。
      const raw: string = await this.loadPhysicalAsset(aliasText);
      const header: ParsedAssetHeader | null = raw.startsWith(AUTH_ASSET_MANIFEST_PREFIX) ?
        parseAssetHeader(aliasText, raw) : null;
      const prefix: string = aliasText + '.g';
      const names: string[] = Array.from(aliases);
      for (let i: number = 0; i < names.length; i++) {
        const name: string = names[i];
        if (!name.startsWith(prefix)) {
          continue;
        }
        const split: number = name.lastIndexOf('.p');
        const gen: string = name.substring(prefix.length, split);
        const index: number = Number(name.substring(split + 2));
        // 只处理能精确重建的内部别名，保留当前整代供严格读取校验（包括异常尾片）。
        if (split <= prefix.length || !validAssetGen(gen) || !Number.isInteger(index) ||
          index < 0 || index >= AUTH_ASSET_MAX_CHUNKS || name !== assetChunkAlias(aliasText, gen, index)) {
          continue;
        }
        if (header === null || header.kind === 'tombstone' || gen !== header.gen) {
          await this.removeAssetRaw(name);
        }
      }
      if (header !== null && header.kind === 'tombstone') {
        await this.removeAssetRaw(aliasText);
      }
    } catch (err) {
      // 残留回收失败可在重启时重试，不影响正常读取时的完整性检查。
    }
  }

  private async applyAssetValue(aliasText: string, nextValue: string): Promise<void> {
    if (nextValue !== '') {
      this.validateAssetValueCapacity(aliasText, nextValue);
    }
    const encoder: util.TextEncoder = new util.TextEncoder();
    const currentRaw: string = await this.loadPhysicalAsset(aliasText);
    const current: string = await this.loadAsset(aliasText);
    if (nextValue === '') {
      if (current !== '') {
        await this.removeLogicalAssetStrict(aliasText);
      }
      const emptyVerified: string = await this.loadAsset(aliasText);
      if (emptyVerified !== '') {
        throw new Error('安全凭据写后校验不一致');
      }
      return;
    }
    if (current === nextValue) {
      return;
    }
    let chunked: boolean = false;
    let gen: string = '0';
    if (currentRaw !== '' && currentRaw.startsWith(AUTH_ASSET_MANIFEST_PREFIX)) {
      const header: ParsedAssetHeader = parseAssetHeader(aliasText, currentRaw);
      chunked = true;
      gen = nextAssetGen(header.gen);
    } else if (currentRaw !== '' && encoder.encodeInto(currentRaw).byteLength > AUTH_ASSET_INLINE_MAX_BYTES) {
      // 旧环境可能留下超过 1024 字节的明文（宽松替身）；切换到受保护分片并覆盖旧明文。
      chunked = true;
      gen = '0';
    } else if (nextValue.startsWith(AUTH_ASSET_MANIFEST_PREFIX) || nextValue.startsWith(AUTH_ASSET_RESERVED_VALUE_PREFIX) ||
      encoder.encodeInto(nextValue).byteLength > AUTH_ASSET_INLINE_MAX_BYTES) {
      chunked = true;
      gen = '0';
    }
    if (!chunked) {
      try {
        if (currentRaw === '') {
          await asset.add(this.buildAssetAddAttrs(aliasText, nextValue));
        } else {
          await asset.update(this.buildAssetLocator(aliasText), this.buildAssetUpdateAttrs(nextValue));
        }
      } catch (error) {
        throw error as Error;
      }
      const verified: string = await this.loadAsset(aliasText);
      if (verified !== nextValue) {
        throw new Error('安全凭据写后校验不一致');
      }
      return;
    }
    await this.writeChunkedAsset(aliasText, nextValue, gen);
    const verified: string = await this.loadAsset(aliasText);
    if (verified !== nextValue) {
      throw new Error('安全凭据写后校验不一致');
    }
  }

  private async restoreAssetFromBackup(aliasText: string, oldValue: string): Promise<boolean> {
    try {
      const current: string = await this.loadAsset(aliasText);
      if (current !== oldValue) {
        await this.applyAssetValue(aliasText, oldValue);
      }
      return (await this.loadAsset(aliasText)) === oldValue;
    } catch (err) {
      return false;
    }
  }

  private async restoreAllBackupAssets(envelope: AuthTxEnvelope): Promise<boolean> {
    let restored: boolean = true;
    for (let i: number = 0; i < envelope.assets.length; i++) {
      const entry: AuthAssetBackup = envelope.assets[i];
      const ok: boolean = await this.restoreAssetFromBackup(entry.alias, entry.oldValue);
      if (!ok) {
        restored = false;
      }
    }
    return restored;
  }

  private async removeBackupBestEffort(): Promise<void> {
    try {
      await this.removeLogicalAssetStrict(AUTH_BACKUP_ALIAS);
    } catch (err) {
      // 备份清理失败不影响已确认的一致状态；下次提交会覆盖，init 会识别并清理已提交日志。
    }
  }

  private async writeBackupEnvelope(envelope: AuthTxEnvelope): Promise<void> {
    const raw: string = encodeTxEnvelope(envelope);
    this.validateAssetValueCapacity(AUTH_BACKUP_ALIAS, raw);
    const current: string = await this.loadAsset(AUTH_BACKUP_ALIAS);
    if (current !== raw) {
      await this.applyAssetValue(AUTH_BACKUP_ALIAS, raw);
    }
    const verified: string = await this.loadAsset(AUTH_BACKUP_ALIAS);
    if (verified !== raw) {
      throw new Error('账号凭据恢复日志写后校验不一致');
    }
  }


  private newTxId(seq: number): string {
    const rand: number = Math.floor(Math.random() * 0x7fffffff);
    return `tx${seq.toString(36)}-${Date.now().toString(36)}-${rand.toString(36)}`;
  }

  /** 版本化跨存储提交：恢复日志(安全别名) → active 安全凭据 → 偏好绑定记录+镜像+flush。
   *  任一阶段失败只在已核验整套回滚后恢复就绪；否则锁定并保留唯一可验证恢复日志供重新 init 收敛。 */
  private async commitBindingChange(nextRecord: AuthBindingRecord, assetChanges: AuthAssetChange[],
    updates: StoredStringEntry[], removals: string[]): Promise<Error | null> {
    if (this.txBusy) {
      return new Error('账号凭据更新正在进行中，请稍后重试。');
    }
    const prefs: preferences.Preferences | null = this.prefs;
    const base: AuthBindingRecord | null = this.binding;
    if (prefs === null || base === null) {
      return new Error('账号凭据存储未就绪或已锁定，请重新初始化，或重新绑定凭据。');
    }
    // 网络/存储 await 之前捕获的旧代际不得提交，也不得锁定或回滚已经成功提交的新配置。
    if (nextRecord.seq !== base.seq || nextRecord.nonce !== base.nonce ||
      !this.isSameBindingGeneration(nextRecord)) {
      return this.concurrencyError();
    }
    this.txBusy = true;
    try {
      let activeNow: AuthActiveAssets;
      try {
        activeNow = await this.readActiveAssets();
      } catch (err) {
        return new Error('读取当前安全凭据失败，已中止更新：' + this.errorDetail(err as Error));
      }
      if (!this.recordMatchesAssets(base, activeNow)) {
        return this.lockedError('提交前发现账号凭据与当前偏好绑定不一致');
      }
      const expectedAliases: string[] = changedAliases(base, nextRecord);
      if (expectedAliases.length !== assetChanges.length) {
        return new Error('内部凭据变更与目标绑定不一致，已中止更新。');
      }
      const backupAssets: AuthAssetBackup[] = [];
      for (let i = 0; i < assetChanges.length; i++) {
        const change: AuthAssetChange = assetChanges[i];
        if (expectedAliases.indexOf(change.alias) < 0 ||
          (change.alias !== TOKEN_ALIAS && change.alias !== SECRET_ALIAS && change.alias !== SA_ALIAS)) {
          return new Error('内部凭据变更目标非法，已中止更新。');
        }
        const nextRef: CredentialRef = credentialRefFor(change.alias, change.nextValue);
        const targetRef: CredentialRef = baseAliasOf(nextRecord, change.alias);
        if (nextRef.present !== targetRef.present || nextRef.digest !== targetRef.digest) {
          return new Error('内部凭据内容与目标绑定指纹不一致，已中止更新。');
        }
        if (change.nextValue !== '') {
          try {
            this.validateAssetValueCapacity(change.alias, change.nextValue);
          } catch (capacityErr) {
            return capacityErr as Error;
          }
        }
        backupAssets.push({ alias: change.alias, oldValue: this.activeValueFor(change.alias, activeNow) });
      }
      const txId: string = this.newTxId(base.seq + 1);
      nextRecord.seq = base.seq + 1;
      nextRecord.nonce = txId;
      const envelope: AuthTxEnvelope = {
        schema: AUTH_BACKUP_SCHEMA,
        txId: txId,
        oldRecord: cloneBindingRecord(base),
        newRecord: cloneBindingRecord(nextRecord),
        assets: backupAssets
      };
      try {
        await this.writeBackupEnvelope(envelope);
      } catch (err) {
        // 旧 active 与偏好尚未改写，本次尚未进入不可判定区域。
        return new Error('持久化账号凭据恢复日志失败：' + this.errorDetail(err as Error));
      }
      let applyError: Error | null = null;
      for (let i = 0; i < assetChanges.length; i++) {
        try {
          await this.applyAssetValue(assetChanges[i].alias, assetChanges[i].nextValue);
        } catch (err) {
          applyError = err as Error;
          break;
        }
      }
      if (applyError !== null) {
        const restored: boolean = await this.restoreAllBackupAssets(envelope);
        if (restored) {
          await this.removeBackupBestEffort();
          return applyError;
        }
        return this.lockedError(applyError.message);
      }
      const prefUpdates: StoredStringEntry[] = updates.slice();
      prefUpdates.push({ key: AUTH_BINDING_KEY, value: serializeBindingRecord(nextRecord) });
      const keys: string[] = [];
      for (let i = 0; i < removals.length; i++) {
        keys.push(removals[i]);
      }
      for (let i = 0; i < prefUpdates.length; i++) {
        keys.push(prefUpdates[i].key);
      }
      let snapshot: PrefSnapshot;
      try {
        snapshot = this.snapshotPrefs(keys);
      } catch (err) {
        const restored: boolean = await this.restoreAllBackupAssets(envelope);
        if (restored) {
          await this.removeBackupBestEffort();
          return err as Error;
        }
        return this.lockedError((err as Error).message);
      }
      try {
        for (let i = 0; i < removals.length; i++) {
          prefs.deleteSync(removals[i]);
        }
        for (let i = 0; i < prefUpdates.length; i++) {
          prefs.putSync(prefUpdates[i].key, prefUpdates[i].value);
        }
        await prefs.flush();
      } catch (err) {
        const original: Error = err as Error;
        const prefsRestored: boolean = await this.restorePrefs(snapshot);
        if (!prefsRestored) {
          // 偏好回滚未确认：保持 active 与备份原样，仅锁定，重新 init 时按持久偏好+日志收敛。
          return this.lockedError(original.message);
        }
        const assetsRestored: boolean = await this.restoreAllBackupAssets(envelope);
        if (!assetsRestored) {
          return this.lockedError(original.message);
        }
        await this.removeBackupBestEffort();
        return original;
      }
      // 偏好已 flush；日志中的新记录与 active 整套匹配，提交点已达成。
      this.binding = cloneBindingRecord(nextRecord);
      this.applyFieldsFromRecord(nextRecord);
      for (let i = 0; i < assetChanges.length; i++) {
        if (assetChanges[i].alias === SECRET_ALIAS) {
          this.clientSecret = assetChanges[i].nextValue;
        }
      }
      await this.removeBackupBestEffort();
      return null;
    } finally {
      this.txBusy = false;
    }
  }

  // 仅写偏好的事务不会覆盖安全存储中的旧日志。推进序号前必须确认旧日志已清除。
  private async retirePreviousBackup(base: AuthBindingRecord): Promise<void> {
    const raw: string = await this.loadAsset(AUTH_BACKUP_ALIAS);
    if (raw === '') {
      return;
    }
    const previous: AuthTxEnvelope | null = parseTxEnvelope(raw);
    const current: string = serializeBindingRecord(base);
    if (previous === null || (current !== serializeBindingRecord(previous.oldRecord) &&
      current !== serializeBindingRecord(previous.newRecord)) ||
      !this.recordMatchesAssets(base, await this.readActiveAssets())) {
      throw new Error('无法核实上次账号变更，未保存本次设置，请重新初始化。');
    }
    await this.removeLogicalAssetStrict(AUTH_BACKUP_ALIAS);
    if (await this.loadAsset(AUTH_BACKUP_ALIAS) !== '') {
      throw new Error('上次账号变更尚未清理，未保存本次设置，请稍后重试。');
    }
  }

  /** 仅偏好字段/模式/AppID 的版本化提交：与凭据代际共用同一绑定记录，同样支持失败回滚与锁定。 */
  private async writePrefsForRecord(nextRecord: AuthBindingRecord,
    updates: StoredStringEntry[], removals: string[]): Promise<Error | null> {
    if (this.txBusy) {
      return new Error('账号凭据更新正在进行中，请稍后重试。');
    }
    const prefs: preferences.Preferences | null = this.prefs;
    const base: AuthBindingRecord | null = this.binding;
    if (prefs === null || base === null) {
      return new Error('账号凭据存储未就绪或已锁定，请重新初始化，或重新绑定凭据。');
    }
    // 偏好-only 调用也校验调用方快照代际，避免未来异步调用用旧 appId/mode 覆盖新提交。
    if (nextRecord.seq !== base.seq || nextRecord.nonce !== base.nonce ||
      !this.isSameBindingGeneration(nextRecord)) {
      return this.concurrencyError();
    }
    this.txBusy = true;
    try {
      try {
        await this.retirePreviousBackup(base);
      } catch (err) {
        return new Error('账号设置未保存，请重试：' + this.errorDetail(err as Error));
      }
      if (!this.isSameBindingGeneration(base)) {
        return this.concurrencyError();
      }
      const txId: string = this.newTxId(base.seq + 1);
      nextRecord.seq = base.seq + 1;
      nextRecord.nonce = txId;
      const prefUpdates: StoredStringEntry[] = updates.slice();
      prefUpdates.push({ key: AUTH_BINDING_KEY, value: serializeBindingRecord(nextRecord) });
      const keys: string[] = [];
      for (let i = 0; i < removals.length; i++) {
        keys.push(removals[i]);
      }
      for (let i = 0; i < prefUpdates.length; i++) {
        keys.push(prefUpdates[i].key);
      }
      let snapshot: PrefSnapshot;
      try {
        snapshot = this.snapshotPrefs(keys);
      } catch (err) {
        return err as Error;
      }
      try {
        for (let i = 0; i < removals.length; i++) {
          prefs.deleteSync(removals[i]);
        }
        for (let i = 0; i < prefUpdates.length; i++) {
          prefs.putSync(prefUpdates[i].key, prefUpdates[i].value);
        }
        await prefs.flush();
      } catch (err) {
        const restored: boolean = await this.restorePrefs(snapshot);
        return this.failCrossStore(err as Error, restored);
      }
      this.binding = cloneBindingRecord(nextRecord);
      this.applyFieldsFromRecord(nextRecord);
      return null;
    } finally {
      this.txBusy = false;
    }
  }

  async saveConfig(clientId: string, redirectUri: string, secretInput: string = '',
    clearSecret: boolean = false): Promise<void> {
    const id: string = clientId.trim();
    let redirect: string = redirectUri.trim();
    if (redirect === '') {
      redirect = DEFAULT_REDIRECT_URI;
    }
    if (id === '') {
      throw new Error('client_id 不能为空。');
    }
    if (!redirect.startsWith('http://') && !redirect.startsWith('https://')) {
      throw new Error('回调地址必须以 http:// 或 https:// 开头。');
    }
    const newSecret: string = secretInput.trim();
    const changesSecret: boolean = clearSecret || newSecret !== '';
    const base: AuthBindingRecord = this.ensureBindingReady();
    const nextSecret: string = clearSecret ? '' : (newSecret !== '' ? newSecret : this.clientSecret);
    const secretChanged: boolean = nextSecret !== this.clientSecret;
    const identityChanged: boolean = id !== base.clientId || secretChanged;
    const next: AuthBindingRecord = cloneBindingRecord(base);
    next.clientId = id;
    next.redirectUri = redirect;
    next.secret = credentialRefFor(SECRET_ALIAS, nextSecret);
    const changes: AuthAssetChange[] = [];
    if (secretChanged) {
      changes.push({ alias: SECRET_ALIAS, nextValue: nextSecret });
    }
    // OAuth 令牌与 clientId/客户端密钥同属一个授权主体；换任一身份字段都必须同时撤下旧令牌。
    if (identityChanged && base.token.present) {
      changes.push({ alias: TOKEN_ALIAS, nextValue: '' });
      next.token = absentCredential();
    }
    const failure: Error | null = await this.commitBindingChange(next,
      changes, [{ key: KEY_CLIENT_ID, value: id }, { key: KEY_REDIRECT_URI, value: redirect }], []);
    if (failure !== null) {
      throw failure;
    }
    if (!next.token.present) {
      this.token = null;
      this.oauthSessionId = '';
      this.oauthSeenFingerprint = '';
    }
  }

  async saveAppId(input: string): Promise<void> {
    const value: string = input.trim();
    if (value === '') {
      throw new Error('AGC 应用 App ID（appId）不能为空。');
    }
    const base: AuthBindingRecord = this.ensureBindingReady();
    const next: AuthBindingRecord = cloneBindingRecord(base);
    next.appId = value;
    const failure: Error | null = await this.writePrefsForRecord(next, [{ key: KEY_APP_ID, value: value }], []);
    if (failure !== null) {
      throw failure;
    }
  }

  async setAuthMode(mode: string): Promise<void> {
    const clean: string = mode === AUTH_MODE_SERVICE_ACCOUNT ? AUTH_MODE_SERVICE_ACCOUNT : AUTH_MODE_OAUTH;
    const base: AuthBindingRecord = this.ensureBindingReady();
    const next: AuthBindingRecord = cloneBindingRecord(base);
    next.mode = clean;
    const failure: Error | null = await this.writePrefsForRecord(next, [{ key: KEY_AUTH_MODE, value: clean }], []);
    if (failure !== null) {
      throw failure;
    }
  }

  async importServiceAccount(jsonText: string, appIdInput: string): Promise<void> {
    const app: string = appIdInput.trim();
    if (app === '') {
      throw new Error('请填写 AGC 应用 App ID（appId）。');
    }
    const cleanJson: string = jsonText.trim();
    let parsed: ServiceAccountJson;
    try {
      parsed = JSON.parse(cleanJson) as ServiceAccountJson;
    } catch (err) {
      throw new Error(`Service Account JSON 解析失败：${(err as Error).message}`);
    }
    const keyId: string = parsed.key_id !== undefined ? parsed.key_id.trim() : '';
    const privateKey: string = parsed.private_key !== undefined ? parsed.private_key.trim() : '';
    const subAccount: string = parsed.sub_account !== undefined ? parsed.sub_account.trim() : '';
    if (keyId === '' || privateKey === '' || subAccount === '') {
      throw new Error('Service Account JSON 缺少 key_id、private_key 或 sub_account。');
    }
    // 锁定/未就绪时连 JWT 解析入口也不可触发；必须先重新初始化或重新绑定。
    const base: AuthBindingRecord = this.ensureBindingReady();
    await this.transport.serviceAccountJwt(cleanJson);
    const next: AuthBindingRecord = cloneBindingRecord(base);
    next.saKeyId = keyId;
    next.saSubAccount = subAccount;
    next.appId = app;
    next.mode = AUTH_MODE_SERVICE_ACCOUNT;
    next.sa = credentialRefFor(SA_ALIAS, cleanJson);
    const changes: AuthAssetChange[] = [];
    if (!base.sa.present || base.sa.digest !== next.sa.digest) {
      changes.push({ alias: SA_ALIAS, nextValue: cleanJson });
    }
    const failure: Error | null = await this.commitBindingChange(next, changes, [
      { key: KEY_SA_KEY_ID, value: keyId },
      { key: KEY_SA_SUB_ACCOUNT, value: subAccount },
      { key: KEY_APP_ID, value: app },
      { key: KEY_AUTH_MODE, value: AUTH_MODE_SERVICE_ACCOUNT }
    ], []);
    if (failure !== null) {
      throw failure;
    }
  }

  async clearServiceAccount(): Promise<void> {
    const base: AuthBindingRecord = this.ensureBindingReady();
    const next: AuthBindingRecord = cloneBindingRecord(base);
    next.mode = base.mode === AUTH_MODE_SERVICE_ACCOUNT ? AUTH_MODE_OAUTH : base.mode;
    next.saKeyId = '';
    next.saSubAccount = '';
    next.sa = absentCredential();
    const changes: AuthAssetChange[] = [];
    if (base.sa.present) {
      changes.push({ alias: SA_ALIAS, nextValue: '' });
    }
    const failure: Error | null = await this.commitBindingChange(next, changes,
      [{ key: KEY_AUTH_MODE, value: next.mode }], [KEY_SA_KEY_ID, KEY_SA_SUB_ACCOUNT]);
    if (failure !== null) {
      throw failure;
    }
  }

  // 读取始终走持久化存储，禁止用内存缓存掩盖不可用/不可读的偏好。
  getMeta(key: string, fallback: string): string {
    const prefs: preferences.Preferences | null = this.prefs;
    if (prefs === null) {
      throw new Error('账号偏好存储尚未就绪，无法读取签名元数据');
    }
    let value: string = fallback;
    try {
      value = String(prefs.getSync(key, fallback));
    } catch (err) {
      const detail: string = err instanceof Error ? err.message : String(err);
      throw new Error('签名元数据读取失败：' + detail);
    }
    this.metaCache.set(key, value);
    return value;
  }

  // putSync 与 flush 均成功后才能更新内存缓存；任一失败向调用方传播，
  // 由签名事务保留 journal/backup 并恢复旧状态。
  async setMeta(key: string, value: string): Promise<void> {
    const prefs: preferences.Preferences | null = this.prefs;
    if (prefs === null) {
      throw new Error('账号偏好存储尚未就绪，无法持久化签名元数据');
    }
    try {
      prefs.putSync(key, value);
    } catch (err) {
      const detail: string = err instanceof Error ? err.message : String(err);
      throw new Error('签名元数据写入失败：' + detail);
    }
    try {
      await prefs.flush();
    } catch (err) {
      const detail: string = err instanceof Error ? err.message : String(err);
      throw new Error('签名元数据落盘失败：' + detail);
    }
    this.metaCache.set(key, value);
  }

  private async generateState(): Promise<string> {
    if (!canIUse('SystemCapability.Security.CryptoFramework.Rand')) {
      throw new Error('当前设备不支持安全随机数，已停止登录。');
    }
    let blob: cryptoFramework.DataBlob;
    try {
      // @SuppressWarnings syscap
      const random: cryptoFramework.Random = cryptoFramework.createRandom();
      // @SuppressWarnings syscap
      blob = random.generateRandomSync(16);
    } catch (error) {
      throw error as Error;
    }
    if (blob.data.length !== 16) {
      throw new Error('安全随机数长度无效，已停止登录。');
    }
    let out: string = '';
    for (let i = 0; i < blob.data.length; i++) {
      const hex: string = blob.data[i].toString(16);
      out += hex.length === 1 ? `0${hex}` : hex;
    }
    return out;
  }

  private authorizeUrl(state: string): string {
    if (this.clientId.startsWith('deveco.')) {
      return 'https://cn.devecostudio.huawei.com/console/DevEcoIDE/apply?port=17840&appid=' +
        this.clientId.substring('deveco.'.length) + '&code=' + state;
    }
    let url: string = `${OAUTH_AUTHORIZE_URL}?response_type=code&client_id=${encodeForm(this.clientId)}` +
      `&redirect_uri=${encodeForm(this.redirectUri)}&scope=openid+profile+https%3A%2F%2Fwww.huawei.com%2Fauth%2Fagc%2Fpublish+https%3A%2F%2Fwww.huawei.com%2Fauth%2Fagc%2Fdevelop&access_type=offline`;
    if (state !== '') {
      url += `&state=${encodeForm(state)}`;
    }
    return url;
  }

  private async openBrowser(url: string): Promise<void> {
    try {
      await this.ctx.openLink(url);
    } catch (err) {
      throw new Error(`无法在系统浏览器中打开登录页：${(err as Error).message}`);
    }
  }

  /** 返回 auto 表示本机回环自动回调，manual 表示需手动粘贴授权码。 */
  async beginLogin(): Promise<string> {
    if (!this.cancelLogin()) { throw new Error('正在安全保存登录结果，请稍候。'); }
    const generation: number = this.loginGeneration;
    if (!this.isConfigured()) {
      throw new Error('请先填写并保存 client_id 与回调地址。');
    }
    const ide: boolean = this.clientId.startsWith('deveco.');
    if (ide && (!/^deveco[.][0-9]{1,64}$/.test(this.clientId) ||
      this.redirectUri !== DEFAULT_REDIRECT_URI || this.clientSecret !== '')) {
      throw new Error('开发工具登录配置无效，请检查客户端标识和本地回调。');
    }
    const loopback: LoopbackCallback | null = parseLoopback(this.redirectUri);
    if (loopback === null) {
      await this.openBrowser(this.authorizeUrl(''));
      if (generation !== this.loginGeneration) { throw new Error('登录已取消。'); }
      return 'manual';
    }
    const state: string = await this.generateState();
    if (generation !== this.loginGeneration) { throw new Error('登录已取消。'); }
    this.transport.oauthStart(loopback.port, loopback.path, ide ? 'ide:' + state : state);
    try {
      await this.openBrowser(this.authorizeUrl(state));
    } catch (err) {
      this.transport.oauthStop();
      throw err as Error;
    }
    if (generation !== this.loginGeneration) { throw new Error('登录已取消。'); }
    return 'auto';
  }

  cancelLogin(): boolean {
    if (this.loginCommitStarted) { return false; }
    this.loginGeneration += 1;
    this.transport.oauthStop();
    return true;
  }

  async pollLogin(): Promise<PollOutcome> {
    const raw: string = this.transport.oauthPoll();
    if (raw === 'pending') {
      return { kind: 'pending', message: '' };
    }
    if (raw === 'idle') {
      return { kind: 'idle', message: '' };
    }
    if (raw.startsWith('ok:')) {
      const code: string = raw.substring(3);
      this.transport.oauthStop();
      try {
        await this.commitLoginCode(code);
        return { kind: 'success', message: '' };
      } catch (err) {
        return { kind: 'error', message: (err as Error).message };
      }
    }
    if (raw.startsWith('err:')) {
      this.transport.oauthStop();
      return { kind: 'error', message: raw.substring(4) };
    }
    return { kind: 'error', message: '登录回调状态未知' };
  }

  async submitCode(code: string): Promise<void> {
    if (this.clientId.startsWith('deveco.')) {
      throw new Error('请在系统浏览器完成登录。');
    }
    await this.commitLoginCode(code);
  }

  private async ideRequest(input: IdeInput): Promise<string> {
    for (let step = 0; step < 4; step++) {
      const raw: string = await this.transport.ideStep(JSON.stringify(input));
      const plan: IdePlan = JSON.parse(raw) as IdePlan;
      if (plan.value !== undefined) {
        return plan.value;
      }
      let result: HttpResult;
      try {
        result = await requestText(plan.url, plan.body === undefined ? http.RequestMethod.GET :
          http.RequestMethod.POST, plan.headers, plan.body);
      } catch (err) {
        throw new Error('无法连接华为开发工具服务，请检查网络。');
      }
      if (result.status === 401) {
        throw new Error('请重新登录华为账号。');
      }
      if (result.status < 200 || result.status >= 300) {
        throw new Error('华为开发工具请求失败，请检查账号和接口授权。');
      }
      input.next = plan.next;
      input.reply = result.text;
    }
    throw new Error('开发工具请求未完成。');
  }

  private async commitLoginCode(code: string): Promise<void> {
    const generation: number = this.loginGeneration;
    const clean: string = code.trim();
    if (clean === '') {
      throw new Error('授权码不能为空。');
    }
    const base: AuthBindingRecord = this.ensureBindingReady();
    await this.assertBindingConsistent(base);
    if (generation !== this.loginGeneration) { throw new Error('登录已取消。'); }
    if (!this.isConfigured()) {
      throw new Error('请先填写并保存 client_id 与回调地址。');
    }
    let parsed: TokenResponse;
    if (this.clientId.startsWith('deveco.')) {
      const input: IdeInput = { client: this.clientId, path: 'login', code: clean };
      parsed = JSON.parse(await this.ideRequest(input)) as TokenResponse;
    } else {
      let body: string = `grant_type=authorization_code&code=${encodeForm(clean)}` +
        `&client_id=${encodeForm(this.clientId)}&redirect_uri=${encodeForm(this.redirectUri)}`;
      if (this.clientSecret !== '') {
        body += `&client_secret=${encodeForm(this.clientSecret)}`;
      }
      const header: HttpHeader = {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json'
      };
      let result: HttpResult;
      try {
        result = await requestText(OAUTH_TOKEN_URL, http.RequestMethod.POST, header, body);
      } catch (err) {
        throw new Error(`无法连接华为登录服务：${(err as Error).message}`);
      }
      if (result.status < 200 || result.status >= 300) {
        throw new Error(`登录换取令牌失败：${agcErrorMessage(result.status, result.text)}`);
      }
      try {
        parsed = JSON.parse(result.text) as TokenResponse;
      } catch (err) {
        throw new Error('登录响应解析失败，请稍后重试。');
      }
    }
    const access: string = parsed.access_token !== undefined ? parsed.access_token : '';
    if (access === '') {
      throw new Error('登录响应缺少 access_token，请稍后重试。');
    }
    const expiresIn: number = typeof parsed.expires_in === 'number' ? parsed.expires_in : 3600;
    const token: TokenData = {
      accessToken: access,
      refreshToken: parsed.refresh_token !== undefined ? parsed.refresh_token : '',
      expiresAt: nowUnix() + expiresIn
    };
    const payload: string = this.tokenPayload(token);
    const next: AuthBindingRecord = cloneBindingRecord(base);
    next.mode = AUTH_MODE_OAUTH;
    next.token = credentialRefFor(TOKEN_ALIAS, payload);
    const changes: AuthAssetChange[] = [];
    if (!base.token.present || base.token.digest !== next.token.digest) {
      changes.push({ alias: TOKEN_ALIAS, nextValue: payload });
    }
    if (generation !== this.loginGeneration) { throw new Error('登录已取消，未保存迟到的授权结果。'); }
    this.loginCommitStarted = true;
    try {
    const failure: Error | null = await this.commitBindingChange(next, changes,
      [{ key: KEY_AUTH_MODE, value: AUTH_MODE_OAUTH }], []);
    if (failure !== null) {
      throw new Error('保存登录令牌失败：' + failure.message);
    }
    // 提交后的内存提交也要确认自己仍是当前代际，不能覆盖随后已成功提交的新会话/新配置。
    if (!this.isSameBindingGeneration(next) || !this.isStorageReady()) {
      throw this.concurrencyError();
    }
    // 令牌与偏好都已持久化成功后，才提交内存会话；失败不会出现内存已登录而认证模式不一致。
    this.token = token;
    this.oauthSeenFingerprint = '';
    this.oauthSessionId = '';
    this.authMode = AUTH_MODE_OAUTH;
    } finally {
      this.loginCommitStarted = false;
    }
  }

  /** 返回有效 access token；过期前 120 秒内自动使用 refresh_token 续期。 */
  async ensureToken(): Promise<TokenData> {
    const base: AuthBindingRecord = this.ensureBindingReady();
    await this.assertBindingConsistent(base);
    if (this.token === null) {
      throw new Error('尚未登录华为账号，请先在设置中登录或导入 Service Account。');
    }
    const current: TokenData = this.token;
    if (!this.sessionMatches(current)) {
      throw new Error('登录配置已变化，请重新登录。');
    }
    if (!base.token.present) {
      // 持久绑定已不含令牌时绝不使用遗留内存快照；清理后可重新登录，或由 refreshLoginState 重载已提交令牌。
      this.invalidateStaleTokenSnapshot(current);
      throw new Error('尚未登录或登录已过期，请重新登录华为账号。');
    }
    if (current.accessToken !== '' && current.expiresAt > nowUnix() + 120) {
      return current;
    }
    if (current.refreshToken === '') {
      if (current.accessToken !== '' && current.expiresAt > nowUnix()) {
        return current;
      }
      throw new Error('登录已过期，请重新登录华为账号。');
    }
    let parsed: TokenResponse;
    if (this.clientId.startsWith('deveco.')) {
      const input: IdeInput = { client: this.clientId, path: 'refresh', ticket: current.refreshToken };
      parsed = JSON.parse(await this.ideRequest(input)) as TokenResponse;
    } else {
      let body: string = `grant_type=refresh_token&client_id=${encodeForm(this.clientId)}` +
        `&refresh_token=${encodeForm(current.refreshToken)}`;
      if (this.clientSecret !== '') {
        body += `&client_secret=${encodeForm(this.clientSecret)}`;
      }
      const header: HttpHeader = {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json'
      };
      let result: HttpResult;
      try {
        result = await requestText(OAUTH_TOKEN_URL, http.RequestMethod.POST, header, body);
      } catch (err) {
        throw new Error(`登录续期失败：无法连接华为登录服务（${(err as Error).message}），请检查网络后重试。`);
      }
      if (result.status < 200 || result.status >= 300) {
        throw new Error(`登录续期失败，请重新登录华为账号：${agcErrorMessage(result.status, result.text)}`);
      }
      try {
        parsed = JSON.parse(result.text) as TokenResponse;
      } catch (err) {
        throw new Error('登录续期响应解析失败，请重新登录华为账号。');
      }
    }
    const access: string = parsed.access_token !== undefined ? parsed.access_token : '';
    if (access === '') {
      throw new Error('登录续期响应缺少 access_token，请重新登录华为账号。');
    }
    const expiresIn: number = typeof parsed.expires_in === 'number' ? parsed.expires_in : 3600;
    const newRefresh: string = parsed.refresh_token !== undefined && parsed.refresh_token !== '' ?
      parsed.refresh_token : current.refreshToken;
    const updated: TokenData = {
      accessToken: access,
      refreshToken: newRefresh,
      expiresAt: nowUnix() + expiresIn
    };
    const payload: string = this.tokenPayload(updated);
    const next: AuthBindingRecord = cloneBindingRecord(base);
    next.token = credentialRefFor(TOKEN_ALIAS, payload);
    const changes: AuthAssetChange[] = [];
    if (!base.token.present || base.token.digest !== next.token.digest) {
      changes.push({ alias: TOKEN_ALIAS, nextValue: payload });
    }
    const failure: Error | null = await this.commitBindingChange(next, changes, [], []);
    if (failure !== null) {
      // 提交被更新代际拒绝时，本次基于旧令牌的续期快照已过期；仅失效仍指向该旧对象的内存令牌。
      // 若是同代际的事务回滚/故障，则保留与持久旧令牌一致的原内存快照供重试。
      if (!this.isSameBindingGeneration(base)) {
        this.invalidateStaleTokenSnapshot(current);
      }
      throw failure;
    }
    if (!this.isSameBindingGeneration(next) || !this.isStorageReady()) {
      // 自己的续期已持久化，但随后另有提交推进了代际：不得覆盖新会话的内存令牌。
      this.invalidateStaleTokenSnapshot(current);
      throw this.concurrencyError();
    }
    this.token = updated;
    // 同一登录会话内的令牌刷新保持主体会话标识不变，仅更新令牌指纹。
    if (this.oauthSessionId !== '') {
      this.oauthSeenFingerprint = this.tokenFingerprint(updated);
    }
    return updated;
  }

  requireToken(): TokenData {
    if (!this.isStorageReady()) {
      throw new Error('账号凭据存储已锁定，请重新初始化或重新绑定凭据。');
    }
    const record: AuthBindingRecord | null = this.binding;
    if (record !== null && !record.token.present) {
      throw new Error('尚未登录或登录已过期，请重新登录华为账号。');
    }
    if (this.token === null ||
      (this.token.expiresAt <= nowUnix() && this.token.refreshToken === '')) {
      throw new Error('尚未登录或登录已过期，请重新登录华为账号。');
    }
    return this.token;
  }

  async logout(): Promise<void> {
    // Explicit account logout retains its emergency-generation override; only
    // the optional waiting-dialog cancel is deferred during a secure commit.
    this.loginGeneration += 1;
    this.transport.oauthStop();
    const previousToken: TokenData | null = this.token;
    if (!this.isStorageReady()) {
      throw new Error('账号凭据存储已锁定，无法执行登出；请先重新初始化账号存储。');
    }
    const base: AuthBindingRecord | null = this.binding;
    if (base === null) {
      // 仅供行为测试直接注入内存偏好的兼容路径；正常 init 后必有 binding。
      await this.clearAsset(TOKEN_ALIAS);
      this.token = null;
      this.oauthSessionId = '';
      this.oauthSeenFingerprint = '';
      return;
    }
    await this.assertBindingConsistent(base);
    if (!base.token.present) {
      this.token = null;
      this.oauthSessionId = '';
      this.oauthSeenFingerprint = '';
      return;
    }
    const next: AuthBindingRecord = cloneBindingRecord(base);
    next.token = absentCredential();
    const failure: Error | null = await this.commitBindingChange(next,
      [{ alias: TOKEN_ALIAS, nextValue: '' }], [], []);
    if (failure !== null) {
      throw failure;
    }
    if (!this.isSameBindingGeneration(next) || !this.isStorageReady()) {
      // 令牌已从持久存储移除；若内存仍指向本次登出的旧令牌对象，必须同步失效，避免遗留旧 Bearer 继续被使用。
      // 若更新提交已装入新令牌对象，则保留新会话，不能把别人的成功登录清掉。
      this.invalidateStaleTokenSnapshot(previousToken);
      throw this.concurrencyError();
    }
    // 安全存储清理成功后才清空内存登录态；失败时保持真实状态并抛出。
    this.token = null;
    this.oauthSessionId = '';
    this.oauthSeenFingerprint = '';
  }

  private tokenPayload(token: TokenData): string {
    const payload: StoredToken = {
      accessToken: token.accessToken,
      refreshToken: token.refreshToken,
      expiresAt: token.expiresAt
    };
    return JSON.stringify(payload);
  }

  /** 严格读取：存储层失败时抛出，仅“不存在/空/损坏”返回 null（P1-05）。 */
  private async loadStoredTokenStrict(): Promise<TokenData | null> {
    const text: string = await this.loadAsset(TOKEN_ALIAS);
    return this.parseStoredTokenText(text);
  }

  private parseStoredTokenText(text: string): TokenData | null {
    if (text === '') {
      return null;
    }
    try {
      const stored: StoredToken = JSON.parse(text) as StoredToken;
      if (stored === null || typeof stored !== 'object') {
        return null;
      }
      if (stored.accessToken !== undefined && typeof stored.accessToken !== 'string') {
        return null;
      }
      if (stored.refreshToken !== undefined && typeof stored.refreshToken !== 'string') {
        return null;
      }
      if (stored.expiresAt !== undefined &&
        (typeof stored.expiresAt !== 'number' || !Number.isFinite(stored.expiresAt))) {
        return null;
      }
      const access: string = stored.accessToken !== undefined ? stored.accessToken : '';
      const refresh: string = stored.refreshToken !== undefined ? stored.refreshToken : '';
      if (access === '' && refresh === '') {
        return null;
      }
      return {
        accessToken: access,
        refreshToken: refresh,
        expiresAt: stored.expiresAt !== undefined ? stored.expiresAt : 0
      };
    } catch (err) {
      // 损坏的载荷视为不存在，避免用坏数据续期；调用方按未登录处理。
      return null;
    }
  }

  private errorDetail(err: Object): string {
    return err instanceof Error ? err.message : String(err);
  }

  /**
   * 仅官方 NOT_FOUND 才表示“不存在”。数据库损坏、权限错误、状态不匹配、
   * 能力不支持等一律不得按不存在吞掉，也不能根据错误文案猜测。
   */
  private isAssetNotFound(err: Object): boolean {
    if (err === null || err === undefined) {
      return false;
    }
    const info: AssetErrorInfo = err as AssetErrorInfo;
    const rawCode: number | string | undefined = info.code;
    if (rawCode === undefined || rawCode === null) {
      return false;
    }
    let notFoundCode: number = 24000002;
    try {
      const official: number = asset.ErrorCode.NOT_FOUND;
      if (typeof official === 'number' && Number.isFinite(official)) {
        notFoundCode = official;
      }
    } catch (codeErr) {
      // 仅用于旧运行环境缺省常量时回退到公开的 NOT_FOUND 数值。
    }
    return String(rawCode) === String(notFoundCode);
  }

  /** 仅写凭据的 update/remove 定位条件：只含 ALIAS，不携带查询返回类型等非定位标签。 */
  private buildAssetLocator(aliasText: string): asset.AssetMap {
    const alias: Uint8Array = new util.TextEncoder().encodeInto(aliasText);
    const locator: asset.AssetMap = new Map<asset.Tag, asset.Value>();
    locator.set(asset.Tag.ALIAS, alias);
    return locator;
  }

  /** 仅 query 读取单条明文时请求全部字段；不得复用于 update/remove。 */
  private buildAssetQuery(aliasText: string): asset.AssetMap {
    const query: asset.AssetMap = this.buildAssetLocator(aliasText);
    // 显式请求全部字段；投影设置失败不得静默降级成缺字段查询。
    query.set(asset.Tag.RETURN_TYPE, asset.ReturnType.ALL);
    return query;
  }

  /** update 仅更新 SECRET 内容属性，不携带定位键或 RETURN_TYPE。 */
  private buildAssetUpdateAttrs(value: string): asset.AssetMap {
    const bytes: Uint8Array = new util.TextEncoder().encodeInto(value);
    const attrs: asset.AssetMap = new Map<asset.Tag, asset.Value>();
    attrs.set(asset.Tag.SECRET, bytes);
    return attrs;
  }

  /** add 新建项的完整属性；不携带仅用于 query 的 RETURN_TYPE。 */
  private buildAssetAddAttrs(aliasText: string, value: string): asset.AssetMap {
    const alias: Uint8Array = new util.TextEncoder().encodeInto(aliasText);
    const bytes: Uint8Array = new util.TextEncoder().encodeInto(value);
    const attrs: asset.AssetMap = new Map<asset.Tag, asset.Value>();
    attrs.set(asset.Tag.ALIAS, alias);
    attrs.set(asset.Tag.SECRET, bytes);
    attrs.set(asset.Tag.ACCESSIBILITY, asset.Accessibility.DEVICE_FIRST_UNLOCKED);
    return attrs;
  }

  private async assertBindingConsistent(record: AuthBindingRecord): Promise<void> {
    // 只读核对期间可能有事务提交或失败回滚，不能拿旧快照误判新提交为篡改。
    // 成功提交会推进代际；进行中的事务在读取结束后仍 busy；失败回滚则重读一次确认稳定旧快照。
    for (let attempt: number = 0; attempt < 2; attempt++) {
      const active: AuthActiveAssets = await this.readActiveAssets();
      if (this.binding === null || !this.isStorageReady()) {
        throw new Error(AUTH_LOCK_MESSAGE);
      }
      if (!this.isSameBindingGeneration(record) || this.txBusy) {
        throw this.concurrencyError();
      }
      if (this.recordMatchesAssets(record, active)) {
        return;
      }
    }
    throw this.lockedError('当前安全凭据与已确认的偏好绑定不一致');
  }


  /** 逻辑清理：短明文保持单次 remove，分片记录按清理标记清分片与规范清单。 */
  private async clearAsset(aliasText: string): Promise<void> {
    try {
      await this.removeLogicalAssetStrict(aliasText);
    } catch (err) {
      if (this.isAssetNotFound(err)) {
        return;
      }
      throw new Error(`清理安全存储失败：${(err as Error).message}`);
    }
  }

  private async authHeader(): Promise<HttpHeader> {
    // 授权必须绑定到一次已确认代际的快照：await 读取资产后若已有新提交/事务进行中，
    // 宁可返回可重试的并发错误，也不能把旧记录的比对失败当成存储损坏去锁掉新主体。
    for (let attempt: number = 0; attempt < 2; attempt++) {
      if (!this.isStorageReady()) {
        throw new Error(AUTH_LOCK_MESSAGE);
      }
      const record: AuthBindingRecord | null = this.binding;
      if (record !== null) {
        await this.assertBindingConsistent(record);
      }
      const saMode: boolean = (record !== null ? record.mode : this.authMode) === AUTH_MODE_SERVICE_ACCOUNT;
      if (saMode) {
        const json: string = await this.loadAsset(SA_ALIAS);
        if (!this.isStorageReady()) {
          throw new Error(AUTH_LOCK_MESSAGE);
        }
        if (record !== null && (!this.isSameBindingGeneration(record) || this.txBusy)) {
          throw this.concurrencyError();
        }
        if (json === '') {
          throw new Error('尚未导入 Service Account 凭据，请在设置中导入。');
        }
        if (record !== null) {
          const identity: ServiceAccountJson | null = this.parseServiceAccountIdentity(json);
          if (!this.refMatchesValue(SA_ALIAS, json, record.sa) || identity === null ||
            identity.key_id !== record.saKeyId || identity.sub_account !== record.saSubAccount) {
            // 读取期间可能刚好有事务写入中间态；仅两次稳定读到不一致才按存储篡改锁定。
            if (attempt === 0) {
              continue;
            }
            throw this.lockedError('Service Account 凭据与当前绑定的 key_id / sub_account 不一致');
          }
        }
        const jwt: string = await this.transport.serviceAccountJwt(json);
        if (!this.isStorageReady()) {
          throw new Error(AUTH_LOCK_MESSAGE);
        }
        if (record !== null && (!this.isSameBindingGeneration(record) || this.txBusy)) {
          throw this.concurrencyError();
        }
        return {
          Authorization: `Bearer ${jwt}`,
          Accept: 'application/json'
        };
      }
      const token: TokenData = await this.ensureToken();
      // ensureToken 可能合法地刚刷新并推进自己的代际；此时 this.token 必须是返回的同一个对象。
      if (!this.isStorageReady() || this.txBusy) {
        if (!this.isStorageReady()) {
          throw new Error(AUTH_LOCK_MESSAGE);
        }
        throw this.concurrencyError();
      }
      if (this.token !== token || this.authMode !== AUTH_MODE_OAUTH) {
        throw this.concurrencyError();
      }
      return {
        oauth2Token: token.accessToken,
        Accept: 'application/json'
      };
    }
    throw this.concurrencyError();
  }

  private checkAgcEnvelope(envelope: AgcEnvelope): void {
    if (envelope.ret !== undefined) {
      const ret: AgcRet = typeof envelope.ret === 'string' ? JSON.parse(envelope.ret) as AgcRet : envelope.ret;
      if (!ret || (typeof ret.code !== 'number' && (typeof ret.code !== 'string' || ret.code.trim() === ''))) {
        throw new Error('华为授权服务返回的状态无效，请稍后再试。');
      }
      envelope.ret = ret;
      const code: string = ret.code === undefined ? '' : String(ret.code).trim();
      if (code !== '' && code !== '0') {
        const msg: string = ret.msg !== undefined ? ret.msg :
          (ret.message !== undefined ? ret.message : '未知错误');
        throw new AgcError(code, mapAgcError(code, msg));
      }
      return;
    }
    if (envelope.code !== undefined) {
      const code: string = String(envelope.code).trim();
      if (code !== '' && code !== '0' && code !== '200') {
        const msg: string = envelope.message !== undefined ? envelope.message :
          (envelope.msg !== undefined ? envelope.msg : '未知错误');
        throw new AgcError(code, mapAgcError(code, msg));
      }
    }
  }

  private extractErrorDetail(envelope: AgcEnvelope): string {
    if (envelope.ret !== undefined && typeof envelope.ret !== 'string') {
      const ret: AgcRet = envelope.ret;
      const msg: string = ret.msg !== undefined ? ret.msg :
        (ret.message !== undefined ? ret.message : '');
      if (msg !== '') {
        const code: string = ret.code === undefined ? '' : String(ret.code).trim();
        return code === '' ? msg : `${msg}（${code}）`;
      }
    }
    if (envelope.message !== undefined && envelope.message !== '') {
      return envelope.message;
    }
    return envelope.msg !== undefined ? envelope.msg : '';
  }

  /** 调用官方 AGC Connect API（统一支持 Service Account 与 OAuth），返回原始 JSON 文本。 */
  async agcSend(method: http.RequestMethod, path: string, body?: string): Promise<string> {
    const baseHeader: HttpHeader = await this.authHeader();
    if (baseHeader.oauth2Token !== undefined && (path.startsWith('/publish/') || path.startsWith('/cds/') || path === 'object')) {
      if (this.teamOwner === '' || this.principalId() !== this.teamOwner || this.teamId === '') {
        throw new Error('华为账号授权已变化，请重新确认安装。');
      }
      if (path.startsWith('/cds/')) {
        baseHeader.userID = this.teamId;
      } else {
        baseHeader.teamId = this.teamId;
      }
    }
    if (baseHeader.oauth2Token !== undefined && this.clientId.startsWith('deveco.')) {
      if (this.token === null || this.token.accessToken !== baseHeader.oauth2Token || !this.sessionMatches(this.token)) {
        throw new Error('请重新登录华为账号。');
      }
      const input: IdeInput = {
        client: this.clientId, path: path, body: body, ticket: this.token.refreshToken,
        access: this.token.accessToken, team: this.teamId
      };
      return await this.ideRequest(input);
    }
    let result: HttpResult;
    try {
      if (body !== undefined) {
        const jsonHeader: HttpHeader = baseHeader.oauth2Token !== undefined ?
          { oauth2Token: baseHeader.oauth2Token, teamId: baseHeader.teamId, Accept: 'application/json', 'Content-Type': 'application/json' } :
          { Authorization: baseHeader.Authorization, Accept: 'application/json', 'Content-Type': 'application/json' };
        result = await requestText(`${AGC_BASE_URL}${path}`, method, jsonHeader, body);
      } else {
        result = await requestText(`${AGC_BASE_URL}${path}`, method, baseHeader);
      }
    } catch (err) {
      throw new Error(`无法连接华为 AGC 服务：${(err as Error).message}`);
    }
    if (result.status === 401) {
      throw new Error('登录已失效，请重新登录华为账号或检查 Service Account 凭据。');
    }
    if (result.status === 403 && !result.text.includes('"code"') && !result.text.includes('"ret"')) {
      throw new Error('请求被拒绝：当前网络区域可能不受支持，或账号权限不足。');
    }
    let envelope: AgcEnvelope | null = null;
    try {
      envelope = JSON.parse(result.text) as AgcEnvelope;
    } catch (err) {
      envelope = null;
    }
    if (envelope !== null) {
      this.checkAgcEnvelope(envelope);
    }
    if (result.status < 200 || result.status >= 300) {
      const detail: string = envelope !== null ? this.extractErrorDetail(envelope) : '';
      throw new Error(`AGC 请求失败（HTTP ${result.status}）：${detail !== '' ? detail : truncate(result.text, 200)}`);
    }
    if (envelope === null) {
      throw new Error(`AGC 响应解析失败：${truncate(result.text, 200)}`);
    }
    return result.text;
  }

  /** 下载 AGC 返回的证书 / Profile 临时下载地址。 */
  async agcDownload(url: string, label: string): Promise<Uint8Array> {
    if (!this.isStorageReady()) {
      throw new Error(AUTH_LOCK_MESSAGE);
    }
    const record: AuthBindingRecord | null = this.binding;
    if (record !== null) {
      await this.assertBindingConsistent(record);
    }
    if (url.startsWith('ide-object:')) {
      if (!this.clientId.startsWith('deveco.') || this.authMode !== AUTH_MODE_OAUTH) {
        throw new Error('登录配置已变化。');
      }
      const obj: IdeObject = { object: url.substring('ide-object:'.length) };
      const raw: string = await this.agcSend(http.RequestMethod.POST, 'object', JSON.stringify(obj));
      const resolved: IdeDownload = JSON.parse(raw) as IdeDownload;
      url = resolved.url;
    }
    if (url.trim() === '') {
      throw new Error(`AGC 未返回${label}下载地址。`);
    }
    const request: http.HttpRequest = http.createHttp();
    try {
      const options: http.HttpRequestOptions = {
        method: http.RequestMethod.GET,
        maxRedirects: 0,
        expectDataType: http.HttpDataType.ARRAY_BUFFER,
        connectTimeout: 30000,
        readTimeout: 30000,
        usingCache: false
      };
      const response: http.HttpResponse = await request.request(url.trim(), options);
      const status: number = response.responseCode as number;
      if (status < 200 || status >= 300) {
        throw new Error(`下载${label}失败（HTTP ${status}）。`);
      }
      if (!(response.result instanceof ArrayBuffer)) {
        throw new Error(`下载${label}失败：响应格式异常。`);
      }
      const bytes: Uint8Array = new Uint8Array(response.result as ArrayBuffer);
      if (bytes.byteLength === 0) {
        throw new Error(`下载${label}内容为空。`);
      }
      return bytes;
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('下载')) {
        throw err;
      }
      throw new Error(`下载${label}失败，请检查网络。`);
    } finally {
      request.destroy();
    }
  }
}
