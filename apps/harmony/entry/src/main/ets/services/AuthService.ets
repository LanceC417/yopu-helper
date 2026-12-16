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
const STORE_NAME: string = 'youpu_settings';
const TOKEN_ALIAS: string = 'youpu_huawei_oauth_token';
const SECRET_ALIAS: string = 'youpu_huawei_client_secret';
const SA_ALIAS: string = 'youpu_huawei_service_account';
const KEY_CLIENT_ID: string = 'oauth_client_id';
const KEY_REDIRECT_URI: string = 'oauth_redirect_uri';
const KEY_AUTH_MODE: string = 'auth_mode';
const KEY_APP_ID: string = 'agc_app_id';
const KEY_SA_KEY_ID: string = 'service_account_key_id';
const KEY_SA_SUB_ACCOUNT: string = 'service_account_sub_account';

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
  ret?: AgcRet;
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
  client_id?: string;
  'Content-Type'?: string;
  Accept?: string;
}

interface HttpResult {
  status: number;
  text: string;
}

interface LoopbackCallback {
  port: number;
  path: string;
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

export class AuthService {
  private ctx: common.UIAbilityContext;
  private transport: HdcTransport;
  private prefs: preferences.Preferences | null = null;
  private token: TokenData | null = null;
  private clientId: string = '';
  private redirectUri: string = DEFAULT_REDIRECT_URI;
  private clientSecret: string = '';
  private authMode: string = AUTH_MODE_OAUTH;
  private saKeyId: string = '';
  private saSubAccount: string = '';
  private appId: string = '';
  private metaCache: Map<string, string> = new Map<string, string>();

  constructor(ctx: common.UIAbilityContext, transport: HdcTransport) {
    this.ctx = ctx;
    this.transport = transport;
  }

  async init(): Promise<void> {
    try {
      this.prefs = await preferences.getPreferences(this.ctx, STORE_NAME);
      this.clientId = String(this.prefs.getSync(KEY_CLIENT_ID, '')).trim();
      const savedRedirect: string = String(this.prefs.getSync(KEY_REDIRECT_URI, DEFAULT_REDIRECT_URI)).trim();
      this.redirectUri = savedRedirect !== '' ? savedRedirect : DEFAULT_REDIRECT_URI;
      const savedMode: string = String(this.prefs.getSync(KEY_AUTH_MODE, AUTH_MODE_OAUTH)).trim();
      this.authMode = savedMode === AUTH_MODE_SERVICE_ACCOUNT ? AUTH_MODE_SERVICE_ACCOUNT : AUTH_MODE_OAUTH;
      this.saKeyId = String(this.prefs.getSync(KEY_SA_KEY_ID, '')).trim();
      this.saSubAccount = String(this.prefs.getSync(KEY_SA_SUB_ACCOUNT, '')).trim();
      this.appId = String(this.prefs.getSync(KEY_APP_ID, '')).trim();
    } catch (err) {
      this.prefs = null;
    }
    this.token = await this.loadStoredToken();
    this.clientSecret = await this.loadAsset(SECRET_ALIAS);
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
    if (this.saKeyId === '') {
      return false;
    }
    return (await this.loadAsset(SA_ALIAS)) !== '';
  }

  isConfigured(): boolean {
    return this.clientId.trim() !== '' && this.redirectUri.trim() !== '';
  }

  isLoggedIn(): boolean {
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      return this.saKeyId !== '';
    }
    return this.token !== null &&
      (this.token.expiresAt > nowUnix() || this.token.refreshToken !== '');
  }

  getTokenExpiresAt(): number {
    return this.token !== null ? this.token.expiresAt : 0;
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
    this.clientId = id;
    this.redirectUri = redirect;
    if (clearSecret) {
      this.clientSecret = '';
      await this.clearAsset(SECRET_ALIAS);
    } else if (secretInput.trim() !== '') {
      const secret: string = secretInput.trim();
      await this.storeAsset(SECRET_ALIAS, secret);
      this.clientSecret = secret;
    }
    if (this.prefs !== null) {
      this.prefs.putSync(KEY_CLIENT_ID, id);
      this.prefs.putSync(KEY_REDIRECT_URI, redirect);
      await this.prefs.flush();
    }
  }

  async saveAppId(input: string): Promise<void> {
    const value: string = input.trim();
    if (value === '') {
      throw new Error('AGC 应用 App ID（appId）不能为空。');
    }
    this.appId = value;
    if (this.prefs !== null) {
      this.prefs.putSync(KEY_APP_ID, value);
      await this.prefs.flush();
    }
  }

  async setAuthMode(mode: string): Promise<void> {
    const clean: string = mode === AUTH_MODE_SERVICE_ACCOUNT ? AUTH_MODE_SERVICE_ACCOUNT : AUTH_MODE_OAUTH;
    this.authMode = clean;
    if (this.prefs !== null) {
      this.prefs.putSync(KEY_AUTH_MODE, clean);
      await this.prefs.flush();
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
    await this.transport.serviceAccountJwt(cleanJson);
    await this.storeAsset(SA_ALIAS, cleanJson);
    this.saKeyId = keyId;
    this.saSubAccount = subAccount;
    this.appId = app;
    this.authMode = AUTH_MODE_SERVICE_ACCOUNT;
    if (this.prefs !== null) {
      this.prefs.putSync(KEY_SA_KEY_ID, keyId);
      this.prefs.putSync(KEY_SA_SUB_ACCOUNT, subAccount);
      this.prefs.putSync(KEY_APP_ID, app);
      this.prefs.putSync(KEY_AUTH_MODE, AUTH_MODE_SERVICE_ACCOUNT);
      await this.prefs.flush();
    }
  }

  async clearServiceAccount(): Promise<void> {
    this.saKeyId = '';
    this.saSubAccount = '';
    await this.clearAsset(SA_ALIAS);
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      this.authMode = AUTH_MODE_OAUTH;
    }
    if (this.prefs !== null) {
      this.prefs.deleteSync(KEY_SA_KEY_ID);
      this.prefs.deleteSync(KEY_SA_SUB_ACCOUNT);
      this.prefs.putSync(KEY_AUTH_MODE, this.authMode);
      await this.prefs.flush();
    }
  }

  getMeta(key: string, fallback: string): string {
    if (this.metaCache.has(key)) {
      return this.metaCache.get(key) as string;
    }
    let value: string = fallback;
    if (this.prefs !== null) {
      value = String(this.prefs.getSync(key, fallback));
      this.metaCache.set(key, value);
    }
    return value;
  }

  async setMeta(key: string, value: string): Promise<void> {
    this.metaCache.set(key, value);
    if (this.prefs !== null) {
      this.prefs.putSync(key, value);
      await this.prefs.flush();
    }
  }

  private async generateState(): Promise<string> {
    const random: cryptoFramework.Random = cryptoFramework.createRandom();
    const blob: cryptoFramework.DataBlob = random.generateRandomSync(16);
    let out: string = '';
    for (let i = 0; i < blob.data.length; i++) {
      const hex: string = blob.data[i].toString(16);
      out += hex.length === 1 ? `0${hex}` : hex;
    }
    return out;
  }

  private authorizeUrl(state: string): string {
    let url: string = `${OAUTH_AUTHORIZE_URL}?response_type=code&client_id=${encodeForm(this.clientId)}` +
      `&redirect_uri=${encodeForm(this.redirectUri)}&scope=openid+profile&access_type=offline`;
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
    if (!this.isConfigured()) {
      throw new Error('请先填写并保存 client_id 与回调地址。');
    }
    const loopback: LoopbackCallback | null = parseLoopback(this.redirectUri);
    if (loopback === null) {
      await this.openBrowser(this.authorizeUrl(''));
      return 'manual';
    }
    const state: string = await this.generateState();
    this.transport.oauthStart(loopback.port, loopback.path, state);
    try {
      await this.openBrowser(this.authorizeUrl(state));
    } catch (err) {
      this.transport.oauthStop();
      throw err as Error;
    }
    return 'auto';
  }

  cancelLogin(): void {
    this.transport.oauthStop();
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
        await this.submitCode(code);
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
    const clean: string = code.trim();
    if (clean === '') {
      throw new Error('授权码不能为空。');
    }
    if (!this.isConfigured()) {
      throw new Error('请先填写并保存 client_id 与回调地址。');
    }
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
    let parsed: TokenResponse;
    try {
      parsed = JSON.parse(result.text) as TokenResponse;
    } catch (err) {
      throw new Error('登录响应解析失败，请稍后重试。');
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
    await this.storeToken(token);
    this.token = token;
    this.authMode = AUTH_MODE_OAUTH;
    if (this.prefs !== null) {
      this.prefs.putSync(KEY_AUTH_MODE, AUTH_MODE_OAUTH);
      await this.prefs.flush();
    }
  }

  /** 返回有效 access token；过期前 120 秒内自动使用 refresh_token 续期。 */
  async ensureToken(): Promise<TokenData> {
    if (this.token === null) {
      throw new Error('尚未登录华为账号，请先在设置中登录或导入 Service Account。');
    }
    const current: TokenData = this.token;
    if (current.accessToken !== '' && current.expiresAt > nowUnix() + 120) {
      return current;
    }
    if (current.refreshToken === '') {
      if (current.accessToken !== '' && current.expiresAt > nowUnix()) {
        return current;
      }
      throw new Error('登录已过期，请重新登录华为账号。');
    }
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
    let parsed: TokenResponse;
    try {
      parsed = JSON.parse(result.text) as TokenResponse;
    } catch (err) {
      throw new Error('登录续期响应解析失败，请重新登录华为账号。');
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
    await this.storeToken(updated);
    this.token = updated;
    return updated;
  }

  requireToken(): TokenData {
    if (this.token === null ||
      (this.token.expiresAt <= nowUnix() && this.token.refreshToken === '')) {
      throw new Error('尚未登录或登录已过期，请重新登录华为账号。');
    }
    return this.token;
  }

  async logout(): Promise<void> {
    this.transport.oauthStop();
    this.token = null;
    await this.clearAsset(TOKEN_ALIAS);
  }

  private async storeToken(token: TokenData): Promise<void> {
    const payload: StoredToken = {
      accessToken: token.accessToken,
      refreshToken: token.refreshToken,
      expiresAt: token.expiresAt
    };
    try {
      await this.storeAsset(TOKEN_ALIAS, JSON.stringify(payload));
    } catch (err) {
      throw new Error(`保存登录令牌失败：${(err as Error).message}`);
    }
  }

  private async loadStoredToken(): Promise<TokenData | null> {
    const text: string = await this.loadAsset(TOKEN_ALIAS);
    if (text === '') {
      return null;
    }
    try {
      const stored: StoredToken = JSON.parse(text) as StoredToken;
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
      return null;
    }
  }

  private async storeAsset(aliasText: string, value: string): Promise<void> {
    const bytes: Uint8Array = new util.TextEncoder().encodeInto(value);
    const alias: Uint8Array = new util.TextEncoder().encodeInto(aliasText);
    const query: asset.AssetMap = new Map<asset.Tag, asset.Value>();
    query.set(asset.Tag.ALIAS, alias);
    try {
      await asset.remove(query);
    } catch (err) {
      // 旧数据不存在时忽略
    }
    const attrs: asset.AssetMap = new Map<asset.Tag, asset.Value>();
    attrs.set(asset.Tag.ALIAS, alias);
    attrs.set(asset.Tag.SECRET, bytes);
    attrs.set(asset.Tag.ACCESSIBILITY, asset.Accessibility.DEVICE_FIRST_UNLOCKED);
    await asset.add(attrs);
  }

  private async loadAsset(aliasText: string): Promise<string> {
    const alias: Uint8Array = new util.TextEncoder().encodeInto(aliasText);
    const query: asset.AssetMap = new Map<asset.Tag, asset.Value>();
    query.set(asset.Tag.ALIAS, alias);
    try {
      const results: Array<asset.AssetMap> = await asset.query(query);
      if (results.length === 0) {
        return '';
      }
      const secret: asset.Value | undefined = results[0].get(asset.Tag.SECRET);
      if (secret === undefined || !(secret instanceof Uint8Array)) {
        return '';
      }
      return new util.TextDecoder('utf-8').decodeToString(secret);
    } catch (err) {
      return '';
    }
  }

  private async clearAsset(aliasText: string): Promise<void> {
    const alias: Uint8Array = new util.TextEncoder().encodeInto(aliasText);
    const query: asset.AssetMap = new Map<asset.Tag, asset.Value>();
    query.set(asset.Tag.ALIAS, alias);
    try {
      await asset.remove(query);
    } catch (err) {
      // 没有已保存数据时忽略
    }
  }

  private async authHeader(): Promise<HttpHeader> {
    if (this.authMode === AUTH_MODE_SERVICE_ACCOUNT) {
      const json: string = await this.loadAsset(SA_ALIAS);
      if (json === '') {
        throw new Error('尚未导入 Service Account 凭据，请在设置中导入。');
      }
      const jwt: string = await this.transport.serviceAccountJwt(json);
      return {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/json'
      };
    }
    const token: TokenData = await this.ensureToken();
    return {
      Authorization: `Bearer ${token.accessToken}`,
      client_id: this.clientId,
      Accept: 'application/json'
    };
  }

  private checkAgcEnvelope(envelope: AgcEnvelope): void {
    if (envelope.ret !== undefined) {
      const ret: AgcRet = envelope.ret;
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
    if (envelope.ret !== undefined) {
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
    let result: HttpResult;
    try {
      if (body !== undefined) {
        const jsonHeader: HttpHeader = {
          Authorization: baseHeader.Authorization,
          client_id: baseHeader.client_id,
          Accept: baseHeader.Accept,
          'Content-Type': 'application/json'
        };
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
    if (url.trim() === '') {
      throw new Error(`AGC 未返回${label}下载地址。`);
    }
    const request: http.HttpRequest = http.createHttp();
    try {
      const options: http.HttpRequestOptions = {
        method: http.RequestMethod.GET,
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
      throw new Error(`下载${label}失败：${(err as Error).message}`);
    } finally {
      request.destroy();
    }
  }
}
