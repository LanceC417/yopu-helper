#!/usr/bin/env node
'use strict';
// R7 UI 回归：真实转译 AppStrings 与 Index 的账号恢复/确认/签装防护方法，
// 用合成内存 Auth/SigningService 驱动状态机；不改外部脚本，不接触真实账号/偏好/文件。
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require(path.resolve(__dirname, '../apps/desktop/node_modules/typescript'));
const root = path.resolve(__dirname, '..');
const indexFile = path.join(root, 'apps/harmony/entry/src/main/ets/pages/Index.ets');
const stringsFile = path.join(root, 'apps/harmony/entry/src/main/ets/i18n/AppStrings.ets');
const authFile = path.join(root, 'apps/harmony/entry/src/main/ets/services/AuthService.ets');
const indexSource = fs.readFileSync(indexFile, 'utf8');
const authSource = fs.readFileSync(authFile, 'utf8');

function loadTsModule(file) {
  const result = ts.transpileModule(fs.readFileSync(file, 'utf8'), {
    fileName: file,
    reportDiagnostics: true,
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, strict: false }
  });
  const errors = (result.diagnostics || []).filter((d) => d.category === ts.DiagnosticCategory.Error);
  assert.equal(errors.length, 0, file + ' TypeScript diagnostics: ' + errors.map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n')).join('; '));
  const mod = { exports: {} };
  new Function('exports', 'require', 'module', '__filename', '__dirname', result.outputText)(mod.exports, require, mod, file, path.dirname(file));
  return mod.exports;
}

function extractMethod(source, name) {
  const re = new RegExp('\\n  (?:private )?(?:async )?' + name + '\\s*\\(');
  const m = re.exec(source);
  assert.ok(m, 'missing Index method: ' + name);
  const start = m.index + 1;
  let i = source.indexOf('{', m.index + m[0].length - 1);
  assert.ok(i > 0, 'missing body: ' + name);
  const bodyStart = i;
  let depth = 0;
  for (; i < source.length; i++) {
    const c = source[i];
    const n = source[i + 1];
    if (c === '/' && n === '/') { i = source.indexOf('\n', i); if (i < 0) break; continue; }
    if (c === '/' && n === '*') { i = source.indexOf('*/', i + 2) + 1; continue; }
    if (c === '\'' || c === '"' || c === '`') {
      const quote = c; i++;
      while (i < source.length && source[i] !== quote) { if (source[i] === '\\') i++; i++; }
      continue;
    }
    if (c === '{') depth++;
    if (c === '}') { depth--; if (depth === 0) return source.slice(start, i + 1); }
  }
  throw new Error('unterminated method: ' + name);
}

const stringsModule = loadTsModule(stringsFile);
const getStrings = stringsModule.getStrings;
assert.equal(typeof getStrings, 'function', 'AppStrings getStrings must transpile');
const methodNames = [
  'strings', 'errorText', 'storageBlockedMessage', 'rejectIfStorageUnavailable', 'markStorageUnavailable',
  'getLegacyConflictView', 'confirmLegacyRebind',
  'retryStorage', 'refreshProfileMeta', 'bundledClientId', 'refreshSigningState', 'signingUsable', 'accountSignedIn',
  'initAccount', 'profileDate', 'signAndInstall', 'deviceReady', 'pickHapFile', 'transportAvailable',
  'formatSize', 'finishLogin', 'reconnectKnownDevice', 'connect', 'resetSelection', 'logoutHuawei'
];
const pageSource = ['class Page {', ...methodNames.map((n) => '  ' + extractMethod(indexSource, n)), '}', 'module.exports = { Page };'].join('\n');
const pageTranspiled = ts.transpileModule(pageSource, {
  fileName: 'Index.recovery.extracted.ts',
  reportDiagnostics: true,
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, strict: false }
});
const pageSyntaxErrors = (pageTranspiled.diagnostics || []).filter((d) => d.category === ts.DiagnosticCategory.Error);
assert.equal(pageSyntaxErrors.length, 0, 'extracted Index methods syntax: ' + pageSyntaxErrors.map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n')).join('; '));
const pageModule = { exports: {} };
global.AUTH_MODE_SERVICE_ACCOUNT = 'service_account';
global.getStrings = getStrings;
const signingInstances = [];
const createdSignings = () => signingInstances.slice();
global.SigningService = class FakeSigningService {
  constructor(ctx, transport, auth) {
    this.ctx = ctx; this.transport = transport; this.auth = auth;
    this.recoveryCalls = 0; this.signCalls = 0; this.invalidateCalls = 0;
    this.recovered = false; this.failRecovery = null; this.failSign = null;
    this.source = 'online';
    signingInstances.push(this);
  }
  async initializeRecovery() {
    this.recoveryCalls++;
    if (this.failRecovery) { const failure = this.failRecovery; this.failRecovery = null; throw failure; }
    this.recovered = true;
  }
  isImportedReady() { return this.auth.ready && this.recovered && this.source === 'imported'; }
  currentSource() { return this.source; }
  hasCredentials() { return this.auth.ready && this.recovered; }
  renewalStatus() { return { status: 'valid', daysLeft: 23, source: this.source }; }
  profileExpiresAt() { return this.auth.ready && this.recovered ? 1893456000000 : 0; }
  invalidateProfile() { this.invalidateCalls++; }
  async signAndInstall(target, model, hapPath, hapName, onEvent, source) {
    this.signCalls++;
    if (this.failSign) throw this.failSign;
    if (typeof onEvent === 'function') onEvent('sign_start', hapName);
    return { expiresAt: 1893456000 };
  }
};
global.resolveInstallTarget = function (address, endpoint) {
  return { ok: true, target: 'mock-target', stale: false };
};
new Function('exports', 'require', 'module', '__filename', '__dirname', pageTranspiled.outputText)(pageModule.exports, require, pageModule, 'Index.recovery.extracted.js', __dirname);
const { Page } = pageModule.exports;
assert.equal(typeof Page, 'function', 'Page must transpile');

const LEGACY_CONFLICT_TEXT = '历史签名凭据与偏好存储中的 Service Account 实际主体不一致，已暂停加载。';
class MemoryAuth {
  constructor(options = {}) {
    this.hasConflict = options.hasConflict !== false;
    this.pending = this.hasConflict;
    this.conflict = { required: true, keyId: 'SYNTHETIC_KEY_ID', subAccount: 'synthetic-sub-account', previousAppId: 'legacy.previous.app' };
    this.ready = false;
    this.initCalls = 0;
    this.confirmCalls = [];
    this.failuresLeft = options.confirmFailures || 0;
    this.failMessage = options.confirmFailMessage !== undefined ? options.confirmFailMessage : '保存确认的 AppID 失败：已恢复旧偏好并保留待确认状态，请重试确认。';
    this.initError = options.initError || null;
    this.confirmGate = null;
    this.initGate = null;
    this.appId = 'unused.app.id';
    this.hideLegacyApi = options.hideLegacyApi === true;
    if (this.hideLegacyApi) this.getLegacyAppIdConflict = undefined;
  }
  async init() {
    this.initCalls++;
    if (this.initGate) await this.initGate.promise;
    if (this.initError) { this.ready = false; throw this.initError; }
    if (this.pending) { this.ready = false; throw new Error(LEGACY_CONFLICT_TEXT); }
    this.ready = true;
  }
  getLegacyAppIdConflict() {
    if (!this.pending) return null;
    return { ...this.conflict };
  }
  async confirmLegacyServiceAccountAppId(raw) {
    this.confirmCalls.push(raw);
    if (this.confirmGate) await this.confirmGate.promise;
    if (this.failuresLeft > 0) { this.failuresLeft--; throw new Error(this.failMessage); }
    if (!this.pending) throw new Error('当前没有待确认的旧版 Service Account AppID 冲突');
    if (typeof raw !== 'string' || raw.trim() === '') throw new Error('AppID 不能为空');
    this.appId = raw; this.pending = false; this.ready = true;
  }
  getAuthMode() { return 'service_account'; }
  getServiceAccountKeyId() { return this.ready ? 'LIVE_KEY_ID' : ''; }
  getServiceAccountSubAccount() { return this.ready ? 'live-sub-account' : ''; }
  getAppId() { return this.ready ? this.appId : ''; }
  hasClientSecret() { return this.ready; }
  hasHuaweiSession() { return false; } // This fixture only has a service account.
  isLoggedIn() { return this.ready; }
  getClientId() { return this.ready ? 'synthetic-oauth-client' : ''; }
  getRedirectUri() { return 'https://example.invalid/oauth/callback'; }
  getMeta() { return '0'; }
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

function makePage(auth, options = {}) {
  signingInstances.length = 0; // 每个夹具独立统计真实构造函数调用，避免跨用例累积。
  const page = new Page();
  const signing = options.signing || null;
  Object.assign(page, {
    ctx: {}, auth, signing, transport: { available: true },
    locale: options.locale || 'zh', localeMode: options.locale || 'zh',
    storageReady: options.preexistingReady === true, storageError: '',
    storageCleanupDone: false,
    accountBusy: false, accountError: '', accountMessage: '',
    importError: '', importMessage: '', error: '', message: '',
    clientIdInput: '', redirectInput: '', loggedIn: options.preexistingReady === true,
    waitingLogin: false, signingReady: options.preexistingReady === true,
    importedReady: false, signingSource: options.preexistingReady === true ? 'online' : '',
    renewalStatus: options.preexistingReady === true ? 'valid' : 'none', renewalDays: options.preexistingReady === true ? 23 : 0, renewalSource: '',
    profileExpiresAt: options.preexistingReady === true ? 1893456000000 : 0,
    authMode: 'service_account', saConfigured: options.preexistingReady === true,
    saKeyId: options.preexistingReady === true ? 'OLD_VISIBLE_KEY' : '',
    saSubAccount: options.preexistingReady === true ? 'old-visible-sub' : '',
    saAppIdInput: options.preexistingReady === true ? 'legacy.visible.app' : '',
    oauthHasSecret: options.preexistingReady === true,
    legacyConflictPending: false, legacyConflictKeyId: '', legacyConflictSubAccount: '',
    legacyConflictPreviousAppId: '', legacyConflictAppIdInput: '', legacyConflictError: '', legacyConflictMessage: '',
    busy: false, address: '127.0.0.1:8710', connectedEndpoint: '127.0.0.1:8710', connectedModel: 'SYNTHETIC_DEVICE',
    hapPath: '/memory/entry-default-signed.hap', hapName: 'entry-default-signed.hap', hapSize: 4096, installed: false, logs: [],
    connectEpoch: 0
  });
  page.log = function (line) { this.logs.push(line); };
  page.goSettings = function () { this._wentSettings = (this._wentSettings || 0) + 1; };
  page.handleSigningLog = function () {};
  page.showToast = function () {};
  return page;
}

const results = { total: 0, passed: 0, failed: 0 };
async function test(name, fn) {
  results.total++;
  try { await fn(); results.passed++; console.log('PASS ' + name); }
  catch (err) { results.failed++; console.error('FAIL ' + name + ' :: ' + (err && err.stack ? err.stack : String(err))); }
}

(async () => {
  await test('登录、设备、选包和安装按顺序出现，开发者选项独立导航，退出登录保留确认', async () => {
    const home = indexSource.slice(indexSource.indexOf('  MainPage() {'), indexSource.indexOf('  SettingsPage() {'));
    const order = ['this.HomeAccountCard()', 'this.strings().connectTitle', 'this.strings().pickTitle', 'this.strings().installTitle'].map(k => home.indexOf(k));
    assert.ok(order.every((i, n) => i >= 0 && (!n || i > order[n-1])));
    assert.ok(home.slice(order[1], order[2]).includes('if (this.deviceReady())'));
    assert.ok(indexSource.includes("pushPath({ name: 'developer' })"));
    assert.ok(indexSource.includes('this.confirmSignOut()') && indexSource.includes('sys.symbol.arrow_right_and_square'));
    assert.ok(!indexSource.includes('收起开发者选项'));
    const modulePath = path.resolve(path.dirname(indexFile), '../../module.json5');
    const skill = JSON.parse(fs.readFileSync(modulePath, 'utf8')).module.abilities[0].skills.find(s => s.uris);
    assert.ok(skill.actions.includes('ohos.want.action.viewData') && skill.entities.includes('entity.system.browsable'));
    const uri = skill.uris[0];
    const callback = fs.readFileSync(path.join(root,'apps/harmony/native/hdc_bridge/src/oauth_callback.rs'),'utf8');
    assert.ok(callback.includes(uri.scheme + '://' + uri.host + '/' + uri.path + '"'));
  });
  await test('未登录、未确认、改地址、断连、换机不打开文件选择器，同一设备回连才放行', async () => {
    const original = global.resolveInstallTarget;
    const guards = loadTsModule(path.resolve(path.dirname(indexFile), '../utils/PageGuards.ets'));
    const auth = new MemoryAuth();
    const page = makePage(auth, {preexistingReady:true});
    const hash = s => require('node:crypto').createHash('sha256').update(s).digest('hex');
    let picks = 0, reconnected = 0, active = true;
    global.resolveInstallTarget = guards.resolveInstallTarget;
    global.applyConnectResult = guards.applyConnectResult;
    global.sha256Hex = hash;
    global.formatString = stringsModule.formatString;
    global.pickHap = async () => { picks++; return {fileName:'test.hap',path:'/test.hap',size:42,sha256:'aa'}; };
    try {
      auth.hasHuaweiSession = () => active;
      auth.getMeta = () => JSON.stringify(['192.168.1.8:55555',hash('one')]);
      auth.setMeta = async () => {};
      auth.logout = async () => {active = false;};
      page.refreshSigningState = () => {page.loggedIn = active;};
      Object.assign(page,{address:'',connectedEndpoint:'',connectedModel:'',confirmedIdentity:'',hapPath:'',loginEpoch:0,accountBusy:false});
      page.transport.connect = async () => {reconnected++;return 'phone';};
      page.transport.udid = async () => 'one';
      page.transport.hapBundleName = async () => 'org.demo';
      await page.pickHapFile();
      assert.equal(picks,0);
      page.finishLogin();
      await new Promise(resolve=>setImmediate(resolve));
      assert.equal(reconnected,1);assert.equal(page.deviceReady(),true);
      page.loggedIn = false; await page.pickHapFile();
      page.loggedIn = true; page.address='192.168.1.9:55555'; await page.pickHapFile();
      page.address=page.connectedEndpoint; page.transport.udid=async()=>{throw Error('offline');};
      await page.pickHapFile();assert.equal(page.deviceReady(),false);
      assert.equal(picks,0);
      page.transport.udid=async()=>'one';await page.connect();
      await page.pickHapFile();assert.equal(picks,1);assert.equal(page.hapPath,'/test.hap');
      page.transport.udid=async()=>'two';await page.pickHapFile();
      assert.equal(picks,1);assert.equal(page.deviceReady(),false);
      await page.connect();assert.equal(page.hapPath,'');
      await page.pickHapFile();assert.equal(picks,2);
      await page.logoutHuawei();assert.equal(page.deviceReady(),false);assert.equal(page.hapPath,'');
    } finally {
      global.resolveInstallTarget=original;
      for(const k of ['sha256Hex','formatString','pickHap','applyConnectResult']) delete global[k];
    }
  });
  await test('旧历史仍可展示但点击续签缺少原包/账号绑定时零签装、零强制换材', async () => {
    const auth = new MemoryAuth();const page=makePage(auth,{preexistingReady:true});
    page.ctx={filesDir:'/synthetic'};page.recent=[{file:'hap-1-1.hap',bundle:'com.example.demo',device:'a'.repeat(64),model:'synthetic',expires:1893456000}];
    let signs=0,invalidates=0;page.signing={signAndInstall:async()=>{signs++},invalidateProfile:()=>{invalidates++}};
    await page.signAndInstall(true,page.recent[0]);
    assert.equal(signs,0);assert.equal(invalidates,0);assert.equal(page.recent.length,1);assert.match(page.error,/旧记录缺少原包或账号绑定/);assert.equal(page.busy,false);
  });
  await test('静态接线：旧主体冲突专属确认区在设置页可达，普通故障仍用原重试横幅', async () => {
    const builderStart = indexSource.indexOf('  LegacyRebindGate() {');
    assert.ok(builderStart > 0, 'LegacyRebindGate builder missing');
    const builderEnd = indexSource.indexOf('\n  @Builder', builderStart);
    assert.ok(builderEnd > builderStart);
    const builder = indexSource.slice(builderStart, builderEnd);
    for (const key of ['legacyRebindTitle', 'legacyRebindDescription', 'legacyRebindIdentityLabel', 'legacyRebindPreviousLabel', 'legacyRebindSafetyNote', 'legacyRebindAppIdLabel', 'legacyRebindAppIdPlaceholder', 'legacyRebindConfirm']) {
      assert.ok(builder.includes('this.strings().' + key), 'builder does not display ' + key);
    }
    assert.match(builder, /Text\(this\.storageError !== '' \? this\.storageError : this\.strings\(\)\.refreshFailed\)/);
    assert.match(builder, /Text\(`\$\{this\.legacyConflictKeyId\} \/ \$\{this\.legacyConflictSubAccount\}`\)/);
    assert.match(builder, /Text\(this\.legacyConflictPreviousAppId !== '' \? this\.legacyConflictPreviousAppId : '—'\)/);
    assert.ok(builder.includes('TextInput({ placeholder: this.strings().legacyRebindAppIdPlaceholder, text: this.legacyConflictAppIdInput })'));
    assert.ok(builder.includes("this.legacyConflictAppIdInput = value;"));
    assert.ok(builder.includes('.enabled(!this.accountBusy)'));
    assert.ok(builder.includes(".enabled(!this.accountBusy && this.legacyConflictAppIdInput.trim() !== '')"));
    assert.match(builder, /\.onClick\(\(\) => \{\s*this\.confirmLegacyRebind\(\);\s*\}\)/);
    assert.ok(builder.includes('Text(this.legacyConflictError)') && builder.includes('Text(this.legacyConflictMessage)'));
    const settingsStart = indexSource.indexOf('  SettingsPage() {');
    assert.ok(settingsStart > 0);
    const settings = indexSource.slice(settingsStart, indexSource.indexOf('\n  @Builder', settingsStart));
    assert.match(settings, /if \(!this\.storageReady\) \{\s*if \(this\.legacyConflictPending\) \{\s*this\.LegacyRebindGate\(\);?\s*\} else \{\s*this\.StorageGateBanner\(\);?\s*\}/);
    assert.ok(settings.includes("if (this.legacyConflictMessage !== '') {"));
    assert.equal((indexSource.match(/this\.LegacyRebindGate\(\)/g) || []).length, 1, 'dedicated gate must be wired exactly once');
    assert.match(indexSource, /private async initAccount\(\): Promise<void> \{[\s\S]*?const conflict = auth\.getLegacyAppIdConflict\(\);\s*if \(conflict !== null && conflict\.required\)[\s\S]*?this\.legacyConflictPending = true;[\s\S]*?refreshConflict\(\);/);
    assert.ok(!indexSource.includes('this.refreshLegacyConflictState') && !indexSource.includes('this.clearLegacyConflictState'), 'init 必须自包含恢复状态处理，兼容按方法名抽取 initAccount 的既有回归夹具');
    assert.ok(authSource.includes('getLegacyAppIdConflict(): LegacyAppIdConflict | null') && authSource.includes('confirmLegacyServiceAccountAppId(appIdInput: string): Promise<void>'), 'AuthService public API contract changed');
  });

  await test('中英文字符串补齐且包含主体说明、旧值仅参考、未删除材料、必填/失败/成功语义', async () => {
    const keys = ['legacyRebindTitle', 'legacyRebindDescription', 'legacyRebindIdentityLabel', 'legacyRebindPreviousLabel', 'legacyRebindSafetyNote', 'legacyRebindAppIdLabel', 'legacyRebindAppIdPlaceholder', 'legacyRebindConfirm', 'legacyRebindRequired', 'legacyRebindFailed', 'legacyRebindSuccess'];
    const zh = getStrings('zh'); const en = getStrings('en');
    for (const key of keys) { assert.equal(typeof zh[key], 'string', 'zh.' + key); assert.equal(typeof en[key], 'string', 'en.' + key); assert.ok(zh[key].trim().length > 0 && en[key].trim().length > 0, key); }
    assert.ok(zh.legacyRebindDescription.includes('Service Account') && zh.legacyRebindDescription.includes('App ID'));
    assert.ok(en.legacyRebindDescription.includes('Service Account') && en.legacyRebindDescription.includes('App ID'));
    assert.ok(zh.legacyRebindPreviousLabel.includes('仅供参考') && zh.legacyRebindPreviousLabel.includes('不会自动提交'));
    assert.ok(en.legacyRebindPreviousLabel.includes('reference only') && en.legacyRebindPreviousLabel.includes('never submitted'));
    assert.ok(zh.legacyRebindSafetyNote.includes('均未被删除') && en.legacyRebindSafetyNote.includes('not deleted'));
    assert.ok(zh.legacyRebindFailed.includes('已保留') && en.legacyRebindFailed.includes('are kept'));
    assert.ok(zh.legacyRebindSuccess.includes('可以继续') && en.legacyRebindSuccess.includes('available again'));
  });

  for (const locale of ['zh', 'en']) {
    await test('[' + locale + '] 冲突到达 UI：初始化和重试均失败关闭、仅内存 pending、不显示旧已登录或可签名', async () => {
      const auth = new MemoryAuth(); const signing = new global.SigningService({}, {}, auth); signing.recovered = true;
      const page = makePage(auth, { signing, preexistingReady: true, locale });
      signing.hasCredentials = () => true; // 即使底层对象仍报告有凭据，丢失了 UI 存储门控也不能开放签名。
      const local = getStrings(locale);
      await page.initAccount();
      assert.equal(auth.initCalls, 1); assert.equal(auth.confirmCalls.length, 0);
      const view = page.getLegacyConflictView();
      assert.equal(view.pending, true); assert.equal(view.busy, false); assert.equal(view.canConfirm, false);
      assert.equal(view.keyId, 'SYNTHETIC_KEY_ID'); assert.equal(view.subAccount, 'synthetic-sub-account'); assert.equal(view.previousAppId, 'legacy.previous.app');
      assert.equal(view.appIdInput, ''); assert.equal(view.error, ''); assert.equal(view.message, '');
      assert.equal(page.storageReady, false); assert.equal(page.storageError, LEGACY_CONFLICT_TEXT);
      assert.equal(page.signingReady, false); assert.equal(page.importedReady, false); assert.equal(page.loggedIn, false);
      assert.equal(page.saConfigured, false); assert.equal(page.saKeyId, ''); assert.equal(page.saSubAccount, ''); assert.equal(page.saAppIdInput, ''); assert.equal(page.oauthHasSecret, false);
      assert.equal(page.signingSource, ''); assert.equal(page.renewalStatus, 'none'); assert.equal(page.profileExpiresAt, 0);
      assert.equal(page.signingUsable(), false); assert.equal(page.accountSignedIn(), false);
      assert.equal(signing.hasCredentials(), true, 'guard must not rely on fake underlying signing reporting credentials');
      await page.signAndInstall(false);
      assert.equal(signing.signCalls, 0); assert.equal(page.installed, false); assert.equal(page.error, LEGACY_CONFLICT_TEXT);
      assert.equal((page._wentSettings || 0), 0);
      await page.signAndInstall(true);
      assert.equal(signing.invalidateCalls, 0); assert.equal(signing.signCalls, 0); assert.equal(page.installed, false);
      await page.retryStorage();
      assert.equal(auth.initCalls, 2); assert.equal(page.getLegacyConflictView().pending, true, '重试冲突失败仍保留待确认入口');
      assert.equal(page.storageReady, false); assert.equal(page.accountBusy, false);
      assert.ok(!JSON.stringify(view).includes('BEGIN PRIVATE KEY'));
      assert.equal(page.getLegacyConflictView().pending, true);
    });
  }

  await test('空值/纯空白不调用 Auth、不进 busy，显示必填错误；输入后门控解除', async () => {
    const auth = new MemoryAuth(); const page = makePage(auth);
    await page.initAccount();
    for (const empty of ['', '   ', '\t\n ']) {
      page.legacyConflictAppIdInput = empty;
      assert.equal(page.getLegacyConflictView().canConfirm, false);
      await page.confirmLegacyRebind();
      assert.equal(auth.confirmCalls.length, 0); assert.equal(page.accountBusy, false);
      assert.equal(page.storageReady, false); assert.equal(page.getLegacyConflictView().error, getStrings('zh').legacyRebindRequired);
      assert.equal(page.getLegacyConflictView().pending, true); assert.equal(page.getLegacyConflictView().message, '');
    }
    page.legacyConflictAppIdInput = '  real.app.id  ';
    assert.equal(page.getLegacyConflictView().canConfirm, true);
  });

  await test('确认成功：trim 后传实际输入而非旧偏好；重新 strict init/recovery 后恢复服务账号但仍要求个人登录并显示成功', async () => {
    const auth = new MemoryAuth(); const page = makePage(auth);
    await page.initAccount();
    const audit = page.getLegacyConflictView(); assert.equal(audit.previousAppId, 'legacy.previous.app'); assert.equal(audit.appIdInput, '');
    page.legacyConflictAppIdInput = '  verified.actual.app  ';
    await page.confirmLegacyRebind();
    assert.deepEqual(auth.confirmCalls, ['verified.actual.app']);
    assert.equal(auth.appId, 'verified.actual.app'); assert.notEqual(auth.appId, audit.previousAppId);
    assert.equal(auth.initCalls, 2, 'initAccount must rerun auth.init after confirmation');
    const signings = createdSignings(); assert.equal(signings.length, 1); const signing = signings[0];
    assert.equal(signing.recoveryCalls, 1, 'signing.initializeRecovery must complete before ready');
    assert.equal(page.storageReady, true); assert.equal(page.storageError, '');
    assert.equal(page.accountBusy, false);
    const view = page.getLegacyConflictView();
    assert.equal(view.pending, false); assert.equal(view.error, ''); assert.equal(view.message, getStrings('zh').legacyRebindSuccess);
    assert.equal(view.keyId, ''); assert.equal(view.subAccount, ''); assert.equal(view.previousAppId, ''); assert.equal(view.appIdInput, '');
    assert.equal(auth.getLegacyAppIdConflict(), null);
    assert.equal(page.loggedIn, false); assert.equal(page.waitingLogin, false); assert.equal(page.saConfigured, true);
    assert.equal(page.authMode, 'service_account'); assert.equal(page.saKeyId, 'LIVE_KEY_ID'); assert.equal(page.saSubAccount, 'live-sub-account'); assert.equal(page.saAppIdInput, 'verified.actual.app'); assert.equal(page.oauthHasSecret, true);
    assert.equal(page.signingSource, 'online'); assert.equal(page.signingReady, true); assert.equal(page.importedReady, false);
    assert.equal(page.renewalStatus, 'valid'); assert.equal(page.renewalDays, 23); assert.equal(page.renewalSource, 'online'); assert.equal(page.profileExpiresAt, 1893456000000);
    assert.equal(page.signingUsable(), false); assert.equal(page.accountSignedIn(), false);
    assert.equal(signing.signCalls, 0);
    await page.signAndInstall(false);
    assert.equal(signing.signCalls, 0); assert.equal(page.installed, false); assert.ok(page.error, 'service account alone must not permit installation'); assert.equal(page.busy, false);
  });

  await test('确认写入失败：错误展示在内容区，pending/实际主体/用户输入保留，不加锁可改值重试成功', async () => {
    const auth = new MemoryAuth({ confirmFailures: 1 }); const page = makePage(auth, { locale: 'en' });
    await page.initAccount();
    page.legacyConflictAppIdInput = '  first.attempt.app  ';
    await page.confirmLegacyRebind();
    assert.deepEqual(auth.confirmCalls, ['first.attempt.app']);
    assert.equal(auth.initCalls, 1, 'failed confirm must not unlock or rerun successful init');
    assert.equal(page.accountBusy, false); assert.equal(page.storageReady, false); assert.equal(page.loggedIn, false); assert.equal(page.signingReady, false); assert.equal(page.signingUsable(), false);
    let view = page.getLegacyConflictView();
    assert.equal(view.pending, true); assert.equal(view.busy, false); assert.equal(view.canConfirm, true);
    assert.equal(view.keyId, 'SYNTHETIC_KEY_ID'); assert.equal(view.subAccount, 'synthetic-sub-account'); assert.equal(view.previousAppId, 'legacy.previous.app');
    assert.equal(view.appIdInput, '  first.attempt.app  ');
    assert.equal(view.error, auth.failMessage); assert.equal(view.message, '');
    assert.equal(page.storageError, LEGACY_CONFLICT_TEXT);
    await page.signAndInstall(false); assert.equal(createdSignings().length, 0); assert.equal(page.storageReady, false);
    page.legacyConflictAppIdInput = 'retry.corrected.app';
    await page.confirmLegacyRebind();
    assert.deepEqual(auth.confirmCalls, ['first.attempt.app', 'retry.corrected.app']);
    assert.equal(auth.initCalls, 2); assert.equal(page.storageReady, true); assert.equal(page.loggedIn, false); assert.equal(page.signingUsable(), false);
    view = page.getLegacyConflictView();
    assert.equal(view.pending, false); assert.equal(view.error, ''); assert.equal(view.message, getStrings('en').legacyRebindSuccess); assert.equal(view.appIdInput, '');
    const signing = createdSignings()[0]; assert.equal(signing.recoveryCalls, 1);
    await page.signAndInstall(false); assert.equal(signing.signCalls, 0); assert.equal(page.installed, false);
  });

  await test('空错误消息失败回退本地化 legacyRebindFailed，不误报成功', async () => {
    const auth = new MemoryAuth({ confirmFailures: 1, confirmFailMessage: '' }); const page = makePage(auth);
    await page.initAccount(); page.legacyConflictAppIdInput = 'will.fail.app';
    await page.confirmLegacyRebind();
    const view = page.getLegacyConflictView();
    assert.equal(view.pending, true); assert.equal(view.error, getStrings('zh').legacyRebindFailed); assert.equal(view.message, ''); assert.equal(page.storageReady, false);
  });

  await test('确认进行中互斥：accountBusy 阻止重复点击、输入禁用且不可再确认；完成后仅实际调用一次', async () => {
    const auth = new MemoryAuth(); const page = makePage(auth);
    await page.initAccount();
    auth.confirmGate = deferred();
    page.legacyConflictAppIdInput = '  only.once.app  ';
    const first = page.confirmLegacyRebind();
    assert.equal(page.accountBusy, true);
    let view = page.getLegacyConflictView();
    assert.equal(view.busy, true); assert.equal(view.canConfirm, false); assert.equal(view.pending, true);
    assert.deepEqual(auth.confirmCalls, ['only.once.app']);
    // 模拟快速二次点击与 Enter 再次提交；busy 时 handler 必须直接返回，不入队。
    await Promise.all([page.confirmLegacyRebind(), page.confirmLegacyRebind()]);
    await page.retryStorage();
    assert.equal(page.accountBusy, true); assert.equal(auth.initCalls, 1); assert.equal(auth.confirmCalls.length, 1);
    page.legacyConflictAppIdInput = 'edited.while.busy.app';
    await page.confirmLegacyRebind();
    assert.equal(auth.confirmCalls.length, 1, 'editing while busy must not dispatch another confirm');
    auth.confirmGate.resolve();
    await first;
    assert.deepEqual(auth.confirmCalls, ['only.once.app']);
    assert.equal(auth.initCalls, 2); assert.equal(auth.appId, 'only.once.app'); assert.equal(page.accountBusy, false);
    view = page.getLegacyConflictView(); assert.equal(view.pending, false); assert.equal(view.busy, false); assert.equal(view.canConfirm, false);
    assert.equal(page.storageReady, true); assert.equal(page.signingUsable(), false);
    await page.confirmLegacyRebind(); assert.equal(auth.confirmCalls.length, 1, 'cleared pending ignores stale invocation');
  });

  await test('确认成功后若严格恢复尚未完成：保持未就绪、错误可见；恢复完成前不开放签名且可再初始化', async () => {
    const auth = new MemoryAuth(); const page = makePage(auth);
    await page.initAccount();
    auth.initGate = deferred();
    // confirm 本身立即成功，但随后的 init 被挂起：期间 accountBusy 保护且不可签装。
    page.legacyConflictAppIdInput = 'gated.init.app';
    const running = page.confirmLegacyRebind();
    // 让 confirm 的微任务完成，此时进入第二次 init 等待门。
    await Promise.resolve(); await Promise.resolve();
    assert.equal(auth.confirmCalls.length, 1); assert.equal(auth.pending, false);
    assert.equal(page.accountBusy, true); assert.equal(page.storageReady, false); assert.equal(page.signingUsable(), false); assert.equal(page.signing, null);
    await page.signAndInstall(false); assert.equal(createdSignings().length, 0);
    auth.initGate.resolve(); await running;
    assert.equal(page.storageReady, true); assert.equal(page.signingUsable(), false); assert.equal(page.accountBusy, false);
    assert.equal(createdSignings().length, 1); assert.equal(createdSignings()[0].recoveryCalls, 1);
  });

  await test('确认成功后签名恢复失败：不显示成功/可用，进入普通重试路径而非永久阻塞', async () => {
    const auth = new MemoryAuth(); const page = makePage(auth);
    await page.initAccount();
    global.SigningService = class FailingRecoverySigning extends global.SigningService {
      constructor(ctx, transport, a) { super(ctx, transport, a); this.failRecovery = new Error('签名索引恢复失败：模拟'); }
    };
    try {
      page.legacyConflictAppIdInput = 'rebind.recovery.fail.app';
      await page.confirmLegacyRebind();
    } finally { global.SigningService = Object.getPrototypeOf(global.SigningService); }
    assert.equal(auth.pending, false); assert.equal(page.accountBusy, false);
    const view = page.getLegacyConflictView(); assert.equal(view.pending, false); assert.equal(view.message, '');
    assert.equal(page.storageReady, false); assert.equal(page.storageError, '签名索引恢复失败：模拟');
    assert.equal(page.signingUsable(), false); assert.equal(page.loggedIn, false); assert.equal(page.signingReady, false);
    await page.retryStorage(); assert.equal(auth.initCalls, 3); assert.equal(page.storageReady, true); assert.equal(page.signingUsable(), false);
    assert.equal(createdSignings()[0].signCalls, 0);
  });

  await test('确认成功后的后续存储故障不残留成功提示：回到普通重试，恢复后不自动再次显示旧成功消息', async () => {
    const auth = new MemoryAuth(); const page = makePage(auth);
    await page.initAccount();
    page.legacyConflictAppIdInput = 'rebound.then.storage.fails.app';
    await page.confirmLegacyRebind();
    assert.equal(page.storageReady, true); assert.equal(page.getLegacyConflictView().message, getStrings('zh').legacyRebindSuccess);
    const original = auth.getAuthMode.bind(auth);
    auth.getAuthMode = () => { throw new Error('读取签名状态失败：模拟后续故障'); };
    try { page.refreshSigningState(); } finally { auth.getAuthMode = original; }
    assert.equal(page.storageReady, false); assert.equal(page.storageError, '读取签名状态失败：模拟后续故障');
    assert.equal(page.signingUsable(), false); assert.equal(page.signingReady, false); assert.equal(page.loggedIn, false);
    let view = page.getLegacyConflictView();
    assert.equal(view.pending, false); assert.equal(view.message, ''); assert.equal(view.canConfirm, false);
    await page.retryStorage();
    assert.equal(page.storageReady, true); assert.equal(page.signingUsable(), false);
    view = page.getLegacyConflictView(); assert.equal(view.pending, false); assert.equal(view.message, '');
    assert.equal(createdSignings().length, 1, 'retry after confirmation reuses initialized recovery, no extra pending confirmation');
  });

  await test('普通存储错误不误显示确认区：无 pending、无确认调用，原 storageError 与重试恢复保持', async () => {
    const auth = new MemoryAuth({ hasConflict: false, initError: new Error('账号偏好存储初始化失败：mock getPreferences failed') });
    const page = makePage(auth);
    await page.initAccount();
    assert.equal(page.storageReady, false); assert.equal(page.storageError, '账号偏好存储初始化失败：mock getPreferences failed');
    let view = page.getLegacyConflictView();
    assert.equal(view.pending, false); assert.equal(view.canConfirm, false); assert.equal(view.error, ''); assert.equal(view.message, '');
    assert.equal(page.loggedIn, false); assert.equal(page.signingReady, false);
    page.legacyConflictAppIdInput = 'must.not.submit.app';
    await page.confirmLegacyRebind();
    assert.equal(auth.confirmCalls.length, 0); assert.equal(page.storageReady, false); assert.equal(page.storageError, '账号偏好存储初始化失败：mock getPreferences failed');
    await page.signAndInstall(false); assert.equal(page.installed, false); assert.equal(page.storageReady, false);
    auth.initError = null;
    await page.retryStorage();
    assert.equal(page.storageReady, true); assert.equal(page.storageError, ''); assert.equal(auth.initCalls, 2);
    view = page.getLegacyConflictView(); assert.equal(view.pending, false); assert.equal(view.canConfirm, false);
    assert.equal(page.signingUsable(), false); assert.equal(page.loggedIn, false);
  });

  await test('兼容尚无冲突 API 的旧 Auth 形态：getter 异常仅按普通存储故障处理，不抛穿 UI', async () => {
    const auth = new MemoryAuth({ initError: new Error('偏好存储尚未就绪') }); auth.hideLegacyApi = true; auth.getLegacyAppIdConflict = undefined;
    const page = makePage(auth);
    await page.initAccount();
    const view = page.getLegacyConflictView();
    assert.equal(view.pending, false); assert.equal(view.canConfirm, false);
    assert.equal(page.storageReady, false); assert.equal(page.storageError, '偏好存储尚未就绪'); assert.equal(page.loggedIn, false); assert.equal(page.signingReady, false);
  });

  await test('既有重试入口仍可用：冲突初始化期间点普通重试只重读并刷新 pending，不提交旧 AppID/不触达签名', async () => {
    const auth = new MemoryAuth(); const page = makePage(auth);
    await page.initAccount();
    for (let i = 0; i < 3; i++) await page.retryStorage();
    assert.equal(auth.initCalls, 4); assert.equal(auth.confirmCalls.length, 0);
    const view = page.getLegacyConflictView(); assert.equal(view.pending, true); assert.equal(view.appIdInput, ''); assert.equal(view.error, ''); assert.equal(page.storageReady, false);
    assert.equal(page.accountBusy, false); assert.equal(createdSignings().length, 0);
  });

  console.log(`total ${results.total} passed ${results.passed} failed ${results.failed}`);
  if (results.failed > 0) process.exitCode = 1;
})().catch((err) => { console.error(err && err.stack ? err.stack : String(err)); process.exitCode = 1; });
