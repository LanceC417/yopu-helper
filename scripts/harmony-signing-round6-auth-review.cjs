// Round 6 AuthService 回归：仅合成凭据、纯内存持久态替身与故障注入；不访问真实环境/华为服务。
// 运行：node scripts/harmony-signing-round6-auth-review.cjs
'use strict'
const fs = require('node:fs')
const path = require('node:path')
let total = 0
let failed = 0
function check(ok, label, details) {
  total++
  if (!ok) failed++
  console.log((ok ? 'PASS ' : 'FAIL ') + label + (details !== undefined ? ' ' + JSON.stringify(details) : ''))
}
async function rejects(promise, pattern, label) {
  try { await promise } catch (err) {
    if (!pattern.test(String(err && err.message))) throw new Error(label + ' 错误文案不匹配: ' + err.message)
    return err
  }
  throw new Error(label + ' 应失败却成功')
}
const clone = value => JSON.parse(JSON.stringify(value))
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r }); return { promise, resolve } }
async function waitGate(entered, operation, label) {
  const state = await Promise.race([
    entered.promise.then(() => 'entered'),
    operation.then(() => 'finished', err => 'failed:' + (err && err.message))
  ])
  if (state !== 'entered') throw new Error(label + ' 未到达同步闸门: ' + state)
}
const A = { token: 'yopu_huawei_oauth_token', secret: 'yopu_huawei_client_secret', sa: 'yopu_huawei_service_account' }
const BACKUP = 'yopu_auth_tx_backup_v1'
const BIND = 'auth_binding_v1'
const SA_OLD = JSON.stringify({ key_id: 'old-key', private_key: 'SYNTH_PRIVATE_OLD_9f2a', sub_account: 'old-sub' })
const SA_NEW = JSON.stringify({ key_id: 'new-key', private_key: 'SYNTH_PRIVATE_NEW_8d31', sub_account: 'new-sub' })
const SECRET_OLD = 'SYNTH_SECRET_OLD_7a11'
const SECRET_NEW = 'SYNTH_SECRET_NEW_4c7b'
const ACCESS_OLD = 'SYNTH_ACCESS_OLD_2e91'
const REFRESH_OLD = 'SYNTH_REFRESH_OLD_5b27'
const ACCESS_NEW = 'SYNTH_ACCESS_NEW_6f03'
const REFRESH_NEW = 'SYNTH_REFRESH_NEW_0a44'
const REFRESHED = 'SYNTH_ACCESS_REFRESHED_c852'
const REFRESHED2 = 'SYNTH_ACCESS_REFRESHED2_d973'
// 合成令牌时间固定，避免测试跨整秒时 seed 与 expectation 各自调用 Date.now() 产生不同字符串。
const SYNTH_TOKEN_DEFAULT_EXPIRES_AT = 4102444800
const SYNTH_TOKEN_EXPIRED_AT = 1000000000
const tokenText = (access, refresh, expiresAt) => JSON.stringify({ accessToken: access, refreshToken: refresh, expiresAt: expiresAt !== undefined ? expiresAt : SYNTH_TOKEN_DEFAULT_EXPIRES_AT })
const OLD = { key: 'old-key', sub: 'old-sub', app: 'old-app', principal: 'sa:old-key:old-sub' }
const NEW = { key: 'new-key', sub: 'new-sub', app: 'new-app', principal: 'sa:new-key:new-sub' }
const validSA = /^[0-9a-f]{64}$/
const ts = require(require.resolve('typescript', { paths: [path.resolve('apps/desktop')] }))
const authSource = fs.readFileSync('apps/harmony/entry/src/main/ets/services/AuthService.ets', 'utf8')
const compiled = ts.transpileModule(authSource, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
const enc = new TextEncoder()
const dec = new TextDecoder()

function makeAuth(initial) {
  initial = initial || {}
  const ctl = {
    flushFail: 0, flushActions: [], updateFailFrom: 0, addFailFrom: 0, removeFailFrom: 0,
    updateCalls: 0, addCalls: 0, removeCalls: 0, flushCalls: 0, queryCalls: 0,
    assetCalls: [], jwtCalls: [], httpCalls: [], httpClients: 0, oauthStops: 0, oauthStarts: 0, linkOpened: 0,
    httpReply: null, beforeAssetWrite: null, beforeAssetQuery: null, beforeHttp: null, beforeJwt: null
  }
  const world = { durablePrefs: clone(initial.prefs || {}), workingPrefs: null, assets: new Map(Object.entries(initial.secrets || {})), cuts: [], ctl }
  world.workingPrefs = clone(world.durablePrefs)
  const snap = label => { world.cuts.push({ label, durablePrefs: clone(world.durablePrefs), assets: new Map(world.assets) }) }
  const asset = {
    Tag: { ALIAS: 'ALIAS', RETURN_TYPE: 'RETURN_TYPE', RETURN_LIMIT: 'RETURN_LIMIT', RETURN_OFFSET: 'RETURN_OFFSET', SECRET: 'SECRET', ACCESSIBILITY: 'ACCESSIBILITY' },
    ReturnType: { ALL: 'ALL', ATTRIBUTES: 'ATTRIBUTES' }, Accessibility: { DEVICE_FIRST_UNLOCKED: 1 }, ErrorCode: { NOT_FOUND: 24000002 }
  }
  const fail = (message, code) => { const err = new Error(message); if (code) err.code = code; throw err }
  const aliasOf = (q, op, record) => {
    const keys = [...q.keys()]
    record.keys = keys
    const rawAlias = q.get(asset.Tag.ALIAS)
    if (keys.length !== 1 || keys[0] !== asset.Tag.ALIAS || !(typeof rawAlias === 'string' || rawAlias instanceof Uint8Array)) {
      throw new Error('A01 参数违规：' + op + ' 条件只能包含 ALIAS 定位键，实际 ' + JSON.stringify(keys))
    }
    const aliasText = typeof rawAlias === 'string' ? rawAlias : dec.decode(rawAlias)
    record.alias = aliasText
    if (aliasText.length > 64 || /PRIVATE|ACCESS|REFRESH|SYNTH|old-key|new-key/.test(aliasText)) throw new Error('A01 参数违规：别名包含非固定凭据内容')
    return aliasText
  }
  const locator = (q, op, record) => { record.op = op; ctl.assetCalls.push(record); return aliasOf(q, op, record) }
  const api = {
    add: async attrs => {
      const record = { op: 'add', keys: [], attrsKeys: [] }; ctl.assetCalls.push(record)
      const keys = [...attrs.keys()].sort(); record.attrsKeys = keys
      if (keys.join(',') !== 'ACCESSIBILITY,ALIAS,SECRET') throw new Error('A01 参数违规：add 属性集不合法')
      const aliasRaw = attrs.get(asset.Tag.ALIAS)
      if (!(aliasRaw instanceof Uint8Array)) throw new Error('A01 参数违规：add ALIAS 非字节')
      const aliasText = aliasOf(new Map([[asset.Tag.ALIAS, aliasRaw]]), 'add', record)
      if (!(attrs.get(asset.Tag.SECRET) instanceof Uint8Array)) throw new Error('A01 参数违规：add SECRET 非字节')
      const secretBytes = attrs.get(asset.Tag.SECRET)
      if (secretBytes.byteLength < 1 || secretBytes.byteLength > 1024) throw new Error('mock: SECRET length ' + secretBytes.byteLength + ' outside 1..1024 bytes')
      const value = dec.decode(secretBytes)
      ctl.addCalls++
      if (world.assets.has(aliasText)) fail('asset add alias already exists')
      if (ctl.beforeAssetWrite) await ctl.beforeAssetWrite('add', aliasText, attrs)
      if (ctl.addFailFrom > 0 && ctl.addCalls >= ctl.addFailFrom) fail('asset add injected failure')
      world.assets.set(aliasText, value)
      snap('asset:add:' + aliasText)
    },
    update: async (q, attrs) => {
      const record = { op: 'update', keys: [], attrsKeys: [] }
      const aliasText = locator(q, 'update', record)
      const keys = [...attrs.keys()].sort(); record.attrsKeys = keys
      if (keys.join(',') !== 'SECRET') throw new Error('A01 参数违规：update 属性只能更新 SECRET，实际 ' + JSON.stringify(keys))
      if (!(attrs.get(asset.Tag.SECRET) instanceof Uint8Array)) throw new Error('A01 参数违规：update SECRET 非字节')
      const secretBytes = attrs.get(asset.Tag.SECRET)
      if (secretBytes.byteLength < 1 || secretBytes.byteLength > 1024) throw new Error('mock: SECRET length ' + secretBytes.byteLength + ' outside 1..1024 bytes')
      const value = dec.decode(secretBytes)
      ctl.updateCalls++
      if (!world.assets.has(aliasText)) fail('not found', 24000002)
      if (ctl.beforeAssetWrite) await ctl.beforeAssetWrite('update', aliasText, attrs)
      if (ctl.updateFailFrom > 0 && ctl.updateCalls >= ctl.updateFailFrom) fail('asset update injected failure')
      world.assets.set(aliasText, value)
      snap('asset:update:' + aliasText)
    },
    query: async q => {
      if (q.get(asset.Tag.RETURN_TYPE) === asset.ReturnType.ATTRIBUTES) {
        const offset = q.get(asset.Tag.RETURN_OFFSET) || 0
        const limit = q.get(asset.Tag.RETURN_LIMIT)
        if (limit < 1 || limit > 40 || !Number.isInteger(limit) || q.has(asset.Tag.ALIAS)) throw Error('invalid attribute query')
        ctl.assetCalls.push({op:'list',offset,limit,keys:[...q.keys()]})
        ctl.queryCalls++
        if (ctl.failList) throw Error('injected attribute query failure')
        return [...world.assets.keys()].slice(offset, offset + limit).map(key => new Map([[asset.Tag.ALIAS, enc.encode(key)]]))
      }
      const record = { op: 'query', keys: [], attrsKeys: [] }; ctl.assetCalls.push(record)
      const keys = [...q.keys()].sort(); record.keys = keys
      if (q.get(asset.Tag.ALIAS) === undefined || q.get(asset.Tag.RETURN_TYPE) !== asset.ReturnType.ALL || keys.join(',') !== 'ALIAS,RETURN_TYPE') {
        throw new Error('A01 参数违规：读取单条凭据必须包含 ALIAS 与 RETURN_TYPE=ALL，实际 ' + JSON.stringify(keys))
      }
      const aliasText = dec.decode(q.get(asset.Tag.ALIAS)); record.alias = aliasText
      ctl.queryCalls++
      if (ctl.beforeAssetQuery) await ctl.beforeAssetQuery(aliasText)
      if (!world.assets.has(aliasText)) fail('not found', 24000002)
      const row = new Map(); row.set(asset.Tag.SECRET, new Uint8Array(enc.encode(world.assets.get(aliasText))))
      return [row]
    },
    remove: async q => {
      const record = { op: 'remove', keys: [], attrsKeys: [] }
      const aliasText = locator(q, 'remove', record)
      ctl.removeCalls++
      if (ctl.beforeAssetWrite) await ctl.beforeAssetWrite('remove', aliasText, q)
      if (!world.assets.has(aliasText)) fail('not found', 24000002)
      if (ctl.removeFailFrom > 0 && ctl.removeCalls >= ctl.removeFailFrom) fail('asset remove injected failure')
      world.assets.delete(aliasText)
      snap('asset:remove:' + aliasText)
    }
  }
  const prefObj = {
    getSync: (k, f) => world.workingPrefs[k] !== undefined ? world.workingPrefs[k] : f,
    putSync: (k, v) => { world.workingPrefs[k] = String(v) },
    deleteSync: k => { delete world.workingPrefs[k] },
    flush: async () => {
      ctl.flushCalls++
      let action = ctl.flushActions.length > 0 ? ctl.flushActions.shift() : (ctl.flushFail > 0 ? (ctl.flushFail--, 'fail') : 'ok')
      if (action === 'fail') throw new Error('prefs flush injected failure')
      world.durablePrefs = clone(world.workingPrefs)
      if (action === 'commitThenThrow') { snap('flush:commit-then-throw'); throw new Error('prefs flush ambiguous injected failure') }
      snap('flush:commit')
    }
  }
  const http = {
    RequestMethod: { POST: 'POST', GET: 'GET' }, HttpDataType: { STRING: 'string', ARRAY_BUFFER: 'arraybuffer' },
    createHttp: () => { ctl.httpClients++; return {
      request: async (url, opt) => {
        ctl.httpCalls.push({ url: String(url), opt: opt ? { method: opt.method, header: opt.header ? clone(opt.header) : null, extraData: opt.extraData } : null, at: ctl.httpCalls.length })
        if (ctl.beforeHttp) await ctl.beforeHttp(String(url), opt)
        if (!ctl.httpReply) throw new Error('no synthetic http reply')
        return typeof ctl.httpReply === 'function' ? await ctl.httpReply(String(url), opt) : ctl.httpReply
      },
      destroy: () => {}
    } }
  }
  const mock = n => ({
    '@kit.AbilityKit': {},
    '@kit.ArkData': { preferences: { getPreferences: async () => { world.workingPrefs = clone(world.durablePrefs); return prefObj } } },
    '@kit.AssetStoreKit': { asset: Object.assign({}, asset, api) },
    '@kit.NetworkKit': { http },
    '@kit.ArkTS': { util: { TextEncoder: class { encodeInto(s) { return enc.encode(s) } }, TextDecoder: class { decodeToString(v) { return dec.decode(v) } } } },
    '@kit.CryptoArchitectureKit': {}
  }[n] || {})
  const exp = {}
  new Function('exports', 'require', compiled)(exp, mock)
  const transport = {
    oauthStop: () => { ctl.oauthStops++ },
    oauthStart: () => { ctl.oauthStarts++ },
    oauthPoll: () => 'idle',
    serviceAccountJwt: async json => {
      const key = JSON.parse(json).key_id
      ctl.jwtCalls.push(key)
      if (ctl.beforeJwt) await ctl.beforeJwt(key, json)
      return 'mock-jwt-' + key
    }
  }
  const auth = new exp.AuthService({ filesDir: '/mock', openLink: async () => { ctl.linkOpened++ } }, transport)
  return { auth, ctl, world, mod: exp }
}

function capture(world, label) { return { label, durablePrefs: clone(world.durablePrefs), assets: new Map(world.assets) } }
function coldFrom(snapshot) {
  const h = makeAuth({ prefs: clone(snapshot.durablePrefs), secrets: Object.fromEntries(snapshot.assets) })
  return h
}
function fork(h) { return coldFrom(capture(h.world, 'fork')) }
function clearObs(h) { h.ctl.jwtCalls = []; h.ctl.httpCalls = []; h.ctl.httpClients = 0; h.ctl.oauthStarts = 0; h.ctl.linkOpened = 0 }
function durableBinding(h) { const raw = h.world.durablePrefs[BIND]; return raw ? JSON.parse(raw) : null }
function prefsHaveNoPlaintext(h) {
  const raw = JSON.stringify(h.world.durablePrefs)
  return ['SYNTH_PRIVATE', 'SYNTH_SECRET', 'SYNTH_ACCESS', 'SYNTH_REFRESH'].every(marker => !raw.includes(marker))
}
async function probeSA(h, label, expected) {
  clearObs(h); h.ctl.httpReply = { responseCode: 200, result: '{}' }
  let refreshed = false, sendOK = false, error = ''
  try { refreshed = await h.auth.refreshLoginState(); await h.auth.agcSend('GET', '/mock-agc'); sendOK = true } catch (err) { error = err.message }
  const principal = h.auth.principalId(), app = h.auth.getAppId()
  const jwt = h.ctl.jwtCalls.slice()
  const reqs = h.ctl.httpCalls
  const req = reqs.length === 1 && reqs[0].opt && reqs[0].opt.header ? reqs[0].opt.header : {}
  const ok = h.auth.isStorageReady() && h.auth.isLoggedIn() && refreshed && sendOK &&
    principal === expected.principal && app === expected.app &&
    h.auth.getServiceAccountKeyId() === expected.key && h.auth.getServiceAccountSubAccount() === expected.sub &&
    jwt.length === 1 && jwt[0] === expected.key && reqs.length === 1 &&
    req.Authorization === 'Bearer mock-jwt-' + expected.key && reqs[0].url.includes('/mock-agc') && !h.world.assets.has(BACKUP)
  check(ok, label, { ready: h.auth.isStorageReady(), logged: h.auth.isLoggedIn(), principal, app, jwt, requests: reqs.length, error })
}
async function probeOAuth(h, label, expectedAccess, expectedClient) {
  clearObs(h); h.ctl.httpReply = { responseCode: 200, result: '{}' }
  let refreshed = false, sendOK = false, error = ''
  try { refreshed = await h.auth.refreshLoginState(); await h.auth.agcSend('GET', '/mock-oauth'); sendOK = true } catch (err) { error = err.message }
  const reqs = h.ctl.httpCalls
  const req = reqs.length === 1 && reqs[0].opt && reqs[0].opt.header ? reqs[0].opt.header : {}
  const ok = h.auth.isStorageReady() && h.auth.isLoggedIn() && refreshed && sendOK &&
    h.auth.getAuthMode() === 'oauth' && h.auth.getClientId() === expectedClient && reqs.length === 1 &&
    req.Authorization === 'Bearer ' + expectedAccess && req.client_id === expectedClient && reqs[0].url.includes('/mock-oauth') &&
    h.ctl.jwtCalls.length === 0 && !h.world.assets.has(BACKUP)
  check(ok, label, { ready: h.auth.isStorageReady(), logged: h.auth.isLoggedIn(), client: h.auth.getClientId(), jwt: h.ctl.jwtCalls.length, requests: reqs.length, error })
}
async function probeLocked(h, label) {
  const { auth, ctl, world } = h
  clearObs(h); ctl.httpReply = { responseCode: 200, result: {} }
  const before = { add: ctl.addCalls, update: ctl.updateCalls, remove: ctl.removeCalls, flush: ctl.flushCalls }
  const results = {}
  const status = { ready: auth.isStorageReady(), logged: auth.isLoggedIn(), principal: auth.principalId(), client: auth.getClientId(), app: auth.getAppId(), key: auth.getServiceAccountKeyId(), sub: auth.getServiceAccountSubAccount() }
  const expect = async (name, fn) => { try { await fn(); results[name] = 'UNEXPECTED_OK' } catch (err) { results[name] = /锁定|未就绪|重新初始化|重新绑定|重新登录|请先/.test(String(err.message)) ? 'rejected' : 'wrong-message' } }
  const expectSync = name => { try { auth.requireToken(); results[name] = 'UNEXPECTED_OK' } catch (err) { results[name] = /锁定|未就绪|重新初始化|重新绑定|重新登录|请先/.test(String(err.message)) ? 'rejected' : 'wrong-message' } }
  expectSync('requireToken'); await expect('ensureToken', () => auth.ensureToken());
  await expect('agcSend', () => auth.agcSend('GET', '/locked-must-not-request')); await expect('agcDownload', () => auth.agcDownload('https://synthetic.invalid/locked', '合成'))
  await expect('saveConfig', () => auth.saveConfig('locked-client', 'http://127.0.0.1:9/locked', 'SYNTH_LOCKED_SECRET')); await expect('saveAppId', () => auth.saveAppId('locked-app'))
  await expect('setAuthMode', () => auth.setAuthMode('oauth')); await expect('importServiceAccount', () => auth.importServiceAccount(SA_NEW, 'locked-new-app'))
  await expect('clearServiceAccount', () => auth.clearServiceAccount()); await expect('submitCode', () => auth.submitCode('synthetic-code')); await expect('beginLogin', () => auth.beginLogin()); await expect('logout', () => auth.logout())
  const bools = { readable: await auth.hasReadableCredentials(), configured: await auth.isServiceAccountConfigured(), refreshed: await auth.refreshLoginState() }
  const noOut = ctl.jwtCalls.length === 0 && ctl.httpCalls.length === 0 && ctl.httpClients === 0 && ctl.oauthStarts === 0 && ctl.linkOpened === 0
  const noWrites = before.add === ctl.addCalls && before.update === ctl.updateCalls && before.remove === ctl.removeCalls && before.flush === ctl.flushCalls
  const allRejected = Object.keys(results).every(k => results[k] === 'rejected')
  const ok = status.ready === false && status.logged === false && status.principal === '' && status.client === '' && status.app === '' && status.key === '' && status.sub === '' && bools.readable === false && bools.configured === false && bools.refreshed === false && allRejected && noOut && noWrites
  check(ok, label, { status, bools, rejected: Object.keys(results).filter(k => results[k] === 'rejected').length, paths: Object.keys(results).length, rejectedPaths: Object.keys(results).filter(k => results[k] !== 'rejected'), outbound: { jwt: ctl.jwtCalls.length, http: ctl.httpCalls.length, clients: ctl.httpClients, opens: ctl.linkOpened }, noWrites })
}

async function seedSA(fields) {
  const prefs = Object.assign({ service_account_key_id: 'old-key', service_account_sub_account: 'old-sub', agc_app_id: 'old-app', auth_mode: 'service_account' }, fields || {})
  const h = makeAuth({ prefs, secrets: { [A.sa]: SA_OLD } }); await h.auth.init(); return h
}
function seedOAuth(secret, token, prefsExtra) {
  const prefs = Object.assign({ oauth_client_id: 'cid-old', oauth_redirect_uri: 'http://127.0.0.1:17840/callback', auth_mode: 'oauth', agc_app_id: 'app-oauth-old' }, prefsExtra || {})
  const secrets = { [A.token]: token || tokenText(ACCESS_OLD, REFRESH_OLD), [A.secret]: secret || SECRET_OLD }
  return makeAuth({ prefs, secrets })
}
const oauthReply = { responseCode: 200, result: JSON.stringify({ access_token: ACCESS_NEW, refresh_token: REFRESH_NEW, expires_in: 3600 }) }

async function a01AndNormalTests() {
  // A01：读取单条凭据必须带 RETURN_TYPE=ALL；update/remove 只能携带 ALIAS 定位键，add 使用独立属性构造器。
  {
    const h = seedOAuth(); await h.auth.init();
    h.ctl.assetCalls.length = 0;
    await h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/new', SECRET_NEW)
    const raw = await h.auth.loadAsset(A.secret)
    const calls = h.ctl.assetCalls.slice()
    const queries = calls.filter(c => c.op === 'query')
    const updates = calls.filter(c => c.op === 'update')
    const removes = calls.filter(c => c.op === 'remove')
    const ok = raw === SECRET_NEW && queries.length > 0 && updates.length > 0 && removes.length > 0 &&
      queries.every(c => c.keys.includes('ALIAS') && c.keys.includes('RETURN_TYPE')) &&
      updates.every(c => c.keys.join(',') === 'ALIAS' && !c.keys.includes('RETURN_TYPE')) &&
      removes.every(c => c.keys.join(',') === 'ALIAS' && !c.keys.includes('RETURN_TYPE')) &&
      updates.every(c => c.attrsKeys.join(',') === 'SECRET')
    check(ok, 'A01 查询保留 RETURN_TYPE=ALL，update/remove 条件严格只用定位键（参数级 mock 断言）', { queries: queries.length, updates: updates.length, removes: removes.length, readBack: raw === SECRET_NEW })
  }
  // 首次成功导入 Service Account，重启后同主体同 JWT。
  {
    const h = makeAuth({}); await h.auth.init()
    check(h.auth.isStorageReady() && !h.auth.isLoggedIn() && h.auth.principalId() === '', '正常对照：空存储初始化就绪但未登录')
    await h.auth.importServiceAccount(SA_NEW, 'new-app')
    const rec = durableBinding(h)
    const recordOK = rec && rec.schema === 1 && rec.seq === 1 && typeof rec.nonce === 'string' && rec.mode === 'service_account' && rec.saKeyId === 'new-key' && rec.saSubAccount === 'new-sub' && rec.appId === 'new-app' && rec.sa.present === true && validSA.test(rec.sa.digest)
    const legacyOK = h.world.durablePrefs.service_account_key_id === 'new-key' && h.world.durablePrefs.service_account_sub_account === 'new-sub' && h.world.durablePrefs.agc_app_id === 'new-app' && h.world.durablePrefs.auth_mode === 'service_account'
    check(recordOK && legacyOK && h.world.assets.get(A.sa) === SA_NEW && !h.world.assets.has(BACKUP) && h.world.assets.size === 1, '成功导入：版本化绑定 seq=1、旧版偏好镜像、资产与恢复日志清理一致', { seq: rec && rec.seq, clean: !h.world.assets.has(BACKUP) })
    check(prefsHaveNoPlaintext(h) && h.world.durablePrefs[BIND].indexOf('private_key') < 0, '导入后的普通偏好仅含主体字段与内容指纹，不含私钥/凭据明文')
    await probeSA(h, '成功导入后原实例：旧主体可刷新并仅以新 key 发出一次 AGC 请求', NEW)
    const c = fork(h); await c.auth.init(); await probeSA(c, '成功导入后新实例冷启：整套新主体可认证', NEW)
  }
  // 正常 OAuth 保存配置、提交授权码、重启、登出。
  {
    const h = makeAuth({}); await h.auth.init()
    await h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW)
    check(h.auth.isStorageReady() && h.auth.hasClientSecret() && h.auth.getClientId() === 'cid-new' && h.world.assets.get(A.secret) === SECRET_NEW && durableBinding(h).seq === 1, '正常 OAuth 保存配置：secret 资产、偏好与内存一致')
    h.ctl.httpReply = oauthReply; await h.auth.submitCode('synthetic-code')
    const rec = durableBinding(h)
    check(h.auth.isLoggedIn() && h.auth.requireToken().accessToken === ACCESS_NEW && h.world.assets.get(A.token).includes(ACCESS_NEW) && rec.seq === 2 && rec.token.present && rec.mode === 'oauth' && prefsHaveNoPlaintext(h), '正常 OAuth 提交授权码：token 只存安全资产，偏好绑定新指纹', { seq: rec.seq, logged: h.auth.isLoggedIn() })
    await probeOAuth(h, '正常 OAuth 原实例使用 Bearer 新令牌且不触发 SA JWT', ACCESS_NEW, 'cid-new')
    const c = fork(h); await c.auth.init(); await probeOAuth(c, '正常 OAuth 冷启：会话/客户端/请求头保持一致', ACCESS_NEW, 'cid-new')
    await h.auth.logout()
    let requireRejected = false; try { h.auth.requireToken() } catch (err) { requireRejected = /未登录|过期/.test(err.message) }
    check(h.auth.isStorageReady() && !h.auth.isLoggedIn() && !h.world.assets.has(A.token) && h.auth.token === null && requireRejected && durableBinding(h).token.present === false && durableBinding(h).seq === 3, '正常登出：安全 token 移除、偏好撤销绑定、内存会话清空')
    const c2 = fork(h); await c2.auth.init(); clearObs(c2); let blocked = ''
    try { await c2.auth.refreshLoginState(); await c2.auth.agcSend('GET', '/after-logout') } catch (err) { blocked = err.message }
    check(!c2.auth.isLoggedIn() && /未登录|过期/.test(blocked) && c2.ctl.httpCalls.length === 0 && c2.ctl.jwtCalls.length === 0, '登出后冷启：不恢复旧令牌、不发请求', { ready: c2.auth.isStorageReady(), logged: c2.auth.isLoggedIn(), http: c2.ctl.httpCalls.length })
  }
}


async function saFailureAndCrashTests() {
  // A02 正常对照 + 外部两失败机制：单次 flush 故障整套回滚旧；回滚资产再失败锁定，重新 init/冷启只恢复旧。
  {
    const h = await seedSA(); await probeSA(h, 'A02 对照：旧 SA 正常刷新并仅用旧 key 发一次请求', OLD)
    h.ctl.flushFail = 1
    const err = await rejects(h.auth.importServiceAccount(SA_NEW, 'new-app'), /injected|flush/i, 'A02 单次 flush 故障')
    const rec = durableBinding(h)
    const rolled = h.auth.isStorageReady() && h.world.assets.get(A.sa) === SA_OLD && !h.world.assets.has(BACKUP) && h.world.durablePrefs.service_account_key_id === 'old-key' && h.world.durablePrefs.agc_app_id === 'old-app' && h.world.durablePrefs.auth_mode === 'service_account' && rec === null
    check(rolled, 'A02 单次 flush 故障：旧 SA、旧偏好镜像整套保留，未锁死且无半提交', { ready: h.auth.isStorageReady(), backup: h.world.assets.has(BACKUP) })
    await probeSA(h, 'A02 单次 flush 故障后原实例：主体/app/JWT/请求全部为旧整套', OLD)
    let c = fork(h); await c.auth.init(); await probeSA(c, 'A02 单次 flush 故障后新实例冷启：仍为旧整套', OLD)
    await h.auth.importServiceAccount(SA_NEW, 'new-app')
    const newRec = durableBinding(h)
    check(newRec && newRec.seq === 1 && h.world.assets.get(A.sa) === SA_NEW && !h.world.assets.has(BACKUP), 'A02 故障解除后同实例重提：整套新提交成功且清理恢复日志', { seq: newRec && newRec.seq, backup: h.world.assets.has(BACKUP) })
    await probeSA(h, 'A02 重提成功后原实例：全部为新整套', NEW)
    c = fork(h); await c.auth.init(); await probeSA(c, 'A02 重提成功后冷启：仍为新整套', NEW)
    check(h.ctl.assetCalls.every(call => call.op !== 'remove' || !call.keys.includes('RETURN_TYPE')) && prefsHaveNoPlaintext(h), 'A02 故障/重提路径保持 A01 定位键约束且偏好无明文凭据')
  }
  {
    const h = await seedSA(); h.ctl.flushFail = 1; h.ctl.updateFailFrom = 2
    const err = await rejects(h.auth.importServiceAccount(SA_NEW, 'new-app'), /asset update injected failure|回滚未能确认|重新初始化|重新绑定/i, 'A02 回滚再失败')
    check(!h.auth.isStorageReady() && /重新初始化|重新绑定|重新导入/.test(err.message), 'A02 回滚再失败：立即锁定并给出重新初始化/重新绑定明确指引', { ready: h.auth.isStorageReady() })
    await probeLocked(h, 'A02 锁定后所有使用路径：ready/logged=false，零 JWT/零 HTTP/零缓存或浏览器/零写入')
    const lockCut = capture(h.world, 'A02-lock')
    h.ctl.flushFail = 0; h.ctl.updateFailFrom = 0
    await h.auth.init(); await probeSA(h, 'A02 解除故障后原实例重新 init：恢复日志完整还原旧整套', OLD)
    const c1 = fork(h); await c1.auth.init(); await probeSA(c1, 'A02 恢复后的新实例冷启：旧整套可认证', OLD)
    const c2 = coldFrom(lockCut); await c2.auth.init(); await probeSA(c2, 'A02 锁定瞬间持久态（部分回滚）冷启：只收敛到旧整套', OLD)
    await h.auth.importServiceAccount(SA_NEW, 'new-app'); await probeSA(h, 'A02 重新绑定：锁定恢复后可重新导入新 SA 并正常使用', NEW)
  }
  {
    const h = await seedSA(); h.ctl.flushFail = 2
    await rejects(h.auth.importServiceAccount(SA_NEW, 'new-app'), /flush injected failure|回滚未能确认|重新初始化|重新绑定/i, '两次 flush 连续故障')
    check(!h.auth.isStorageReady() && h.world.durablePrefs.auth_mode === 'service_account' && h.world.durablePrefs.agc_app_id === 'old-app' && h.world.assets.has(BACKUP), '连续两次 flush 故障：偏好回滚未确认即锁定且保留恢复日志', { ready: h.auth.isStorageReady(), backup: h.world.assets.has(BACKUP) })
    const lockCut = capture(h.world, 'double-flush-lock')
    h.ctl.flushFail = 0; await h.auth.init(); await probeSA(h, '连续 flush 故障解除后原实例重试：收敛旧整套', OLD)
    const c = coldFrom(lockCut); await c.auth.init(); await probeSA(c, '连续 flush 故障快照冷启：持久偏好旧 + 资产新时依日志还原旧整套', OLD)
  }
  // 真实持久态截点强杀：每次资产系统写/flush 提交持久化后立即截取，全新实例无故障注入冷启。
  {
    const h = await seedSA(); h.world.cuts.length = 0
    await h.auth.importServiceAccount(SA_NEW, 'new-app')
    const cuts = h.world.cuts.slice().map(c => ({ label: c.label, durablePrefs: clone(c.durablePrefs), assets: new Map(c.assets) }))
    const labels = cuts.map(c => c.label)
    const needed = ['asset:add:' + BACKUP, 'asset:update:' + A.sa, 'flush:commit', 'asset:remove:' + BACKUP]
    check(needed.every(x => labels.includes(x)), '系统写截点覆盖：恢复日志写入 → active 凭据改写 → 偏好 flush 提交 → 清理日志', { labels })
    for (const cut of cuts) {
      const expected = cut.label === 'flush:commit' || cut.label === 'asset:remove:' + BACKUP ? NEW : OLD
      const c = coldFrom(cut);
      try { await c.auth.init(); await probeSA(c, '强杀冷启切点[' + cut.label + ']：整套 ' + (expected === NEW ? '新' : '旧'), expected) } catch (err) { check(false, '强杀冷启切点[' + cut.label + '] 不应抛错', { error: err.message }) }
    }
  }
  {
    const h = await seedSA(); h.world.cuts.length = 0; h.ctl.flushFail = 1; h.ctl.updateFailFrom = 2
    await rejects(h.auth.importServiceAccount(SA_NEW, 'new-app'), /injected|回滚/i, '双失败截点采集')
    const cuts = h.world.cuts.slice().map(c => ({ label: c.label, durablePrefs: clone(c.durablePrefs), assets: new Map(c.assets) }))
    check(cuts.length >= 2 && cuts.some(c => c.label === 'asset:update:' + A.sa), '双失败过程中持续截取部分写入的持久态（非只模拟异常）', { cuts: cuts.map(c => c.label) })
    for (const cut of cuts) {
      const c = coldFrom(cut);
      try { await c.auth.init(); await probeSA(c, '双失败持久态冷启切点[' + cut.label + ']：仍收敛到旧整套，绝不混用新 SA', OLD) } catch (err) { check(false, '双失败冷启切点[' + cut.label + '] 不应抛错', { error: err.message }) }
    }
  }
}



function probeOAuthConfig(h, label, expected) {
  const a = h.auth, w = h.world
  let requireOK = false
  try { requireOK = expected.token ? a.requireToken().accessToken === expected.access : a.requireToken() && false } catch (err) { requireOK = !expected.token && /未登录|过期/.test(err.message) }
  const ok = a.isStorageReady() && a.getAuthMode() === 'oauth' && a.getClientId() === expected.client && a.hasClientSecret() === expected.secretPresent &&
    (expected.assetSecret === undefined || w.assets.get(A.secret) === expected.assetSecret) && (expected.assetSecret === undefined || a.clientSecret === expected.assetSecret) &&
    a.isLoggedIn() === expected.logged && requireOK && (expected.token ? w.assets.get(A.token) === expected.tokenRaw : !w.assets.has(A.token)) && !w.assets.has(BACKUP)
  check(ok, label, { ready: a.isStorageReady(), logged: a.isLoggedIn(), client: a.getClientId(), hasSecret: a.hasClientSecret(), tokenAsset: w.assets.has(A.token), backup: w.assets.has(BACKUP) })
}
function oauthOldExpectation(extra) { return Object.assign({ client: 'cid-old', secretPresent: true, assetSecret: SECRET_OLD, logged: true, token: true, tokenRaw: tokenText(ACCESS_OLD, REFRESH_OLD), access: ACCESS_OLD }, extra || {}) }

async function oauthCredentialAndFailureTests() {
  // 同身份更新 secret：撤旧 token + 换 secret 两资产，单次 flush 故障回滚整套旧，解除后可整套新。
  {
    const h = seedOAuth(); await h.auth.init(); await probeOAuth(h, 'OAuth 凭据对照：旧 secret 旧令牌可认证', ACCESS_OLD, 'cid-old')
    h.ctl.flushFail = 1
    await rejects(h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW), /injected|flush/i, 'OAuth 多资产单次 flush 故障')
    probeOAuthConfig(h, 'OAuth 单次 flush 故障原实例：旧 client/secret/token 整套保留、未锁', oauthOldExpectation())
    let c = fork(h); await c.auth.init(); await probeOAuth(c, 'OAuth 单次 flush 故障冷启：旧凭据整套仍可认证', ACCESS_OLD, 'cid-old')
    await h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW)
    const rec = durableBinding(h)
    probeOAuthConfig(h, 'OAuth 同身份换 secret 重新保存成功：旧 token 撤销、新 secret 可读且绑定已提交', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
    check(rec && rec.seq === 1 && rec.secret.present && rec.token.present === false && !h.world.assets.has(A.token) && h.auth.token === null && h.auth.oauthSessionId === '', 'OAuth 换 secret：提交代际推进且内存旧 session 清除，旧令牌不得挂新 secret', { seq: rec && rec.seq })
    c = fork(h); await c.auth.init(); probeOAuthConfig(c, 'OAuth 新 secret 冷启：未重新登录前不可认证、无旧 token 恢复', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
    h.ctl.httpReply = oauthReply; await h.auth.submitCode('synthetic-code'); await probeOAuth(h, 'OAuth 新 secret 重新登录：Bearer 新令牌只配新 client', ACCESS_NEW, 'cid-new')
    c = fork(h); await c.auth.init(); await probeOAuth(c, 'OAuth 重新登录后冷启：新整套一致', ACCESS_NEW, 'cid-new')
    check(prefsHaveNoPlaintext(h) && h.ctl.assetCalls.every(call =>
      call.op === 'query' || call.op === 'list' || !call.keys.includes('RETURN_TYPE')),
    'OAuth 回滚与恢复全程偏好无明文、写条件不含 RETURN_TYPE')
  }
  // 多资产回滚期间 secret 已新、token 已回旧，随后 secret 回滚失败：锁定并保留日志，冷启也只收敛旧整套。
  {
    const h = seedOAuth(); await h.auth.init(); h.world.cuts.length = 0; h.ctl.flushFail = 1; h.ctl.updateFailFrom = 2
    await rejects(h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW), /asset update injected failure|回滚未能确认|重新初始化|重新绑定/i, 'OAuth 多资产回滚再失败')
    const partial = h.world.assets.get(A.sa) === undefined && h.world.assets.get(A.token) === tokenText(ACCESS_OLD, REFRESH_OLD) && h.world.assets.get(A.secret) === SECRET_NEW && h.world.assets.has(BACKUP)
    check(!h.auth.isStorageReady() && partial, 'OAuth 回滚再失败：token 已回旧而 secret 仍新、偏好旧，立即锁定且不误报整套回滚', { ready: h.auth.isStorageReady(), tokenOld: h.world.assets.get(A.token) === tokenText(ACCESS_OLD, REFRESH_OLD), secretNew: h.world.assets.get(A.secret) === SECRET_NEW })
    await probeLocked(h, 'OAuth 多资产回滚失败锁定：禁止新 secret 配旧 token 的混用认证及一切出站')
    const lockCut = capture(h.world, 'oauth-multi-lock')
    const cuts = h.world.cuts.slice().map(c => ({ label: c.label, durablePrefs: clone(c.durablePrefs), assets: new Map(c.assets) }))
    const labels = cuts.map(c => c.label)
    check(['asset:add:' + BACKUP, 'asset:update:' + A.secret, 'asset:remove:' + A.token, 'asset:add:' + A.token, 'flush:commit'].every(x => labels.includes(x)) && !labels.includes('asset:update:' + A.secret + ':restored'), 'OAuth 多资产失败过程截取真实持久态：日志 → 写新 secret → 撤 token → 偏好补偿 → 回滚中恢复旧 token 而 secret 回滚失败', { labels })
    for (const cut of cuts) { const cc = coldFrom(cut); await cc.auth.init(); probeOAuthConfig(cc, 'OAuth 双失败持久态冷启切点[' + cut.label + ']：整套旧（旧 token+旧 secret+cid-old）', oauthOldExpectation()) }
    h.ctl.flushFail = 0; h.ctl.updateFailFrom = 0; await h.auth.init();
    probeOAuthConfig(h, 'OAuth 双失败解除后原实例 re-init：整套还原旧 token+secret+client', oauthOldExpectation())
    let c = fork(h); await c.auth.init(); await probeOAuth(c, 'OAuth 双失败恢复后冷启：旧整套可认证', ACCESS_OLD, 'cid-old')
    c = coldFrom(lockCut); await c.auth.init(); probeOAuthConfig(c, 'OAuth 锁定瞬间持久态冷启：收敛旧整套而非混搭', oauthOldExpectation())
    await h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW); probeOAuthConfig(h, 'OAuth 锁定恢复后可重新绑定配置：整套切到新 client/secret 且旧 token 撤销', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
  }
  // 多资产正常提交的每个强杀截点：日志/撤 token/写 secret 后都还是旧整套；偏好 commit 后是新配置整套且旧 token 已撤。
  {
    const h = seedOAuth(); await h.auth.init(); h.world.cuts.length = 0
    await h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW)
    const cuts = h.world.cuts.slice().map(c => ({ label: c.label, durablePrefs: clone(c.durablePrefs), assets: new Map(c.assets) }))
    const labels = cuts.map(c => c.label)
    const needed = ['asset:add:' + BACKUP, 'asset:remove:' + A.token, 'asset:update:' + A.secret, 'flush:commit', 'asset:remove:' + BACKUP]
    check(needed.every(x => labels.includes(x)), 'OAuth 多资产正常事务截取全部系统写与 flush 提交点', { labels })
    for (const cut of cuts) {
      const cc = coldFrom(cut); await cc.auth.init()
      const flushAt = cuts.findIndex(x => x.label === 'flush:commit')
      // 分片恢复日志的提交后清理（清理标记/分片/规范清单）均发生在偏好已持久提交之后，整套应属于新配置。
      if (flushAt >= 0 && cuts.indexOf(cut) >= flushAt) probeOAuthConfig(cc, 'OAuth 正常强杀切点[' + cut.label + ']：整套新配置（新 secret/新 client，旧 token 已撤）', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
      else probeOAuthConfig(cc, 'OAuth 正常强杀切点[' + cut.label + ']：整套旧凭据（旧 token+旧 secret+cid-old）', oauthOldExpectation())
    }
  }
  // 模糊 flush 故障：flush 已落盘但抛错，当前实例回滚旧；若恰在持久 commit 后强杀，冷启动识别整套新。
  {
    const h = seedOAuth(); await h.auth.init(); h.ctl.flushActions = ['commitThenThrow']
    await rejects(h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW), /ambiguous|injected/i, 'OAuth flush 已提交但抛回错误')
    probeOAuthConfig(h, 'OAuth flush 提交后抛错：原实例以快照整套补偿回旧，且不永久锁死', oauthOldExpectation())
    const cut = h.world.cuts.find(c => c.label === 'flush:commit-then-throw')
    check(!!cut, '模糊 flush 在持久提交瞬间留有可观测截点')
    if (cut) { const cc = coldFrom(cut); await cc.auth.init(); probeOAuthConfig(cc, '模糊 flush 提交瞬间强杀冷启：依已提交偏好与日志整套收敛到新配置', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false }) }
  }
}

async function oauthRefreshTests() {
  const expiredText = () => tokenText(ACCESS_OLD, REFRESH_OLD, SYNTH_TOKEN_EXPIRED_AT)
  const refreshedReply = (access) => ({ responseCode: 200, result: JSON.stringify({ access_token: access, refresh_token: REFRESH_NEW, expires_in: 3600 }) })
  const refreshOk = h => {
    const calls = h.ctl.httpCalls.slice(); const c = calls.length === 1 ? calls[0] : null
    const body = c && c.opt ? String(c.opt.extraData || '') : ''
    return c !== null && c.url === 'https://oauth-login.cloud.huawei.com/oauth2/v3/token' && body.includes('grant_type=refresh_token') && body.includes('client_id=cid-new') && body.includes('refresh_token=' + REFRESH_OLD) && body.includes('client_secret=' + SECRET_NEW)
  }
  {
    const h = seedOAuth(SECRET_NEW, expiredText(), { oauth_client_id: 'cid-new' }); await h.auth.init()
    probeOAuthConfig(h, 'OAuth 续期对照：过期令牌仍可读、未续期前不可作为有效响应', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: true, token: true, tokenRaw: expiredText(), access: ACCESS_OLD })
    h.ctl.httpReply = refreshedReply(REFRESHED); const t = await h.auth.ensureToken()
    const rec = durableBinding(h)
    const ok = t.accessToken === REFRESHED && refreshOk(h) && h.world.assets.get(A.token).includes(REFRESHED) && rec && rec.seq === 1 && rec.token.present && rec.secret.present && !h.world.assets.has(BACKUP) && prefsHaveNoPlaintext(h)
    check(ok, 'OAuth 续期成功：以旧 refresh/client 凭据换取新令牌，安全资产与偏好指纹同提交更新', { seq: rec && rec.seq, calls: h.ctl.httpCalls.length })
    await probeOAuth(h, 'OAuth 续期成功后原实例：Bearer 新 access 且无需再次续期', REFRESHED, 'cid-new')
    const c = fork(h); await c.auth.init(); await probeOAuth(c, 'OAuth 续期成功后冷启：读取新 access/refresh 整套', REFRESHED, 'cid-new')
  }
  {
    const h = seedOAuth(SECRET_NEW, expiredText(), { oauth_client_id: 'cid-new' }); await h.auth.init(); h.ctl.flushFail = 1; h.ctl.httpReply = refreshedReply(REFRESHED)
    await rejects(h.auth.ensureToken(), /injected|flush/i, 'OAuth 续期 flush 故障')
    const ok = h.auth.isStorageReady() && h.world.assets.get(A.token) === expiredText() && h.auth.token && h.auth.token.accessToken === ACCESS_OLD && h.auth.token.expiresAt < Math.floor(Date.now() / 1000) && durableBinding(h) === null && !h.world.assets.has(BACKUP)
    check(ok, 'OAuth 续期 flush 故障：安全资产与内存仍为旧令牌，未提前写新 access，未锁死', { ready: h.auth.isStorageReady(), backup: h.world.assets.has(BACKUP) })
    h.ctl.flushFail = 0; h.ctl.httpReply = refreshedReply(REFRESHED2); const t = await h.auth.ensureToken()
    const rec = durableBinding(h)
    check(t.accessToken === REFRESHED2 && h.world.assets.get(A.token).includes(REFRESHED2) && rec && rec.seq === 1 && !h.world.assets.has(BACKUP), 'OAuth 续期单次故障后重试成功：提交新续期结果且清除恢复日志', { seq: rec && rec.seq })
    await probeOAuth(h, 'OAuth 续期重试成功后原实例：使用 REFRESHED2', REFRESHED2, 'cid-new')
    const c = fork(h); await c.auth.init(); await probeOAuth(c, 'OAuth 续期重试成功后冷启：一致', REFRESHED2, 'cid-new')
  }
  {
    const h = seedOAuth(SECRET_NEW, expiredText(), { oauth_client_id: 'cid-new' }); await h.auth.init(); h.ctl.flushFail = 1; h.ctl.updateFailFrom = 2; h.ctl.httpReply = refreshedReply(REFRESHED)
    await rejects(h.auth.ensureToken(), /asset update injected failure|回滚未能确认|重新初始化|重新绑定/i, 'OAuth 续期回滚再失败')
    check(!h.auth.isStorageReady() && h.world.assets.get(A.token).includes(REFRESHED) && h.world.assets.has(BACKUP) && h.auth.token === null, 'OAuth 续期回滚再失败：新 access 部分留存但立即锁定、内存旧会话撤销', { ready: h.auth.isStorageReady(), backup: h.world.assets.has(BACKUP) })
    await probeLocked(h, 'OAuth 续期回滚失败锁定：不得用部分新令牌发请求或本地缓存命中')
    const lockCut = capture(h.world, 'oauth-refresh-lock')
    h.ctl.flushFail = 0; h.ctl.updateFailFrom = 0; await h.auth.init()
    const restoredOld = h.world.assets.get(A.token) === expiredText() && h.auth.isStorageReady() && h.auth.getClientId() === 'cid-new' && h.auth.getAuthMode() === 'oauth'
    check(restoredOld, 'OAuth 续期双失败解除后 re-init：资产严格还原旧 refresh 令牌（非半新半旧）', { restored: restoredOld, backup: h.world.assets.has(BACKUP) })
    h.ctl.httpReply = refreshedReply(REFRESHED); clearObs(h); const t = await h.auth.ensureToken();
    const usedOldRefresh = h.ctl.httpCalls.length === 1 && String(h.ctl.httpCalls[0].opt.extraData || '').includes('refresh_token=' + REFRESH_OLD)
    check(t.accessToken === REFRESHED && usedOldRefresh, 'OAuth 续期恢复旧凭据后：用旧 refresh 成功换新，证明回滚的是可恢复整套旧', { usedOldRefresh })
    await probeOAuth(h, 'OAuth 续期恢复并重新续期后原实例：一致可用', REFRESHED, 'cid-new')
    const cold = coldFrom(lockCut); await cold.auth.init(); const coldOld = cold.world.assets.get(A.token) === expiredText() && cold.auth.isStorageReady();
    check(coldOld, 'OAuth 续期锁定瞬间持久态冷启：先收敛到旧 refresh 令牌', { restored: coldOld })
    cold.ctl.httpReply = refreshedReply(REFRESHED2); clearObs(cold); const tc = await cold.auth.ensureToken(); const coldUsedOld = cold.ctl.httpCalls.length === 1 && String(cold.ctl.httpCalls[0].opt.extraData || '').includes('refresh_token=' + REFRESH_OLD);
    check(tc.accessToken === REFRESHED2 && coldUsedOld && !cold.world.assets.has(BACKUP), 'OAuth 续期锁定态冷启恢复后：以旧 refresh 正常续期并提交', { usedOldRefresh: coldUsedOld })
    await probeOAuth(cold, 'OAuth 续期冷启恢复并续期后：一致可用', REFRESHED2, 'cid-new')
  }
}

async function compatibilityAndIntegrityTests() {
  const SA_OLD_DIFF_SUB = JSON.stringify({ key_id: 'old-key', private_key: 'SYNTH_PRIVATE_OLD_9f2a', sub_account: 'old-sub-2' })
  const rawLegacySA = fields => makeAuth({ prefs: Object.assign({ service_account_key_id: 'old-key', service_account_sub_account: 'old-sub', agc_app_id: 'old-app', auth_mode: 'service_account' }, fields || {}), secrets: { [A.sa]: SA_OLD } })
  // 旧版本合法数据：无绑定元数据时仅按实际安全凭据和一致的旧偏好合成 seq=0；首次版本化提交才写元数据。
  {
    const h = await seedSA(); await probeSA(h, '旧数据兼容：合法旧版 SA（无绑定元数据）仍按旧 key/sub/app 正常认证', OLD)
    const first = durableBinding(h) === null && prefsHaveNoPlaintext(h)
    await h.auth.saveAppId('old-app-2')
    const rec = durableBinding(h)
    check(first && rec && rec.seq === 1 && rec.saKeyId === 'old-key' && rec.saSubAccount === 'old-sub' && rec.appId === 'old-app-2' && rec.sa.present && h.world.assets.get(A.sa) === SA_OLD && !h.world.assets.has(BACKUP),
      '旧数据首次版本化偏好提交：seq=1 持久化旧身份指纹，应用新 appId 且不重写安全凭据', { seq: rec && rec.seq, first })
    await probeSA(h, '旧数据升级后原实例：旧主体可用', Object.assign({}, OLD, { app: 'old-app-2' }))
    const c = fork(h); await c.auth.init(); await probeSA(c, '旧数据升级后冷启：版本化记录与旧镜像一致', Object.assign({}, OLD, { app: 'old-app-2' }))
  }
  {
    const h = seedOAuth(); await h.auth.init()
    const first = durableBinding(h) === null
    await probeOAuth(h, '旧数据兼容：合法旧版 OAuth（无绑定元数据）正常 Bearer', ACCESS_OLD, 'cid-old')
    const afterProbe = durableBinding(h) === null
    await h.auth.saveAppId('app-oauth-upgraded'); const rec = durableBinding(h)
    check(first && afterProbe && rec && rec.seq === 1 && rec.mode === 'oauth' && rec.token.present && rec.secret.present && rec.appId === 'app-oauth-upgraded' && prefsHaveNoPlaintext(h),
      '旧版 OAuth 首次版本化提交：只记录旧内容的 SHA 指纹，不暴露明文且 seq=1', { seq: rec && rec.seq })
    const c = fork(h); await c.auth.init(); await probeOAuth(c, '旧版 OAuth 升级后冷启：原旧 token/secret 仍整套可用', ACCESS_OLD, 'cid-old')
  }
  // 旧版元数据不完整或归属矛盾：不得选一边猜主体，锁定等待人工确认/重新导入。
  {
    const conflictCases = [
      { name: '仅 key 变化', fields: { service_account_key_id: 'wrong-key' } },
      { name: '仅 sub 变化', fields: { service_account_sub_account: 'wrong-sub' } },
      { name: 'key/sub 同时变化', fields: { service_account_key_id: 'wrong-key', service_account_sub_account: 'wrong-sub' } }
    ]
    let h = null
    for (const cc of conflictCases) {
      const probe = rawLegacySA(cc.fields); const beforePrefs = clone(probe.world.durablePrefs)
      probe.ctl.httpReply = { responseCode: 200, result: '{}' }
      await rejects(probe.auth.init(), /旧版 Service Account|不一致|确认 AppID|重新绑定/, '旧版主体冲突(' + cc.name + ')：拒绝初始化自动拼旧 AppID')
      const pending = probe.auth.getLegacyAppIdConflict()
      const stateOK = !probe.auth.isStorageReady() && !probe.auth.isLoggedIn() && probe.auth.principalId() === '' && probe.auth.getAppId() === '' && probe.auth.getServiceAccountKeyId() === '' && probe.auth.getServiceAccountSubAccount() === ''
      const preserved = JSON.stringify(probe.world.durablePrefs) === JSON.stringify(beforePrefs) && probe.world.durablePrefs[BIND] === undefined && probe.world.assets.get(A.sa) === SA_OLD && probe.world.assets.size === 1
      const noOutbound = probe.ctl.jwtCalls.length === 0 && probe.ctl.httpCalls.length === 0
      check(stateOK && pending && pending.required === true && pending.keyId === 'old-key' && pending.subAccount === 'old-sub' && pending.previousAppId === 'old-app' && preserved && noOutbound,
        '旧版主体冲突(' + cc.name + ')：明确拒绝且待确认仅含实际主体/旧 AppID，不写旧偏好/不删 SA/零 JWT 零 HTTP', { pending, ready: probe.auth.isStorageReady(), jwt: probe.ctl.jwtCalls.length, http: probe.ctl.httpCalls.length })
      await probeLocked(probe, '旧版主体冲突(' + cc.name + ')锁定：所有使用路径拒绝且保留待确认状态')
      check(probe.auth.getLegacyAppIdConflict() && probe.auth.getLegacyAppIdConflict().keyId === 'old-key', '旧版主体冲突(' + cc.name + ')：锁定/使用路径拒绝不清除内存待确认入口')
      if (cc.name === '仅 key 变化') h = probe
    }
    // 显式人工确认：空输入/身份已变化/偏好 flush 失败均恢复旧偏好并保留待确认，重试成功且保留原 SA。
    await rejects(h.auth.confirmLegacyServiceAccountAppId('   '), /AppID 不能为空|不能为空/, '人工确认空 AppID 被拒绝')
    check(h.auth.getLegacyAppIdConflict() !== null && !h.auth.isStorageReady(), '人工确认空输入不消费待确认状态')
    const stalePrefs = clone(h.world.durablePrefs)
    const oldSA = h.world.assets.get(A.sa)
    h.world.assets.set(A.sa, SA_NEW)
    await rejects(h.auth.confirmLegacyServiceAccountAppId('confirmed-app'), /安全凭据已变化|重新初始化/, '人工确认前检测安全凭据实际身份已变化')
    check(!h.auth.isStorageReady() && JSON.stringify(h.world.durablePrefs) === JSON.stringify(stalePrefs) && h.auth.getLegacyAppIdConflict() && h.auth.getLegacyAppIdConflict().keyId === 'old-key', '确认时实际身份变化：不写偏好且保留待确认')
    h.world.assets.set(A.sa, oldSA)
    h.ctl.flushFail = 1
    await rejects(h.auth.confirmLegacyServiceAccountAppId('confirmed-app'), /保存确认的 AppID 失败|injected|已恢复旧偏好/, '人工确认偏好 flush 失败：恢复旧偏好并保留可重试状态')
    check(!h.auth.isStorageReady() && !h.auth.isLoggedIn() && JSON.stringify(h.world.durablePrefs) === JSON.stringify(stalePrefs) && h.world.durablePrefs[BIND] === undefined && h.auth.getLegacyAppIdConflict() !== null && h.world.assets.get(A.sa) === oldSA && h.world.assets.size === 1, '人工确认 flush 失败：旧偏好/SA 完整保留、无绑定泄漏、待确认仍可达')
    await probeLocked(h, '人工确认失败后仍锁定：无 JWT/HTTP/缓存命中')
    await h.auth.confirmLegacyServiceAccountAppId('  confirmed-app  ')
    const fixed = durableBinding(h)
    check(h.auth.isStorageReady() && h.auth.isLoggedIn() && h.auth.getLegacyAppIdConflict() === null && h.auth.getAppId() === 'confirmed-app' && h.auth.getServiceAccountKeyId() === 'old-key' && h.auth.getServiceAccountSubAccount() === 'old-sub' && fixed && fixed.seq === 1 && fixed.appId === 'confirmed-app' && fixed.saKeyId === 'old-key' && fixed.saSubAccount === 'old-sub' && fixed.sa.present && h.world.assets.get(A.sa) === oldSA && h.world.assets.size === 1 && prefsHaveNoPlaintext(h), '人工确认成功：仅写版本化绑定/旧偏好镜像，保留原 SA、确认新 AppID、待确认清除', { seq: fixed && fixed.seq, assets: [...h.world.assets.keys()] })
    await probeSA(h, '人工确认后原实例：以实际 old-key/old-sub 主体和确认的 AppID 正常认证一次', Object.assign({}, OLD, { app: 'confirmed-app' }))
    let cfix = fork(h); await cfix.auth.init(); await probeSA(cfix, '人工确认后冷启：确认的 AppID 与真实主体持久一致', Object.assign({}, OLD, { app: 'confirmed-app' }))
    await rejects(h.auth.confirmLegacyServiceAccountAppId('another-app'), /没有待确认|无需确认/, '已确认绑定后再次确认：幂等拒绝且不改已提交 AppID')
    check(durableBinding(h).appId === 'confirmed-app' && h.auth.getAppId() === 'confirmed-app', '已确认后重复确认不篡改绑定')
    h = rawLegacySA({ service_account_key_id: '' })
    await rejects(h.auth.init(), /不完整|无法确认|重新初始化|重新绑定/, '旧数据损坏：真实 SA 存在但偏好缺少 key_id')
    await probeLocked(h, '旧数据缺少归属声明锁定：不忽略缺失字段')
    const prefs = { service_account_key_id: 'old-key', service_account_sub_account: 'old-sub', agc_app_id: 'old-app', auth_mode: 'service_account' }
    h = makeAuth({ prefs, secrets: {} })
    await rejects(h.auth.init(), /缺失|无法确认|重新初始化|重新绑定/, '旧数据损坏：偏好声明已导入 SA 但安全凭据缺失')
    check(!h.auth.isStorageReady(), '声明与安全资产缺失矛盾：锁定'); await probeLocked(h, '旧数据资产缺失锁定：所有使用路径拒绝')
  }
  // 版本化记录存在时必须是 schema1 且 seq>=1；损坏、降级篡改/无日志 active 改写均 fail closed。
  {
    const base = makeAuth({}); await base.auth.init(); await base.auth.importServiceAccount(SA_NEW, 'new-app')
    const rec = durableBinding(base)
    const seqZero = clone(rec); seqZero.seq = 0; seqZero.nonce = 'legacy'
    let prefs = clone(base.world.durablePrefs); prefs[BIND] = JSON.stringify(seqZero)
    let h = makeAuth({ prefs, secrets: { [A.sa]: SA_NEW } })
    await rejects(h.auth.init(), /损坏|版本|重新初始化|重新绑定/, '版本化绑定 seq=0 降级伪造：拒绝当作已提交')
    check(!h.auth.isStorageReady(), '版本化 seq=0 伪造：不进入就绪态'); await probeLocked(h, '版本化 seq=0 锁定：零出站零写入')
    prefs = clone(base.world.durablePrefs); prefs[BIND] = '{broken-json'
    h = makeAuth({ prefs, secrets: { [A.sa]: SA_NEW } })
    await rejects(h.auth.init(), /损坏|版本|重新初始化|重新绑定/, '版本化绑定损坏 JSON：拒绝从 active 猜主体')
    await probeLocked(h, '版本化绑定损坏锁定：即便 active 看似合法也不静态放行')
    prefs = clone(base.world.durablePrefs); prefs[BIND] = JSON.stringify(Object.assign(clone(rec), { schema: 2 }))
    h = makeAuth({ prefs, secrets: { [A.sa]: SA_NEW } })
    await rejects(h.auth.init(), /损坏|版本|重新初始化|重新绑定/, '版本化绑定未知 schema=2：拒绝降级解释')
    await probeLocked(h, '未知 schema 锁定：所有使用路径零出站零写入')
    // 合法持久绑定下 active 被替换为另一主体：无恢复日志，不允许继续使用，也不能猜旧/新。
    const tampered = coldFrom(capture(base.world, 'tampered-persisted'))
    tampered.world.assets.set(A.sa, SA_OLD)
    await rejects(tampered.auth.init(), /不一致|没有可验证|主体|重新初始化|重新绑定/, '持久绑定新版但 active 被替换成旧主体且无日志')
    check(!tampered.auth.isStorageReady(), 'active 篡改无日志：锁定'); await probeLocked(tampered, 'active 篡改无日志锁定：零 JWT/零 HTTP/零写入')
    // 合法旧数据下有损坏的备份且 active 不匹配：不能退化成用旧偏好认证。
    const legacy = await seedSA(); legacy.world.assets.set(BACKUP, '{corrupt-recovery-log')
    const legacyBad = coldFrom(capture(legacy.world, 'legacy-corrupt-backup')); legacyBad.world.assets.set(A.sa, SA_NEW)
    await rejects(legacyBad.auth.init(), /损坏|不一致|无法确认|重新初始化|重新绑定/, '旧数据 active 不匹配且恢复日志损坏')
    await probeLocked(legacyBad, '旧数据 active 不匹配/日志损坏锁定：零出站')
    // 旧版无持久绑定指纹，即便 active 看似与旧偏好一致，损坏的恢复日志也无法证明是否存在未完成提交；必须锁定而非猜测并清理。
    const cleanLegacy = await seedSA(); cleanLegacy.world.assets.set(BACKUP, '{stale-corrupt')
    const unknownLegacy = coldFrom(capture(cleanLegacy.world, 'legacy-matching-corrupt-log'))
    await rejects(unknownLegacy.auth.init(), /损坏|无法确认|重新初始化|重新绑定/, '旧数据无版本指纹且恢复日志损坏：不猜测整套旧一致')
    check(!unknownLegacy.auth.isStorageReady(), '旧数据损坏日志歧义：锁定'); await probeLocked(unknownLegacy, '旧数据损坏日志锁定：零出站零写入')
  }
  // 同 key 换 appId、同凭据重导入、不同身份重导入均按版本提交，旧主体绝不残留。
  {
    const h = makeAuth({}); await h.auth.init(); await h.auth.importServiceAccount(SA_NEW, 'new-app')
    await probeSA(h, '导入对照：新主体初始可用', NEW)
    await h.auth.saveAppId('new-app-2')
    let rec = durableBinding(h)
    check(rec && rec.seq === 2 && rec.saKeyId === 'new-key' && rec.saSubAccount === 'new-sub' && rec.appId === 'new-app-2' && h.world.assets.get(A.sa) === SA_NEW && !h.world.assets.has(BACKUP), '同 key 仅换 appId：seq=2/新 app 与同主体安全凭据一致', { seq: rec && rec.seq, app: rec && rec.appId })
    await probeSA(h, '同 key 换 appId 后原实例：JWT 仍只新 key、appId 新值', Object.assign({}, NEW, { app: 'new-app-2' }))
    let c = fork(h); await c.auth.init(); await probeSA(c, '同 key 换 appId 后冷启：一致', Object.assign({}, NEW, { app: 'new-app-2' }))
    const addsBefore = h.ctl.addCalls, updatesBefore = h.ctl.updateCalls, removesBefore = h.ctl.removeCalls
    await h.auth.importServiceAccount(SA_NEW, 'renamed-app'); rec = durableBinding(h)
    check(rec && rec.seq === 3 && rec.appId === 'renamed-app' && rec.sa.present && h.world.assets.get(A.sa) === SA_NEW && !h.world.assets.has(BACKUP), '同 digest SA 重导入改名：偏好版本推进，资产无需无关改写', { seq: rec && rec.seq, addDelta: h.ctl.addCalls - addsBefore, updateDelta: h.ctl.updateCalls - updatesBefore, removeDelta: h.ctl.removeCalls - removesBefore })
    await probeSA(h, '同 digest 重导入后原实例：同一主体仅新 app', Object.assign({}, NEW, { app: 'renamed-app' }))
    await h.auth.importServiceAccount(SA_OLD_DIFF_SUB, 'old-sub-app'); rec = durableBinding(h)
    check(rec && rec.seq === 4 && rec.saKeyId === 'old-key' && rec.saSubAccount === 'old-sub-2' && rec.appId === 'old-sub-app' && h.world.assets.get(A.sa) === SA_OLD_DIFF_SUB && !h.world.assets.has(BACKUP), '不同身份重导入（同 key 不同 sub）：seq=4 整套新 SA 指纹与主体字段', { seq: rec && rec.seq })
    const expectedOldSub = { key: 'old-key', sub: 'old-sub-2', app: 'old-sub-app', principal: 'sa:old-key:old-sub-2' }
    await probeSA(h, '不同身份重导入后原实例：只用新导入 SA_OLD_DIFF_SUB 的 old-sub-2 签发', expectedOldSub)
    c = fork(h); await c.auth.init(); await probeSA(c, '不同身份重导入后冷启：一致', expectedOldSub)
    await h.auth.saveConfig('cid-oauth-new', 'http://127.0.0.1:17840/cb', SECRET_NEW); rec = durableBinding(h)
    check(rec && rec.seq === 5 && rec.secret.present && h.world.assets.get(A.secret) === SECRET_NEW && prefsHaveNoPlaintext(h), 'SA 绑定存在时切换 OAuth 凭据：secret 指纹独立提交，不污染 SA 记录/明文日志')
  }
}

async function modeSwitchTests() {
  const expiredText = () => tokenText(ACCESS_OLD, REFRESH_OLD, SYNTH_TOKEN_EXPIRED_AT)
  const saAppNew = Object.assign({}, NEW, { app: 'sa-switch-app' })
  // OAuth→导入 SA：OAuth token 保留为休眠资产但认证必须只用新 SA；切回 OAuth 只可用原 client/secret/token 整套；再切回 SA 仍一致。
  {
    const h = seedOAuth(SECRET_NEW, tokenText(ACCESS_NEW, REFRESH_NEW), { oauth_client_id: 'cid-new' }); await h.auth.init()
    await probeOAuth(h, 'OAuth→SA 切换对照：先以 OAuth 全套可用', ACCESS_NEW, 'cid-new')
    await h.auth.importServiceAccount(SA_NEW, 'sa-switch-app')
    let rec = durableBinding(h)
    check(rec && rec.seq === 1 && rec.mode === 'service_account' && rec.appId === 'sa-switch-app' && rec.sa.present && rec.secret.present && rec.token.present && h.world.assets.get(A.secret) === SECRET_NEW && h.world.assets.get(A.token) === tokenText(ACCESS_NEW, REFRESH_NEW) && !h.world.assets.has(BACKUP),
      'OAuth→SA 切换提交：SA 新增绑定新主体，OAuth secret/token 指纹保留为休眠但不混入 SA 请求', { seq: rec && rec.seq, mode: rec && rec.mode })
    await probeSA(h, 'OAuth→SA 后原实例：只用新 SA JWT，零 OAuth Bearer', saAppNew)
    let c = fork(h); await c.auth.init(); await probeSA(c, 'OAuth→SA 后冷启：一致只用新 SA', saAppNew)
    await h.auth.setAuthMode('oauth'); rec = durableBinding(h)
    check(rec && rec.seq === 2 && rec.mode === 'oauth' && rec.token.present && rec.secret.present && rec.sa.present, 'setAuthMode 切回 OAuth：仅模式偏好版本推进，整套关联凭据仍同记录', { seq: rec && rec.seq, mode: rec && rec.mode })
    await probeOAuth(h, '切回 OAuth 原实例：Bearer/ client 只用原 OAuth 整套，零 SA JWT', ACCESS_NEW, 'cid-new')
    c = fork(h); await c.auth.init(); await probeOAuth(c, '切回 OAuth 冷启：一致', ACCESS_NEW, 'cid-new')
    await h.auth.setAuthMode('service_account'); await probeSA(h, '再切回 SA 原实例：恢复只以新 SA JWT', saAppNew)
    c = fork(h); await c.auth.init(); await probeSA(c, '再切回 SA 冷启：一致', saAppNew)
    await h.auth.clearServiceAccount(); rec = durableBinding(h)
    check(rec && rec.seq === 4 && rec.mode === 'oauth' && rec.sa.present === false && !h.world.assets.has(A.sa) && rec.token.present && rec.secret.present && !h.world.assets.has(BACKUP),
      'SA→OAuth 显式清除 SA：移除 SA 资产与绑定主体，回退模式 oauth，原 OAuth token/secret 整套独立完整', { seq: rec && rec.seq, mode: rec && rec.mode })
    await probeOAuth(h, '清除 SA 后原实例：只用原 OAuth 整套认证', ACCESS_NEW, 'cid-new')
    c = fork(h); await c.auth.init(); await probeOAuth(c, '清除 SA 后冷启：OAuth 一致', ACCESS_NEW, 'cid-new')
  }
  // 纯 SA（无 OAuth token）切回 OAuth 未登录，必须重新登录才能使用；绝不复用 SA 或伪造令牌。
  {
    const h = makeAuth({}); await h.auth.init(); await h.auth.importServiceAccount(SA_NEW, 'sa-only-app'); await probeSA(h, '纯 SA 对照：新 SA 可用', Object.assign({}, NEW, { app: 'sa-only-app' }))
    await h.auth.clearServiceAccount()
    probeOAuthConfig(h, 'SA→OAuth 清除后原实例：安全存储就绪、未登录、无 token/无 secret、不可 Bearer', { client: '', secretPresent: false, logged: false, token: false })
    await h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW)
    h.ctl.httpReply = oauthReply; await h.auth.submitCode('synthetic-code-after-sa')
    await probeOAuth(h, '清除 SA 后重新配置 OAuth 并登录：仅新 OAuth 整套可用', ACCESS_NEW, 'cid-new')
    const c = fork(h); await c.auth.init(); await probeOAuth(c, '清除 SA 后重新 OAuth 登录冷启：一致', ACCESS_NEW, 'cid-new')
  }
  // 仅改 redirect / 清空 secret：身份关联精确，只有身份变化才撤旧 token。
  {
    const h = seedOAuth(); await h.auth.init()
    await h.auth.saveConfig('cid-old', 'http://127.0.0.1:17840/new-callback', '')
    let rec = durableBinding(h)
    check(rec && rec.seq === 1 && rec.clientId === 'cid-old' && rec.redirectUri === 'http://127.0.0.1:17840/new-callback' && rec.secret.present && rec.token.present && h.world.assets.get(A.secret) === SECRET_OLD && h.world.assets.get(A.token) === tokenText(ACCESS_OLD, REFRESH_OLD) && h.auth.isLoggedIn(),
      'OAuth 仅改 redirect：仍用既有 secret（空输入不清空），同身份保留旧 token 整套', { seq: rec && rec.seq })
    await probeOAuth(h, '仅改 redirect 后原实例：旧 Bearer/client 仍一致', ACCESS_OLD, 'cid-old')
    let c = fork(h); await c.auth.init(); await probeOAuth(c, '仅改 redirect 后冷启：一致', ACCESS_OLD, 'cid-old')
    await h.auth.saveConfig('cid-old', 'http://127.0.0.1:17840/new-callback', '', true); rec = durableBinding(h)
    check(rec && rec.seq === 2 && rec.secret.present === false && rec.token.present === false && !h.world.assets.has(A.secret) && !h.world.assets.has(A.token) && h.auth.clientSecret === '' && h.auth.token === null && !h.auth.isLoggedIn() && !h.auth.hasClientSecret(),
      'OAuth 显式清空 secret：撤 secret 与旧 token 同账本提交，内存同步清空，不能旧 token 挂无 secret 配置', { seq: rec && rec.seq })
    probeOAuthConfig(h, '清空 secret 后原实例：就绪未登录、无 secret/token', { client: 'cid-old', secretPresent: false, logged: false, token: false })
    c = fork(h); await c.auth.init(); probeOAuthConfig(c, '清空 secret 后冷启：没有旧凭据恢复', { client: 'cid-old', secretPresent: false, logged: false, token: false })
    const cc = coldFrom(capture(h.world, 'cleared-secret')); cc.ctl.httpReply = oauthReply
    await rejects(cc.auth.submitCode('must-not-exchange'), /请先|client_secret|client|secret|凭据/i, '清空 secret 后提交授权码：不能无凭据换 token')
    check(cc.ctl.httpCalls.length === 0, '清空 secret 后不发起 OAuth 换取请求', { http: cc.ctl.httpCalls.length })
  }
  // OAuth 过期续期路径上保存新凭据：测试基于真实 expired refresh；确保切换不把旧刷新请求结果写入新客户端。
  {
    const h = seedOAuth(); await h.auth.init()
    const oldText = expiredText(); h.world.assets.set(A.token, oldText)
    const cc = coldFrom(capture(h.world, 'expired-old')); await cc.auth.init()
    probeOAuthConfig(cc, 'SA/OAuth 切换前置：旧 OAuth 过期令牌仍可读', { client: 'cid-old', secretPresent: true, assetSecret: SECRET_OLD, logged: true, token: true, tokenRaw: oldText, access: ACCESS_OLD })
  }
}

async function interceptNextCommit(auth, afterSuccess) {
  const original = auth.commitBindingChange.bind(auth)
  let fired = false
  auth.commitBindingChange = async function (...args) {
    const result = await original(...args)
    if (!fired && result === null) { fired = true; await afterSuccess() }
    return result
  }
  return () => { auth.commitBindingChange = original; return fired }
}

async function concurrencyTests() {
  const expiredText = () => tokenText(ACCESS_OLD, REFRESH_OLD, SYNTH_TOKEN_EXPIRED_AT)
  const replyWith = (access, refresh) => ({ responseCode: 200, result: JSON.stringify({ access_token: access, refresh_token: refresh || REFRESH_NEW, expires_in: 3600 }) })
  // 1) A authHeader 核对后 loadAsset(SA) 被挂起；B 整套导入新 SA 完成；放行 A 只能并发失败，不锁 B、不调用 JWT/HTTP。
  {
    const h = await seedSA(); clearObs(h)
    const entered = deferred(), release = deferred(); let saReads = 0
    h.ctl.beforeAssetQuery = async alias => { if (alias === A.sa && ++saReads === 2) { entered.resolve(); await release.promise } }
    const opA = h.auth.agcSend('GET', '/stale-auth-header').then(() => ({ ok: true, error: '' }), err => ({ ok: false, error: err.message }))
    await waitGate(entered, opA, 'authHeader loadAsset 挂起')
    let bError = ''; try { await h.auth.importServiceAccount(SA_NEW, 'new-app') } catch (err) { bError = err.message }
    h.ctl.beforeAssetQuery = null; release.resolve(); const a = await opA
    const rec = durableBinding(h), out = h.ctl.httpCalls.slice(), jwt = h.ctl.jwtCalls.slice()
    check(bError === '' && h.auth.isStorageReady() && a.ok === false && /已变更|保留最新配置/.test(a.error) && out.length === 0 && jwt.length === 1 && jwt[0] === 'new-key' && rec && rec.seq === 1 && rec.saKeyId === 'new-key' && h.world.assets.get(A.sa) === SA_NEW,
      '并发 A authHeader/loadAsset 挂起→B 导入新 SA 完成：A 放行后拒绝旧代际，零旧 JWT/零请求，B 不锁', { aError: a.error, aRequests: out.length, jwt, bError, ready: h.auth.isStorageReady() })
    await probeSA(h, '并发 authHeader 竞态胜出者 B：新 SA 整套正常可用', NEW)
  }
  // 2) A 已读旧 SA 并进入本地签名 transport 被挂起；B 提交新 SA；放行 A：旧 JWT 已由本地 transport 算出但绝不进入任何出站请求，B 不锁。
  {
    const h = await seedSA(); clearObs(h)
    const entered = deferred(), release = deferred()
    h.ctl.beforeJwt = async key => { if (key === 'old-key') { entered.resolve(); await release.promise } }
    const opA = h.auth.agcSend('GET', '/stale-before-jwt').then(() => ({ ok: true, error: '' }), err => ({ ok: false, error: err.message }))
    await waitGate(entered, opA, 'beforeJwt 挂起旧 SA')
    let bError = ''; try { await h.auth.importServiceAccount(SA_NEW, 'new-app') } catch (err) { bError = err.message }
    h.ctl.beforeJwt = null; release.resolve(); const a = await opA
    const rec = durableBinding(h), out = h.ctl.httpCalls.slice(), jwt = h.ctl.jwtCalls.slice()
    check(bError === '' && h.auth.isStorageReady() && a.ok === false && /已变更|保留最新配置/.test(a.error) && out.length === 0 && jwt.join(',') === 'old-key,new-key' && rec && rec.seq === 1 && rec.saKeyId === 'new-key',
      '并发 beforeJwt 挂起→B 提交新 SA：旧 SA 本地签名结果被代际复核拦截，旧 JWT 零出站请求，B 不锁', { aError: a.error, aRequests: out.length, jwt, bError })
    await probeSA(h, '并发 beforeJwt 竞态胜出者 B：新 SA 可用', NEW)
  }
  // 3) 反向：A agcSend 的旧主体 HTTP 已在途（尚未返回）；B 提交新 SA；A 只完成自己旧请求，不混 B，B 后续只新 key。
  {
    const h = await seedSA(); clearObs(h); h.ctl.httpReply = { responseCode: 200, result: '{}' }
    const entered = deferred(), release = deferred()
    h.ctl.beforeHttp = async () => { entered.resolve(); await release.promise }
    const opA = h.auth.agcSend('GET', '/already-inflight-old').then(() => ({ ok: true, error: '' }), err => ({ ok: false, error: err.message }))
    await waitGate(entered, opA, '旧请求已在途')
    const started = h.ctl.httpCalls.slice()
    let bError = ''; try { await h.auth.importServiceAccount(SA_NEW, 'new-app') } catch (err) { bError = err.message }
    const during = h.ctl.httpCalls.slice(); h.ctl.beforeHttp = null; release.resolve(); const a = await opA
    const rec = durableBinding(h)
    check(bError === '' && a.ok === true && started.length === 1 && started[0].opt.header.Authorization === 'Bearer mock-jwt-old-key' && during.length === 1 && rec && rec.seq === 1 && rec.saKeyId === 'new-key' && h.auth.isStorageReady(),
      '反向并发：A 旧 SA 请求已在途→B 新 SA 提交成功不撤回/不混入 A 在途请求，B 不锁', { aOk: a.ok, sentBeforeB: during.length, bError })
    await probeSA(h, '反向并发胜出者 B：后续认证请求只以新 key 签发', NEW)
    const jwt = h.ctl.jwtCalls.slice(), headers = h.ctl.httpCalls.map(c => c.opt.header.Authorization)
    check(jwt.join(',') === 'new-key' && headers.length === 1 && headers[0] === 'Bearer mock-jwt-new-key', '反向并发后 B 的独立请求：仅新 JWT/新 Authorization', { jwt, headers })
  }
  // 4) OAuth 续期 HTTP 在途期间 B 切换为新 client/secret：B 撤旧 token 并提交新配置；A 晚到续期响应必须丢弃，不能写回旧令牌/挂新 secret。
  {
    const h = seedOAuth(SECRET_OLD, expiredText()); await h.auth.init(); clearObs(h)
    const entered = deferred(), release = deferred(); h.ctl.httpReply = replyWith(REFRESHED, REFRESH_NEW)
    h.ctl.beforeHttp = async () => { entered.resolve(); await release.promise }
    const opA = h.auth.ensureToken().then(t => ({ ok: true, access: t.accessToken, error: '' }), err => ({ ok: false, access: '', error: err.message }))
    await waitGate(entered, opA, 'OAuth 续期 HTTP 在途')
    let bError = ''; try { await h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW) } catch (err) { bError = err.message }
    h.ctl.beforeHttp = null; release.resolve(); const a = await opA
    const rec = durableBinding(h)
    check(bError === '' && a.ok === false && /已变更|保留最新配置/.test(a.error) && rec && rec.seq === 1 && rec.clientId === 'cid-new' && rec.token.present === false && h.world.assets.get(A.secret) === SECRET_NEW && !h.world.assets.has(A.token) && h.auth.token === null && !h.auth.isLoggedIn() && h.auth.isStorageReady() && !h.world.assets.has(BACKUP),
      '并发 ensureToken 续期响应晚到→B 换新 client/secret：A 代际失败不写回，旧刷新结果/旧令牌不挂新 secret，B 不锁', { aError: a.error, bError, seq: rec && rec.seq, tokenAsset: h.world.assets.has(A.token), ready: h.auth.isStorageReady() })
    probeOAuthConfig(h, '并发续期被拒后 B 新配置原实例：新 secret、未登录无旧 token', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
    const c = fork(h); await c.auth.init(); probeOAuthConfig(c, '并发续期被拒后 B 新配置冷启：无旧 token 混入', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
  }
  // 5) OAuth 续期 HTTP 在途期间 B 仅 saveAppId：B 不破坏旧 token 记录；A 迟到响应仍按旧代际拒绝。内存陈旧快照失效，显式重载/重试后成功续期。
  {
    const h = seedOAuth(SECRET_OLD, expiredText()); await h.auth.init(); clearObs(h)
    const entered = deferred(), release = deferred(); h.ctl.httpReply = replyWith(REFRESHED, REFRESH_NEW)
    h.ctl.beforeHttp = async () => { entered.resolve(); await release.promise }
    const opA = h.auth.ensureToken().then(t => ({ ok: true, access: t.accessToken, error: '' }), err => ({ ok: false, access: '', error: err.message }))
    await waitGate(entered, opA, 'OAuth 续期 HTTP 在途（B 改 appId）')
    await h.auth.saveAppId('app-during-refresh')
    h.ctl.beforeHttp = null; release.resolve(); const a = await opA
    let rec = durableBinding(h)
    const unchanged = rec && rec.seq === 1 && rec.appId === 'app-during-refresh' && rec.token.present && h.world.assets.get(A.token) === expiredText() && h.auth.token === null && h.auth.isStorageReady() && !h.world.assets.has(BACKUP)
    check(a.ok === false && /已变更|保留最新配置/.test(a.error) && unchanged, '并发 ensureToken 晚到响应→B 仅改 appId：A 不覆盖新偏好、不写入迟到新令牌，内存旧过期快照失效避免重放旧 refresh', { aError: a.error, seq: rec && rec.seq, memoryToken: h.auth.token === null })
    await h.auth.refreshLoginState(); clearObs(h); h.ctl.httpReply = replyWith(REFRESHED2, REFRESH_NEW); const t = await h.auth.ensureToken(); rec = durableBinding(h)
    check(t.accessToken === REFRESHED2 && rec && rec.seq === 2 && rec.appId === 'app-during-refresh' && h.world.assets.get(A.token).includes(REFRESHED2) && !h.world.assets.has(BACKUP), '并发续期失败后重载旧刷新令牌并重试：保留 B 的 appId，续期以 seq=2 成功提交', { seq: rec && rec.seq })
    await probeOAuth(h, '并发续期重试后原实例：Bearer 最新 access、client 一致且保留 appId', REFRESHED2, 'cid-old')
    const c = fork(h); await c.auth.init(); await probeOAuth(c, '并发续期重试后冷启：access/appId 一致', REFRESHED2, 'cid-old')
    check(c.auth.getAppId() === 'app-during-refresh', '并发续期重试后冷启保留 B appId', { app: c.auth.getAppId() })
  }
  // 6) OAuth submitCode 换取在途期间 B 切换 client/secret：B 不再旧 token；A 晚到 access 必须被拒绝，不写入新客户端/内存。
  {
    const h = seedOAuth(); await h.auth.init(); clearObs(h)
    const entered = deferred(), release = deferred(); h.ctl.httpReply = oauthReply
    h.ctl.beforeHttp = async () => { entered.resolve(); await release.promise }
    const opA = h.auth.submitCode('code-old-client').then(() => ({ ok: true, error: '' }), err => ({ ok: false, error: err.message }))
    await waitGate(entered, opA, 'submitCode HTTP 在途')
    let bError = ''; try { await h.auth.saveConfig('cid-new', 'http://127.0.0.1:17840/cb', SECRET_NEW) } catch (err) { bError = err.message }
    h.ctl.beforeHttp = null; release.resolve(); const a = await opA
    const rec = durableBinding(h)
    check(bError === '' && a.ok === false && /已变更|保留最新配置/.test(a.error) && rec && rec.seq === 1 && rec.clientId === 'cid-new' && rec.token.present === false && h.world.assets.get(A.secret) === SECRET_NEW && !h.world.assets.has(A.token) && h.auth.token === null && h.auth.oauthSessionId === '' && h.auth.isStorageReady() && !h.world.assets.has(BACKUP),
      '并发 submitCode 晚到换取响应→B 换新 client/secret：A 拒绝持久化/内存写入，旧 client 令牌不落入新客户端，B 不锁', { aError: a.error, bError, seq: rec && rec.seq, tokenAsset: h.world.assets.has(A.token) })
    probeOAuthConfig(h, '并发 submitCode 被拒后 B 新配置原实例：未登录新 secret 成套', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
    const c = fork(h); await c.auth.init(); probeOAuthConfig(c, '并发 submitCode 被拒后冷启：无旧换取结果残留', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
  }
  // 7) submitCode 在途期间 B 仅 saveAppId：B 保留旧 token；A 晚到新令牌仍按代际拒绝，旧整套保持可用。
  {
    const h = seedOAuth(); await h.auth.init(); clearObs(h)
    const entered = deferred(), release = deferred(); h.ctl.httpReply = oauthReply
    h.ctl.beforeHttp = async () => { entered.resolve(); await release.promise }
    const opA = h.auth.submitCode('code-during-app-change').then(() => ({ ok: true, error: '' }), err => ({ ok: false, error: err.message }))
    await waitGate(entered, opA, 'submitCode HTTP 在途（B 改 appId）')
    await h.auth.saveAppId('app-after-submit-race')
    h.ctl.beforeHttp = null; release.resolve(); const a = await opA
    const rec = durableBinding(h)
    check(a.ok === false && /已变更|保留最新配置/.test(a.error) && rec && rec.seq === 1 && rec.appId === 'app-after-submit-race' && rec.token.present && h.world.assets.get(A.token) === tokenText(ACCESS_OLD, REFRESH_OLD) && h.auth.token && h.auth.token.accessToken === ACCESS_OLD && h.auth.isStorageReady() && !h.world.assets.has(BACKUP),
      '并发 submitCode 晚到→B 仅改 appId：A 不覆盖 B appId、不替换旧 token，旧会话仍整套一致', { aError: a.error, seq: rec && rec.seq })
    await probeOAuth(h, '并发 submitCode 被拒后原实例：保留 B appId 且旧 Bearer 可用', ACCESS_OLD, 'cid-old')
    const c = fork(h); await c.auth.init(); await probeOAuth(c, '并发 submitCode 被拒后冷启：保留 B appId 且旧 Bearer 可用', ACCESS_OLD, 'cid-old')
  }
  // 8) importServiceAccount 等待本地签名时 B 改 appId：B 的偏好提交保留；A 旧 app 新 SA 提交必须整体拒绝，不能半写 SA 或回滚 B。
  {
    const h = await seedSA(); clearObs(h)
    const entered = deferred(), release = deferred()
    h.ctl.beforeJwt = async key => { if (key === 'new-key') { entered.resolve(); await release.promise } }
    const opA = h.auth.importServiceAccount(SA_NEW, 'new-app-from-stale-import').then(() => ({ ok: true, error: '' }), err => ({ ok: false, error: err.message }))
    await waitGate(entered, opA, 'importServiceAccount JWT 挂起')
    let bError = ''; try { await h.auth.saveAppId('app-b-wins') } catch (err) { bError = err.message }
    h.ctl.beforeJwt = null; release.resolve(); const a = await opA
    const rec = durableBinding(h)
    check(bError === '' && a.ok === false && /已变更|保留最新配置/.test(a.error) && rec && rec.seq === 1 && rec.appId === 'app-b-wins' && rec.saKeyId === 'old-key' && rec.saSubAccount === 'old-sub' && h.world.assets.get(A.sa) === SA_OLD && !h.world.assets.has(BACKUP) && h.auth.isStorageReady(),
      '并发 importServiceAccount JWT 挂起→B 改 appId：A 代际拒绝不写入新 SA/不撤销 B appId，B 不锁', { aError: a.error, bError, seq: rec && rec.seq, saOld: h.world.assets.get(A.sa) === SA_OLD })
    await probeSA(h, '并发导入被拒后原实例：仍整套旧 SA+旧 key/app B 胜出', Object.assign({}, OLD, { app: 'app-b-wins' }))
    const c = fork(h); await c.auth.init(); await probeSA(c, '并发导入被拒后冷启：整套旧 SA+app B', Object.assign({}, OLD, { app: 'app-b-wins' }))
  }
  // 9) logout 核对/清理期间 B 导入新 SA：旧 logout 不得清掉 B 的新绑定或旧 OAuth 休眠令牌；B 的 SA 成功。
  {
    const h = seedOAuth(); await h.auth.init(); clearObs(h)
    const entered = deferred(), release = deferred(); let tokenReads = 0
    h.ctl.beforeAssetQuery = async alias => { if (alias === A.token && ++tokenReads === 1) { entered.resolve(); await release.promise } }
    const opA = h.auth.logout().then(() => ({ ok: true, error: '' }), err => ({ ok: false, error: err.message }))
    await waitGate(entered, opA, 'logout 核对挂起')
    let bError = ''; try { await h.auth.importServiceAccount(SA_NEW, 'after-logout-race') } catch (err) { bError = err.message }
    h.ctl.beforeAssetQuery = null; release.resolve(); const a = await opA
    const rec = durableBinding(h)
    check(bError === '' && a.ok === false && /已变更|保留最新配置/.test(a.error) && rec && rec.seq === 1 && rec.mode === 'service_account' && rec.saKeyId === 'new-key' && rec.token.present && h.world.assets.get(A.sa) === SA_NEW && h.world.assets.get(A.token) === tokenText(ACCESS_OLD, REFRESH_OLD) && h.auth.isStorageReady(),
      '并发 logout 核对挂起→B 导入新 SA：旧 logout 被代际拒绝，不撤回 B 绑定/新 SA/旧 OAuth 资产，B 不锁', { aError: a.error, bError, seq: rec && rec.seq })
    await probeSA(h, '并发旧 logout 被拒后 B 新 SA 原实例：新 SA 可用', Object.assign({}, NEW, { app: 'after-logout-race' }))
    const c = fork(h); await c.auth.init(); await probeSA(c, '并发旧 logout 被拒后 B 新 SA 冷启：新 SA 可用', Object.assign({}, NEW, { app: 'after-logout-race' }))
  }
  // 10) 确定性提交后 guard：ensureToken 续期已落盘，随后 B 登出已提交；A 恢复不得写回新令牌，最终整套登出，无旧 Bearer。
  {
    const h = seedOAuth(SECRET_NEW, expiredText(), { oauth_client_id: 'cid-new' }); await h.auth.init(); h.ctl.httpReply = replyWith(REFRESHED, REFRESH_NEW)
    let logoutResult = ''
    const restore = await interceptNextCommit(h.auth, async () => { try { await h.auth.logout(); logoutResult = 'ok' } catch (err) { logoutResult = err.message } })
    const err = await rejects(h.auth.ensureToken(), /已变更|保留最新配置/, 'ensureToken 提交后 guard：并发 B 登出')
    const fired = restore(), rec = durableBinding(h)
    check(fired && logoutResult === 'ok' && !h.world.assets.has(A.token) && rec && rec.seq === 2 && rec.token.present === false && h.auth.token === null && h.auth.oauthSessionId === '' && h.auth.isLoggedIn() === false && h.auth.isStorageReady() && !h.world.assets.has(BACKUP),
      'ensureToken 提交后 guard 确定性交错（B 登出）：A 不覆盖已清空令牌，内存/资产/绑定全登出且存储就绪', { seq: rec && rec.seq, logoutResult, tokenMemoryNull: h.auth.token === null })
    await rejects(h.auth.ensureToken(), /未登录|过期/, 'guard 后 ensureToken 不使用旧内存令牌')
    probeOAuthConfig(h, 'guard 后登出状态：原实例未登录无 token', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
    const c = fork(h); await c.auth.init(); probeOAuthConfig(c, 'guard 后登出状态冷启：未登录无 token', { client: 'cid-new', secretPresent: true, assetSecret: SECRET_NEW, logged: false, token: false })
  }
  // 11) 确定性提交后 guard：ensureToken 已续期提交，随后 B 新登录成功；A 失败不得覆盖 B 的新内存令牌/会话。
  {
    const h = seedOAuth(SECRET_NEW, expiredText(), { oauth_client_id: 'cid-new' }); await h.auth.init(); h.ctl.httpReply = replyWith(REFRESHED, REFRESH_NEW)
    let bResult = ''
    const restore = await interceptNextCommit(h.auth, async () => {
      h.ctl.httpReply = oauthReply
      try { await h.auth.submitCode('code-new-session'); bResult = 'ok' } catch (err) { bResult = err.message }
    })
    const err = await rejects(h.auth.ensureToken(), /已变更|保留最新配置/, 'ensureToken 提交后 guard：并发 B 新登录')
    const fired = restore(), rec = durableBinding(h)
    check(fired && bResult === 'ok' && rec && rec.seq === 2 && rec.token.present && h.auth.token && h.auth.token.accessToken === ACCESS_NEW && h.auth.isLoggedIn() && h.world.assets.get(A.token).includes(ACCESS_NEW) && !h.world.assets.has(BACKUP),
      'ensureToken 提交后 guard 确定性交错（B 成功登录）：A 只失效旧快照，绝不覆盖 B 新令牌/会话', { seq: rec && rec.seq, bResult, access: h.auth.token && h.auth.token.accessToken })
    await probeOAuth(h, 'guard 后 B 新会话原实例：只使用 B 的新 Bearer 可用', ACCESS_NEW, 'cid-new')
    const c = fork(h); await c.auth.init(); await probeOAuth(c, 'guard 后 B 新会话冷启：只使用 B 的新 Bearer 可用', ACCESS_NEW, 'cid-new')
  }
  // 12) 确定性提交后 guard：submitCode 已提交，随后 B 登出；A 恢复不得把新 token 写回内存/资产，最终未登录。
  {
    const h = seedOAuth(); await h.auth.init(); h.ctl.httpReply = oauthReply
    let logoutResult = ''
    const restore = await interceptNextCommit(h.auth, async () => { try { await h.auth.logout(); logoutResult = 'ok' } catch (err) { logoutResult = err.message } })
    const err = await rejects(h.auth.submitCode('code-before-emergency-logout'), /已变更|保留最新配置/, 'submitCode 提交后 guard：并发 B 登出')
    const fired = restore(), rec = durableBinding(h)
    check(fired && logoutResult === 'ok' && rec && rec.seq === 2 && rec.token.present === false && !h.world.assets.has(A.token) && h.auth.token === null && h.auth.oauthSessionId === '' && h.auth.oauthSeenFingerprint === '' && !h.auth.isLoggedIn() && h.auth.isStorageReady() && !h.world.assets.has(BACKUP),
      'submitCode 提交后 guard 确定性交错（B 登出）：A 恢复不写回内存令牌，资产/偏好/内存全登出', { seq: rec && rec.seq, logoutResult })
    await rejects(h.auth.ensureToken(), /未登录|过期/, 'guard 后 ensureToken 不使用已登出 token')
    const c = fork(h); await c.auth.init(); probeOAuthConfig(c, 'guard 登出后冷启：未登录无 token', { client: 'cid-old', secretPresent: true, assetSecret: SECRET_OLD, logged: false, token: false })
  }
  // 13) 确定性提交后 guard：logout 已成功移除 token，随后 B 仅切模式（内存仍是旧 token 对象）；A guard 失败必须使旧 Bearer 快照失效，不能留下可绕过的旧内存令牌。
  {
    const h = seedOAuth(); await h.auth.init()
    let bResult = ''
    const restore = await interceptNextCommit(h.auth, async () => { try { await h.auth.setAuthMode('service_account'); bResult = 'ok' } catch (err) { bResult = err.message } })
    const err = await rejects(h.auth.logout(), /已变更|保留最新配置/, 'logout 提交后 guard：并发 B 切模式')
    const fired = restore(), rec = durableBinding(h)
    check(fired && bResult === 'ok' && rec && rec.seq === 2 && rec.mode === 'service_account' && rec.token.present === false && !h.world.assets.has(A.token) && h.auth.token === null && h.auth.oauthSessionId === '' && h.auth.oauthSeenFingerprint === '' && h.auth.isStorageReady() && !h.auth.isLoggedIn() && !h.world.assets.has(BACKUP),
      'logout 提交后 guard 确定性交错（B 切模式）：A guard 失败仍失效旧 token 对象，内存/资产/绑定均无旧令牌，不误清 B 模式', { seq: rec && rec.seq, bResult, memoryToken: h.auth.token === null })
    // 切回 oauth 后绝不能借遗留内存旧 access 发出请求。
    await h.auth.setAuthMode('oauth'); clearObs(h); h.ctl.httpReply = { responseCode: 200, result: '{}' }
    const err2 = await rejects(h.auth.ensureToken(), /尚未登录|未登录|过期/, 'guard 失效后切回 oauth ensureToken')
    const sent = h.ctl.httpCalls.slice(), ready = h.auth.isStorageReady(), logged = h.auth.isLoggedIn()
    check(ready && !logged && sent.length === 0 && h.auth.token === null, 'guard 失效后切回 oauth：无旧 Bearer 可用、无出站请求，但存储仍就绪可重新登录（非永久锁）', { ready, logged, requests: sent.length })
    let requireErr = ''; try { h.auth.requireToken() } catch (e) { requireErr = e.message }
    check(/未登录|过期/.test(requireErr), 'guard 失效后 requireToken 明确拒绝旧会话', { requireErr })
  }
  // 14) 确定性提交后 guard：logout 已提交移除，随后 B 成功新登录（内存新 token 对象）；A guard 失败不得清掉 B 的新会话。
  {
    const h = seedOAuth(); await h.auth.init()
    let bResult = ''
    const restore = await interceptNextCommit(h.auth, async () => {
      h.ctl.httpReply = oauthReply
      try { await h.auth.submitCode('code-new-after-logout-race'); bResult = 'ok' } catch (err) { bResult = err.message }
    })
    const err = await rejects(h.auth.logout(), /已变更|保留最新配置/, 'logout 提交后 guard：并发 B 新登录')
    const fired = restore(), rec = durableBinding(h)
    check(fired && bResult === 'ok' && rec && rec.seq === 2 && rec.token.present && h.auth.token && h.auth.token.accessToken === ACCESS_NEW && h.auth.isLoggedIn() && h.world.assets.get(A.token).includes(ACCESS_NEW) && !h.world.assets.has(BACKUP),
      'logout 提交后 guard 确定性交错（B 新登录成功）：A 只失效自己的旧对象，不误清新登录内存令牌，B 会话保留', { seq: rec && rec.seq, bResult, access: h.auth.token && h.auth.token.accessToken })
    await probeOAuth(h, 'guard 后 B 新登录原实例：Bearer 新令牌可用', ACCESS_NEW, 'cid-old')
    const c = fork(h); await c.auth.init(); await probeOAuth(c, 'guard 后 B 新登录冷启：新令牌可用', ACCESS_NEW, 'cid-old')
  }
}

const R7_MANIFEST_PREFIX = '{"schema":"yopu.auth.asset.'
function r7Manifest(h, alias) {
  const raw = h.world.assets.get(alias)
  if (!raw || !raw.startsWith(R7_MANIFEST_PREFIX)) return null
  try { const m = JSON.parse(raw); return m.schema === 'yopu.auth.asset.manifest.v1' ? m : null } catch (err) { return null }
}
function r7ChunkAlias(alias, gen, index) { return alias + '.g' + gen + '.p' + String(index).padStart(3, '0') }
function r7ChunkValues(h, alias) {
  const m = r7Manifest(h, alias)
  if (!m) return []
  return Array.from({ length: m.count }, (_, i) => h.world.assets.get(r7ChunkAlias(alias, m.gen, i)))
}
function r7AnyChunk(world, alias) { return [...world.assets.keys()].filter(k => k.startsWith(alias + '.g')) }
function r7PhysicalOK(world) {
  return [...world.assets.entries()].every(([k, v]) => k.length <= 64 && enc.encode(v).byteLength >= 1 && enc.encode(v).byteLength <= 1024)
}
function r7MakeSA(key, sub, privateKey) { return JSON.stringify({ key_id: key, private_key: privateKey, sub_account: sub }) }
async function r7SeedOAuthNoToken(secret) {
  const h = makeAuth({ prefs: { oauth_client_id: 'cid-old', oauth_redirect_uri: 'http://127.0.0.1:17840/callback', auth_mode: 'oauth', agc_app_id: 'app-oauth-old' }, secrets: { [A.secret]: secret } })
  await h.auth.init(); return h
}

async function r7ChunkBoundaryTests() {
  const probe = seedOAuth(); await probe.auth.init()
  check(probe.mod.AUTH_ASSET_INLINE_MAX_BYTES === 1024 && probe.mod.AUTH_ASSET_CHUNK_BYTES === 720 && probe.mod.AUTH_ACTIVE_MAX_BYTES === 32768 && probe.mod.AUTH_BACKUP_MAX_BYTES === 57344 && probe.mod.AUTH_ASSET_CHUNK_ALIAS_MAX === 64,
    'R7 导出容量常量：物理 inline 1024、分片 720、active 32768、backup 57344、别名 64')
  const redirect = 'http://127.0.0.1:17840/callback'
  // 短值/1024 明文 inline 兼容，1025 字节才进入受保护分片；manifest 无明文凭据。
  const h = seedOAuth(); await h.auth.init()
  const s1024 = 'S'.repeat(1024), s1025 = 'S'.repeat(1025)
  await h.auth.saveConfig('cid-old', redirect, s1024)
  const m1024 = r7Manifest(h, A.secret)
  check(h.auth.isStorageReady() && h.auth.hasClientSecret() && h.world.assets.get(A.secret) === s1024 && m1024 === null && r7AnyChunk(h.world, A.secret).length === 0 && r7PhysicalOK(h.world) && prefsHaveNoPlaintext(h),
    'R7 长度边界：1024 UTF-8 字节保持单条明文 inline，物理记录合法、偏好无明文')
  await h.auth.saveConfig('cid-old', redirect, s1025)
  const m1025 = r7Manifest(h, A.secret)
  const c1025 = r7ChunkValues(h, A.secret)
  check(m1025 && m1025.count === 2 && m1025.totalBytes === 1025 && m1025.gen === '0' && c1025[0].length === 720 && c1025[1].length === 305 && c1025.join('') === s1025 && (await h.auth.loadAsset(A.secret)) === s1025 && r7PhysicalOK(h.world) && !h.world.assets.get(A.secret).includes('SSSSSSSS') && !JSON.stringify(h.world.durablePrefs).includes('SSSSSSSS') && !h.world.assets.has(BACKUP),
    'R7 长度边界：1025 UTF-8 字节使用分片清单（720+305），无清单明文、偏好无明文、备份清理')
  let cold = fork(h); await cold.auth.init()
  check(cold.auth.isStorageReady() && cold.auth.hasClientSecret() && (await cold.auth.loadAsset(A.secret)) === s1025 && r7PhysicalOK(cold.world), 'R7 长 OAuth secret 冷启：严格重组完整值且存储就绪')
  // 保留前缀（完整 manifest 前缀/保留值前缀）不得当旧明文，必须分片并可无损还原。
  const reservedA = 'yopu.auth.asset.not-a-manifest'
  await h.auth.saveConfig('cid-old', redirect, reservedA)
  let m = r7Manifest(h, A.secret)
  check(m && m.gen === '1' && (await h.auth.loadAsset(A.secret)) === reservedA && r7ChunkValues(h, A.secret).join('') === reservedA && r7AnyChunk(h.world, A.secret).every(k => k.includes('.g1.')),
    'R7 保留前缀：值以保留命名空间开头时绝不当明文，转分片并两代切换清理旧代')
  const reservedB = R7_MANIFEST_PREFIX + 'fake"}'
  await h.auth.saveConfig('cid-old', redirect, reservedB)
  m = r7Manifest(h, A.secret)
  check(m && m.gen === '0' && (await h.auth.loadAsset(A.secret)) === reservedB && r7ChunkValues(h, A.secret).join('') === reservedB && r7AnyChunk(h.world, A.secret).every(k => k.includes('.g0.')) && r7PhysicalOK(h.world),
    'R7 保留前缀：以 manifest JSON 前缀开头的凭据同样分片，旧代 g1 残留已清理、逻辑值精确还原')
  // Unicode 非 ASCII UTF-8 字节边界与多字节字符不切断。
  const hu = await r7SeedOAuthNoToken(SECRET_OLD)
  const uni1024 = '密'.repeat(341) + 'a'
  const uni1025 = '密'.repeat(341) + 'ab'
  await hu.auth.saveConfig('cid-old', redirect, uni1024)
  check(r7Manifest(hu, A.secret) === null && hu.world.assets.get(A.secret) === uni1024 && enc.encode(uni1024).byteLength === 1024 && r7PhysicalOK(hu.world),
    'R7 Unicode 边界：多字节字符组合恰 1024 UTF-8 字节仍明文 inline')
  await hu.auth.saveConfig('cid-old', redirect, uni1025)
  const mu = r7Manifest(hu, A.secret), cu = r7ChunkValues(hu, A.secret)
  check(mu && mu.totalBytes === 1025 && mu.count === 2 && cu.join('') === uni1025 && cu.every(x => x !== undefined && enc.encode(x).byteLength <= 720) && (await hu.auth.loadAsset(A.secret)) === uni1025 && r7PhysicalOK(hu.world),
    'R7 Unicode 边界：1025 字节（非 ASCII）按 UTF-8 字符边界分片，可无损还原', { bytes: cu.map(x => enc.encode(x).byteLength) })
  const emoji = 'a' + '😀'.repeat(200)
  await hu.auth.saveConfig('cid-old', redirect, emoji)
  const ce = r7ChunkValues(hu, A.secret), me = r7Manifest(hu, A.secret)
  check(me && me.totalBytes === 801 && ce.map(x => enc.encode(x).byteLength).join(',') === '717,84' && ce.join('') === emoji && (await hu.auth.loadAsset(A.secret)) === emoji,
    'R7 Unicode 分片边界：720 字节落在 4 字节字符中间时回退到 717，不产生替换字符', { bytes: ce.map(x => enc.encode(x).byteLength) })
  cold = fork(hu); await cold.auth.init(); check(cold.auth.hasClientSecret() && (await cold.auth.loadAsset(A.secret)) === emoji, 'R7 Unicode 分片冷启：读取完整无乱码')
  // active 32768 边界与超限不落任何 active/备份/偏好。
  const hm = await r7SeedOAuthNoToken(SECRET_OLD)
  const maxSecret = 'M'.repeat(32768), overSecret = 'M'.repeat(32769)
  await hm.auth.saveConfig('cid-old', redirect, maxSecret)
  const mm = r7Manifest(hm, A.secret), cm = r7ChunkValues(hm, A.secret)
  check(mm && mm.totalBytes === 32768 && mm.count === 46 && cm.join('') === maxSecret && (await hm.auth.loadAsset(A.secret)) === maxSecret && r7PhysicalOK(hm.world) && !hm.world.assets.has(BACKUP),
    'R7 active 上限：32768 UTF-8 字节 secret 成功分片（46 片）、逻辑完整、物理每片<=1024')
  const beforeAssets = JSON.stringify([...hm.world.assets.entries()]), beforePrefs = JSON.stringify(hm.world.durablePrefs)
  const beforeJwt = hm.ctl.jwtCalls.length, beforeAdd = hm.ctl.addCalls, beforeUpd = hm.ctl.updateCalls
  await rejects(hm.auth.saveConfig('cid-old', redirect, overSecret), /内容过大|32769|上限 32768/, 'R7 active 32769 字节超限拒绝')
  check(JSON.stringify([...hm.world.assets.entries()]) === beforeAssets && JSON.stringify(hm.world.durablePrefs) === beforePrefs && hm.ctl.addCalls === beforeAdd && hm.ctl.updateCalls === beforeUpd && hm.auth.isStorageReady() && (await hm.auth.loadAsset(A.secret)) === maxSecret,
    'R7 active 超限：在任何 active/备份/偏好写入前拒绝，不截断且原 32768 凭据保持可用')
  cold = fork(hm); await cold.auth.init(); check(cold.auth.hasClientSecret() && (await cold.auth.loadAsset(A.secret)) === maxSecret, 'R7 active 最大分片冷启：完整恢复')
  // 备份容量函数精确边界 + UTF-8 字节计数。
  let capOK = true, capErr = ''
  try { hm.auth.validateAssetValueCapacity(BACKUP, 'b'.repeat(57344)); hm.auth.validateAssetValueCapacity(BACKUP, '密'.repeat(19114) + 'bb') } catch (err) { capOK = false; capErr = err.message }
  check(capOK, 'R7 backup 容量边界：57344 UTF-8 字节（含多字节组合）允许，未按 UTF-16 长度误判', { capErr })
  let capOver = ''
  try { hm.auth.validateAssetValueCapacity(BACKUP, 'b'.repeat(57345)) } catch (err) { capOver = err.message }
  check(/恢复日志过大|57345|上限 57344/.test(capOver), 'R7 backup 容量边界：57345 字节明确拒绝且不截断', { capOver })
}

async function r7LongCredentialTests() {
  const redirect = 'http://127.0.0.1:17840/callback'
  // 最大合法 SA（精确 32768 UTF-8 字节）导入、重启、更新、清除；32769 字节在任何写入前拒绝。
  const saBase = r7MakeSA('max-key', 'max-sub', '').length
  const maxSA = r7MakeSA('max-key', 'max-sub', 'K'.repeat(32768 - saBase))
  const overSA = r7MakeSA('max-key', 'max-sub', 'K'.repeat(32769 - saBase))
  check(enc.encode(maxSA).byteLength === 32768 && enc.encode(overSA).byteLength === 32769, 'R7 SA 边界夹具：精确 32768/32769 UTF-8 字节合成 JSON')
  const h = await seedSA()
  await h.auth.importServiceAccount(maxSA, 'max-app')
  const msa = r7Manifest(h, A.sa), csa = r7ChunkValues(h, A.sa)
  check(h.auth.isStorageReady() && h.auth.isLoggedIn() && h.auth.principalId() === 'sa:max-key:max-sub' && h.auth.getAppId() === 'max-app' && msa && msa.totalBytes === 32768 && msa.count === 46 && csa.join('') === maxSA && r7PhysicalOK(h.world) && !h.world.assets.has(BACKUP) && prefsHaveNoPlaintext(h),
    'R7 SA 上限：32768 字节导入成功，分片 46 片、主体/AppID/绑定一致、物理记录合法、偏好无明文', { chunks: msa && msa.count })
  await probeSA(h, 'R7 最大 SA 原实例：JWT/AGC 使用完整还原的 long key，仅一次请求', { key: 'max-key', sub: 'max-sub', app: 'max-app', principal: 'sa:max-key:max-sub' })
  let cold = fork(h); await cold.auth.init(); await probeSA(cold, 'R7 最大 SA 冷启：分片严格重组后仍可认证', { key: 'max-key', sub: 'max-sub', app: 'max-app', principal: 'sa:max-key:max-sub' })
  const beforeA = JSON.stringify([...h.world.assets.entries()]), beforeP = JSON.stringify(h.world.durablePrefs), beforeSeq = durableBinding(h).seq
  await rejects(h.auth.importServiceAccount(overSA, 'over-app'), /内容过大|32769|上限 32768/, 'R7 SA 32769 字节超限：提交拒绝')
  check(JSON.stringify([...h.world.assets.entries()]) === beforeA && JSON.stringify(h.world.durablePrefs) === beforeP && durableBinding(h).seq === beforeSeq && h.auth.isStorageReady() && h.auth.getAppId() === 'max-app' && h.world.assets.get(A.sa) === JSON.parse(beforeA).find(x => x[0] === A.sa)[1],
    'R7 SA 超限：未写任何 active/备份/偏好，原绑定/最大 SA 完整保留')
  await probeSA(h, 'R7 SA 超限拒绝后原实例仍只使用旧 max-key 主体', { key: 'max-key', sub: 'max-sub', app: 'max-app', principal: 'sa:max-key:max-sub' })
  const longSA2 = r7MakeSA('max-key', 'max-sub', 'Q'.repeat(5000))
  await h.auth.importServiceAccount(longSA2, 'max-app-2')
  const msa2 = r7Manifest(h, A.sa)
  check(h.auth.isStorageReady() && h.auth.getAppId() === 'max-app-2' && msa2 && msa2.gen === '1' && (await h.auth.loadAsset(A.sa)) === longSA2 && r7AnyChunk(h.world, A.sa).every(k => k.includes('.g1.')) && r7PhysicalOK(h.world) && !h.world.assets.has(BACKUP),
    'R7 SA 更新：最大旧值备份成功分片提交，新 SA 两代切换至 g1 并清理 g0，整套可用')
  await probeSA(h, 'R7 SA 更新后原实例：新 long SA 与 max-key 主体一致', { key: 'max-key', sub: 'max-sub', app: 'max-app-2', principal: 'sa:max-key:max-sub' })
  cold = fork(h); await cold.auth.init(); await probeSA(cold, 'R7 SA 更新后冷启：新分片 SA 完整可用', { key: 'max-key', sub: 'max-sub', app: 'max-app-2', principal: 'sa:max-key:max-sub' })
  await h.auth.clearServiceAccount()
  check(h.auth.isStorageReady() && !h.auth.isLoggedIn() && h.auth.getAuthMode() === 'oauth' && h.auth.getServiceAccountKeyId() === '' && !h.world.assets.has(A.sa) && r7AnyChunk(h.world, A.sa).length === 0 && !h.world.assets.has(BACKUP) && r7AnyChunk(h.world, BACKUP).length === 0 && r7PhysicalOK(h.world),
    'R7 清除长 SA：先墓碑后清分片/规范清单，最终无主别名、无分片、无备份残留')
  cold = fork(h); await cold.auth.init()
  check(cold.auth.isStorageReady() && !cold.auth.isLoggedIn() && cold.auth.getAuthMode() === 'oauth' && cold.auth.getServiceAccountKeyId() === '' && !cold.world.assets.has(A.sa) && r7AnyChunk(cold.world, A.sa).length === 0, 'R7 清除长 SA 后冷启：保持未登录 OAuth、无残留可误用')
  // 最大合法 OAuth token payload（精确 32768 字节）首次登录、重启、续期与超限拒绝。
  const nowBase = Math.floor(Date.now() / 1000)
  const payloadBase = JSON.stringify({ accessToken: '', refreshToken: '', expiresAt: nowBase + 3600 }).length
  const maxAccess = 'T'.repeat(32768 - payloadBase)
  const ht = await r7SeedOAuthNoToken(SECRET_OLD)
  ht.ctl.httpReply = { responseCode: 200, result: JSON.stringify({ access_token: maxAccess, refresh_token: '', expires_in: 3600 }) }
  await ht.auth.submitCode('synthetic-max-code')
  const mt = r7Manifest(ht, A.token), ct = r7ChunkValues(ht, A.token)
  let parsedMaxToken = null; try { parsedMaxToken = JSON.parse(ct.join('')) } catch (err) { parsedMaxToken = null }
  check(mt && mt.totalBytes === 32768 && parsedMaxToken && parsedMaxToken.accessToken === maxAccess && parsedMaxToken.refreshToken === '' && typeof parsedMaxToken.expiresAt === 'number' && parsedMaxToken.expiresAt >= nowBase + 3600 && parsedMaxToken.expiresAt <= nowBase + 3605 && ct.join('') === JSON.stringify(parsedMaxToken) && ht.auth.isLoggedIn() && ht.auth.principalId().includes('cid-old') && r7PhysicalOK(ht.world) && !ht.world.assets.has(BACKUP),
    'R7 token 上限：32768 字节 payload 登录成功并分片，物理记录合法、绑定 digest 与完整 token 一致', { totalBytes: mt && mt.totalBytes, chunks: mt && mt.count })
  await probeOAuth(ht, 'R7 最大 token 原实例：Bearer 为完整长 access token 且 client 正确', maxAccess, 'cid-old')
  cold = fork(ht); await cold.auth.init(); await probeOAuth(cold, 'R7 最大 token 冷启：分片重组后 Bearer 精确一致', maxAccess, 'cid-old')
  const overAccess = maxAccess + 'T'
  const beforeTA = JSON.stringify([...ht.world.assets.entries()]), beforeTP = JSON.stringify(ht.world.durablePrefs), beforeSeqT = durableBinding(ht).seq
  ht.ctl.httpReply = { responseCode: 200, result: JSON.stringify({ access_token: overAccess, refresh_token: '', expires_in: 3600 }) }
  await rejects(ht.auth.submitCode('synthetic-over-code'), /保存登录令牌失败|内容过大|32769|上限 32768/, 'R7 token payload 32769 字节超限拒绝')
  check(JSON.stringify([...ht.world.assets.entries()]) === beforeTA && JSON.stringify(ht.world.durablePrefs) === beforeTP && durableBinding(ht).seq === beforeSeqT && ht.auth.isLoggedIn(),
    'R7 token 超限：未写 active/备份/偏好，旧最大 token 绑定与内存会话保留')
  await probeOAuth(ht, 'R7 token 超限拒绝后原实例仍只发旧最大 token', maxAccess, 'cid-old')
  const hs = seedOAuth(SECRET_OLD, tokenText(ACCESS_OLD, REFRESH_OLD, 1)); await hs.auth.init()
  const longAccess = 'L'.repeat(5000), longRefresh = 'R'.repeat(4000)
  hs.ctl.httpReply = { responseCode: 200, result: JSON.stringify({ access_token: longAccess, refresh_token: longRefresh, expires_in: 3600 }) }
  const refreshedLong = await hs.auth.ensureToken()
  check(refreshedLong.accessToken === longAccess && refreshedLong.refreshToken === longRefresh && hs.auth.isLoggedIn() && r7Manifest(hs, A.token) && (await hs.auth.loadAsset(A.token)) === tokenText(longAccess, longRefresh, refreshedLong.expiresAt) && r7PhysicalOK(hs.world) && !hs.world.assets.has(BACKUP),
    'R7 长 token 续期：旧短 token -> 新长 access/refresh 分片提交，内存与安全存储一致')
  await probeOAuth(hs, 'R7 长 token 续期后原实例：Bearer 长 access 可用', longAccess, 'cid-old')
  cold = fork(hs); await cold.auth.init(); await probeOAuth(cold, 'R7 长 token 续期后冷启：Bearer 长 access 可用', longAccess, 'cid-old')
  // 长备份真实事务：长 secret + 长 token，合并变更恢复日志超 57344 必须在任何写入前拒绝；单独登出/改 secret 的约 30KB 分片备份成功。
  const hb = await r7SeedOAuthNoToken(SECRET_OLD)
  const longSec = 'Z'.repeat(32768)
  await hb.auth.saveConfig('cid-old', redirect, longSec)
  const long30 = 'A'.repeat(30000)
  hb.ctl.httpReply = { responseCode: 200, result: JSON.stringify({ access_token: long30, refresh_token: 'R'.repeat(100), expires_in: 3600 }) }
  await hb.auth.submitCode('code-long-secret-token')
  check(hb.auth.isLoggedIn() && r7Manifest(hb, A.token) && r7Manifest(hb, A.secret) && (await hb.auth.loadAsset(A.token)).includes(long30) && (await hb.auth.loadAsset(A.secret)) === longSec && r7PhysicalOK(hb.world) && !hb.world.assets.has(BACKUP),
    'R7 长 secret + 长 token 同时在线：两逻辑凭据独立分片，各自完整可读、无备份残留')
  const beforeBA = JSON.stringify([...hb.world.assets.entries()]), beforeBP = JSON.stringify(hb.world.durablePrefs), beforeSeqB = durableBinding(hb).seq
  await rejects(hb.auth.saveConfig('cid-new', redirect, 'short-new'), /恢复日志过大|上限 57344/, 'R7 备份超限：同时替换长 secret 并撤长 token 的恢复日志超过 57344 字节')
  check(JSON.stringify([...hb.world.assets.entries()]) === beforeBA && JSON.stringify(hb.world.durablePrefs) === beforeBP && durableBinding(hb).seq === beforeSeqB && !hb.world.assets.has(BACKUP) && r7AnyChunk(hb.world, BACKUP).length === 0 && hb.auth.isLoggedIn(),
    'R7 备份超限：在写任何 active/备份/偏好前拒绝，无暂存分片，原长 secret/token 与绑定整套保留')
  await probeOAuth(hb, 'R7 备份超限拒绝后原实例：长 token/长 secret 仍可认证一次', long30, 'cid-old')
  hb.world.cuts.length = 0
  await hb.auth.logout()
  const backupManifests = hb.world.cuts.map(c => { const raw = c.assets.get(BACKUP); if (!raw || !raw.startsWith(R7_MANIFEST_PREFIX)) return null; try { return JSON.parse(raw) } catch (e) { return null } }).filter(x => x && x.schema === 'yopu.auth.asset.manifest.v1')
  check(!hb.auth.isLoggedIn() && hb.auth.isStorageReady() && !hb.world.assets.has(A.token) && r7AnyChunk(hb.world, A.token).length === 0 && !hb.world.assets.has(BACKUP) && r7AnyChunk(hb.world, BACKUP).length === 0 && backupManifests.length > 0 && backupManifests.every(x => x.totalBytes > 1024 && x.totalBytes <= 57344 && x.count <= 80) && r7PhysicalOK(hb.world),
    'R7 长 token 登出：真实恢复日志以多片清单提交（旧值>1024），墓碑/分片/规范清单与备份全部清理', { backupBytes: backupManifests.map(x => x.totalBytes), backupChunks: backupManifests.map(x => x.count) })
  cold = fork(hb); await cold.auth.init()
  check(cold.auth.isStorageReady() && !cold.auth.isLoggedIn() && cold.auth.getClientId() === 'cid-old' && (await cold.auth.loadAsset(A.secret)) === longSec && r7PhysicalOK(cold.world), 'R7 长 token 登出后冷启：保持未登录，长 secret 仍完整')
  await hb.auth.saveConfig('cid-new', redirect, 'short-new')
  const mShort = r7Manifest(hb, A.secret), cShort = r7ChunkValues(hb, A.secret)
  check(hb.auth.isStorageReady() && hb.auth.getClientId() === 'cid-new' && mShort && mShort.totalBytes === 9 && mShort.gen === '1' && cShort.length === 1 && cShort[0] === 'short-new' && (await hb.auth.loadAsset(A.secret)) === 'short-new' && r7AnyChunk(hb.world, A.secret).every(k => k.includes('.g1.')) && r7AnyChunk(hb.world, A.secret).length === 1 && !hb.world.assets.has(BACKUP) && r7AnyChunk(hb.world, BACKUP).length === 0 && r7PhysicalOK(hb.world),
    'R7 长备份成功事务：长 secret 更换为短值后仍保持受保护分片（g1 单块），旧长 g0/备份清理且逻辑值精确')
  cold = fork(hb); await cold.auth.init()
  check(cold.auth.isStorageReady() && cold.auth.getClientId() === 'cid-new' && cold.auth.hasClientSecret() && (await cold.auth.loadAsset(A.secret)) === 'short-new' && r7AnyChunk(cold.world, A.secret).every(k => k.includes('.g1.')) && r7AnyChunk(cold.world, A.secret).length === 1 && r7PhysicalOK(cold.world), 'R7 长备份成功事务冷启：短 secret 受保护分片兼容、无旧分片误用')
}

async function r7IntegrityAndCrashTests() {
  const longOld = r7MakeSA('max-key', 'max-sub', 'Q'.repeat(5000))
  const crashSA = r7MakeSA('crash-key', 'crash-sub', 'W'.repeat(3500))
  const oldExp = { key: 'max-key', sub: 'max-sub', app: 'app-long', principal: 'sa:max-key:max-sub' }
  const newExp = { key: 'crash-key', sub: 'crash-sub', app: 'app-crash', principal: 'sa:crash-key:crash-sub' }
  const base = await seedSA(); await base.auth.init(); await base.auth.importServiceAccount(longOld, 'app-long')
  const fresh = () => coldFrom(capture(base.world, 'corrupt-base'))
  const expectCorrupt = async (label, mutate, pattern) => {
    const c = fresh(); mutate(c.world.assets); clearObs(c); c.ctl.httpReply = { responseCode: 200, result: '{}' }
    let err = ''
    try { await c.auth.init() } catch (e) { err = e.message }
    check(pattern.test(err) && !c.auth.isStorageReady() && !c.auth.isLoggedIn() && c.auth.principalId() === '' && c.ctl.jwtCalls.length === 0 && c.ctl.httpCalls.length === 0,
      'R7 分片完整性：' + label + ' 明确报错、状态锁定、零 JWT/HTTP', { error: err.slice(0, 140) })
    await probeLocked(c, 'R7 分片损坏锁定[' + label + ']：全部使用路径拒绝')
  }
  const manifestOf = assets => JSON.parse(assets.get(A.sa))
  const putManifest = (assets, m) => assets.set(A.sa, JSON.stringify(m))
  await expectCorrupt('缺块', a => { const m = manifestOf(a); a.delete(r7ChunkAlias(A.sa, m.gen, 1)) }, /分片缺失/)
  await expectCorrupt('错序', a => { const m = manifestOf(a); const p0 = r7ChunkAlias(A.sa, m.gen, 0), p1 = r7ChunkAlias(A.sa, m.gen, 1); const t = a.get(p0); a.set(p0, a.get(p1)); a.set(p1, t) }, /摘要|编码|分片长度/)
  await expectCorrupt('错 digest', a => { const m = manifestOf(a); m.digest = (m.digest[0] === '0' ? '1' : '0') + m.digest.slice(1); putManifest(a, m) }, /摘要/)
  await expectCorrupt('错 alias', a => { const m = manifestOf(a); m.alias = A.token; putManifest(a, m) }, /别名不匹配/)
  await expectCorrupt('未知版本', a => { const m = manifestOf(a); m.version = 2; putManifest(a, m) }, /版本不受支持/)
  await expectCorrupt('未知 schema', a => { const m = manifestOf(a); m.schema = 'yopu.auth.asset.manifest.v9'; putManifest(a, m) }, /版本不受支持/)
  await expectCorrupt('未知字段', a => { const m = manifestOf(a); m.extra = 'x'; putManifest(a, m) }, /未知字段/)
  await expectCorrupt('规范清单截断', a => { a.set(A.sa, a.get(A.sa).slice(0, -3)) }, /JSON 无法解析|损坏/)
  await expectCorrupt('多余分片', a => { const m = manifestOf(a); a.set(r7ChunkAlias(A.sa, m.gen, m.count), 'x') }, /多余记录/)
  await expectCorrupt('重复分片内容', a => { const m = manifestOf(a); a.set(r7ChunkAlias(A.sa, m.gen, 1), a.get(r7ChunkAlias(A.sa, m.gen, 0))) }, /摘要|编码/)
  await expectCorrupt('分片截断', a => { const m = manifestOf(a); a.set(r7ChunkAlias(A.sa, m.gen, 0), a.get(r7ChunkAlias(A.sa, m.gen, 0)).slice(0, 100)) }, /分片长度非法/)
  await expectCorrupt('嵌套清单', a => { const m = manifestOf(a); a.set(r7ChunkAlias(A.sa, m.gen, 0), a.get(A.sa)) }, /嵌套清单/)
  // 运行中物理分片被删：refresh/agcSend 均抛分片缺失，不返回部分值、不发起 JWT/HTTP。
  const live = await seedSA(); await live.auth.init(); await live.auth.importServiceAccount(longOld, 'app-long')
  const lm = r7Manifest(live, A.sa); live.world.assets.delete(r7ChunkAlias(A.sa, lm.gen, 2)); clearObs(live); live.ctl.httpReply = { responseCode: 200, result: '{}' }
  await rejects(live.auth.refreshLoginState(), /分片缺失/, 'R7 运行中缺块：refreshLoginState 明确抛错')
  await rejects(live.auth.agcSend('GET', '/must-not-send'), /分片缺失/, 'R7 运行中缺块：agcSend 拒绝且不发起请求')
  check(live.ctl.jwtCalls.length === 0 && live.ctl.httpCalls.length === 0 && live.ctl.httpClients === 0, 'R7 运行中缺块：零 JWT、零 HTTP、零客户端')
  // 写分片中途失败：暂存片回滚清理，旧整套保留且可重试。
  {
    const h = await seedSA(); await h.auth.init()
    let activeChunkAdds = 0
    h.ctl.beforeAssetWrite = async (op, alias) => { if (op === 'add' && alias.startsWith(A.sa + '.g') && ++activeChunkAdds === 3) throw new Error('injected active chunk write failure') }
    await rejects(h.auth.importServiceAccount(crashSA, 'app-crash'), /injected active chunk write failure/, 'R7 分片写中途失败：apply 阶段注入')
    h.ctl.beforeAssetWrite = null
    check(h.auth.isStorageReady() && h.auth.isLoggedIn() && h.auth.principalId() === OLD.principal && h.auth.getAppId() === 'old-app' && (await h.auth.loadAsset(A.sa)) === SA_OLD && h.world.assets.get(A.sa) === SA_OLD && r7AnyChunk(h.world, A.sa).length === 0 && !h.world.assets.has(BACKUP) && r7AnyChunk(h.world, BACKUP).length === 0 && r7PhysicalOK(h.world),
      'R7 分片写中途失败：清理暂存片与恢复日志，旧 SA 明文/主体/AppID 整套不变', { activeChunkAdds })
    await probeSA(h, 'R7 分片写失败恢复后原实例：旧 SA 正常认证一次', OLD)
    await h.auth.importServiceAccount(crashSA, 'app-crash')
    await probeSA(h, 'R7 分片写失败后重试成功：新长 SA 整套提交并认证', newExp)
  }
  // 规范清单提交 update 失败：旧逻辑读保持完整，新暂存片清理并回滚。
  {
    const h = await seedSA(); await h.auth.init(); await h.auth.importServiceAccount(longOld, 'app-long')
    let injected = 0
    h.ctl.beforeAssetWrite = async (op, alias) => { if (op === 'update' && alias === A.sa && injected === 0) { injected++; throw new Error('injected canonical commit failure') } }
    await rejects(h.auth.importServiceAccount(crashSA, 'app-crash'), /injected canonical commit failure/, 'R7 canonical 提交前中断：注入 active 清单 update 失败')
    h.ctl.beforeAssetWrite = null
    const mm = r7Manifest(h, A.sa)
    check(injected === 1 && h.auth.isStorageReady() && h.auth.isLoggedIn() && h.auth.principalId() === oldExp.principal && h.auth.getAppId() === 'app-long' && mm && mm.gen === '0' && (await h.auth.loadAsset(A.sa)) === longOld && r7AnyChunk(h.world, A.sa).every(k => k.includes('.g0.')) && !h.world.assets.has(BACKUP) && r7PhysicalOK(h.world),
      'R7 canonical 提交前中断：旧 g0 清单/分片完整可读，新 g1 暂存片清理，旧主体保留')
    await probeSA(h, 'R7 canonical 失败恢复后：仍使用旧长 SA 主体', oldExp)
  }
  // 两次系统写之间强杀：短 SA 首次升级长 SA，每个物理写/flush 切点独立冷启只能整套旧或整套新（含未提交暂存片清理）。
  {
    const h = await seedSA(); await h.auth.init(); h.world.cuts.length = 0
    await h.auth.importServiceAccount(crashSA, 'app-crash')
    const cuts = h.world.cuts.slice()
    const flushAt = cuts.findIndex(c => c.label === 'flush:commit')
    const canonicalAt = cuts.findIndex(c => c.label === 'asset:update:' + A.sa)
    const failures = []; let oldCount = 0, newCount = 0
    for (let i = 0; i < cuts.length; i++) {
      const expected = i >= flushAt ? newExp : OLD
      const cc = coldFrom(cuts[i]); clearObs(cc); cc.ctl.httpReply = { responseCode: 200, result: '{}' }
      try {
        await cc.auth.init(); await cc.auth.refreshLoginState(); await cc.auth.agcSend('GET', '/crash-probe')
        const req = cc.ctl.httpCalls[0]; const authz = req && req.opt && req.opt.header && req.opt.header.Authorization
        const raw = await cc.auth.loadAsset(A.sa)
        const ok = cc.auth.isStorageReady() && cc.auth.isLoggedIn() && cc.auth.principalId() === expected.principal && cc.auth.getAppId() === expected.app &&
          cc.auth.getServiceAccountKeyId() === expected.key && cc.auth.getServiceAccountSubAccount() === expected.sub && raw === (i >= flushAt ? crashSA : SA_OLD) &&
          cc.ctl.jwtCalls.length === 1 && cc.ctl.jwtCalls[0] === expected.key && cc.ctl.httpCalls.length === 1 && authz === 'Bearer mock-jwt-' + expected.key &&
          !cc.world.assets.has(BACKUP) && r7AnyChunk(cc.world, BACKUP).length === 0 && r7PhysicalOK(cc.world) &&
          (canonicalAt < 0 || i >= canonicalAt || r7AnyChunk(cc.world, A.sa).length === 0)
        if (!ok) failures.push({ i, label: cuts[i].label, expected: expected.key, ready: cc.auth.isStorageReady(), principal: cc.auth.principalId(), app: cc.auth.getAppId(), jwt: cc.ctl.jwtCalls.slice(), http: cc.ctl.httpCalls.length, backup: cc.world.assets.has(BACKUP), chunks: r7AnyChunk(cc.world, A.sa).length })
        if (i >= flushAt) newCount++; else oldCount++
      } catch (err) { failures.push({ i, label: cuts[i].label, error: err.message }) }
    }
    check(failures.length === 0 && oldCount > 0 && newCount > 0 && cuts.some(c => c.label.startsWith('asset:add:' + A.sa + '.g')) && cuts.some(c => c.label === 'asset:update:' + A.sa),
      'R7 强杀切点（短 SA→长 SA）：每个物理写/flush 后冷启仅整套旧或整套新、恢复日志/暂存片清理、认证只发对应主体', { cuts: cuts.length, oldCount, newCount, failures: failures.slice(0, 3) })
  }
  // 两次系统写之间强杀：长 SA 更新（长备份多片 + active 新分片 + 提交后清理），全部切点冷启整套一致。
  {
    const h = await seedSA(); await h.auth.init(); await h.auth.importServiceAccount(longOld, 'app-long'); h.world.cuts.length = 0
    await h.auth.importServiceAccount(crashSA, 'app-crash')
    const cuts = h.world.cuts.slice()
    const flushAt = cuts.findIndex(c => c.label === 'flush:commit')
    const failures = []; let oldCount = 0, newCount = 0
    for (let i = 0; i < cuts.length; i++) {
      const expectNew = i >= flushAt
      const expected = expectNew ? newExp : oldExp
      const cc = coldFrom(cuts[i]); clearObs(cc); cc.ctl.httpReply = { responseCode: 200, result: '{}' }
      try {
        await cc.auth.init(); await cc.auth.refreshLoginState(); await cc.auth.agcSend('GET', '/crash-probe')
        const req = cc.ctl.httpCalls[0]; const authz = req && req.opt && req.opt.header && req.opt.header.Authorization
        const raw = await cc.auth.loadAsset(A.sa)
        const ok = cc.auth.isStorageReady() && cc.auth.isLoggedIn() && cc.auth.principalId() === expected.principal && cc.auth.getAppId() === expected.app &&
          cc.auth.getServiceAccountKeyId() === expected.key && cc.auth.getServiceAccountSubAccount() === expected.sub && raw === (expectNew ? crashSA : longOld) &&
          cc.ctl.jwtCalls.length === 1 && cc.ctl.jwtCalls[0] === expected.key && cc.ctl.httpCalls.length === 1 && authz === 'Bearer mock-jwt-' + expected.key &&
          !cc.world.assets.has(BACKUP) && r7AnyChunk(cc.world, BACKUP).length === 0 && r7PhysicalOK(cc.world)
        if (!ok) failures.push({ i, label: cuts[i].label, expected: expected.key, ready: cc.auth.isStorageReady(), principal: cc.auth.principalId(), app: cc.auth.getAppId(), rawMatch: raw === (expectNew ? crashSA : longOld), jwt: cc.ctl.jwtCalls.slice(), http: cc.ctl.httpCalls.length, backup: cc.world.assets.has(BACKUP), backupChunks: r7AnyChunk(cc.world, BACKUP).length })
        if (expectNew) newCount++; else oldCount++
      } catch (err) { failures.push({ i, label: cuts[i].label, error: err.message }) }
    }
    check(failures.length === 0 && oldCount > 0 && newCount > 0 && cuts.some(c => c.label.startsWith('asset:add:' + BACKUP + '.g')) && cuts.some(c => c.label.startsWith('asset:remove:' + BACKUP + '.g')),
      'R7 强杀切点（长 SA 更新/长分片备份）：每个切点冷启仅整套旧或新，备份分片/墓碑残留清理，零混配请求', { cuts: cuts.length, oldCount, newCount, failures: failures.slice(0, 3) })
  }
  // 回滚再失败：active 已更新、偏好 flush 失败、恢复旧清单 update 再失败 → 原实例锁定；解除后冷启从备份收敛旧整套。
  {
    const h = await seedSA(); await h.auth.init(); await h.auth.importServiceAccount(longOld, 'app-long')
    h.ctl.flushFail = 1; h.ctl.updateFailFrom = h.ctl.updateCalls + 2
    await rejects(h.auth.importServiceAccount(crashSA, 'app-crash'), /回滚未能确认|锁定|injected/, 'R7 长分片回滚再失败：原实例锁定')
    const bRaw = h.world.assets.get(BACKUP), bm = bRaw && bRaw.startsWith(R7_MANIFEST_PREFIX) ? JSON.parse(bRaw) : null
    check(!h.auth.isStorageReady() && !h.auth.isLoggedIn() && h.auth.principalId() === '' && r7PhysicalOK(h.world) && bm && bm.schema === 'yopu.auth.asset.manifest.v1' && h.world.durablePrefs[BIND] && JSON.parse(h.world.durablePrefs[BIND]).appId === 'app-long',
      'R7 长分片回滚再失败：原实例 fail-closed，持久偏好仍旧、完整分片恢复日志保留供对账', { backupChunks: bm && bm.count })
    await probeLocked(h, 'R7 长分片回滚再失败锁定：零 JWT/HTTP/写入')
    const cold = fork(h); await cold.auth.init(); await probeSA(cold, 'R7 长分片双失败后冷启：从可验证恢复日志恢复整套旧主体与旧长 SA', oldExp)
    check((await cold.auth.loadAsset(A.sa)) === longOld && r7PhysicalOK(cold.world) && !cold.world.assets.has(BACKUP) && r7AnyChunk(cold.world, BACKUP).length === 0,
      'R7 长分片双失败冷启：旧长 SA 完整还原、恢复日志清理、物理记录合法')
  }
}

async function storageLifecycleTests() {
  const empty = makeAuth()
  await empty.auth.init()
  check(empty.ctl.queryCalls <= 12 && empty.ctl.removeCalls === 0, '空存储冷启不逐个探测分片槽位', { calls: empty.ctl.queryCalls })
  const pages = makeAuth()
  for (let i = 0; i < 79; i++) pages.world.assets.set(r7ChunkAlias(A.sa, '0', i), 'staged')
  pages.world.assets.set('other.g0.p000', 'unrelated')
  pages.world.assets.set(A.sa + '.g0.p000.other', 'unrelated')
  pages.world.assets.set(r7ChunkAlias(A.sa, '1', 0), 'staged')
  await pages.auth.init()
  check(pages.world.assets.size === 2 && [...pages.world.assets.values()].every(v => v === 'unrelated') &&
    pages.ctl.assetCalls.filter(c => c.op === 'list').length === 3, '跨页清理仅删除本服务未引用的精确分片别名')

  const account = makeAuth()
  await account.auth.init()
  const active = r7MakeSA('live', 'live', 'X'.repeat(2048))
  await account.auth.importServiceAccount(active, 'live-app')
  const unavailable = fork(account)
  unavailable.ctl.failList = true
  await unavailable.auth.init()
  check(unavailable.ctl.assetCalls.some(c => c.op === 'list') && unavailable.ctl.removeCalls === 0 &&
    unavailable.auth.isStorageReady() && await unavailable.auth.loadAsset(A.sa) === active,
    '属性查询失败时跳过清理，保留并严格读取在用分片')

  for (const long of [false, true]) {
    for (const field of ['app', 'mode']) {
      const h = makeAuth()
      await h.auth.init()
      if (long) await h.auth.importServiceAccount(r7MakeSA('before', 'before', 'X'.repeat(2048)), 'before')
      const target = long ? 'update' : 'remove'
      h.ctl.beforeAssetWrite = async (op, alias) => {
        if (alias === BACKUP && op === target) throw Error('injected cleanup failure')
      }
      await h.auth.importServiceAccount(SA_NEW, 'new-app')
      const before = durableBinding(h)
      const remaining = new Map(h.world.assets)
      const edit = () => field === 'app' ? h.auth.saveAppId('confirmed-app') : h.auth.setAuthMode('oauth')
      await rejects(edit(), /injected|未保存/, '清理仍失败时禁止推进偏好版本')
      check(remaining.has(BACKUP) && h.world.assets.get(BACKUP) === remaining.get(BACKUP) &&
        durableBinding(h).seq === before.seq, '重试前保留当前绑定与恢复日志')
      h.ctl.beforeAssetWrite = null
      await edit()
      const current = fork(h)
      await current.auth.init()
      const correct = a => a.isStorageReady() && a.getAppId() === (field === 'app' ? 'confirmed-app' : 'new-app') &&
        a.getAuthMode() === (field === 'mode' ? 'oauth' : 'service_account')
      check(correct(current.auth) && !h.world.assets.has(BACKUP), '清理恢复后可推进偏好并冷启', {long,field})
      const restarted = fork(current)
      await restarted.auth.init()
      check(correct(restarted.auth) && await restarted.auth.loadAsset(A.sa) === SA_NEW, '再次冷启后保留账号和偏好', {long,field})
      // 模拟旧客户端已经推进偏好、但上一笔日志未删除的持久状态。
      const oldClient = makeAuth({ prefs: h.world.durablePrefs, secrets: Object.fromEntries(remaining) })
      await oldClient.auth.init()
      check(correct(oldClient.auth) && !oldClient.world.assets.has(BACKUP), '存量旧日志只在凭据和偏好完全匹配后清理', {long,field})
      const mixed = makeAuth({ prefs: h.world.durablePrefs, secrets: Object.fromEntries(remaining) })
      mixed.world.assets.set(A.sa, SA_OLD)
      await rejects(mixed.auth.init(), /锁定|不匹配/, '旧日志叠加错误主体禁止恢复')
      check(!mixed.auth.isStorageReady() && mixed.world.assets.has(BACKUP), '无法证明归属时保留日志且不开放账号')
    }
  }

  const h = makeAuth()
  await h.auth.init()
  const secret = '"'.repeat(30000) + '\n密钥\\end'
  const redirect = 'http://127.0.0.1:17840/callback'
  await h.auth.saveConfig('cid', redirect, secret)
  const cold = fork(h)
  await cold.auth.init()
  check(await cold.auth.loadAsset(A.secret) === secret, '转义密集的长凭据重启后仍可读取')
  await cold.auth.saveConfig('cid', redirect, '', true)
  const cut = cold.world.cuts.find(c => c.label === 'asset:remove:' + A.secret && c.assets.has(BACKUP))
  if (!cut) throw Error('未命中清除已完成、偏好未提交的中断点')
  const interrupted = coldFrom(cut)
  await interrupted.auth.init()
  check(await interrupted.auth.loadAsset(A.secret) === secret && !interrupted.world.assets.has(BACKUP),
    '长凭据清除中断时能从紧凑日志恢复旧值')
  const cleared = fork(cold)
  await cleared.auth.init()
  check(!cleared.auth.hasClientSecret() && cleared.world.assets.size === 0, '转义密集凭据可单独清除并重启')
}

(async () => {
  await storageLifecycleTests()
  const sections = [a01AndNormalTests, saFailureAndCrashTests, oauthCredentialAndFailureTests, oauthRefreshTests, compatibilityAndIntegrityTests, modeSwitchTests, concurrencyTests, r7ChunkBoundaryTests, r7LongCredentialTests, r7IntegrityAndCrashTests]
  for (const run of sections) await run()
  const exitCode = failed > 0 ? 1 : 0
  console.log(JSON.stringify({ total, failed, passed: total - failed, exitCode }))
  if (failed > 0) process.exitCode = 1
})().catch(err => { failed++; console.error('FATAL', err && err.stack || err); console.log(JSON.stringify({ total, failed, exitCode: 2 })); process.exitCode = 2 })
