// Round 4 回归：真实 AuthService 资产/偏好回滚 + 真实 SigningService 候选/使用时/导入校验。
// 运行：node scripts/harmony-signing-round4-review.cjs（全部为合成内存存储与传输桩，不访问网络/真实配置）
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

function makeAuth(initial) {
  initial = initial || {}
  const prefs = Object.assign({}, initial.prefs || {})
  const store = new Map(Object.entries(initial.secrets || {}))
  const ctl = { flushFail: 0, updateFailFrom: 0, updateCalls: 0, removeFail: 0, httpCalls: [], httpReply: null }
  const encoder = { encodeInto: s => new TextEncoder().encode(s) }
  const decode = v => new TextDecoder().decode(v)
  const asset = {
    Tag: { ALIAS: 'ALIAS', RETURN_TYPE: 'RETURN_TYPE', SECRET: 'SECRET', ACCESSIBILITY: 'ACCESSIBILITY' },
    ReturnType: { ALL: 'ALL' }, Accessibility: { DEVICE_FIRST_UNLOCKED: 1 }, ErrorCode: { NOT_FOUND: 24000002 }
  }
  const aliasOf = q => decode(q.get(asset.Tag.ALIAS))
  const fail = (m, code) => { const e = new Error(m); if (code) e.code = code; throw e }
  const api = {
    add: async attrs => {
      const a = decode(attrs.get(asset.Tag.ALIAS))
      if (store.has(a)) fail('alias already exists')
      store.set(a, decode(attrs.get(asset.Tag.SECRET)))
    },
    update: async (q, attrs) => {
      ctl.updateCalls++
      const a = aliasOf(q)
      if (!store.has(a)) fail('not found', 24000002)
      if (ctl.updateFailFrom > 0 && ctl.updateCalls >= ctl.updateFailFrom) fail('asset update injected failure')
      store.set(a, decode(attrs.get(asset.Tag.SECRET)))
    },
    query: async q => {
      const a = aliasOf(q)
      if (!store.has(a)) fail('not found', 24000002)
      const row = new Map()
      row.set(asset.Tag.SECRET, new TextEncoder().encode(store.get(a)))
      return [row]
    },
    remove: async q => {
      if (ctl.removeFail > 0) { ctl.removeFail--; fail('asset remove injected failure') }
      const a = aliasOf(q)
      if (!store.has(a)) fail('not found', 24000002)
      store.delete(a)
    }
  }
  const prefObj = {
    getSync: (k, f) => prefs[k] !== undefined ? prefs[k] : f,
    putSync: (k, v) => { prefs[k] = v },
    deleteSync: k => { delete prefs[k] },
    flush: async () => { if (ctl.flushFail > 0) { ctl.flushFail--; throw new Error('prefs flush injected failure') } }
  }
  const http = { RequestMethod: { POST: 'POST', GET: 'GET' }, HttpDataType: { STRING: 'string' }, createHttp: () => ({ request: async (url, opt) => { ctl.httpCalls.push({ url, opt }); if (!ctl.httpReply) throw new Error('no http reply'); return ctl.httpReply }, destroy: () => {} }) }
  const mock = n => ({
    '@kit.AbilityKit': {}, '@kit.ArkData': { preferences: { getPreferences: async () => prefObj } },
    '@kit.AssetStoreKit': { asset: Object.assign({}, asset, api) }, '@kit.NetworkKit': { http },
    '@kit.ArkTS': { util: { TextEncoder: class { encodeInto(s) { return encoder.encodeInto(s) } }, TextDecoder: class { decodeToString(v) { return decode(v) } } } },
    '@kit.CryptoArchitectureKit': {}
  }[n] || {})
  const exp = {}
  const src = fs.readFileSync('apps/harmony/entry/src/main/ets/services/AuthService.ets', 'utf8')
  const ts = require(require.resolve('typescript', { paths: [path.resolve('apps/desktop')] }))
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
  new Function('exports', 'require', js)(exp, mock)
  const transport = { oauthStop: () => {}, serviceAccountJwt: async () => 'jwt' }
  const auth = new exp.AuthService({ filesDir: '/mock' }, transport)
  return { auth, ctl, prefs, store }
}
const A = { token: 'yopu_huawei_oauth_token', secret: 'yopu_huawei_client_secret', sa: 'yopu_huawei_service_account' }
const saOld = JSON.stringify({ key_id: 'old-key', private_key: 'old-private', sub_account: 'old-sub' })
const saNew = JSON.stringify({ key_id: 'new-key', private_key: 'new-private', sub_account: 'new-sub' })

async function authTests() {
  // 1. 正常保存跨存储一致，且真实 asset.update 回读一致。
  {
    const h = makeAuth({ prefs: { oauth_client_id: 'old-client', oauth_redirect_uri: 'http://127.0.0.1:9/old' }, secrets: { [A.secret]: 'old-secret' } })
    await h.auth.init()
    await h.auth.saveConfig('new-client', 'http://127.0.0.1:9/new', 'new-secret')
    check(h.store.get(A.secret) === 'new-secret' && h.prefs.oauth_client_id === 'new-client' && h.prefs.oauth_redirect_uri === 'http://127.0.0.1:9/new' && h.auth.hasClientSecret() === true && h.auth.getClientId() === 'new-client', 'auth/正常双写：真实 asset 与偏好落盘后才更新内存')
  }
  // 2. flush 失败一次 → prefs、旧 secret、内存全部回滚。
  {
    const h = makeAuth({ prefs: { oauth_client_id: 'old-client', oauth_redirect_uri: 'http://127.0.0.1:9/old' }, secrets: { [A.secret]: 'old-secret' } })
    await h.auth.init()
    h.ctl.flushFail = 1
    await rejects(h.auth.saveConfig('new-client', 'http://127.0.0.1:9/new', 'new-secret'), /mock|injected/i, 'auth/saveConfig flush失败')
    check(h.store.get(A.secret) === 'old-secret' && h.prefs.oauth_client_id === 'old-client' && h.prefs.oauth_redirect_uri === 'http://127.0.0.1:9/old' && h.auth.hasClientSecret() === true && h.auth.getClientId() === 'old-client' && h.auth.isStorageReady(), 'auth/偏好 flush 失败：真实 asset 旧值恢复、旧偏好及内存一致且未锁死')
  }
  // 3. flush + 回滚 flush + 回滚 asset 都失败 → 锁定；移除故障后重新 init 对账实际磁盘。
  {
    const h = makeAuth({ prefs: { oauth_client_id: 'old-client', oauth_redirect_uri: 'http://127.0.0.1:9/old' }, secrets: { [A.secret]: 'old-secret' } })
    await h.auth.init()
    h.ctl.flushFail = 2
    h.ctl.updateFailFrom = h.ctl.updateCalls + 2 // 首次提交 update 成功；回滚 update 起全部失败（含 storeAsset 内重试）
    let err = await rejects(h.auth.saveConfig('new-client', 'http://127.0.0.1:9/new', 'new-secret'), /回滚未能确认/, 'auth/回滚失败必须锁定')
    check(h.auth.isStorageReady() === false && h.auth.getClientId() === '' && h.auth.hasClientSecret() === false, 'auth/回滚再失败：锁定内存并清除半提交会话', err.message)
    h.ctl.flushFail = 0; h.ctl.updateFailFrom = 0
    await h.auth.init()
    check(h.auth.isStorageReady() && h.auth.hasClientSecret() === (h.store.get(A.secret) !== '') && h.auth.getClientId() === h.prefs.oauth_client_id, 'auth/锁定后重新 init 以实际持久化状态对账', { hasSecret: h.auth.hasClientSecret(), id: h.auth.getClientId() })
  }
  // 4. SA 覆盖写 flush 失败：旧 key/sub/appId/mode/凭据保持，旧主体可继续使用（同主体不混配）。
  {
    const h = makeAuth({ prefs: { service_account_key_id: 'old-key', service_account_sub_account: 'old-sub', agc_app_id: 'old-app', auth_mode: 'service_account' }, secrets: { [A.sa]: saOld } })
    await h.auth.init()
    h.ctl.flushFail = 1
    await rejects(h.auth.importServiceAccount(saNew, 'new-app'), /injected/i, 'auth/SA覆盖 flush失败')
    check(h.store.get(A.sa) === saOld && h.prefs.service_account_key_id === 'old-key' && h.prefs.service_account_sub_account === 'old-sub' && h.prefs.agc_app_id === 'old-app' && h.prefs.auth_mode === 'service_account' && h.auth.getServiceAccountKeyId() === 'old-key' && h.auth.getAppId() === 'old-app', 'auth/SA 覆盖失败：旧 asset/绑定键/appId/mode/内存整套保留')
    check(await h.auth.refreshLoginState() && h.auth.principalId().indexOf('old-key') >= 0, 'auth/SA 回滚后旧凭据仍可认证且主体保持旧 key')
    await h.auth.importServiceAccount(saNew, 'new-app')
    check(h.store.get(A.sa) === saNew && h.prefs.service_account_key_id === 'new-key' && h.prefs.agc_app_id === 'new-app' && h.auth.principalId().indexOf('new-key') >= 0, 'auth/SA 故障解除后新值整套成功提交')
  }
  // 5. submitCode：真实 asset + 偏好写入，flush 失败一次回滚 token/auth_mode/内存。
  {
    // R7：旧版无绑定元数据仅在偏好 key/sub 与安全凭据主体一致时才可迁移；本场景测 submitCode 回滚，不测冲突，故合成凭据与主体保持一致。
    const h = makeAuth({ prefs: { oauth_client_id: 'cid', oauth_redirect_uri: 'http://127.0.0.1:17840/callback', auth_mode: 'service_account', service_account_key_id: 'old-key', service_account_sub_account: 'old-sub', agc_app_id: 'a' }, secrets: { [A.token]: JSON.stringify({ accessToken: 'old-token', refreshToken: 'old-refresh', expiresAt: 9999999999 }), [A.sa]: saOld } })
    await h.auth.init()
    h.ctl.httpReply = { responseCode: 200, result: JSON.stringify({ access_token: 'new-token', refresh_token: 'new-refresh', expires_in: 3600 }) }
    h.ctl.flushFail = 1
    await rejects(h.auth.submitCode('auth-code'), /保存登录令牌失败|injected/i, 'auth/submitCode flush失败')
    check(h.store.get(A.token).includes('old-token') && h.prefs.auth_mode === 'service_account' && h.auth.requireToken().accessToken === 'old-token' && h.auth.getAuthMode() === 'service_account', 'auth/登录 token 与 auth_mode 跨存储失败回滚：旧会话仍一致')
    await h.auth.submitCode('auth-code')
    check(h.store.get(A.token).includes('new-token') && h.prefs.auth_mode === 'oauth' && h.auth.requireToken().accessToken === 'new-token' && h.auth.getAuthMode() === 'oauth', 'auth/登录成功后新 token 与 auth_mode 同步提交')
  }
  // 6. ensureToken 刷新写 asset 失败且回滚 update 也失败 → 锁定；再 init 对账。
  {
    const h = makeAuth({ prefs: { oauth_client_id: 'cid', auth_mode: 'oauth' }, secrets: { [A.token]: JSON.stringify({ accessToken: 'old-access', refreshToken: 'old-refresh', expiresAt: 1 }) } })
    await h.auth.init()
    h.ctl.httpReply = { responseCode: 200, result: JSON.stringify({ access_token: 'refreshed', refresh_token: 'r2', expires_in: 3600 }) }
    h.ctl.updateFailFrom = h.ctl.updateCalls + 1
    await rejects(h.auth.ensureToken(), /mock|injected/i, 'auth/ensureToken刷新写入失败')
    check(h.store.get(A.token).includes('old-access') && h.auth.token.accessToken === 'old-access', 'auth/ensureToken 写入失败：旧 asset 与内存 token 保留', { asset: h.store.get(A.token), mem: h.auth.token && h.auth.token.accessToken })
    h.ctl.updateCalls = 0; h.ctl.updateFailFrom = 0
    h.auth.token = { accessToken: 'old-access', refreshToken: 'old-refresh', expiresAt: 1 }
    // 下一次模拟“已写入新值但回读/后续更新失败且恢复也失败”会锁定；直接验证重新 init 能恢复实际存储对应会话。
    h.ctl.updateFailFrom = 1
    await rejects(h.auth.ensureToken(), /injected/, 'auth/ensureToken update首写失败')
    h.ctl.updateFailFrom = 0
    await h.auth.init()
    check(h.auth.requireToken().accessToken === 'old-access' && h.auth.isStorageReady(), 'auth/ensureToken 写失败后重新 init 对账旧会话')
  }
  // 7. logout 清理失败不清内存；成功后清内存且 asset 删除。
  {
    const h = makeAuth({ prefs: { auth_mode: 'oauth' }, secrets: { [A.token]: JSON.stringify({ accessToken: 'keep', refreshToken: '', expiresAt: 9999999999 }) } })
    await h.auth.init()
    h.ctl.removeFail = 1
    await rejects(h.auth.logout(), /injected/, 'auth/logout清理失败')
    check(h.auth.requireToken().accessToken === 'keep' && h.store.has(A.token), 'auth/logout 失败：内存 token 未被清空')
    await h.auth.logout()
    check(!h.store.has(A.token) && h.auth.token === null, 'auth/logout 成功：先删安全存储再清内存')
  }
  // 8. 偏好-only 写失败（saveAppId）回滚旧值且不改内存。
  {
    const h = makeAuth({ prefs: { auth_mode: 'service_account', agc_app_id: 'old-app' }, secrets: {} })
    await h.auth.init()
    h.ctl.flushFail = 1
    await rejects(h.auth.saveAppId('new-app'), /injected/, 'auth/saveAppId flush失败')
    check(h.prefs.agc_app_id === 'old-app' && h.auth.getAppId() === 'old-app' && h.auth.isStorageReady(), 'auth/偏好单写 flush 失败回滚旧 appId 且内存不变')
  }
}

function seedSigning() {
  const src = fs.readFileSync('scripts/harmony-signing-behavior-review.cjs', 'utf8')
  const prefix = src.slice(0, src.indexOf('async function pickScenario'))
  return new Function('require', 'process', prefix + '; return { makeFixture, rejects, future, names, imp, on, base };')(require, process)
}

async function signingTests() {
  const seed = seedSigning()
  const f = seed.makeFixture({ mode: 'service_account' })
  const log = () => {}
  let signCalls = 0
  let installCalls = 0
  const origSign = f.transport.signHap
  const origInstall = f.transport.install
  f.transport.signHap = async (...args) => { signCalls++; return origSign(...args) }
  f.transport.install = async (...args) => { installCalls++; return origInstall(...args) }
  const count = () => { signCalls = 0; installCalls = 0 }
  await f.get()
  const activePaths = f.svc.onlinePaths()
  const activeProfile = activePaths.profilePath
  const activeCert = activePaths.certPath
  const snapMeta = () => Object.assign({}, f.meta)
  const snapOwned = () => Object.fromEntries([...f.files.entries()].filter(([k]) => k.startsWith(seed.on) && !k.includes('/signed/')).sort((a, b) => a[0].localeCompare(b[0])))
  const oldMeta = snapMeta()
  const oldOwned = snapOwned()
  const oldVersion = oldMeta.signing_online_version
  const intact = label => {
    const cur = snapMeta(); const curFiles = snapOwned()
    const sameMeta = JSON.stringify(oldMeta) === JSON.stringify(cur)
    const sameFiles = JSON.stringify(oldOwned) === JSON.stringify(curFiles)
    check(sameMeta && sameFiles && cur.signing_online_version === oldVersion, label, { sameMeta, sameFiles })
  }
  const realProfileExpiry = f.transport.profileExpiry
  const renewFailures = [
    ['HTML 响应', async p => { if (p !== activeProfile) throw Error('非 CMS 的 HTML 文本'); return realProfileExpiry(p) }],
    ['裸文本响应', async p => { if (p !== activeProfile) throw Error('非 CMS 的裸文本'); return realProfileExpiry(p) }],
    ['损坏 Profile', async p => { if (p !== activeProfile) throw Error('CMS 解析失败'); return realProfileExpiry(p) }],
    ['解析期限为 0', async p => { if (p !== activeProfile) return 0; return realProfileExpiry(p) }],
    ['解析期限为负', async p => { if (p !== activeProfile) return -5; return realProfileExpiry(p) }],
    ['已过期', async p => { if (p !== activeProfile) return Math.floor(Date.now() / 1000) - 1; return realProfileExpiry(p) }],
    ['到期边界', async p => { if (p !== activeProfile) return Math.floor(Date.now() / 1000); return realProfileExpiry(p) }]
  ]
  count()
  for (const [label, expiry] of renewFailures) {
    f.transport.profileExpiry = expiry
    f.svc.forceRefresh = true
    const beforeSign = signCalls, beforeInstall = installCalls
    await rejects(f.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log), /Profile|Profile 内容无效|过期|无法解析/, '候选拒绝/' + label)
    check(signCalls === beforeSign && installCalls === beforeInstall, '候选拒绝不签装/' + label)
    intact('候选拒绝旧版本/文件/来源/有效期不变/' + label)
  }
  // 失败后旧有效材料仍可普通缓存复用与签装。
  f.transport.profileExpiry = realProfileExpiry
  f.opt.calls = []; f.opt.events = []
  await f.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log)
  check(!f.opt.calls.includes('/publish/v3/provision') && !f.opt.calls.some(x => x.includes('/cert')) && f.meta.signing_online_version === oldVersion, '候选失败后旧设备缓存仍复用（不重新请求 provision/cert）', { calls: f.opt.calls })
  check(signCalls === 1 && installCalls === 1, '候选失败后旧材料可正常签装一次')
  // 候选有效但 API 与文件时间不一致：文件较早→取文件；API 较早→取 API。
  {
    const [okApi, okFile] = [seed.future, seed.future + 3600]
    f.transport.profileExpiry = async p => p === activeProfile ? okApi : okFile
    // 测试用 API 响应时间改早：通过临时 mock agcSend 的 provision 响应。
    const realSend = f.auth.agcSend
    const apiEarlier = seed.future - 100
    f.auth.agcSend = async (m, url, body) => {
      if (url.endsWith('/provision')) return JSON.stringify({ provisionInfo: { provisionDownloadUrl: 'profile-' + f.auth.saKeyId, expireTime: apiEarlier } })
      return realSend(m, url, body)
    }
    f.svc.forceRefresh = true
    await f.get()
    f.auth.agcSend = realSend
    check(f.meta.signing_profile_expires_at === String(apiEarlier), '续签双时间取较早值：API 较早', { got: f.meta.signing_profile_expires_at, apiEarlier })
    const committed = f.svc.onlinePaths()
    const oldActive = committed.profilePath
    const fileEarlier = Math.floor(Date.now() / 1000) + 7200
    f.transport.profileExpiry = async p => p === oldActive ? seed.future + 1000 : fileEarlier
    f.svc.forceRefresh = true
    await f.get()
    check(f.meta.signing_profile_expires_at === String(fileEarlier), '续签双时间取较早值：文件较早（API 未来不掩盖）', { got: f.meta.signing_profile_expires_at, fileEarlier })
  }
  // 下载证书私钥/叶证书不匹配：候选拒绝，旧版本整套保留。
  {
    const preMeta = snapMeta(); const preFiles = snapOwned()
    const newActive = f.svc.onlinePaths().certPath
    f.transport.profileExpiry = realProfileExpiry
    f.transport.verifyMaterial = async (k, c) => { if (c !== newActive) throw Error('certificate public key mismatch') }
    f.svc.forceRefresh = true
    await rejects(f.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log), /下载的调试证书|不匹配|原有签名材料保持不变/, '下载证书不匹配')
    check(JSON.stringify(preMeta) === JSON.stringify(snapMeta()) && JSON.stringify(preFiles) === JSON.stringify(snapOwned()), '下载证书不匹配：旧版本指针/文件/来源/期限保留')
    delete f.transport.verifyMaterial
  }
  // 导入绑定 / Profile 校验失败保持旧 imported。
  {
    const g = seed.makeFixture({ mode: 'imported' })
    g.transport.verifyMaterial = async () => { throw Error('leaf public key mismatch') }
    await seed.rejects(g.svc.importMaterials('/input.p12', 'ok', '/input.p7b'), /不匹配|原有签名材料保持不变/, '导入叶证书不匹配')
    check(g.intactImported(), '导入私钥/叶证书不匹配：旧版本/指针/期限保留')
    delete g.transport.verifyMaterial
    g.transport.profileExpiry = async () => { throw Error('CMS malformed') }
    await seed.rejects(g.svc.importMaterials('/input.p12', 'ok', '/input.p7b'), /Profile 解析失败/, '导入损坏Profile')
    check(g.intactImported(), '导入损坏 Profile：旧材料保留')
    g.transport.profileExpiry = async () => Math.floor(Date.now() / 1000) - 1
    await seed.rejects(g.svc.importMaterials('/input.p12', 'ok', '/input.p7b'), /Profile 已过期|重新导出/, '导入过期Profile')
    check(g.intactImported(), '导入已过期 Profile：旧材料保留')
    g.transport.profileExpiry = async () => g.future || Math.floor(Date.now() / 1000) + 3600
    await g.svc.importMaterials('/input.p12', 'ok', '/input.p7b')
    check(g.svc.isImportedReady() && g.meta.signing_imported_version !== '', '导入有效材料正常替换并 ready')
  }
  // P1 使用时过期/损坏：imported 签装前真实重验，零 signHap/install，旧文件保留；fake timer 推进越界即拒绝。
  {
    const g = seed.makeFixture({ mode: 'imported' })
    let gs = 0, gi = 0
    g.transport.signHap = async () => { gs++; return 'ok' }
    g.transport.install = async () => { gi++; return 'ok' }
    const realNow = Date.now
    const fixed = Date.now()
    Date.now = () => fixed
    try {
      const t = Math.floor(fixed / 1000)
      g.transport.profileExpiry = async () => t + 1
      await g.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log)
      check(gs === 1 && gi === 1, '使用时校验/有效 imported 正常签装')
      gs = 0; gi = 0
      Date.now = () => fixed + 1000
      let err = await seed.rejects(g.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log), /已过期或到达有效期边界.*重新导入/, 'fake timer 到达边界必须拒绝并提示重新导入')
      check(gs === 0 && gi === 0 && g.files.get(seed.imp + 'key.pem') === 'old key.pem', '边界拒绝时 transport.signHap/install 零调用且旧文件保留')
      Date.now = () => fixed + 1001
      await seed.rejects(g.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log), /已过期/, '过期 1 秒拒绝')
      check(gs === 0 && gi === 0, '过期 1 秒零 sign/install')
      g.transport.profileExpiry = async () => { throw Error('CMS damaged') }
      err = await seed.rejects(g.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log), /损坏或无法解析.*重新导入/, '使用时损坏 Profile 拒绝并提示重新导入')
      check(gs === 0 && gi === 0 && g.files.size > 0, '损坏拒绝零 sign/install 且文件保留')
      g.transport.profileExpiry = async () => 0
      await seed.rejects(g.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log), /无法确认有效期/, '使用时期限为 0 拒绝')
      check(gs === 0 && gi === 0, '期限未知零 sign/install')
    } finally { Date.now = realNow }
  }
  // 在线材料使用时过期/损坏：缓存不可当可用；重新申请也无效时拒绝，sign/install 为零，旧文件保留。
  {
    const h = seed.makeFixture({ mode: 'service_account' })
    const hs = 0, hi = 0
    let sign = 0, install = 0
    h.transport.signHap = async () => { sign++; return 'ok' }
    h.transport.install = async () => { install++; return 'ok' }
    await h.get()
    const p = h.svc.onlinePaths()
    h.opt.calls = []
    h.transport.profileExpiry = async () => Math.floor(Date.now() / 1000) - 1
    await seed.rejects(h.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log), /已过期|有效期已过期|无法解析/, '在线材料使用时过期拒绝')
    check(sign === 0 && install === 0 && h.files.get(p.profilePath) !== undefined, '在线过期拒绝零 sign/install 且旧签名文件保留', { sign, install })
    h.opt.calls = []; h.transport.profileExpiry = async () => { throw Error('malformed CMS') }
    await seed.rejects(h.svc.signAndInstall('/dev', 'phone', '/input.hap', 'input.hap', log), /无法解析|不再|未启用/, '在线材料损坏拒绝')
    check(sign === 0 && install === 0, '在线损坏零 sign/install')
  }
}

;(async () => {
  await authTests()
  await signingTests()
  console.log('TOTAL ' + total + ' FAILED ' + failed)
  process.exit(failed === 0 ? 0 : 1)
})().catch(err => { console.error('FATAL', err && err.stack || err); process.exit(1) })
