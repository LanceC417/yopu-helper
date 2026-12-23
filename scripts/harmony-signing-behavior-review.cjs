// 有谱助手 · 鸿蒙签名材料行为回归（真实服务逻辑 + 内存文件/凭据/网络/原生桥故障注入）
// 运行：node scripts/harmony-signing-behavior-review.cjs
// 仅使用合成数据与本地模拟，不访问真实账号、设备、密钥或网络。
'use strict'
const path = require('node:path')
const fsNode = require('node:fs')
const ts = require(require.resolve('typescript', { paths: [path.resolve('apps/desktop')] }))
globalThis.canIUse = () => true
const serviceDir = 'apps/harmony/entry/src/main/ets/services/'
const load = name => ts.transpileModule(fsNode.readFileSync(serviceDir + name + '.ets', 'utf8'), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }
}).outputText
const materialJS = load('MaterialStore')
const authJS = load('AuthService')
const signJS = load('SigningService')
const hapJS = ts.transpileModule(fsNode.readFileSync('apps/harmony/entry/src/main/ets/hap/HapStore.ets','utf8'), {compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText
const base = '/mock/signing/'
const imp = base + 'imported/'
const on = base + 'online/'
const names = ['key.pem', 'cert.cer', 'profile.p7b']
const future = Math.floor(Date.now() / 1000) + 86400

let total = 0
let failed = 0
function check(ok, label, details) {
  total++
  if (!ok) failed++
  console.log((ok ? 'PASS ' : 'FAIL ') + label + (details !== undefined ? ' ' + JSON.stringify(details) : ''))
}
async function rejects(promise, pattern, label) {
  let rejected = false
  try { await promise } catch (err) {
    rejected = true
    if (pattern && !pattern.test(String(err && err.message))) {
      throw new Error((label || 'reject') + ': 错误信息不匹配 ' + pattern + ': ' + err.message)
    }
  }
  if (!rejected) throw new Error((label || 'reject') + ': 应失败却成功')
}
function makeFixture(opts) {
  opts = opts || {}
  const mode = opts.mode || 'service_account'
  const opt = { timeout: false, failCopy: opts.failCopy || null, calls: [], events: [], provisionError: null, failPutKey: opts.failPutKey || '', failPutMode: opts.failPutMode || 'once', putCount: 0 }
  const meta = {}
  const files = new Map([['/input.p12', 'dummy'], ['/input.p7b', 'new profile'], ['/input.hap','synthetic input HAP'], ['/mock/demo.hap','synthetic input HAP']])
  if (['legacy', 'imported'].includes(mode)) {
    meta.signing_source = 'imported'
    meta.signing_profile_expires_at = String(future)
    for (const n of names) files.set((mode === 'legacy' ? base : imp) + n, 'old ' + n)
  }
  const fs = {
    accessSync: p => files.has(p), mkdirSync: p => files.set(p, 'dir'), unlinkSync: p => files.delete(p),
    rmdirSync: p => files.delete(p),
    listFileSync: p => [...files.keys()].filter(k => k.startsWith(p + '/')).map(k => k.slice(p.length + 1)),
    copyFileSync: (s, d) => {
      if (!files.has(s)) throw Error('missing ' + s)
      const blocked = typeof opt.failCopy === 'function' ? opt.failCopy(d) : opt.failCopy === d
      if (blocked) throw Error('mock write failed')
      files.set(d, files.get(s))
    },
    statSync: p => ({ size: files.get(p) ? String(files.get(p)).length : 0, mtime:0, ino:1n, isFile:()=>files.has(p) && files.get(p)!=='dir' }),
    open: async p => ({fd:p}), close:async()=>{}, read:async(p,b,o)=>{const data=Buffer.from(String(files.get(p)||''));const count=Math.min(o.length,Math.max(0,data.length-o.offset));new Uint8Array(b).set(data.subarray(o.offset,o.offset+count));return count},
    readTextSync: p => files.get(p),
    OpenMode: { CREATE: 1, READ_WRITE: 2, TRUNC: 4 }, openSync: p => ({ fd: p }),
    writeSync: (p, b) => files.set(p, Buffer.from(b).toString()), closeSync: () => {}
  }
  const transport = {
    installRoute: async () => 'sign',
    verifyProfile: async (key, cert, profile) => {
      if (!files.has(key) || !files.has(cert) || !files.has(profile)) throw Error('missing imported materials')
    },
    oauthStop: () => {}, profileExpiry: async p => { const w = opts.profileError; if (w) throw Error(w); return opts.expiredProfile ? Math.floor(Date.now() / 1000) - 10 : future },
    importP12: async (p, pw, k, c) => {
      if (pw === 'bad') throw Error('wrong password')
      if (opts.importError) throw Error(opts.importError)
      files.set(k, 'new PRIVATE KEY'); files.set(c, 'new CERTIFICATE')
    },
    generateKeypair: async (k, c) => { opt.calls.push('keypair'); files.set(k, 'key-' + (opts.generateTag || 'v')); files.set(c, 'csr'); return 'csr' },
    signHap: async () => 'ok', install: async () => 'install success', udid: async () => 'D1', hapBundleName: async () => 'com.example.demo'
  }
  transport.verifyCandidate = async (key, cert, profile, bundle, udid, acls) => {
    if (!files.has(key) || !files.has(cert) || !files.has(profile) || !bundle || !udid || acls.length !== 0)
      throw Error('synthetic strict candidate mismatch')
    const hash = p => require('node:crypto').createHash('sha256').update(String(files.get(p))).digest('hex')
    const expiry = await transport.profileExpiry(profile)
    return { expiresAt: expiry, certificateNotAfter: expiry + 3600, profileSha256: hash(profile), certificateSha256: hash(cert) }
  }
  const api = {}, authApi = {}, hapApi = {}, ctx = { filesDir: '/mock' }
  const mock = n => ({ '@kit.CoreFileKit': { fileIo: fs }, '@kit.NetworkKit': { http: { RequestMethod: { GET: 'GET', POST: 'POST' } } }, '../hap/HapStore': hapApi, '@kit.CryptoArchitectureKit':{cryptoFramework:{createMd:()=>{const h=require('node:crypto').createHash('sha256');return {update:async({data})=>{h.update(data)},digest:async()=>({data:new Uint8Array(h.digest())})}}}}, './AuthService': authApi }[n] || {})
  new Function('exports', 'require', authJS)(authApi, mock)
  new Function('exports', 'require', hapJS)(hapApi, mock)
  new Function('exports', 'require', signJS)(api, mock)
  const prefs = {
    getSync: (k, f) => meta[k] !== undefined ? meta[k] : f,
    putSync: (k, v) => {
      if (opt.failPutKey && k === opt.failPutKey && (opt.failPutMode === 'always' || opt.putCount === 0)) {
        opt.putCount++
        throw Error('mock persist failed ' + k)
      }
      meta[k] = v
    },
    flush: async () => {}
  }
  function bind(auth) {
    auth.prefs = prefs
    // Existing material-lifecycle tests isolate issuer identity from personal sign-in.
    // The login tests below use the real gate including negative cases.
    if (!opts.realSession) auth.requireHuaweiSession = async () => 'fixture-personal-session'
    Object.assign(auth, {
      clearAsset: async () => {}, ensureToken: async () => auth.token,
      isServiceAccountConfigured: async () => true,
      agcDownload: async url => Buffer.from(url),
      agcSend: async (m, url) => {
        opt.calls.push(url)
        if (url.endsWith('/device')) return '{}'
        if (url.includes('/device/list')) return JSON.stringify({ deviceList: [{ id: 1, udid: 'D1' }, { id: 2, udid: 'D2' }] })
        if (url.endsWith('/cert/list')) return JSON.stringify({certList: opt.certList || []})
        if (url.endsWith('/cert')) {
          if (opts.certError) throw opts.certError
          return JSON.stringify({ certInfo: { id: 'cert-' + auth.saKeyId, certDownloadUrl: 'cert-' + auth.saKeyId } })
        }
        if (url.endsWith('/provision')) {
          if (opt.timeout) throw Error('mock timeout')
          if (opt.provisionError) { const e = opt.provisionError; opt.provisionError = null; throw e }
          if (opts.alwaysProvisionError) throw opts.alwaysProvisionError
          return JSON.stringify({ provisionInfo: { provisionDownloadUrl: 'profile-' + auth.saKeyId, expireTime: future } })
        }
        throw Error('unexpected mock call ' + url)
      }
    })
  }
  function login(auth, id) {
    Object.assign(auth, { authMode: mode === 'oauth' ? 'oauth' : 'service_account', saKeyId: id, saSubAccount: id, clientId: 'one-client', appId: opts.appId !== undefined ? opts.appId : (mode === 'oauth' ? 'same-app' : 'app-' + id), token: { accessToken: 'mock-' + id, refreshToken: '', expiresAt: future } })
  }
  const auth = new authApi.AuthService(ctx, transport)
  const svc = new api.SigningService(ctx, transport, auth)
  bind(auth)
  login(auth, 'A')
  const f = { opt, files, meta, auth, svc, transport }
  f.login = id => login(auth, id)
  f.get = async (d) => { d = d || 'D1'; opt.events = []; opt.calls = []; await svc.ensureMaterials('phone', 'com.example.demo', d, e => opt.events.push(e)) }
  f.services = () => [authApi, api]
  f.restart = () => {
    const a2 = new authApi.AuthService(ctx, transport)
    bind(a2)
    a2.prefs = prefs
    a2.token = auth.token
    Object.assign(a2, { authMode: auth.authMode, saKeyId: auth.saKeyId, saSubAccount: auth.saSubAccount, clientId: auth.clientId, appId: auth.appId })
    const s2 = new api.SigningService(ctx, transport, a2)
    return { svc: s2, auth: a2, get: async (d) => { d = d || 'D1'; opt.events = []; opt.calls = []; await s2.ensureMaterials('phone', 'com.example.demo', d, e => opt.events.push(e)) } }
  }
  f.intactImported = () => names.every(n => files.get(imp + n) === 'old ' + n) && svc.isImportedReady() && svc.profileExpiresAt() === future
  f.importing = (pw) => svc.importMaterials('/input.p12', pw || 'ok', '/input.p7b')
  return f
}
async function pickScenario(order, cancelSlot) {
  const mem = new Map([['/mock/imported', 'dir'], ['/src.p12', 'p12'], ['/src.p7b', 'p7b'], ['/src.json', '{"key_id":"x"}']])
  let selectCalls = 0
  const fs = {
    accessSync: p => mem.has(p), mkdirSync: p => mem.set(p, 'dir'), unlinkSync: p => mem.delete(p), rmdirSync: p => mem.delete(p),
    listFileSync: p => [...mem.keys()].filter(k => path.dirname(k) === p).map(k => path.basename(k)),
    copyFileSync: (s, d) => mem.set(d, mem.get(s)), statSync: p => ({ size: String(mem.get(p)).length })
  }
  const picker = { DocumentViewPicker: class { async select(o) { selectCalls++; const ext = o.fileSuffixFilters[0]; if (cancelSlot === ext) return []; return ['/src' + ext] } } }
  const api = {}
  new Function('exports', 'require', materialJS)(api, n => ({ picker, fileIo: fs }))
  const picked = []
  for (const ext of order) picked.push(await api.pickMaterial({ filesDir: '/mock' }, '.' + ext, 'source.' + ext))
  return { picked, mem, api, selectCalls }
}
;(async () => {
  {
    const {auth} = makeFixture({mode:'oauth'})
    for (const ret of [{code:0}, JSON.stringify({code:"0"})]) {
      const envelope = {ret}
      auth.checkAgcEnvelope(envelope)
      check(String(envelope.ret.code) === '0', '解析团队查询的返回状态')
    }
    for (const ret of ['bad-json','{}','null',JSON.stringify({code:403})]) {
      let rejected = false
      try { auth.checkAgcEnvelope({ret}) } catch { rejected = true }
      check(rejected, '拒绝无效状态或未获授权的查询结果')
    }
  }
  for (const [bundle,id] of [['com.linksc.cadenza','101'],['com.linksc.yvideo','102']]) {
    const f = makeFixture({mode:'oauth',appId:''})
    const send = f.auth.agcSend
    const queries = []
    f.auth.agcSend = async (m,path,body) => {
      if (m === 'GET' && path.endsWith('/user-team-list')) { queries.push(path); return '{"teams":[{"id":"88"}]}' }
      if (m === 'GET' && path.includes('/appid-list?')) { queries.push(path); return JSON.stringify({appids:[{key:id==='101'?'Cadenza':bundle,value:id}]}) }
      if (m === 'GET' && path.endsWith('app-brief-info/list?appId=101')) return JSON.stringify({appInfos:[{packageName:bundle,teamId:'88',appID:id}]})
      if (path.endsWith('/provision')) check(JSON.parse(body).appId === id, '申请绑定查询到的应用 ID ' + bundle)
      return send(m,path,body)
    }
    await f.auth.resolveSigningApp(bundle)
    await f.svc.ensureMaterials('phone',bundle,'D1',()=>{})
    check(queries.length===2 && queries[1].includes('packageName='+bundle+'&packageTypes=7') && f.meta.signing_cache_appid===id && !f.auth.getAppId(), '免填 ID 完成模拟申请且隔离服务账号配置 ' + bundle)
  }
  {
    const f = makeFixture({mode:'oauth',appId:'',realSession:true})
    const bundle = 'com.example.unregistered'
    f.auth.clientId = 'deveco.99999999'
    check(f.auth.authorizeUrl('nonce').endsWith('?port=17840&appid=99999999&code=nonce'), '开发工具登录保留完整标识和本次随机值')
    f.auth.token.refreshToken = 'ide:deveco.99999999:77:a.b.c'
    const send = f.auth.agcSend
    const calls = []
    f.auth.agcSend = async (m,path,body) => {
      calls.push(path)
      if (path.endsWith('/user-team-list')) return '{"teams":[{"id":"88"}]}'
      if (path.endsWith('/provision')) check(JSON.parse(body).appId === 'ide:88:' + bundle, '未关联包仅使用团队和包名作为本地绑定')
      return send(m,path,body)
    }
    await f.auth.resolveSigningApp(bundle)
    await f.svc.ensureMaterials('phone',bundle,'D1',()=>{})
    check(calls.some(s=>s.endsWith('/provision')) && !calls.some(s=>s.includes('appid-list')) &&
      f.meta.signing_cache_appid === 'ide:88:' + bundle,'开发工具模式无需创建或查询已注册应用')
    f.auth.clientId = 'different-client'
    check(!f.auth.hasHuaweiSession(), '切回平台 OAuth 时拒绝继续使用开发工具会话')
  }
  {
    const f = makeFixture({mode:'oauth',appId:'',realSession:true})
    f.auth.clientId = 'deveco.1007'
    f.auth.token.refreshToken = 'ide:deveco.1007:77:a.b.c'
    let team = '88', signs = 0, installs = 0
    const send = f.auth.agcSend
    f.auth.agcSend = async (m,p,body) => p.endsWith('/user-team-list')
      ? JSON.stringify({teams:[{id:team}]}) : send(m,p,body)
    f.transport.signHap = async () => { signs++ }
    f.transport.install = async () => { installs++; return 'ok' }
    const first = await f.svc.signAndInstall('phone','model','/input.hap','app.hap',()=>{},'online')
    const session = await f.auth.requireHuaweiSession()
    f.auth.token = {...f.auth.token,accessToken:'new',refreshToken:'ide:deveco.1007:77:new.b.c'}
    check(await f.auth.requireHuaweiSession() !== session, '重新登录后必须更换操作会话')
    const renew = () => f.svc.signAndInstall('phone','model','/input.hap','app.hap',()=>{},'online',
      first.deviceId,first.bundleName,undefined,first.inputSha256,first.sourceBinding)
    f.svc.invalidateProfile()
    await renew()
    const count = path => f.opt.calls.filter(c => c.endsWith(path)).length
    check(count('/cert')===1 && count('/provision')===2 && signs===2 && installs===2,
      '同一开发者重新登录后续签复用证书并申请新 Profile')
    team = '89'
    await rejects(renew(),/账号与安装记录不一致/,'更换团队后拒绝续签')
    team = '88'
    f.auth.token.refreshToken = 'ide:deveco.1007:78:d.e.f'
    await rejects(renew(),/账号与安装记录不一致/,'更换开发者后拒绝续签')
    check(count('/cert')===1 && count('/provision')===2 && signs===2 && installs===2,
      '更换团队或开发者时不再申请材料或执行签装')
  }
  for (const [teams,apps] of [[[],[]],[[{id:'1'},{id:'2'}],[]],[[{id:'1'}],[]],[[{id:'1'}],[{key:'other',value:'99'}]]]) {
    const f = makeFixture({mode:'oauth',appId:'999'})
    let writes = 0
    f.auth.agcSend = async (m,path) => {
      if (m !== 'GET') writes++
      return JSON.stringify(path.endsWith('/user-team-list') ? {teams} : {appids:apps})
    }
    await rejects(f.auth.resolveSigningApp('com.linksc.cadenza'), /团队|匹配/, '授权不明确')
    check(writes===0, '无权或错包时不注册设备、不申请证书')
  }
  // Exercise the real single install entry, including the original-signature path.
  for (const scenario of ['direct', 'logout', 'service-only', 'file-change', 'device-change', 'cancel']) {
    const f = makeFixture({mode: scenario === 'service-only' ? 'service_account' : 'oauth', realSession: true})
    let installs = 0, signs = 0, stopped = false
    if (scenario === 'logout') f.auth.token = null
    f.transport.installRoute = async () => {
      if (scenario === 'file-change') f.files.set('/input.hap', 'different')
      if (scenario === 'device-change') f.transport.udid = async () => 'D2'
      if (scenario === 'cancel') stopped = true
      return 'original'
    }
    f.transport.signHap = async () => { signs++; return 'signed' }
    f.transport.install = async () => { installs++; return 'ok' }
    const task = f.svc.signAndInstall('phone','model','/input.hap','app.hap',()=>{},'online','','',()=>stopped)
    if (scenario === 'direct') await task
    else await rejects(task, /登录|变化|CANCELLED|原包|安装包/, scenario)
    check(installs === Number(scenario === 'direct') && signs === 0 && f.opt.calls.length === 0,
      '原签名路径 ' + scenario + ' 不改包、不发证、仅在确认后发送')
  }
  {
    const f = makeFixture()
    const generate = f.transport.generateKeypair
    f.transport.generateKeypair = async () => { throw Error('synthetic local failure') }
    await rejects(f.get(), /synthetic local failure/, '发证前本地生成失败')
    f.transport.generateKeypair = generate
    await f.get()
    check(f.opt.calls.filter(p => p.endsWith('/cert')).length === 1, '本地准备失败可重试，只有一次发证请求')
  }
  // P0-1：选材会话隔离
  for (const order of [['p12', 'p7b'], ['p7b', 'p12']]) {
    const r = await pickScenario(order)
    check(r.picked.every(p => r.mem.has(p.path)), '选材 ' + order.join('→') + ' 两份暂存同时可读', r.picked.map(p => p.path))
  }
  {
    const r = await pickScenario(['p12', 'p7b', 'p12', 'json'])
    const r2 = await pickScenario(['p12', 'p7b'], '.p7b')
    check(!r2.picked[1] && r.mem.has(r.picked[0].path) && r.mem.has(r.picked[2].path) && r.picked[0].path !== r.picked[2].path, '重选/取消只影响对应槽位', r.picked.map(p => p.path))
    const p12 = r.picked[2].path
    r.api.removeMaterial(p12)
    check(!r.mem.has(p12) && r.mem.has(r.picked[3].path), '释放单个会话不影响其他暂存（含服务账号 JSON）', r.picked.map(p => r.mem.has(p.path)))
  }
  // P0-2：导入事务
  {
    const f = makeFixture({ mode: 'imported' }); await rejects(f.importing('bad'), /wrong password|口令/); check(f.intactImported(), '错误口令保留整套旧材料')
  }
  {
    const f = makeFixture({ mode: 'imported', profileError: 'damaged profile' }); await rejects(f.importing('ok'), /Profile 解析失败/, 'profile parse'); check(f.intactImported(), '损坏 Profile 拒绝导入且旧材料完整')
  }
  {
    const f = makeFixture({ mode: 'imported', expiredProfile: true }); await rejects(f.importing('ok'), /已过期/, 'profile expired'); check(f.intactImported(), '过期 Profile 拒绝导入且不切换旧材料')
  }
  for (const target of ['key.pem', 'cert.cer', 'profile.p7b']) {
    const f = makeFixture({ mode: 'imported', failCopy: d => d === imp + target })
    await rejects(f.importing('ok'), /mock write failed/, 'copy ' + target)
    check(f.intactImported() && f.meta.signing_profile_expires_at === String(future) && f.meta.signing_source === 'imported', '提交物化 ' + target + ' 失败回滚旧材料/来源/到期', [f.meta.signing_imported_version, f.files.get(imp + 'cert.cer')])
  }
  {
    const f = makeFixture({ mode: 'imported', failCopy: d => d.startsWith(imp + 'versions/') && d.endsWith('/cert.cer') })
    await rejects(f.importing('ok'), /mock write failed/, 'version write')
    check(f.intactImported() && f.meta.signing_imported_version === undefined, '独立版本写入失败不触碰旧材料与指针', f.meta.signing_imported_version)
  }
  {
    const f = makeFixture({ mode: 'imported', failCopy: d => d === imp + 'profile.p7b' })
    await rejects(f.importing('ok'), /mock write failed/, 'profile mirror')
    check(f.intactImported(), '已覆盖前两个文件后第三文件失败仍恢复整套旧材料', names.map(n => f.files.get(imp + n)))
  }
  for (const key of ['signing_profile_expires_at', 'signing_imported_version']) {
    const f = makeFixture({ mode: 'imported', failPutKey: key })
    await rejects(f.importing('ok'), /mock persist failed/, 'persist ' + key)
    const ver = f.intactImported() && f.meta.signing_profile_expires_at === String(future) && f.meta.signing_source === 'imported'
    check(ver, '元数据写入失败(' + key + ')回滚文件/元数据/指针', { src: f.meta.signing_source, exp: f.meta.signing_profile_expires_at, ver: f.meta.signing_imported_version })
    f.opt.failPutKey = ''
    await f.importing('ok')
    check(f.files.get(imp + 'key.pem') === 'new PRIVATE KEY' && f.svc.isImportedReady() && !f.meta.signing_imported_version.includes('bootstrap'), '失败后重试导入幂等成功并切换', f.meta.signing_imported_version)
  }
  {
    const f = makeFixture({ mode: 'imported' });
    await f.importing('ok')
    check(f.files.get(imp + 'key.pem') === 'new PRIVATE KEY' && f.files.get(imp + 'cert.cer') === 'new CERTIFICATE' && f.files.get(imp + 'profile.p7b') === 'new profile' && f.svc.isImportedReady(), '新导入成功后整套切换', f.meta.signing_profile_expires_at)
  }
  {
    const f = makeFixture({ mode: 'legacy' })
    check(f.intactImported(), '旧版根目录材料冷启动识别为 imported 且旧文件仍在', { root: f.files.get(base + 'key.pem'), src: f.meta.signing_source })
    await rejects(f.importing('bad'), /wrong password|口令/, 'legacy bad pw')
    check(f.files.get(base + 'key.pem') === 'old key.pem' && f.files.get(imp + 'key.pem') === 'old key.pem' && f.meta.signing_source === 'imported' && f.svc.isImportedReady(), '旧版启动迁移不删原件，失败后仍可用', f.meta.signing_imported_version)
    await f.importing('ok')
    check(f.files.get(imp + 'key.pem') === 'new PRIVATE KEY' && f.files.get(base + 'key.pem') === 'old key.pem', '旧版迁移后可成功导入新材料', f.meta.signing_imported_version)
  }
  // 清除导入不删在线，切回在线可用
  {
    const f = makeFixture(); await f.get('D1')
    await f.importing('ok')
    check(f.svc.isImportedReady() && f.meta.signing_source === 'imported', '在线材料存在时导入切换为 imported')
    await f.svc.clearImported()
    check(!f.svc.isImportedReady() && !f.files.has(imp + 'key.pem') && f.svc.profileExpiresAt() === future && f.meta.signing_source === 'online' && f.files.get(on + 'cert.cer') === 'cert-A', '清除导入材料不删在线并可恢复在线视图', f.meta.signing_source)
    await f.get('D1')
    check(f.opt.events.includes('profile_cached') && f.opt.calls.length === 0, '清除导入后在线缓存仍命中', f.opt.events)
  }
  // P0-3 / P1-2：在线一致性
  {
    const f = makeFixture(); await f.get(); f.opt.timeout = true; await rejects(f.get('D2'), /mock timeout/, 'D2 timeout')
    const noRotate = !f.opt.calls.some(c => c === 'keypair' || c.endsWith('/cert'))
    await f.get('D1')
    check(noRotate && f.opt.events.includes('profile_cached') && f.files.get(on + 'profile.p7b') === 'profile-A' && f.meta.signing_online_udid === 'D1', '新设备超时保留旧材料且旧设备缓存可复用')
  }
  {
    const f = makeFixture(); await f.get(); f.opt.timeout = true
    f.svc.invalidateProfile()
    await rejects(f.get(), /mock timeout/, 'force timeout')
    check(f.svc.profileExpiresAt() === future && f.meta.signing_online_expires_at === String(future) && f.files.get(on + 'profile.p7b') === 'profile-A' && f.files.get(on + 'cert.cer') === 'cert-A', '主动续签超时保留整套旧材料与有效期', { exp: f.svc.profileExpiresAt(), src: f.meta.signing_source })
    f.opt.timeout = false; await f.get()
    check(f.opt.events.includes('profile_cached'), '续签失败后合法旧 Profile 仍可正常使用', f.opt.events)
  }
  {
    const f = makeFixture(); await f.get(); f.opt.timeout = true
    f.svc.invalidateProfile(); await rejects(f.get(), /mock timeout/, 'force timeout')
    f.opt.timeout = false; f.opt.events = []; f.opt.calls = []
    f.svc.invalidateProfile()
    await f.svc.ensureMaterials('phone', 'com.example.demo', 'D1', e => f.opt.events.push(e))
    check(!f.opt.events.includes('profile_cached') && f.opt.calls.includes('keypair') === false && f.opt.calls.some(c => c.endsWith('/provision')), '主动续签再次执行时跳过缓存并完成续期', f.opt.events)
  }
  {
    const f = makeFixture(); await f.get(); f.login('B'); f.opt.timeout = true; await rejects(f.get(), /mock timeout/, 'B timeout'); f.login('A'); f.opt.timeout = false; await f.get()
    check(f.files.get(on + 'cert.cer') === 'cert-A' && f.files.get(on + 'profile.p7b') === 'profile-A' && f.opt.events.includes('profile_cached'), 'B 失败后切回 A 命中 A 的完整缓存而非混用', f.opt.events)
  }
  {
    const f = makeFixture(); await f.get(); f.login('B'); await f.get()
    check(f.files.get(on + 'cert.cer') === 'cert-B' && f.files.get(on + 'profile.p7b') === 'profile-B' && !f.opt.events.includes('profile_cached') && f.meta.signing_online_udid === 'D1', '切换账号成功使用 B 的整套材料')
    f.login('A'); await f.get()
    check(f.files.get(on + 'cert.cer') === 'cert-A' && f.files.get(on + 'profile.p7b') === 'profile-A' && f.meta.signing_cache_principal === 'sa:A:A', '切回 A 重新申请 A 的整套材料，不串用 B', f.meta.signing_cache_principal)
  }
  {
    const f = makeFixture(); await f.get(); f.auth.appId = 'app-other'; await f.get()
    check(f.opt.calls.some(c => c.endsWith('/cert')) && !f.opt.events.includes('profile_cached') && f.meta.signing_cache_appid === 'app-other', '仅修改 appId 重新生成密钥与材料，不复用旧缓存', f.opt.calls)
  }
  {
    const f = makeFixture({ mode: 'oauth' }); await f.get(); await f.auth.logout(); f.login('B'); await f.get()
    check(!f.opt.events.includes('profile_cached') && f.files.get(on + 'cert.cer') === 'cert-B', '同 OAuth clientId 登出换号不复用旧缓存')
  }
  {
    const f = makeFixture({ mode: 'oauth' }); await f.auth.logout()
    await rejects(f.get(), /登录|appId|account/i, 'logout')
    check(f.opt.calls.length === 0 && !f.files.has(on + 'cert.cer'), '退出登录后无令牌不发远程申请也不生成密钥', f.opt.calls)
  }
  {
    const f = makeFixture({ mode: 'oauth' }); await f.get(); await f.get()
    check(f.opt.events.includes('profile_cached') && f.opt.calls.length === 0, '同一 OAuth 会话同应用同设备正常复用缓存', f.opt.events)
    const r = f.restart(); await r.get()
    check(!f.opt.events.includes('profile_cached') && f.opt.calls.length > 0, 'OAuth 重启后无法确定主体，不复用旧会话缓存', f.opt.events)
  }
  {
    const f = makeFixture(); await f.get(); const r = f.restart(); await r.get()
    check(f.opt.events.includes('profile_cached') && f.opt.calls.length === 0 && r.svc.isImportedReady() === false, 'Service Account 重启后恢复正确在线缓存', f.opt.events)
  }
  {
    const f = makeFixture({ mode: 'oauth', appId: '' }); await rejects(f.get(), /appId/, 'oauth no appId')
    check(!f.opt.calls.length && !f.files.has(on + 'key.pem'), 'OAuth 缺 appId：远程写入与生成密钥均为 0')
  }
  {
    const f = makeFixture(); f.auth.appId = ''; await rejects(f.get(), /appId/, 'sa no appId')
    check(!f.opt.calls.length && !f.files.has(on + 'key.pem'), 'Service Account 缺 appId：远程写入与生成密钥均为 0')
  }
  for (const [label, err] of [['HTTP 500', Error('HTTP 500 internal error')], ['断网', Error('network failed to connect')], ['配额', Error('配额不足 quota')], ['参数错误', Error('参数无效 invalid param')], ['用户取消', Error('用户取消 cancel')], ['HTTP 401', Error('HTTP 401 unauthorized')]]) {
    const f = makeFixture(); await f.get(); f.svc.invalidateProfile(); f.opt.provisionError = err
    await rejects(f.get(), /./, label)
    check(f.files.get(on + 'key.pem') === 'key-v' && f.files.get(on + 'cert.cer') === 'cert-A' && f.files.get(on + 'profile.p7b') === 'profile-A' && !f.opt.calls.includes('keypair') && f.svc.profileExpiresAt() === future, '续签遇到' + label + '：不换密钥，不破坏旧证书/Profile', f.opt.calls)
  }
  {
    const f = makeFixture(); await f.get(); f.svc.invalidateProfile(); f.opt.provisionError = Error('certificate revoked')
    const keyBefore = f.files.get(on + 'key.pem')
    await f.get()
    check(f.opt.calls.includes('keypair') && f.opt.calls.filter(c => c.endsWith('/cert')).length === 1 && f.opt.calls.filter(c => c.endsWith('/provision')).length === 2, '明确证书失效仅换证一次并重试 Profile', f.opt.calls)
    check(f.opt.events.includes('profile_ready') && f.svc.profileExpiresAt() === future, '换证成功后整套生效', f.opt.events)
    void keyBefore
  }
  {
    const f = makeFixture(); await f.get(); f.svc.invalidateProfile(); f.opt.calls = []
    let n = 0
    const origAgc = f.auth.agcSend
    f.auth.agcSend = async (m, url) => { f.opt.calls.push(url); if (url.endsWith('/device')) return '{}'; if (url.includes('/device/list')) return JSON.stringify({ deviceList: [{ id: 1, udid: 'D1' }] }); if (url.endsWith('/cert/list')) return JSON.stringify({certList:[]}); if (url.endsWith('/cert')) return JSON.stringify({ certInfo: { id: 'cert-A', certDownloadUrl: 'cert-A' } }); if (url.endsWith('/provision')) { n++; if (n === 1) throw Error('certificate invalid'); throw Error('mock timeout') } throw Error('unexpected') }
    await rejects(f.get(), /mock timeout/, 'profile timeout after renew')
    f.auth.agcSend = origAgc
    check(f.opt.calls.includes('keypair') && f.opt.calls.filter(c => c.endsWith('/cert')).length === 1 && f.opt.calls.filter(c => c.endsWith('/provision')).length === 2, '换证后 Profile 失败只尝试一次', f.opt.calls)
    check(f.files.get(on + 'key.pem') === 'key-v' && f.files.get(on + 'cert.cer') === 'cert-A' && f.files.get(on + 'profile.p7b') === 'profile-A' && f.svc.profileExpiresAt() === future && f.meta.signing_online_version !== 'v-crash', '换证中途失败保留整套旧材料、旧口令与旧有效期', { key: f.files.get(on + 'key.pem'), exp: f.svc.profileExpiresAt() })
  }
  {
    const f = makeFixture(); f.opt.calls = []; const ev = []
    const p1 = f.svc.ensureMaterials('phone', 'com.example.demo', 'D1', e => ev.push(e))
    const p2 = f.svc.ensureMaterials('phone', 'com.example.demo', 'D1', e => ev.push(e))
    await Promise.all([p1, p2])
    check(f.opt.calls.filter(c => c.endsWith('/cert')).length === 1 && f.opt.calls.filter(c => c.endsWith('/provision')).length === 1 && f.opt.calls.filter(c => c === 'keypair').length === 1, '并发同参数申请只消耗一次证书/Profile 配额', f.opt.calls)
    check(ev.filter(e => e === 'profile_cached').length === 1 && f.svc.profileExpiresAt() === future, '并发第二个调用复用已提交缓存', ev)
  }
  {
    const f = makeFixture(); f.opt.failPutKey = 'signing_online_expires_at'
    await rejects(f.get(), /mock persist failed/, 'online persist')
    check(!f.files.has(on + 'cert.cer') && !f.files.has(on + 'profile.p7b') && !f.meta.signing_online_version && !f.meta.signing_source, '首次在线提交元数据失败回滚文件与指针', f.meta.signing_online_version)
  }
  {
    const f = makeFixture(); await f.get(); f.login('B'); f.opt.failPutKey = 'signing_online_expires_at'
    await rejects(f.get(), /mock persist failed/, 'switch persist')
    f.opt.failPutKey = ''
    check(f.files.get(on + 'cert.cer') === 'cert-A' && f.files.get(on + 'profile.p7b') === 'profile-A' && f.meta.signing_online_udid === 'D1' && f.meta.signing_profile_expires_at === String(future), '切换账号提交失败回滚，A 的整套材料仍生效', f.meta.signing_online_udid)
    f.login('A')
    await f.get()
    check(f.files.get(on + 'cert.cer') === 'cert-A' && f.opt.events.includes('profile_cached'), 'B 提交失败后 A 仍可复用原缓存')
  }
  // 模拟进程在提交中途崩溃
  {
    const f = makeFixture(); await f.get()
    const oldVer = f.meta.signing_online_version
    const newId = 'v-crash-rollback'
    for (const n of ['key.pem', 'csr.pem', 'cert.cer', 'profile.p7b']) {
      f.files.set(on + 'versions/' + newId + '/' + n, 'partial-new ' + n)
      f.files.set(on + 'rollback-' + newId + '/' + n, f.files.get(on + n))
    }
    f.files.set(on + 'versions/' + newId + '/meta.txt', 'expiry=' + (future + 10) + '\ncertId=cert-CRASH\nbundle=com.example.demo\nudid=D1\nprincipal=sa:A:A\nappId=app-A\ncreatedAt=1\n')
    f.files.set(on + 'commit.journal', 'newVersion=' + newId + '\noldFiles=key.pem,csr.pem,cert.cer,profile.p7b\n')
    f.files.set(on + 'cert.cer', 'partial-new cert.cer'); f.files.set(on + 'profile.p7b', 'partial-new profile.p7b')
    const r = f.restart(); await r.get()
    check(f.files.get(on + 'cert.cer') === 'cert-A' && f.files.get(on + 'profile.p7b') === 'profile-A' && !f.files.has(on + 'commit.journal') && f.meta.signing_online_version === oldVer && f.opt.events.includes('profile_cached'), '崩溃于指针切换前：启动恢复回滚旧镜像并保留旧缓存', { ver: f.meta.signing_online_version, ev: f.opt.events })
  }
  {
    const f = makeFixture(); await f.get()
    const newId = 'v-crash-rollforward'
    f.files.set(on + 'versions/' + newId, 'dir')
    f.files.set(on + 'rollback-' + newId, 'dir')
    for (const n of ['key.pem', 'csr.pem', 'cert.cer', 'profile.p7b']) {
      f.files.set(on + 'rollback-' + newId + '/' + n, f.files.get(on + n))
      f.files.set(on + 'versions/' + newId + '/' + n, 'new ' + n)
    }
    f.files.set(on + 'versions/' + newId + '/meta.txt', 'expiry=' + future + '\ncertId=cert-B\nbundle=com.example.demo\nudid=D1\nprincipal=sa:A:A\nappId=app-A\ncreatedAt=1\n')
    f.files.set(on + 'cert.cer', 'partial-new cert')
    f.files.set(on + 'commit.journal', 'newVersion=' + newId + '\noldFiles=key.pem,csr.pem,cert.cer,profile.p7b\n')
    f.meta.signing_online_version = newId
    const r = f.restart(); await r.get('D1')
    check(f.files.get(on + 'cert.cer') === 'new cert.cer' && f.files.get(on + 'profile.p7b') === 'new profile.p7b' && !f.files.has(on + 'commit.journal') && f.meta.signing_cert_id === 'cert-B' && r.svc.profileExpiresAt() === future, '崩溃于指针切换后：启动恢复前滚镜像并同步元数据', { cert: f.files.get(on + 'cert.cer'), certId: f.meta.signing_cert_id })
  }
  {
    const f = makeFixture()
    await f.get()
    const ver = f.meta.signing_online_version
    const metaPath = on+'versions/'+ver+'/meta.txt'
    check(/candidatePolicy=1/.test(f.files.get(metaPath)) &&
      /profileSha256=[a-f0-9]{64}/.test(f.files.get(metaPath)) &&
      /certificateSha256=[a-f0-9]{64}/.test(f.files.get(metaPath)), '新在线候选持久化可信验证摘要')
    const oldProfile = f.files.get(on+'profile.p7b')
    f.login('B')
    f.transport.verifyCandidate = async () => { throw Error('synthetic CMS signature invalid') }
    await rejects(f.get(), /CMS signature invalid/, '可信链拒绝候选')
    check(f.meta.signing_online_version === ver && f.files.get(on+'profile.p7b') === oldProfile,
      '候选可信链失败不切换生效材料')
  }
  {
    const f = makeFixture()
    delete f.transport.verifyCandidate
    await rejects(f.get(), /原生校验模块不可用/, '原生校验模块缺失')
    check(!f.meta.signing_online_version, '新候选无原生可信校验时不生效')
  }
  {
    const f = makeFixture(); await f.get()
    let installs=0
    f.transport.signHap = async () => { f.transport.udid = async () => 'D2'; return 'ok' }
    f.transport.install = async () => { installs++; return 'ok' }
    await rejects(f.svc.signAndInstall('/dev','phone','/input.hap','input.hap',()=>{}), /目标设备/, '签名后设备变更')
    check(installs===0,'签名后连接设备变更不进入安装')
  }
  {
    const f = makeFixture(); await f.get()
    let installs=0
    f.transport.signHap = async () => { f.files.set(on+'profile.p7b','tampered profile'); return 'ok' }
    f.transport.install = async () => { installs++; return 'ok' }
    await rejects(f.svc.signAndInstall('/dev','phone','/input.hap','input.hap',()=>{}), /材料已变化/, '签名后候选摘要变更')
    check(installs===0,'签名后候选被替换不进入安装')
  }
  {
    const f = makeFixture(); f.opt.timeout = true;
    await rejects(f.get(), /mock timeout/, '首次 Profile 失败');
    check([...f.files.keys()].some(p => p.includes('/pending-certificates/') && p.endsWith('/cert-id.txt')), '首次证书已签发且 Profile 失败保留独立证书记录');
    f.opt.timeout = false; const r = f.restart(); await r.get();
    check(!f.opt.calls.some(c => c.endsWith('/cert') || c === 'keypair') && f.files.get(on+'cert.cer') === 'cert-A', 'Profile 失败重启后复用已下载的同一证书，不再次发证');
  }
  {
    const f = makeFixture({certError:Error('mock uncertain certificate outcome')});
    await rejects(f.get(), /uncertain certificate outcome/, '未知证书签发结果');
    const claimFile = [...f.files.keys()].find(p=>p.includes('/pending-certificates/')&&p.endsWith('/claim.json'));
    const claim = JSON.parse(f.files.get(claimFile)); const r = f.restart();
    await rejects(r.get(), /需要核对/, '证书列表不存在原记录');
    check(f.opt.calls.some(c=>c.endsWith('/cert/list')) && !f.opt.calls.some(c=>c.endsWith('/cert') || c==='keypair'), '原证书缺失只读查询，不重复发证');
    f.opt.certList=[{id:'cert-A',certName:claim.name,certType:1,certDownloadUrl:'cert-A'}];
    await r.get();
    check(!f.opt.calls.some(c=>c.endsWith('/cert') || c==='keypair') && f.files.get(on+'cert.cer')==='cert-A', '唯一同名调试证书恢复后继续申请 Profile，未重新发证');
  }
  {
    const f=makeFixture(); await f.get();
    check(f.opt.calls.some(c=>c.includes('/device/list')) && !f.opt.calls.some(c=>c.endsWith('/device')), '已登记设备仅查询，不再次登记');
  }
  {
    const f=makeFixture(); f.auth.agcSend=async (m,url)=>{f.opt.calls.push(url); return JSON.stringify({deviceList:[{id:1,udid:'D1'},{id:2,udid:'D1'}]})};
    await rejects(f.get(), /记录不唯一/, '重复设备 ID');
    check(!f.opt.calls.some(c=>c.endsWith('/device') || c.endsWith('/cert')), '重复目标记录失败关闭，不登记不发证');
  }
  {
    const f=makeFixture(); f.opt.certList=[1,2,3].map(id=>({id:String(id),certName:'existing-'+id,certType:1}));
    await rejects(f.get(), /名额已满/, '三张调试证书已满');
    check(!f.opt.calls.some(c=>c.endsWith('/cert')||c==='keypair') && ![...f.files.keys()].some(p=>p.includes('/pending-certificates/')), '满额不生成申请记录或新的密钥，也不发证');
  }
  {
    const f=makeFixture({mode:'oauth'}); Object.assign(f.auth,{teamOwner:f.auth.principalId(),teamId:'123',resolvedApp:'same-app'}); f.opt.timeout=true;
    await rejects(f.get(), /mock timeout/, 'OAuth Profile 首次失败');
    f.opt.timeout=false; const r=f.restart(); Object.assign(r.auth,{teamOwner:r.auth.principalId(),teamId:'123',resolvedApp:'same-app'});
    await r.get();
    check(!f.opt.calls.some(c=>c.endsWith('/cert')||c==='keypair'), '独立 OAuth 会话变更但已确认同一团队时只复用原证书、重验 Profile');
  }
  {
    const f=makeFixture(); f.opt.certList=[{id:'1',certName:'unknown-type'}];
    await rejects(f.get(), /不完整/, '云证书列表缺失明确类型');
    check(!f.opt.calls.some(c=>c.endsWith('/cert')||c==='keypair'), '缺失类型不误判可申请名额，不新发证');
  }
  {
    const f=makeFixture(); await f.get(); let signs=0, installs=0;
    f.transport.signHap=async()=>{signs++}; f.transport.install=async()=>{installs++;return 'ok'};
    const first=await f.svc.signAndInstall('phone','model','/input.hap','app.hap',()=>{},'online');
    check(/^[a-f0-9]{64}$/.test(first.inputSha256) && /^[a-f0-9]{64}$/.test(first.sourceBinding), '新历史返回真实原包 SHA256 与非令牌账号来源绑定');
    const counts=[signs,installs,f.opt.calls.length];
    f.files.set('/input.hap','different package bytes but identical bundle');
    await rejects(f.svc.signAndInstall('phone','model','/input.hap','app.hap',()=>{},'online',first.deviceId,first.bundleName,undefined,first.inputSha256,first.sourceBinding),/原 HAP 已变化/,'历史原包同名同包名但字节替换');
    check(signs===counts[0]&&installs===counts[1]&&f.opt.calls.length===counts[2], '原包摘要不符先于云申请、签名与安装失败关闭');
  }
  {
    const f=makeFixture(); await f.get(); let signs=0,installs=0;
    f.transport.signHap=async()=>{signs++};f.transport.install=async()=>{installs++;return 'ok'};
    const first=await f.svc.signAndInstall('phone','model','/input.hap','app.hap',()=>{},'online');
    f.login('B');const cloud=f.opt.calls.length;
    await rejects(f.svc.signAndInstall('phone','model','/input.hap','app.hap',()=>{},'online',first.deviceId,first.bundleName,undefined,first.inputSha256,first.sourceBinding),/账号与安装记录不一致/,'历史账号发生变化');
    check(signs===1&&installs===1&&cloud===f.opt.calls.length,'历史账号不符不向新账号申请也不签装');
  }
  {
    const f=makeFixture({mode:'imported'});let installs=0;
    f.transport.signHap=async()=>{f.files.set('/input.hap','changed during signer await')};
    f.transport.install=async()=>{installs++;return 'ok'};
    await rejects(f.svc.signAndInstall('phone','model','/input.hap','app.hap',()=>{},'imported'),/原 HAP 已变化/,'签名期间输入替换');
    check(installs===0,'导入签名路径签后再次验原包摘要，禁止安装替换产物');
  }
  {
    const f=makeFixture();const cloud=f.opt.calls.length;
    await rejects(f.svc.signAndInstall('phone','model','/input.hap','app.hap',()=>{},'online','a'.repeat(64),'com.example.demo'),/旧记录缺少/,'旧历史绕过 UI 直接续签');
    check(f.opt.calls.length===cloud,'旧历史缺摘要账号绑定：服务层零云/签装');
  }
  {
    const f=makeFixture({mode:'oauth'});Object.assign(f.auth,{teamOwner:f.auth.principalId(),teamId:'123',resolvedApp:'same-app'});
    const before=await f.svc.historySourceBinding(false);
    f.auth.token={accessToken:'other-synthetic-token',refreshToken:'',expiresAt:future};Object.assign(f.auth,{teamOwner:f.auth.principalId(),teamId:'123',resolvedApp:'same-app'});
    check(await f.svc.historySourceBinding(false)===before,'已确认同一团队的OAuth新会话保持稳定历史绑定，不以令牌/会话为记录身份');
    f.auth.teamId='456';check(await f.svc.historySourceBinding(false)!==before,'不同已确认团队产生不同历史绑定');
  }
  console.log(JSON.stringify({ total, failed }))
  if (failed) process.exitCode = 1
})().catch(err => { console.error(err); process.exitCode = 2 })
