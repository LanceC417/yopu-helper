// 有谱助手 · 鸿蒙第三轮额外行为回归（仅新增脚本，不修改既有生产文件/脚本/外部验收脚本）
// 运行：node scripts/harmony-signing-round3-extra.cjs
// 从既有 script 的 makeFixture 前缀在隔离 vm 中加载真实转译的 ETS，仅使用合成数据与内存故障注入。
'use strict'
const path = require('node:path')
const fsNode = require('node:fs')
const vm = require('node:vm')
const util = require('node:util')
const repo = path.resolve(__dirname, '..')
process.chdir(repo)

let total = 0
let failed = 0
function check(ok, label, details) {
  total++
  if (!ok) failed++
  console.log((ok ? 'PASS ' : 'FAIL ') + label + (details !== undefined ? ' ' + JSON.stringify(details) : ''))
}

const reviewPath = path.join(repo, 'scripts', 'harmony-signing-behavior-review.cjs')
const reviewSrc = fsNode.readFileSync(reviewPath, 'utf8')
const cutAt = reviewSrc.indexOf('async function pickScenario(')
if (cutAt < 0) throw new Error('既有回归脚本缺少 pickScenario 分隔点')
const sandbox = { require: require, console: console, process: process, Buffer: Buffer, setTimeout: setTimeout, clearTimeout: clearTimeout, URL: URL, URLSearchParams: URLSearchParams }
vm.createContext(sandbox)
const exported = vm.runInContext(reviewSrc.slice(0, cutAt) + String.fromCharCode(10) + ';({makeFixture,imp,on,base,names,future})', sandbox, { filename: 'harmony-signing-review-fixture-prefix.cjs' })
const makeFixture = exported.makeFixture
const imp = exported.imp
const on = exported.on
const base = exported.base
const names = exported.names
const future = exported.future
const impJournal = imp + 'commit.journal'
const onJournal = on + 'commit.journal'

function snap(f) {
  return { files: new Map(f.files), meta: Object.assign({}, f.meta) }
}
function restore(f, s) {
  f.files.clear()
  for (const entry of s.files) f.files.set(entry[0], entry[1])
  for (const k of Object.keys(f.meta)) delete f.meta[k]
  Object.assign(f.meta, s.meta)
}
function canonMeta(meta) {
  const out = {}
  for (const k of Object.keys(meta)) {
    if (meta[k] !== undefined && meta[k] !== null && meta[k] !== '') out[k] = meta[k]
  }
  return out
}
function sameMeta(a, b) {
  return util.isDeepStrictEqual(canonMeta(a), canonMeta(b))
}
function sameFiles(a, b) {
  if (a.size !== b.size) return false
  for (const entry of a) {
    if (!b.has(entry[0])) return false
    if (!util.isDeepStrictEqual(entry[1], b.get(entry[0]))) return false
  }
  return true
}
function diffKeys(a, b) {
  const added = []
  const removed = []
  const changed = []
  for (const k of a.keys()) {
    if (!b.has(k)) added.push(k)
    else if (!util.isDeepStrictEqual(a.get(k), b.get(k))) changed.push(k)
  }
  for (const k of b.keys()) if (!a.has(k)) removed.push(k)
  return { added: added, removed: removed, changed: changed }
}
function direct(f, prefix) {
  const out = {}
  for (const n of names) {
    if (f.files.has(prefix + n)) out[n] = f.files.get(prefix + n)
  }
  return out
}
function instrument(f) {
  const stats = { signs: 0, installs: 0, signArgs: [], installArgs: [] }
  f.transport.signHap = async function () { stats.signs++; stats.signArgs.push(Array.prototype.slice.call(arguments)); return 'ok' }
  f.transport.install = async function () { stats.installs++; stats.installArgs.push(Array.prototype.slice.call(arguments)); return 'install success' }
  return stats
}
async function caught(promise) {
  try { await promise; return null } catch (err) { return err instanceof Error ? err : new Error(String(err)) }
}
function sign(f) {
  return f.svc.signAndInstall('device', 'model', '/mock/demo.hap', 'demo.hap', function () {})
}
function hasRollbackResidue(f, dir) {
  if (f.files.has(dir + 'commit.journal')) return true
  for (const k of f.files.keys()) if (k.startsWith(dir + 'rollback-')) return true
  return false
}
function oldMetaFromJournal(text) {
  const out = {}
  const lines = String(text).split(String.fromCharCode(10))
  for (const line of lines) {
    const i = line.indexOf('=')
    if (i <= 0 || !line.startsWith('oldMeta.')) continue
    out[decodeURIComponent(line.slice(8, i))] = decodeURIComponent(line.slice(i + 1))
  }
  return out
}

// 1. 仅导入材料：可请求在线；失败保留导入字节/指纹；切回可离线签名。
async function scenarioImportOnly() {
  const f = makeFixture({ mode: 'imported' })
  const impBytes = direct(f, imp)
  const stats = instrument(f)
  await f.svc.switchToOnline()
  check(f.svc.currentSource() === 'online' && f.svc.isImportedReady(), '1.1 仅导入材料可显式切在线，导入仍就绪', { source: f.svc.currentSource(), imported: f.svc.isImportedReady() })
  check(util.isDeepStrictEqual(direct(f, imp), impBytes), '1.2 切在线不删除/不改写导入字节')
  check(f.meta.signing_source === 'online' && f.meta.signing_profile_expires_at === '0', '1.3 无在线缓存时来源 online 且不伪造有效期', { source: f.meta.signing_source, expires: f.meta.signing_profile_expires_at })
  const origSend = f.auth.agcSend
  let networkAttempts = 0
  f.auth.agcSend = async function (method, url) {
    if (String(url).includes('/device') || String(url).includes('/provision')) {
      networkAttempts++
      throw new Error('network failed to connect (synthetic)')
    }
    return origSend(method, url)
  }
  const err = await caught(f.get())
  check(networkAttempts > 0 && err !== null && /network|connect|failed/i.test(err.message), '1.4 在线申请网络失败被拒绝', { err: err && err.message, networkAttempts: networkAttempts })
  check(stats.signs === 0 && stats.installs === 0, '1.5 在线申请失败阶段 signHap/install 零调用', { signs: stats.signs, installs: stats.installs })
  check(util.isDeepStrictEqual(direct(f, imp), impBytes) && f.svc.isImportedReady(), '1.6 在线申请失败后旧导入字节保留、仍可用', { imported: f.svc.isImportedReady() })
  f.auth.agcSend = origSend
  await f.svc.switchToImported()
  check(f.svc.currentSource() === 'imported' && f.svc.isImportedReady() && f.svc.profileExpiresAt() === future, '1.7 失败后可显式切回导入，旧来源/有效期恢复', { source: f.svc.currentSource(), expiry: f.svc.profileExpiresAt() })
  check(util.isDeepStrictEqual(direct(f, imp), impBytes), '1.8 切回导入后字节/指纹不变')
  const result = await sign(f)
  check(result && typeof result.signedPath === 'string' && stats.signs === 1 && stats.installs === 1, '1.9 切回后离线签名安装成功', { signs: stats.signs, installs: stats.installs })
  check(util.isDeepStrictEqual(direct(f, imp), impBytes), '1.10 离线签名后导入材料字节保持')
}

// 2. 使用时重验真实 Profile：到期、边界、过期 1 秒、损坏均零调用；正常有效成功。
async function expiredImportedTrial(label, setup, pattern) {
  const f = makeFixture({ mode: 'imported' })
  const before = direct(f, imp)
  const stats = instrument(f)
  setup(f)
  const err = await caught(sign(f))
  check(err !== null && pattern.test(err.message), '2 ' + label + '：拒绝', { message: err && err.message })
  check(err !== null && /重新导入/.test(err.message), '2 ' + label + '：明确提示重新导入', { message: err && err.message })
  check(stats.signs === 0 && stats.installs === 0, '2 ' + label + '：transport.signHap/install 零调用', { signs: stats.signs, installs: stats.installs })
  check(util.isDeepStrictEqual(direct(f, imp), before), '2 ' + label + '：旧导入文件保留')
}
async function scenarioUseTime() {
  let now = Math.floor(Date.now() / 1000)
  {
    const f = makeFixture({ mode: 'imported' })
    const before = direct(f, imp)
    const stats = instrument(f)
    const result = await sign(f)
    check(result && typeof result.signedPath === 'string' && stats.signs === 1 && stats.installs === 1, '2.0 正常有效导入材料签名安装成功（对照）', { signs: stats.signs, installs: stats.installs })
    check(util.isDeepStrictEqual(direct(f, imp), before), '2.0 正常签名后导入文件字节保持')
  }
  await expiredImportedTrial('元数据有效期已过', function (f) { f.meta.signing_profile_expires_at = String(now - 60) }, /过期|边界|有效期/)
  await expiredImportedTrial('元数据未到期但真实文件到期边界(now)', function (f) {
    now = Math.floor(Date.now() / 1000)
    f.transport.profileExpiry = async function () { return now }
  }, /过期|边界/)
  await expiredImportedTrial('元数据未到期但真实文件过期1秒', function (f) {
    now = Math.floor(Date.now() / 1000)
    f.transport.profileExpiry = async function () { return now - 1 }
  }, /过期|边界/)
  await expiredImportedTrial('元数据未到期但真实 Profile 损坏', function (f) {
    f.transport.profileExpiry = async function () { throw new Error('malformed CMS profile (synthetic)') }
  }, /损坏|无法解析/)
  {
    // 证明上面的边界用例确实是“缓存声称未到期、真实文件已不可用”。
    const f = makeFixture({ mode: 'imported' })
    const beforeExpiry = f.svc.profileExpiresAt()
    const actual = Math.floor(Date.now() / 1000)
    f.transport.profileExpiry = async function () { return actual }
    const err = await caught(sign(f))
    check(err !== null && beforeExpiry > actual && f.meta.signing_profile_expires_at === String(future), '2.x 边界反例：缓存 expire 晚于真实 Profile 仍按真实解析值拒绝', { cached: beforeExpiry, actual: actual })
  }
}

// 3. 在线缓存真实文件过期/损坏：不直接签名；重新申请失败保留旧整套；重新成功切换新有效期。
async function onlineCacheTrial(kind, renewOk) {
  const tag = '3 ' + kind + '/' + (renewOk ? 'renewOk' : 'renewFail')
  const f = makeFixture()
  const stats = instrument(f)
  await f.get()
  const baseline = snap(f)
  const oldProfile = f.files.get(on + 'profile.p7b')
  const oldExpiry = f.svc.profileExpiresAt()
  const newExpiry = future - 3600
  let realProfileChecks = 0
  f.transport.profileExpiry = async function (p) {
    realProfileChecks++
    if (p === on + 'profile.p7b' && f.files.get(p) === oldProfile) {
      if (kind === 'expired') return Math.floor(Date.now() / 1000)
      throw new Error('malformed cached profile (synthetic)')
    }
    return newExpiry
  }
  let provisionAttempts = 0
  const origSend = f.auth.agcSend
  f.auth.agcSend = async function (method, url) {
    if (String(url).endsWith('/provision')) {
      provisionAttempts++
      if (!renewOk) throw new Error('network failed to connect (synthetic)')
    }
    return origSend(method, url)
  }
  if (renewOk) {
    const origDownload = f.auth.agcDownload
    f.auth.agcDownload = async function (url) {
      if (String(url).startsWith('profile-')) return Buffer.from('renewed-profile-2')
      return origDownload(url)
    }
  }
  const err = await caught(sign(f))
  check(provisionAttempts >= 1, tag + '：真实缓存失效后不能直接签名，必须发起重新申请', { provisionAttempts: provisionAttempts })
  check(realProfileChecks >= 1, tag + '：使用前重新解析了真实 Profile 文件', { realProfileChecks: realProfileChecks })
  if (renewOk) {
    check(err === null, tag + '：重新申请成功并完成签名', { err: err && err.message })
    check(stats.signs === 1 && stats.installs === 1, tag + '：签名/安装各一次', { signs: stats.signs, installs: stats.installs })
    check(f.meta.signing_source === 'online' && f.meta.signing_profile_expires_at === String(newExpiry) && f.svc.profileExpiresAt() === newExpiry, tag + '：切换为重新申请的新有效期（文件早于接口取较早值）', { expires: f.meta.signing_profile_expires_at, expected: newExpiry })
    check(f.files.get(on + 'profile.p7b') === 'renewed-profile-2' && f.meta.signing_online_version !== baseline.meta.signing_online_version, tag + '：镜像与新版本指针指向新材料', { profile: f.files.get(on + 'profile.p7b'), versionChanged: f.meta.signing_online_version !== baseline.meta.signing_online_version })
    check(!hasRollbackResidue(f, on), tag + '：成功提交后无日志/备份残留')
  } else {
    check(err !== null && /network|connect|failed/i.test(err.message), tag + '：重新申请失败被拒绝', { err: err && err.message })
    check(stats.signs === 0 && stats.installs === 0, tag + '：失效缓存不得进入 signHap/install', { signs: stats.signs, installs: stats.installs })
    check(sameMeta(f.meta, baseline.meta), tag + '：旧元数据整套保留', { meta: f.meta })
    check(sameFiles(f.files, baseline.files), tag + '：旧文件整套保留（含旧生效版本）', diffKeys(f.files, baseline.files))
    check(f.svc.currentSource() === 'online' && f.svc.profileExpiresAt() === oldExpiry, tag + '：旧在线来源与旧有效期保持', { source: f.svc.currentSource(), expiry: f.svc.profileExpiresAt() })
    check(!hasRollbackResidue(f, on), tag + '：失败后无日志/备份残留')
  }
}
async function scenarioOnlineCache() {
  await onlineCacheTrial('expired', false)
  await onlineCacheTrial('damaged', false)
  await onlineCacheTrial('expired', true)
  await onlineCacheTrial('damaged', true)
}

// 4. verifyMaterial 绑定失败：下载证书被拒；缓存复用被拒且旧缓存保持；旧绑定失效时可换新证成功。
async function scenarioBinding() {
  {
    const f = makeFixture()
    const stats = instrument(f)
    let verifyCalls = 0
    f.transport.verifyMaterial = async function (k, c) { verifyCalls++; if (String(c).endsWith('/cert.cer')) throw new Error('key-cert mismatch (synthetic)') }
    const err = await caught(f.get())
    check(err !== null && /不匹配|损坏|私钥与证书/.test(err.message), '4.1 下载证书与私钥绑定失败被拒绝', { err: err && err.message })
    check(verifyCalls >= 1 && f.opt.calls.indexOf('/publish/v3/provision') === -1, '4.2 绑定验证在证书落盘后、申请 Profile 前执行', { verifyCalls: verifyCalls, calls: f.opt.calls })
    check(!f.svc.isImportedReady() && f.meta.signing_source !== 'online' && !f.meta.signing_online_version && f.svc.profileExpiresAt() === 0, '4.3 首次下载绑定失败不产生生效来源/版本/有效期', { source: f.meta.signing_source, version: f.meta.signing_online_version, expiry: f.svc.profileExpiresAt() })
    check(!hasRollbackResidue(f, on) && stats.signs === 0 && stats.installs === 0, '4.4 下载证书绑定失败无日志/备份残留且未签名安装', { signs: stats.signs, installs: stats.installs })
  }
  {
    const f = makeFixture()
    await f.get()
    const baseline = snap(f)
    const stats = instrument(f)
    const keypairsBefore = f.opt.calls.filter(function (x) { return x === 'keypair' }).length
    let verifyCalls = 0
    f.transport.verifyMaterial = async function () { verifyCalls++; throw new Error('key-cert mismatch (synthetic)') }
    const err = await caught(sign(f))
    const keypairsAfter = f.opt.calls.filter(function (x) { return x === 'keypair' }).length
    check(err !== null && /不匹配|损坏/.test(err.message), '4.5 已有缓存但绑定校验失败时拒绝签名', { err: err && err.message })
    check(verifyCalls >= 2 && keypairsAfter === keypairsBefore + 1, '4.6 先拒绝复用旧缓存绑定，再对新下载证书绑定复核并失败', { verifyCalls: verifyCalls, keypairsBefore: keypairsBefore, keypairsAfter: keypairsAfter })
    check(stats.signs === 0 && stats.installs === 0 && stats.signArgs.length === 0, '4.7 绑定失败 signHap/install 零调用', { signs: stats.signs, installs: stats.installs })
    // A transmitted certificate request must retain its claim and key outside active versions.
    const delta = diffKeys(f.files, baseline.files)
    const pending = base + 'pending-certificates/'
    check(delta.added.some(p => p.endsWith('/claim.json')) && delta.added.some(p => p.endsWith('/key.pem')) &&
      delta.added.every(p => p.startsWith(pending)) && !delta.changed.length && !delta.removed.length &&
      sameMeta(f.meta, baseline.meta), '4.8 证书绑定失败后原在线缓存整套（元数据/文件/版本）保持', diffKeys(f.files, baseline.files))
    check(!hasRollbackResidue(f, on), '4.9 绑定失败后无日志/备份残留')
  }
  {
    const f = makeFixture()
    await f.get()
    const baseline = snap(f)
    const oldKeyValue = f.files.get(on + 'key.pem')
    const oldCertValue = f.files.get(on + 'cert.cer')
    const oldVersion = baseline.meta.signing_online_version
    const stats = instrument(f)
    const keypairsBefore = f.opt.calls.filter(function (x) { return x === 'keypair' }).length
    f.transport.generateKeypair = async function (k, c) {
      f.opt.calls.push('keypair')
      f.files.set(k, 'fresh-key')
      f.files.set(c, 'fresh-csr')
      return 'fresh-csr'
    }
    const origDownload = f.auth.agcDownload
    f.auth.agcDownload = async function (url) {
      if (String(url).startsWith('cert-')) return Buffer.from('fresh-cert')
      return origDownload(url)
    }
    let rejectedOldBindings = 0
    let acceptedFreshBindings = 0
    f.transport.verifyMaterial = async function (k, c) {
      if (f.files.get(k) === oldKeyValue && f.files.get(c) === oldCertValue) {
        rejectedOldBindings++
        throw new Error('cached key-cert mismatch (synthetic)')
      }
      if (f.files.get(k) === 'fresh-key' && f.files.get(c) === 'fresh-cert') acceptedFreshBindings++
    }
    const err = await caught(sign(f))
    const keypairsAfter = f.opt.calls.filter(function (x) { return x === 'keypair' }).length
    check(err === null, '4.10 旧证书绑定失效时换新密钥/证书可成功（不能静默复用旧缓存）', { err: err && err.message })
    check(rejectedOldBindings >= 2 && keypairsAfter === keypairsBefore + 1, '4.11 旧缓存与旧版本证书复用均被拒，实际生成了新密钥', { rejectedOldBindings: rejectedOldBindings, keypairsBefore: keypairsBefore, keypairsAfter: keypairsAfter })
    check(acceptedFreshBindings >= 1 && stats.signs === 1 && stats.installs === 1, '4.12 仅新绑定通过验证后才进入签名安装', { acceptedFreshBindings: acceptedFreshBindings, signs: stats.signs, installs: stats.installs })
    check(f.meta.signing_source === 'online' && f.meta.signing_online_version !== oldVersion && f.meta.signing_online_cert_id === 'cert-A', '4.13 成功后在线版本指针更新', { versionChanged: f.meta.signing_online_version !== oldVersion })
    check(f.files.get(on + 'key.pem') === 'fresh-key' && f.files.get(on + 'cert.cer') === 'fresh-cert', '4.14 生效镜像为新密钥/新叶证书，旧绑定未进入签名')
    check(!hasRollbackResidue(f, on), '4.15 换新成功无日志/备份残留')
  }
}

// 5. 两来源并存：导入切走不删在线；切在线不删导入；来回切换保留两边版本/字节/各自有效期。
async function scenarioSwitchBoth() {
  const f = makeFixture()
  await f.get()
  const onlinePtr0 = f.meta.signing_online_version
  const onlineExpiry = f.svc.profileExpiresAt()
  const onlineBytes = direct(f, on)
  const origProfileExpiry = f.transport.profileExpiry
  const newExpiry = future + 7200
  f.transport.profileExpiry = async function () { return newExpiry }
  await f.importing()
  f.transport.profileExpiry = origProfileExpiry
  const importedPtr = f.meta.signing_imported_version
  const importedBytes = direct(f, imp)
  check(f.svc.currentSource() === 'imported' && f.svc.isImportedReady() && f.svc.profileExpiresAt() === newExpiry && f.files.get(imp + 'profile.p7b') === 'new profile', '5.1 首次在线→导入成功，导入生效且有效期为新值', { source: f.svc.currentSource(), expiry: f.svc.profileExpiresAt() })
  check(!!onlinePtr0 && !!importedPtr && f.meta.signing_online_version === onlinePtr0 && names.every(function (n) { return f.files.get(on + n) === onlineBytes[n] }), '5.2 导入成功后在线版本指针/镜像/字节仍完整保留', { onlinePtr: onlinePtr0, importedPtr: importedPtr })
  check(!!f.meta.signing_online_cert_id && !!f.meta.signing_online_expires_at && f.meta.signing_profile_bundle === '', '5.3 导入不抹在线独立元数据，共享元数据归属当前导入（清空在线cert/bundle等）', { onlineCert: f.meta.signing_online_cert_id, sharedBundle: f.meta.signing_profile_bundle })
  await f.svc.switchToOnline()
  check(f.svc.currentSource() === 'online' && f.svc.isImportedReady(), '5.4 显式切在线：在线生效且导入仍就绪', { source: f.svc.currentSource(), imported: f.svc.isImportedReady() })
  check(f.svc.profileExpiresAt() === onlineExpiry && f.meta.signing_profile_expires_at === String(onlineExpiry) && f.meta.signing_source === 'online', '5.5 切在线恢复旧在线有效期与来源', { expiry: f.svc.profileExpiresAt(), expected: onlineExpiry })
  check(f.meta.signing_online_version === onlinePtr0 && f.meta.signing_imported_version === importedPtr && util.isDeepStrictEqual(direct(f, imp), importedBytes) && util.isDeepStrictEqual(direct(f, on), onlineBytes), '5.6 切在线不删导入/不改两边指针或字节', { importedPtr: f.meta.signing_imported_version })
  await f.svc.switchToImported()
  check(f.svc.currentSource() === 'imported' && f.svc.profileExpiresAt() === newExpiry && f.meta.signing_profile_expires_at === String(newExpiry), '5.7 再切回导入恢复导入有效期', { source: f.svc.currentSource(), expiry: f.svc.profileExpiresAt() })
  check(f.meta.signing_online_version === onlinePtr0 && f.meta.signing_imported_version === importedPtr && util.isDeepStrictEqual(direct(f, imp), importedBytes) && util.isDeepStrictEqual(direct(f, on), onlineBytes), '5.8 切回导入不删在线/不改两边指针或字节')
  await f.svc.switchToOnline()
  check(f.svc.currentSource() === 'online' && f.svc.isImportedReady() && f.svc.profileExpiresAt() === onlineExpiry && f.meta.signing_imported_version === importedPtr && util.isDeepStrictEqual(direct(f, imp), importedBytes), '5.9 二次切在线仍保留导入可再次使用')
  const stats = instrument(f)
  const r1 = await sign(f)
  check(r1 !== null && stats.signs === 1 && stats.installs === 1 && f.meta.signing_source === 'online', '5.10 在线来源实际可用，来源保持 online')
  await f.svc.switchToImported()
  const r2 = await sign(f)
  check(r2 !== null && r2.expiresAt === newExpiry && stats.signs === 2 && stats.installs === 2, '5.11 导入来源实际可用且使用导入自身有效期', { expiresAt: r2 && r2.expiresAt })
  check(f.meta.signing_online_version === onlinePtr0 && f.meta.signing_imported_version === importedPtr && util.isDeepStrictEqual(direct(f, imp), importedBytes) && util.isDeepStrictEqual(direct(f, on), onlineBytes), '5.12 两来源签名后两边版本/字节无损')
}

// 6. 全偏好写入点中断注入 + journal 回滚失败保留日志备份与重启幂等。
async function crashAtWritePoint(key) {
  const tag = '6 crash@' + key
  const f = makeFixture()
  await f.get()
  const old = snap(f)
  const oldExpiry = f.svc.profileExpiresAt()
  const newExpiry = future + 3600
  f.transport.profileExpiry = async function () { return newExpiry }
  const prefs = f.auth.prefs
  const origPut = prefs.putSync
  let cut = null
  prefs.putSync = function (k, v) {
    origPut(k, v)
    if (k === key && cut === null) cut = snap(f)
  }
  let importErr = null
  try { await f.importing() } catch (e) { importErr = e } finally { prefs.putSync = origPut }
  if (importErr !== null) { check(false, tag + '：未注入提交中断时正常导入不应失败', { message: importErr.message }); return }
  check(cut !== null, tag + '：已截获该偏好写入后的中断快照')
  if (cut === null) return
  check(f.meta.signing_imported_version !== '' && f.svc.isImportedReady(), tag + '：对照完整导入成功')
  restore(f, cut)
  const reboot = f.restart()
  let rerr = null
  try { await reboot.svc.prepareStorage() } catch (e) { rerr = e }
  check(rerr === null, tag + '：重启恢复不抛错', rerr && rerr.message)
  if (rerr !== null) return
  const newId = cut.meta.signing_imported_version || ''
  const expectForward = key === 'signing_imported_version'
  if (expectForward) {
    const expected = Object.assign({}, old.meta)
    Object.assign(expected, { signing_source: 'imported', signing_cert_id: '', signing_profile_bundle: '', signing_profile_udid: '', signing_profile_expires_at: String(newExpiry), signing_profile_verified: '0', signing_imported_version: newId })
    check(newId !== '' && reboot.svc.currentSource() === 'imported' && reboot.svc.isImportedReady(), tag + '：已写有效指针→前滚为完整新来源', { newId: newId, source: reboot.svc.currentSource() })
    check(sameMeta(f.meta, expected), tag + '：前滚后全部元数据键为完整新值', { meta: canonMeta(f.meta), expected: canonMeta(expected) })
    check(reboot.svc.profileExpiresAt() === newExpiry && f.files.get(imp + 'profile.p7b') === 'new profile', tag + '：前滚后 Profile/有效期为新候选', { expiry: reboot.svc.profileExpiresAt(), profile: f.files.get(imp + 'profile.p7b') })
    check(names.every(function (n) { return f.files.get(on + n) === old.files.get(on + n) }), tag + '：前滚不改写在线旧镜像')
    check(!hasRollbackResidue(f, imp), tag + '：前滚成功后才清理日志/备份')
  } else {
    const expected = canonMeta(old.meta)
    check(reboot.svc.currentSource() === 'online' && !reboot.svc.isImportedReady(), tag + '：未写指针→回滚为旧来源且导入不就绪', { source: reboot.svc.currentSource(), imported: reboot.svc.isImportedReady() })
    check(sameMeta(f.meta, expected), tag + '：回滚逐键恢复旧元数据(source/expiry/version/cert/归属等)', { meta: canonMeta(f.meta), expected: expected })
    check(sameFiles(f.files, old.files), tag + '：回滚恢复整套旧文件并清理新候选/日志/备份', diffKeys(f.files, old.files))
    check(reboot.svc.profileExpiresAt() === oldExpiry && f.files.get(on + 'profile.p7b') === old.files.get(on + 'profile.p7b'), tag + '：回滚后旧有效期与旧 Profile 文件保持可用', { expiry: reboot.svc.profileExpiresAt(), oldExpiry: oldExpiry })
    check(!hasRollbackResidue(f, imp), tag + '：完整回滚后无日志/备份残留')
  }
  const afterFirst = snap(f)
  const reboot2 = f.restart()
  let rerr2 = null
  try { await reboot2.svc.prepareStorage() } catch (e) { rerr2 = e }
  check(rerr2 === null, tag + '：二次重启不抛错', rerr2 && rerr2.message)
  check(sameMeta(f.meta, afterFirst.meta) && sameFiles(f.files, afterFirst.files), tag + '：二次重启幂等（元数据/文件不变）', diffKeys(f.files, afterFirst.files))
  check(reboot2.svc.currentSource() === reboot.svc.currentSource() && reboot2.svc.isImportedReady() === reboot.svc.isImportedReady() && reboot2.svc.profileExpiresAt() === reboot.svc.profileExpiresAt(), tag + '：二次重启来源/就绪/有效期一致')
}
async function scenarioJournal() {
  const keys = ['signing_source', 'signing_cert_id', 'signing_profile_bundle', 'signing_profile_udid', 'signing_profile_expires_at', 'signing_profile_verified', 'signing_imported_version']
  for (const k of keys) await crashAtWritePoint(k)

  const tag = '6 rollbackFailure'
  const f = makeFixture()
  let currentExpiry = future
  f.transport.profileExpiry = async function () { return currentExpiry }
  f.files.set('/input.p7b', 'prior imported profile')
  await f.importing()
  const importedPtr = f.meta.signing_imported_version
  check(f.svc.isImportedReady() && f.svc.profileExpiresAt() === future, tag + '：预置旧导入材料成功', { expiry: f.svc.profileExpiresAt() })
  await f.get()
  // 待导入的新输入不是被保护的系统状态：在基线快照前准备好，恢复后它应原样留在输入槽。
  currentExpiry = future + 3600
  f.files.set('/input.p7b', 'new profile')
  const before = snap(f)
  const oldImported = direct(f, imp)
  const oldOnline = direct(f, on)
  check(f.svc.currentSource() === 'online' && f.svc.isImportedReady() && !!f.meta.signing_online_version && f.meta.signing_imported_version === importedPtr, tag + '：预置在线+导入双份旧材料且在线生效', { source: f.meta.signing_source })
  const prefs = f.auth.prefs
  const origPut = prefs.putSync
  let armed = false
  let injected = false
  f.opt.failCopy = function (d) { return armed && d === imp + 'key.pem' }
  prefs.putSync = function (k, v) {
    if (k === 'signing_profile_verified' && !injected) {
      injected = true
      armed = true
      throw new Error('mock persist failed ' + k)
    }
    return origPut(k, v)
  }
  let err = null
  try { await f.importing() } catch (e) { err = e } finally { prefs.putSync = origPut; f.opt.failCopy = null; armed = false }
  check(injected && err !== null && /mock persist failed/.test(err.message), tag + '：在提交中途注入偏好写入失败并触发文件回滚失败', { err: err && err.message })
  check(f.files.has(impJournal), tag + '：文件回滚失败后保留 commit.journal（不能因文件部分恢复/成功就删）')
  let newId = ''
  let journalOld = {}
  if (f.files.has(impJournal)) {
    const text = String(f.files.get(impJournal))
    const lines = text.split(String.fromCharCode(10))
    for (const line of lines) if (line.startsWith('newVersion=')) newId = line.slice('newVersion='.length).trim()
    journalOld = oldMetaFromJournal(text)
  }
  const expectedOldKeys = ['signing_source', 'signing_cert_id', 'signing_profile_bundle', 'signing_profile_udid', 'signing_profile_expires_at', 'signing_profile_verified', 'signing_imported_version']
  let journalMatches = newId !== ''
  for (const k of expectedOldKeys) {
    if ((journalOld[k] === undefined ? '' : journalOld[k]) !== String(before.meta[k] === undefined ? '' : before.meta[k])) journalMatches = false
  }
  check(journalMatches && journalOld.signing_source === 'online' && journalOld.signing_profile_expires_at === String(future) && journalOld.signing_imported_version === importedPtr && journalOld.signing_cert_id === before.meta.signing_cert_id, tag + '：journal.oldMeta 完整记录旧 source/expiry/version/cert/bundle/udid/verified', { newId: newId, oldMeta: journalOld })
  const backup = imp + 'rollback-' + newId
  const backupIntact = newId !== '' && names.every(function (n) { return f.files.get(backup + '/' + n) === oldImported[n] })
  check(backupIntact, tag + '：回滚失败保留旧导入材料备份（三文件字节一致）', { backup: backup, has: names.map(function (n) { return f.files.has(backup + '/' + n) }) })
  check(names.every(function (n) { return f.files.get(on + n) === oldOnline[n] }), tag + '：回滚失败阶段在线生效镜像未被本次导入破坏')
  const afterFail = snap(f)
  check(sameMeta(f.meta, afterFail.meta) && afterFail.meta.signing_source === 'imported', tag + '：故障现场保留待恢复的部分新元数据（由 journal 修复）', { source: f.meta.signing_source })
  const reboot = f.restart()
  let rerr = null
  try { await reboot.svc.prepareStorage() } catch (e) { rerr = e }
  check(rerr === null, tag + '：故障解除后重启恢复成功', { err: rerr && rerr.message })
  if (rerr !== null) return
  check(sameMeta(f.meta, before.meta), tag + '：重启恢复旧元数据整套（逐键）', { meta: canonMeta(f.meta), expected: canonMeta(before.meta) })
  check(sameFiles(f.files, before.files), tag + '：重启恢复整套旧文件并清除新候选/日志/备份', diffKeys(f.files, before.files))
  check(reboot.svc.currentSource() === 'online' && reboot.svc.isImportedReady() && reboot.svc.profileExpiresAt() === future, tag + '：恢复后在线生效、导入仍可用、有效期回到旧值', { source: reboot.svc.currentSource(), imported: reboot.svc.isImportedReady(), expiry: reboot.svc.profileExpiresAt() })
  check(util.isDeepStrictEqual(direct(f, imp), oldImported) && names.every(function (n) { return f.files.get(on + n) === oldOnline[n] }) && f.meta.signing_imported_version === importedPtr && f.meta.signing_online_version === before.meta.signing_online_version, tag + '：双份旧版本指针/字节保持')
  check(!hasRollbackResidue(f, imp) && !hasRollbackResidue(f, on), tag + '：只有完整恢复元数据与文件后才清理日志/备份')
  const after = snap(f)
  const reboot2 = f.restart()
  let rerr2 = null
  try { await reboot2.svc.prepareStorage() } catch (e) { rerr2 = e }
  check(rerr2 === null && sameMeta(f.meta, after.meta) && sameFiles(f.files, after.files) && reboot2.svc.currentSource() === 'online' && reboot2.svc.isImportedReady(), tag + '：恢复后二次重启幂等', { err: rerr2 && rerr2.message, diff: diffKeys(f.files, after.files) })
}

async function main() {
  const groups = [
    ['1 导入专用→在线失败→切回离线签名', scenarioImportOnly],
    ['2 使用时真实重验/过期边界/损坏', scenarioUseTime],
    ['3 在线缓存真实失效与重新申请', scenarioOnlineCache],
    ['4 密钥/叶证书绑定校验', scenarioBinding],
    ['5 双来源非破坏切换', scenarioSwitchBoth],
    ['6 全写入点中断/journal 回滚失败恢复', scenarioJournal]
  ]
  for (const g of groups) {
    try { await g[1]() } catch (err) { check(false, g[0] + '：执行异常（后续组继续）', { error: err && err.message, stack: err && err.stack ? String(err.stack).split(String.fromCharCode(10)).slice(0, 4) : '' }) }
  }
  console.log(JSON.stringify({ total: total, failed: failed }))
  if (failed) process.exitCode = 1
}
main().catch(function (err) { console.error(err); process.exitCode = 2 })
