// 第六轮回归：真实 SigningService 同队列恢复初始化 + 真实 Index 页面状态门控/点击确认。
// 仅内存替身与故障注入，不访问真实账号、设备、密钥、文件或网络。
'use strict'
const fs = require('node:fs'), path = require('node:path')
const ts = require(require.resolve('typescript', { paths: [path.resolve('apps/desktop')] }))
const read = p => fs.readFileSync(p, 'utf8')
function harness(file, stop, exp, transform = x => x) {
  const s = read('scripts/' + file + '.cjs'), i = s.indexOf(stop)
  if (i < 0) throw Error('夹具入口已变化：' + file)
  return new Function('require', transform(s.slice(0, i)) + '\nreturn {' + exp + '}')(require)
}
const { makeFixture, imp, on, base, names, future } = harness(
  'harmony-signing-behavior-review', 'async function pickScenario(', 'makeFixture,imp,on,base,names,future',
  s => s.replace("const mock = n => ({", "const mock = n => ({ '@kit.ArkData':{preferences:{getPreferences:async()=>prefs}},"))
let total = 0, failed = 0
function check(ok, label, details) {
  total++; if (!ok) failed++
  console.log((ok ? 'PASS ' : 'FAIL ') + label + (details !== undefined ? ' ' + JSON.stringify(details) : ''))
}
async function rejects(promise, pattern, label) {
  try { await promise } catch (err) {
    if (!pattern || pattern.test(String(err && err.message))) return err
    throw Error((label || 'reject') + ': 错误不匹配 ' + pattern + ': ' + err.message)
  }
  throw Error((label || 'reject') + ': 应失败却成功')
}
function snapshot(f) { return { files: new Map(f.files), meta: { ...f.meta } } }
function rewind(f, snap) {
  f.files.clear(); for (const [k, v] of snap.files) f.files.set(k, v)
  for (const k of Object.keys(f.meta)) delete f.meta[k]
  Object.assign(f.meta, snap.meta)
}
const index = read('apps/harmony/entry/src/main/ets/pages/Index.ets')
const methods = ['initAccount', 'bundledClientId', 'refreshSigningState', 'refreshProfileMeta', 'markStorageUnavailable',
  'signingUsable', 'expiryGuideText', 'storageBlockedMessage', 'rejectIfStorageUnavailable',
  'retryStorage', 'profileDate', 'signAndInstall']
const extracted = methods.map(n => {
  const start = index.search(new RegExp('^  private (?:async )?' + n + '\\(', 'm'))
  if (start < 0) throw Error('Index 缺少方法：' + n)
  return index.slice(start, index.indexOf('\n  }', start) + 4)
}).join('\n')
const compiledPage = ts.transpileModule('class Page {\n' + extracted + '\n}', {
  compilerOptions: { target: ts.ScriptTarget.ES2022 }
}).outputText
function setupPage(f) {
  const s = f.services()[1]
  const Page = new Function('sha256Hex', 'SigningService', 'cleanupStaleImports', 'resolveInstallTarget',
    compiledPage + '\nreturn Page')(f.services()[0].sha256Hex, s.SigningService, () => {}, () => ({ ok: true, target: 'mock' }))
  Object.assign(f.meta, { auth_mode: 'service_account', oauth_client_id: 'synthetic-client', service_account_key_id: 'A',
    service_account_sub_account: 'A', agc_app_id: 'app-A' })
  const auth = f.restart().auth
  // Storage recovery is exercised with an independent, previously confirmed login and device.
  auth.hasHuaweiSession = () => auth.isStorageReady() && auth.getClientId() !== ''
  auth.loadAsset = async alias => alias === 'yopu_huawei_service_account' ? JSON.stringify({ key_id: 'A', sub_account: 'A', private_key: 'mock' }) : ''
  auth.loadStoredTokenStrict = async () => null
  const p = new Page()
  const strings = { refreshFailed: '刷新失败，请重试', renewalExpired: '材料已过期',
    renewalHintImported: '重新导入有效材料', renewalDue: '即将到期', signingNeedLogin: '请先登录',
    signInstallFailed: '签装失败', signInstallDone: '签装完成', renewDone: '续签完成',
    targetStaleHint: '目标已变化', installHintConnect: '请连接设备' }
  Object.assign(p, { ctx: { filesDir: '/mock' }, auth, transport: f.transport, signing: null,
    storageReady: false, storageError: '', storageCleanupDone: false, strings: () => strings,
    errorText: (e, fb) => e && e.message ? e.message : fb, hapPath: '/mock/demo.hap', hapName: 'demo.hap',
    confirmedIdentity: f.services()[0].sha256Hex('D1'), loggedIn: false, connectedModel: 'phone', address: 'phone', connectedEndpoint: '', locale: 'zh', busy: false,
    accountBusy: false, signingSource: '', renewalSource: '', signingReady: false, importedReady: false,
    renewalStatus: 'none', renewalDays: 0, profileExpiresAt: 0, installed: false, error: '', message: '',
    settings: false, handleSigningLog() {}, log() {}, goSettings() { this.settings = true } })
  return p
}
async function openPage(f) {
  const p = setupPage(f); await p.initAccount()
  if (!p.storageReady) throw Error('页面未恢复就绪：' + p.storageError)
  return p
}
function watchTransport(f) {
  const obs = { signs: 0, installs: 0, key: '' }
  f.transport.signHap = async (_in, _out, key) => { obs.signs++; obs.key = String(key || ''); return 'ok' }
  f.transport.install = async () => { obs.installs++; return 'install success' }
  return obs
}
async function interruptedImport(opts = {}) {
  const f = makeFixture(opts); f.transport.verifyMaterial = async () => {}
  if (!['legacy', 'imported'].includes(opts.mode || '')) await f.get()
  else { await f.svc.initializeRecovery() }
  const clean = snapshot(f); let cut
  const flush = f.auth.prefs.flush
  f.auth.prefs.flush = async () => {
    await flush()
    const journalText = f.files.get(imp + 'commit.journal')
    const match = typeof journalText === 'string' ? /^newVersion=([^\n]+)/m.exec(journalText) : null
    if (match && f.meta.signing_source === 'imported' && f.meta.signing_profile_expires_at !== '0' &&
      f.meta.signing_imported_version !== match[1]) cut = snapshot(f)
  }
  try { await f.importing('ok') } finally { f.auth.prefs.flush = flush }
  if (!cut) throw Error('未截取导入中断快照')
  return { f, clean, cut }
}
async function queueTest() {
  const f = makeFixture(); await f.get()
  let enteredResolve, release
  const entered = new Promise(r => { enteredResolve = r }), gate = new Promise(r => { release = r })
  f.transport.signHap = async () => { enteredResolve(); await gate; return 'ok' }
  let signDone = 0, recovered = false
  const signing = f.svc.signAndInstall('phone', 'com.example.demo', '/mock/demo.hap', 'demo.hap', () => {}).then(r => { signDone++; return r })
  await entered
  const recovery = f.svc.initializeRecovery().then(() => { recovered = true })
  await new Promise(r => setTimeout(r, 20))
  check(signDone === 0 && !recovered, 'initializeRecovery 与签装共享同一串行队列', { signDone, recovered })
  release(); await Promise.all([signing, recovery])
  check(signDone === 1 && recovered, '前序签装完成后恢复初始化继续且不互相破坏', { signDone, recovered })
}
async function loginAvailability() {
  const p = await openPage(makeFixture())
  p.auth.getClientId = () => ''
  p.refreshSigningState()
  check(p.storageReady && !p.huaweiLoginAvailable && !p.signingUsable(), '缺少登录配置时保留本地材料但禁止安装')
  p.bundledClientId = () => 'public-test-id'
  p.refreshSigningState()
  check(p.storageReady && p.huaweiLoginAvailable, '已配置公开客户端时允许登录')
}
async function normalColdStart() {
  const f = makeFixture({ mode: 'imported' })
  const p = await openPage(f), obs = watchTransport(f)
  check(p.storageReady && p.signingSource === 'imported' && p.signingUsable() && p.importedReady &&
    p.profileExpiresAt === future && !f.files.has(imp + 'commit.journal'), '正常冷启动完整恢复导入材料后才开放操作',
    { source: p.signingSource, expires: p.profileExpiresAt, ready: p.storageReady })
  await p.signAndInstall()
  check(obs.signs === 1 && obs.installs === 1 && obs.key.startsWith(imp) && p.installed && p.error === '',
    '正常冷启动点击首装即使用已恢复的导入材料', { signs: obs.signs, installs: obs.installs, key: obs.key, error: p.error })
}
async function pageWaitsForRecovery() {
  const f = makeFixture(); await f.get(); await f.importing('ok')
  const Service = f.services()[1].SigningService, original = Service.prototype.initializeRecovery
  let enteredResolve, release
  const entered = new Promise(r => { enteredResolve = r }), gate = new Promise(r => { release = r })
  let allowRelease = false
  Service.prototype.initializeRecovery = async function () { enteredResolve(); await gate; return await original.call(this) }
  try {
    const p = setupPage(f), obs = watchTransport(f), task = p.initAccount()
    await entered; allowRelease = true
    check(p.storageReady === false && p.signingUsable() === false && p.signingSource === '',
      '页面等待初始化恢复期间保持存储未就绪和对用户中性', { ready: p.storageReady, source: p.signingSource })
    await p.signAndInstall()
    check(obs.signs === 0 && obs.installs === 0 && p.error.includes('刷新失败'),
      '恢复未完成时点击签装被门控且零 transport 调用', { signs: obs.signs, installs: obs.installs, error: p.error })
    release(); allowRelease = false; await task
    check(p.storageReady && p.signingSource === 'imported' && p.signingUsable() && p.profileExpiresAt === future,
      '恢复完成后页面才开放并展示实际导入来源与有效期', { ready: p.storageReady, source: p.signingSource, expires: p.profileExpiresAt })
    await p.signAndInstall()
    check(obs.signs === 1 && obs.installs === 1 && obs.key.startsWith(imp) && p.installed && p.error === '',
      '恢复完成后可正常签装完整的新导入材料', { signs: obs.signs, installs: obs.installs, key: obs.key, error: p.error })
  } finally { if (!allowRelease) release(); Service.prototype.initializeRecovery = original }
}
async function firstImportInterrupted() {
  const { f, clean, cut } = await interruptedImport(); rewind(f, cut)
  const p = await openPage(f), obs = watchTransport(f)
  const importedResidue = [...f.files].filter(([k, v]) => k.startsWith(imp) && v !== 'dir').map(([k]) => k)
  const onlineIntact = [...clean.files].filter(([k]) => k.startsWith(on)).every(([k, v]) => f.files.get(k) === v)
  check(p.storageReady && p.signingSource === 'online' && p.signingUsable() && !p.importedReady &&
    !f.files.has(imp + 'commit.journal') && importedResidue.length === 0 && onlineIntact && p.profileExpiresAt === future,
    '首次导入中断冷启回滚整套旧状态并清理候选残留', { source: p.signingSource, journal: f.files.has(imp + 'commit.journal'),
      residue: importedResidue.length, onlineIntact, expires: p.profileExpiresAt })
  await p.signAndInstall()
  check(obs.signs === 1 && obs.installs === 1 && obs.key.startsWith(on) && p.installed && p.error === '',
    '首次导入中断恢复后首次点击即用旧在线材料签装', { signs: obs.signs, installs: obs.installs, key: obs.key, error: p.error })
}
async function recoveryRejectsBadJournalAndRetries() {
  const { f, cut } = await interruptedImport(); rewind(f, cut)
  const journalKey = imp + 'commit.journal', goodJournal = f.files.get(journalKey)
  const backupKeys = [...cut.files.keys()].filter(k => k.startsWith(imp + 'rollback-'))
  f.files.set(journalKey, 'newVersion=v\noldMeta.%E0%A4%A=broken\n')
  const p = setupPage(f); await p.initAccount()
  check(p.storageReady === false && p.storageError.includes('日志损坏') && p.signingSource === '' &&
    p.renewalSource === '' && p.renewalStatus === 'none' && p.signingReady === false && p.importedReady === false &&
    p.profileExpiresAt === 0 && p.signingUsable() === false,
    '损坏提交日志使恢复失败，页面保持未就绪且不展示任何来源', { error: p.storageError, source: p.signingSource, expires: p.profileExpiresAt })
  const obs = watchTransport(f)
  await p.signAndInstall(); await p.signAndInstall(true)
  check(obs.signs === 0 && obs.installs === 0 && p.installed === false && p.error === p.storageError,
    '恢复失败期间普通/强制点击均零调用且显示恢复错误', { signs: obs.signs, installs: obs.installs, error: p.error })
  check(f.files.get(journalKey) === 'newVersion=v\noldMeta.%E0%A4%A=broken\n' &&
    backupKeys.length > 0 && backupKeys.every(k => f.files.has(k)),
    '恢复失败保留损坏日志与全部旧材料备份供修复', { journal: f.files.has(journalKey), backups: backupKeys.length })
  f.files.set(journalKey, goodJournal); await p.retryStorage()
  const leftoverBackups = backupKeys.filter(k => f.files.has(k)), importedLeft = [...f.files].filter(([k, v]) => k.startsWith(imp) && v !== 'dir').map(([k]) => k)
  check(p.storageReady && p.signingSource === 'online' && p.signingUsable() && p.error === '' &&
    p.profileExpiresAt === future && !f.files.has(journalKey) &&
    backupKeys.every(k => !f.files.has(k)) && importedLeft.length === 0,
    '存储修复后页面重试恢复成功，回到旧在线状态且日志备份已清理', { ready: p.storageReady, source: p.signingSource, expires: p.profileExpiresAt, leftoverBackups, importedLeft })
  await p.signAndInstall()
  check(obs.signs === 1 && obs.installs === 1 && obs.key.startsWith(on) && p.installed,
    '恢复失败重试成功后才首次真实签装旧在线材料', { signs: obs.signs, installs: obs.installs, key: obs.key })
}
async function rollbackFailureKeepsJournalAndBackup() {
  const { f, cut } = await interruptedImport({ mode: 'imported' }); rewind(f, cut)
  const journalKey = imp + 'commit.journal', goodJournal = f.files.get(journalKey)
  const backupProfile = [...cut.files.keys()].find(k => k.startsWith(imp + 'rollback-') && k.endsWith('/profile.p7b'))
  if (!backupProfile) throw Error('替换导入未截取旧材料备份')
  const savedProfile = f.files.get(backupProfile); f.files.delete(backupProfile)
  const backupKeys = [...cut.files.keys()].filter(k => k.startsWith(imp + 'rollback-'))
  const p = setupPage(f); await p.initAccount(); const obs = watchTransport(f)
  check(p.storageReady === false && p.storageError.includes('备份不完整') && p.signingSource === '' &&
    f.files.get(journalKey) === goodJournal && backupKeys.some(k => k !== backupProfile && f.files.has(k)),
    '回滚旧文件失败时页面锁定且保留恢复日志和剩余备份', { error: p.storageError, source: p.signingSource, journal: f.files.has(journalKey) })
  await p.signAndInstall(); await p.signAndInstall(true)
  check(obs.signs === 0 && obs.installs === 0 && p.storageReady === false && p.signingSource === '',
    '回滚不完整期间任何签装入口均零调用且不误报新来源', { signs: obs.signs, installs: obs.installs, source: p.signingSource })
  f.files.set(journalKey, 'newVersion=v\noldMeta.%E0%A4%A=broken\n'); await p.retryStorage()
  check(p.storageReady === false && p.storageError.includes('日志损坏') && !f.files.has(backupProfile),
    '备份仍缺失且日志损坏时重试继续拒绝，不把文件已恢复当成功', { error: p.storageError })
  f.files.set(journalKey, goodJournal); f.files.set(backupProfile, savedProfile); await p.retryStorage()
  check(p.storageReady && p.signingSource === 'imported' && p.signingUsable() && p.profileExpiresAt === future &&
    names.every(n => f.files.get(imp + n) === 'old ' + n) && !f.files.has(journalKey) &&
    backupKeys.every(k => !f.files.has(k)),
    '备份修复后重试恢复整套旧导入材料、来源与有效期并清理日志备份', { ready: p.storageReady, source: p.signingSource, expires: p.profileExpiresAt })
  await p.signAndInstall()
  check(obs.signs === 1 && obs.installs === 1 && obs.key.startsWith(imp) && p.installed && p.error === '',
    '旧导入材料恢复后可用真实材料正常签装', { signs: obs.signs, installs: obs.installs, key: obs.key, error: p.error })
}
async function clearInterrupted() {
  const f = makeFixture(); f.transport.verifyMaterial = async () => {}
  await f.get(); await f.importing('ok')
  for (const n of names) f.files.set(base + n, 'legacy ' + n)
  const commit = f.svc.commitMetadata.bind(f.svc); let cut
  f.svc.commitMetadata = async (...args) => { await commit(...args); cut = snapshot(f) }
  await f.svc.clearImported(); if (!cut) throw Error('未截取清除提交点') ; rewind(f, cut)
  if (f.meta.signing_imported_cleared !== '1' || !f.files.has(imp + 'key.pem')) throw Error('清除提交点夹具不匹配')
  const p = await openPage(f), obs = watchTransport(f)
  const residue = () => [...f.files.keys()].filter(k => (k.startsWith(imp) || names.some(n => k === base + n)) && f.files.get(k) !== 'dir')
  const onlineIntact = () => [...cut.files].filter(([k]) => k.startsWith(on)).every(([k, v]) => f.files.get(k) === v)
  check(p.storageReady && !p.importedReady && p.signingSource === 'online' && p.signingUsable() &&
    p.profileExpiresAt === future && residue().length === 0 && onlineIntact(),
    '清除已提交但删除前中断，恢复先回收导入残留并保留在线材料', { residue: residue().length, source: p.signingSource, expires: p.profileExpiresAt })
  let blocked = false; try { await p.signing.switchToImported() } catch (err) { blocked = true }
  check(blocked && residue().length === 0 && onlineIntact(), '清除中断恢复后不可切回已清除导入且残留完全回收', { blocked, residue: residue().length })
  await p.signAndInstall()
  check(obs.signs === 1 && obs.installs === 1 && obs.key.startsWith(on) && p.installed && p.error === '',
    '清除中断恢复后只有在线材料可用并正常签装', { signs: obs.signs, installs: obs.installs, key: obs.key, error: p.error })
}
async function expiredMaterialAtUse() {
  const f = makeFixture({ mode: 'imported' }); f.transport.verifyMaterial = async () => {}
  await f.svc.initializeRecovery()
  const id = f.meta.signing_imported_version, key = imp + 'versions/' + id + '/meta.txt'
  if (!id || !f.files.has(key)) throw Error('导入版本夹具缺失')
  f.files.set(key, f.files.get(key).replace(/expiry=\d+/, 'expiry=1'))
  const p = await openPage(f), obs = watchTransport(f)
  check(p.signingSource === 'imported' && p.renewalStatus === 'expired' && p.signingUsable() === false &&
    p.signingReady === true, '导入材料在冷启动时到期：页面识别过期并禁用普通签装', { status: p.renewalStatus, usable: p.signingUsable() })
  await p.signAndInstall()
  check(obs.signs === 0 && obs.installs === 0 && p.error.includes('重新导入'),
    '过期导入材料页面不调用 transport 并引导设置重新导入', { signs: obs.signs, installs: obs.installs, settings: p.settings, error: p.error })
  const err = await rejects(p.signing.signAndInstall('phone', 'com.example.demo', '/mock/demo.hap', 'demo.hap', () => {}, 'imported'), /过期|有效期|重新导入/, '服务到期边界')
  check(obs.signs === 0 && obs.installs === 0 && /重新导入/.test(err.message),
    '绕过 UI 直接调用服务也在实际签装前拒绝到期材料且零调用', { signs: obs.signs, installs: obs.installs, error: err.message })
}
async function clickConfirmation() {
  const f = makeFixture(); f.transport.verifyMaterial = async () => {}
  await f.get(); await f.importing('ok')
  const p = await openPage(f), obs = watchTransport(f)
  if (p.signingSource !== 'imported') throw Error('点击确认夹具来源不是导入')
  await p.signing.switchToOnline()
  const staleErr = await rejects(p.signing.signAndInstall('phone', 'com.example.demo', '/mock/demo.hap', 'demo.hap', () => {}, 'imported'), /来源已发生变化|确认当前来源/, '服务串行竞态来源校验')
  check(obs.signs === 0 && obs.installs === 0 && staleErr.message.includes('来源'),
    '服务层拒绝携带旧来源确认的延迟操作，防并发切换后静默混用', { signs: obs.signs, installs: obs.installs, error: staleErr.message })
  await p.signAndInstall()
  check(obs.signs === 0 && obs.installs === 0 && p.signingSource === 'online' && p.installed === false &&
    p.busy === false && p.error.includes('已变更') && p.signing.isImportedReady() && f.files.has(imp + 'key.pem'),
    '点击时来源已变只更新页面并要求确认，零调用且保留导入材料', { signs: obs.signs, installs: obs.installs, shown: p.signingSource, error: p.error })
  await p.signAndInstall()
  check(obs.signs === 1 && obs.installs === 1 && obs.key.startsWith(on) && p.installed === true && p.error === '' &&
    f.files.has(imp + 'key.pem') && p.signing.isImportedReady(),
    '用户确认新来源后第二次点击才按在线材料签装，导入材料仍保留', { signs: obs.signs, installs: obs.installs, key: obs.key, error: p.error })
}
(async () => {
  await queueTest(); await loginAvailability(); await normalColdStart(); await pageWaitsForRecovery(); await firstImportInterrupted()
  await recoveryRejectsBadJournalAndRetries(); await rollbackFailureKeepsJournalAndBackup()
  await clearInterrupted(); await expiredMaterialAtUse(); await clickConfirmation()
  console.log(JSON.stringify({ total, failed }))
  if (failed) process.exitCode = 1
})().catch(err => { console.error(err && err.stack || err); process.exitCode = 2 })
