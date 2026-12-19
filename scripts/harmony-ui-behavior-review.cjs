// 鸿蒙 UI/宿主层行为测试：执行真实转译的 ETS 模块（PageGuards/HdcTransport/HapStore/MaterialStore），
// 内存文件/选择器/原生桥 mock，不碰真实凭据与 .sign。退出码 0 全过，1 有失败，2 环境异常。
const path = require('node:path');
const fs = require('node:fs');
const ts = require(require.resolve('typescript', { paths: [path.resolve('apps/desktop')] }));
global.canIUse = () => true;
const ETS = 'apps/harmony/entry/src/main/ets/';
function load(rel, req) {
  const file = path.resolve(ETS + rel);
  const js = ts.transpileModule(fs.readFileSync(file, 'utf8'),
    { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const api = {};
  new Function('exports', 'require', js)(api, name => name === '@kit.CryptoArchitectureKit' ? {cryptoFramework:{createMd:()=>{const h=require('node:crypto').createHash('sha256');return {update:async({data})=>{h.update(data)},digest:async()=>({data:new Uint8Array(h.digest())})}}}} : req(name));
  return api;
}
function memFs() {
  const files = new Map();
  const calls = { syncCopy: 0, asyncCopy: 0, unlink: 0, rmdir: 0 };
  const api = {
    files, calls,
    accessSync: p => files.has(p),
    mkdirSync: (p) => { files.set(p, 'dir'); },
    unlinkSync: p => { calls.unlink++; files.delete(p); },
    rmdirSync: p => { calls.rmdir++; files.delete(p); },
    listFileSync: p => [...files.keys()].filter(k => k.startsWith(p + '/')).map(k => k.slice(p.length + 1)),
    copyFileSync: (s, d) => { calls.syncCopy++; if (!files.has(s)) throw Error('missing ' + s); files.set(d, files.get(s)); },
    copyFile: async (s, d) => { calls.asyncCopy++; if (!files.has(s)) throw Error('missing ' + s); files.set(d, files.get(s)); },
    statSync: p => ({ size: (files.get(p) || '').length,mtime:0,ino:1n,isFile:()=>files.has(p)&&files.get(p)!=='dir' }),
    OpenMode:{READ_ONLY:0},open:async p=>({fd:p}),close:async()=>{},read:async(p,b,o)=>{const d=Buffer.from(files.get(p)||'');const n=Math.min(o.length,Math.max(0,d.length-o.offset));new Uint8Array(b).set(d.subarray(o.offset,o.offset+n));return n},
    readTextSync: p => files.get(p),
  };
  return api;
}
function pickerMock(queue) {
  return { DocumentViewPicker: class { constructor() {} async select(o) { const hit = queue.find(q => q.suffix === o.fileSuffixFilters[0]); if (!hit) return []; return [hit.uri]; } } };
}
function soMock(over = {}) {
  return Object.assign({
    connectHdc: async (k, t) => 'MockModel', disconnectHdc: () => {}, generateKeypair: async () => 'csr',
    hapBundleName: async () => 'com.example.demo', importP12: async () => {}, installHap: async () => 'ok',
    profileExpiry: async () => '9999999999', serviceAccountJwt: async () => 'jwt', oauthStart: () => {},
    oauthPoll: () => '{}', oauthStop: () => {}, signHap: async () => 'signed', udid: async () => 'D1',
  }, over);
}
let total = 0, failed = 0;
function check(ok, label, details = '') { total++; if (!ok) failed++; console.log(ok ? 'PASS' : 'FAIL', label, details); }
(async () => {
  // P0-5/P1-1/P0-1 页面决策逻辑（真实 PageGuards 模块）
  let G = null;
  try { G = load('utils/PageGuards.ets', () => ({})); check(true, 'guards-module 存在'); }
  catch (e) { check(false, 'guards-module 存在', 'utils/PageGuards.ets 缺失：目标守卫/会话槽逻辑无可执行载体'); }
  if (G !== null) {
    check(G.isTargetStale(' 192.168.1.2:8710 ', '192.168.1.1:8710') === true, '地址偏离已确认目标判 stale');
    check(G.isTargetStale('192.168.1.1:8710', '192.168.1.1:8710') === false, '地址一致不 stale');
    check(G.isTargetStale('192.168.1.9:8710', '') === false, '未连接时不 stale');
    const cleared = G.onAddressEdited('192.168.1.2:8710', '192.168.1.1:8710', true, 'done');
    check(cleared.stale === true && cleared.installed === false && cleared.message === '', '地址偏离清完成标志', JSON.stringify(cleared));
    const kept = G.onAddressEdited('192.168.1.1:8710', '192.168.1.1:8710', true, 'done');
    check(kept.stale === false && kept.installed === true && kept.message === 'done', '地址一致保留完成标志');
    // 乱序连接：A 发起(token1) 后 B 发起(token2)，A 迟到返回必须丢弃
    const late = G.applyConnectResult(1, 2, true, '192.168.1.1:8710', 'M1');
    check(late === null, '乱序连接结果不得覆盖新目标', String(late));
    const cur = G.applyConnectResult(2, 2, true, '192.168.1.2:8710', 'M2');
    check(cur !== null && cur.endpoint === '192.168.1.2:8710' && cur.installed === false, '最新连接结果生效并清完成标志');
    const fail = G.applyConnectResult(2, 2, false, '192.168.1.2:8710', '');
    check(fail !== null && fail.endpoint === '' && fail.model === '' && fail.installed === false, '连接失败清旧可操作状态');
    // 调用前复核：A→编辑B→未连接/失败时对 A 调用 0（stale/未连接均 blocked）
    const r1 = G.resolveInstallTarget('192.168.1.2:8710', '192.168.1.1:8710');
    const r2 = G.resolveInstallTarget('192.168.1.2:8710', '');
    const r3 = G.resolveInstallTarget('192.168.1.1:8710', '192.168.1.1:8710');
    check(r1.ok === false && r1.stale === true && r2.ok === false, '偏离/未连接时禁止安装调用');
    check(r3.ok === true && r3.target === '192.168.1.1:8710', '一致时锁定确认目标发起调用');
    check(G.appIdGuideNeeded('') === true && G.appIdGuideNeeded('  ') === true && G.appIdGuideNeeded('123') === false, '缺 appId 引导判定');
    // 会话槽：重选只替换对应槽并交出旧会话释放
    let s = G.emptySlots();
    let r = G.slotReplaced(s, 'p12', '/mock/imported/tmp-1/source.p12'); s = r.slots;
    check(r.release.length === 0 && s.p12 !== '', '首选无释放');
    r = G.slotReplaced(s, 'p7b', '/mock/imported/tmp-2/source.p7b'); s = r.slots;
    check(r.release.length === 0 && s.p12 !== '' && s.p7b !== '', '选 p7b 不释放 p12 会话');
    r = G.slotReplaced(s, 'p12', '/mock/imported/tmp-3/source.p12'); s = r.slots;
    check(r.release.length === 1 && r.release[0].includes('tmp-1') && s.p7b.includes('tmp-2'), '重选 p12 只释放旧 p12 会话', JSON.stringify(r.release));
    r = G.slotReplaced(s, 'saJson', '/mock/imported/tmp-4/service-account.json'); s = r.slots;
    check(r.release.length === 0 && s.p12.includes('tmp-3') && s.p7b.includes('tmp-2'), 'SA JSON 选取不清理其他选材');
    const done = G.slotsReleased(s);
    check(done.release.length === 3 && done.slots.p12 === '' && done.slots.p7b === '' && done.slots.saJson === '', '导入成功/失败按会话释放', String(done.release.length));
  }
  // HdcTransport 可用性（真实模块 + 故障注入）
  const mkHdc = (so) => load('hdc/HdcTransport.ets', n => n === 'libyopu_hdc.so' ? so : {});
  const okHdc = mkHdc(soMock()).createHdcTransport({ filesDir: '/mock' });
  check(okHdc.available === true && okHdc.unavailableReason === '', '原生正常时 available=true');
  const badHdc = mkHdc(soMock({ disconnectHdc: () => { throw Error('napi init failed'); } })).createHdcTransport({ filesDir: '/mock' });
  check(badHdc.available === false && badHdc.unavailableReason !== '', 'NAPI 初始化失败时 available=false 并给出原因', badHdc.unavailableReason);
  let threw = 0;
  try { await badHdc.connect('x'); } catch (e) { threw += e.message === badHdc.unavailableReason ? 1 : 0; }
  try { await badHdc.install('x', 'y.hap'); } catch (e) { threw += e.message === badHdc.unavailableReason ? 1 : 0; }
  check(threw === 2, '不可用时调用直接失败（0 次原生调用）');
  // HapStore 异步复制（真实模块）
  const fio = memFs(); fio.files.set('/sdcard/demo (1).hap', 'x'.repeat(100));
  const hapApi = load('hap/HapStore.ets', () => ({ picker: pickerMock([{ suffix: '.hap', uri: '/sdcard/demo (1).hap' }]), fileIo: fio }));
  const stages = [];
  const info = await hapApi.pickHap({ filesDir: '/mock' }, s => stages.push(s));
  check(fio.calls.asyncCopy === 1 && fio.calls.syncCopy === 0, '大 HAP 走异步复制（不在 UI 线程同步复制）', JSON.stringify(fio.calls));
  check(JSON.stringify(stages) === JSON.stringify(['copying', 'verifying']), '复制进度分阶段回调', JSON.stringify(stages));
  check(info !== null && info.fileName === 'demo (1).hap' && info.size === 100 && fio.files.get(info.path).length === 100, 'P1-07 存储名唯一无空格、原始名仅展示', info && info.path);
  const info2 = await hapApi.pickHap({ filesDir: '/mock' }, () => {});
  check(info2 !== null && info2.path !== info.path && fio.files.get(info.path).length === 100 && fio.files.get(info2.path).length === 100, 'P1-07 同名重选不覆盖旧副本', info2 && info2.path);
  const fio2 = memFs();
  const hapApi2 = load('hap/HapStore.ets', () => ({ picker: pickerMock([{ suffix: '.hap', uri: '/sdcard/nope.hap' }]), fileIo: fio2 }));
  let hapErr = '';
  try { await hapApi2.pickHap({ filesDir: '/mock' }, () => {}); } catch (e) { hapErr = e.message; }
  check(hapErr !== '' && ![...fio2.files.keys()].some(k => k.startsWith('/mock/hap/')), '复制失败无半成品残留', hapErr);
  check(info.sha256===require('node:crypto').createHash('sha256').update('x'.repeat(100)).digest('hex'), '选包复制后保存实际 SHA256');
  fio.files.set('/large.hap','b'.repeat(700000));
  const originalRead=fio.read;let reads=0,maxRead=0;
  fio.read=async(fd,b,o)=>{reads++;maxRead=Math.max(maxRead,o.length);return originalRead(fd,b,o)};
  check(await hapApi.hapSha256('/large.hap')===require('node:crypto').createHash('sha256').update('b'.repeat(700000)).digest('hex')&&reads===4&&maxRead<=256*1024,'700KB HAP 分块异步摘要，单次缓冲不超过256KiB');
  fio.files.set(info.path,'same filename replacement');let digestRejected=false;
  try{await hapApi.assertHapSha256(info.path,info.sha256)}catch{digestRejected=true}
  check(digestRejected,'同一路径正文替换摘要拒绝');
  fio.read=async()=>0;let shortRejected=false;
  try{await hapApi.hapSha256('/large.hap')}catch{shortRejected=true}
  check(shortRejected,'提前EOF不产生可接受摘要');fio.read=originalRead;
  const stat=fio.statSync;fio.statSync=p=>({...stat(p),size:3*1024*1024*1024});let bounded=false;
  try{await hapApi.hapSha256('/large.hap')}catch{bounded=true}
  check(bounded,'大于2GiB输入先验拒绝');fio.statSync=stat;
  // Execute the real page direct-install method with the real streaming hash module.
  const pageText=fs.readFileSync(ETS+'pages/Index.ets','utf8');
  const direct=pageText.slice(pageText.indexOf('  private async directInstall()'),pageText.indexOf('  private async saveRecent('));
  const directJS=ts.transpileModule('class DirectPage {'+direct+'} exports.DirectPage=DirectPage;', {compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
  const directApi={};new Function('exports','assertHapSha256','resolveInstallTarget','formatString',directJS)(directApi,hapApi.assertHapSha256,()=>({ok:true,target:'selected'}),(_,args)=>args.join(' '));
  function directPage(){let installs=0;let reads=0;const page=new directApi.DirectPage();Object.assign(page,{busy:false,hapPath:'/direct.hap',hapName:'direct.hap',locale:'zh',address:'selected',connectedEndpoint:'selected',hapDigest:require('node:crypto').createHash('sha256').update('original').digest('hex'),transport:{udid:async()=>{reads++;return 'D1'},install:async()=>{installs++;return 'ok'}},strings:()=>({logInstalling:'install',installDone:'done',logInstallDone:'done',installFailed:'failed'}),log:()=>{},errorText:e=>e.message});fio.files.set('/direct.hap','original');return {page,installs:()=>installs,reads:()=>reads}}
  const directOK=directPage();await directOK.page.directInstall();check(directOK.installs()===1&&directOK.page.installed===true,'已签包直接安装：真实摘要和同一设备均复核成功才安装');
  const replaced=directPage();fio.files.set('/direct.hap','replacement');await replaced.page.directInstall();check(replaced.installs()===0&&replaced.page.installed===false,'已签包同路径字节替换在设备/安装前被拒绝');
  const changedDevice=directPage();let deviceReads=0;changedDevice.page.transport.udid=async()=>++deviceReads<3?'D1':'D2';await changedDevice.page.directInstall();check(changedDevice.installs()===0&&changedDevice.page.installed===false,'直接安装最终设备变化零安装');
  // MaterialStore 会话协议（真实模块，页面侧调用序列）
  const mfs = memFs();
  const matApi = load('services/MaterialStore.ets', () => ({ picker: pickerMock([
    { suffix: '.p12', uri: '/src/a.p12' }, { suffix: '.p7b', uri: '/src/b.p7b' },
  ]), fileIo: mfs }));
  mfs.files.set('/src/a.p12', 'p12a'); mfs.files.set('/src/b.p7b', 'p7bb');
  const p12 = await matApi.pickMaterial({ filesDir: '/mock' }, '.p12', 'source.p12');
  const p7b = await matApi.pickMaterial({ filesDir: '/mock' }, '.p7b', 'source.p7b');
  check(mfs.files.get(p12.path) === 'p12a' && mfs.files.get(p7b.path) === 'p7bb' && p12.path !== p7b.path, '连续选 p12→p7b 两份会话文件均可读');
  matApi.cleanupStaleImports({ filesDir: '/mock' });
  check(mfs.files.get(p12.path) === 'p12a' && mfs.files.get(p7b.path) === 'p7bb', '启动清理不误删活跃会话');
  console.log({ total, failed });
  if (failed) process.exitCode = 1;
})().catch(e => { console.error(e); process.exitCode = 2; });
