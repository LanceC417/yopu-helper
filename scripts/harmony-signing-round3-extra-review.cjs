// 第三轮补充行为回归：只使用内存合成夹具，不读取真实凭据、签名材料或设备。
// 运行：node scripts/harmony-signing-round3-extra-review.cjs（仓库根目录）。退出码 1 行为失败，2 夹具/脚本错误。
'use strict'
const fs = require('node:fs')
const src = fs.readFileSync('scripts/harmony-signing-behavior-review.cjs','utf8')
const end = src.indexOf('async function pickScenario(')
if(end < 0) throw Error('测试夹具接口已变更，需更新适配层')
const {makeFixture,imp,on,future} = new Function('require',src.slice(0,end)+'\nreturn {makeFixture,imp,on,future}')(require)
let total=0,failed=0
function check(ok,label,details){ total++; if(!ok)failed++; console.log(ok?'PASS':'FAIL',label,JSON.stringify(details)) }
const now=()=>Math.floor(Date.now()/1000)
function copyMap(m){return new Map(m)}
function restore(f,snap){
  f.files.clear(); for(const [k,v] of snap.files)f.files.set(k,v)
  for(const k of Object.keys(f.meta))delete f.meta[k]
  Object.assign(f.meta,snap.meta)
}
async function switchAndFallback(){
  const f=makeFixture({mode:'imported'})
  const importedBefore=copyMap(f.files), expiryImported=Number(f.meta.signing_profile_expires_at)
  await f.svc.switchToOnline()
  const retained=names=>names.every(n=>f.files.get(imp+n)===importedBefore.get(imp+n))
  check(f.svc.currentSource()==='online'&&f.svc.isImportedReady()&&f.svc.hasCredentials()&&retained(['key.pem','cert.cer','profile.p7b']), '仅导入用户切到在线：保留导入件，不要求旧在线缓存',{source:f.svc.currentSource(),online:f.svc.hasCredentials(),imported:f.svc.isImportedReady()})
  await f.get()
  check(f.svc.currentSource()==='online'&&f.svc.profileExpiresAt()>now()&&f.svc.isImportedReady()&&f.opt.calls.some(x=>String(x).endsWith('/cert')), '首次在线申请实际发起并提交，不落回导入件',{calls:f.opt.calls.length,expiry:f.svc.profileExpiresAt()-now()})
  const onlineVersion=f.meta.signing_online_version
  await f.svc.switchToImported()
  check(f.svc.currentSource()==='imported'&&f.svc.profileExpiresAt()===expiryImported&&f.files.get(on+'profile.p7b')==='profile-A'&&f.meta.signing_online_version===onlineVersion, '显式切回导入恢复其有效期且不删除在线版本',{source:f.svc.currentSource(),expiry:f.svc.profileExpiresAt()})
  await f.svc.switchToOnline()
  check(f.svc.currentSource()==='online'&&f.svc.profileExpiresAt()>now()&&f.svc.isImportedReady(), '再次切回在线复用当前账号缓存并保留导入',{source:f.svc.currentSource(),expiry:f.svc.profileExpiresAt()-now()})
  const g=makeFixture({mode:'imported'}); const priorExpiry=Number(g.meta.signing_profile_expires_at)
  await g.svc.switchToOnline(); g.opt.timeout=true
  let rejected=false; try{await g.get()}catch(e){rejected=true}
  check(rejected&&g.svc.currentSource()==='online'&&g.svc.isImportedReady()&&g.files.get(imp+'profile.p7b')==='old profile.p7b', '首次在线申请失败不清除导入材料',{rejected,source:g.svc.currentSource(),imported:g.svc.isImportedReady()})
  g.opt.timeout=false; await g.svc.switchToImported()
  let signed=0,installed=0; g.transport.signHap=async()=>{signed++}; g.transport.install=async()=>{installed++;return 'install success'}
  try{await g.svc.signAndInstall('device','model','/mock/demo.hap','demo.hap',()=>{})}catch(e){}
  check(g.svc.currentSource()==='imported'&&g.svc.profileExpiresAt()===priorExpiry&&signed===1&&installed===1, '在线申请失败后可回退仍有效的导入件完成签名安装',{signed,installed,source:g.svc.currentSource(),expiry:g.svc.profileExpiresAt()})
}
async function useTimeGuards(){
  const original=Date.now
  try{
    const f=makeFixture(); await f.get(); const version=f.meta.signing_online_version, oldProfile=f.files.get(on+'profile.p7b'), oldExpiry=f.svc.profileExpiresAt()
    let signs=0,installs=0,calls=0; const send=f.auth.agcSend
    f.transport.signHap=async()=>{signs++}; f.transport.install=async()=>{installs++;return 'ok'}; f.auth.agcSend=async(...a)=>{calls++;return send(...a)}
    Date.now=()=>(future+60)*1000; let rejected=false
    try{await f.svc.signAndInstall('device','model','/mock/demo.hap','demo.hap',()=>{})}catch(e){rejected=/过期/.test(String(e&&e.message)); if(!rejected)console.error('expired error',e)}
    check(rejected&&!signs&&!installs&&f.meta.signing_online_version===version&&f.files.get(on+'profile.p7b')===oldProfile&&f.svc.profileExpiresAt()===oldExpiry, '在线缓存到期后签名前拦截，零签名/安装且旧版未被删除',{rejected,signs,installs,renewalRequests:calls})
    Date.now=original
    calls=0; signs=0; installs=0
    f.transport.verifyMaterial=async()=>{throw Error('synthetic binding mismatch')}
    rejected=false; try{await f.svc.signAndInstall('device','model','/mock/demo.hap','demo.hap',()=>{})}catch(e){rejected=/不匹配|校验失败|损坏/.test(String(e&&e.message));if(!rejected)console.error('binding online error',e)}
    check(rejected&&!signs&&!installs&&f.files.get(on+'profile.p7b')===oldProfile&&f.files.get(on+'key.pem')==='key-v'&&f.meta.signing_online_version===version, '在线缓存密钥与证书不再匹配时不可用于签名/安装，保留原版',{rejected,signs,installs,requests:calls})
    const g=makeFixture({mode:'imported'}); let gs=0,gi=0; g.transport.signHap=async()=>{gs++}; g.transport.install=async()=>{gi++;return 'ok'}; g.transport.verifyMaterial=async()=>{throw Error('synthetic binding mismatch')}
    rejected=false; try{await g.svc.signAndInstall('device','model','/mock/demo.hap','demo.hap',()=>{})}catch(e){rejected=/不匹配|校验失败|损坏/.test(String(e&&e.message));if(!rejected)console.error('binding imported error',e)}
    check(rejected&&!gs&&!gi&&g.files.get(imp+'profile.p7b')==='old profile.p7b'&&g.svc.isImportedReady(), '导入材料绑定失败在签名前拒绝并保留原材料',{rejected,gs,gi})
  }finally{Date.now=original}
}
async function profileEarliest(){
  const f=makeFixture(); await f.get(); const oldVersion=f.meta.signing_online_version, oldProfile=f.files.get(on+'profile.p7b'), oldExpiry=f.svc.profileExpiresAt()
  const send=f.auth.agcSend, download=f.auth.agcDownload, apiExpiry=now()+1800, fileExpiry=future+86400
  f.auth.agcSend=async(...a)=>{const r=await send(...a); if(!a[1].endsWith('/provision'))return r; const b=JSON.parse(r); b.provisionInfo.expireTime=apiExpiry; return JSON.stringify(b)}
  f.auth.agcDownload=async url=>url.startsWith('profile-')?Buffer.from('renewed profile content'):download(url)
  let parses=0; f.transport.profileExpiry=async p=>{if(f.files.get(p)===oldProfile)return oldExpiry; parses++; return fileExpiry}
  f.svc.invalidateProfile(); await f.get(); const expiry=f.svc.profileExpiresAt()
  check(parses>0&&expiry===Math.min(apiExpiry,fileExpiry)&&expiry<fileExpiry&&f.files.get(on+'profile.p7b')==='renewed profile content'&&f.meta.signing_online_version!==oldVersion, '接口与文件均有效时取较早到期时间并实际解析文件',{parses,chosen:expiry===apiExpiry?'api':expiry===fileExpiry?'file':'other',deltaSeconds:expiry-now()})
}
async function crashAtWrite(index, rollbackFailure){
  const f=rollbackFailure?makeFixture({mode:'imported'}):makeFixture()
  if(rollbackFailure){await f.svc.switchToOnline(); await f.get()}else{await f.get()}
  const prior={...f.meta}, oldVersion=prior.signing_online_version, oldExpiry=Number(prior.signing_profile_expires_at), oldProfile=f.files.get(on+'profile.p7b'), oldKey=f.files.get(on+'key.pem')
  const original=f.auth.prefs.putSync; let writes=0,cut
  f.auth.prefs.putSync=(k,v)=>{
    if(cut)throw Error('simulated process death')
    original(k,v)
    if(writes===index){cut={files:new Map(f.files),meta:{...f.meta},key:k};throw Error('simulated process death after write '+k)}
    writes++
  }
  const priorExpiry=f.transport.profileExpiry
  f.transport.profileExpiry=async p=>typeof p==='string'&&p.includes('/online/')?priorExpiry(p):future+3600
  let threw=false,failure=''; try{await f.importing()}catch(e){threw=true;failure=String(e&&e.message)}
  if(!cut)throw Error('未能截获写入点 '+index+' writes='+writes+' failure='+failure)
  f.auth.prefs.putSync=original
  restore(f,cut)
  const reboot=f.restart()
  if(rollbackFailure){
    const put=reboot.auth.prefs.putSync; let injected=false
    reboot.auth.prefs.putSync=(k,v)=>{if(!injected&&k==='signing_profile_expires_at'){injected=true;throw Error('simulated rollback storage failure')}put(k,v)}
    let stopped=false; try{await reboot.svc.prepareStorage()}catch(e){stopped=true}
    const journal=f.files.has(imp+'commit.journal'), backup=[...f.files.keys()].filter(k=>k.startsWith(imp+'rollback-')&&k.endsWith('/profile.p7b')).length>0
    check(stopped&&injected&&journal&&backup, '回滚中元数据写入失败：保留日志与旧文件备份供再次恢复',{stopped,journal,backup,writtenKey:cut.key})
    reboot.auth.prefs.putSync=put
    const second=f.restart(); await second.svc.prepareStorage()
    const okOld=f.meta.signing_source===prior.signing_source&&Number(f.meta.signing_profile_expires_at)===oldExpiry&&second.svc.isImportedReady()===true&&f.files.get(on+'profile.p7b')===oldProfile&&f.files.get(imp+'profile.p7b')==='old profile.p7b'&&!f.files.has(imp+'commit.journal')
    check(okOld, '二次重启完成回滚：整套旧来源/有效期/文件恢复且日志清理',{source:f.meta.signing_source,expiry:Number(f.meta.signing_profile_expires_at)-oldExpiry})
    return
  }
  await reboot.svc.prepareStorage()
  const oldOk=f.meta.signing_source===prior.signing_source&&Number(f.meta.signing_profile_expires_at)===oldExpiry&&f.meta.signing_online_version===oldVersion&&f.files.get(on+'profile.p7b')===oldProfile&&f.files.get(on+'key.pem')===oldKey&&!reboot.svc.isImportedReady()&&!f.files.has(imp+'commit.journal')
  const newOk=f.meta.signing_source==='imported'&&Number(f.meta.signing_profile_expires_at)===future+3600&&reboot.svc.isImportedReady()&&f.files.get(imp+'profile.p7b')==='new profile'&&f.files.get(on+'profile.p7b')===oldProfile&&!f.files.has(imp+'commit.journal')
  let reuse=false
  if(oldOk){ const r2=f.restart(); await r2.get('D1'); reuse=f.opt.events.includes('profile_cached')&&f.opt.calls.filter(x=>String(x).includes('/publish')).length===0 }
  const snapshot={source:f.meta.signing_source,expiry:f.meta.signing_profile_expires_at,version:f.meta.signing_imported_version}
  const third=f.restart(); await third.svc.prepareStorage()
  const stable=snapshot.source===f.meta.signing_source&&snapshot.expiry===f.meta.signing_profile_expires_at&&snapshot.version===f.meta.signing_imported_version&&third.svc.isImportedReady()===newOk
  check(threw&&(oldOk||newOk)&&stable&&(newOk||reuse), '中断于写入 '+cut.key+' 后恢复为完整旧状态或完整新状态，再重启保持',{outcome:newOk?'complete-new':oldOk?'complete-old':'mixed',stable,cachedOldReuse:newOk?undefined:reuse})
}
;(async()=>{
  await switchAndFallback()
  await useTimeGuards()
  await profileEarliest()
  for(let i=0;i<7;i++)await crashAtWrite(i,false)
  await crashAtWrite(2,true)
  console.log({total,failed})
  if(failed)process.exitCode=1
})().catch(err=>{console.error(err);process.exitCode=2})