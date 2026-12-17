// 从项目根目录执行。复用 DSH 的内存文件、偏好和网络替身，单独运行以下新增验收场景。
// 只使用内存状态，未加载真实签名、账户或系统资产。退出码 1 为行为失败，2 为前置条件不满足。
'use strict'
const fs = require('node:fs')
const src = fs.readFileSync('scripts/harmony-signing-behavior-review.cjs','utf8')
const end = src.indexOf('async function pickScenario(')
if(end < 0) throw Error('测试夹具接口已变更，需更新适配层')
const {makeFixture,imp,on,future} = new Function('require',src.slice(0,end)+'\nreturn {makeFixture,imp,on,future}')(require)
let total=0,failed=0
function check(ok,label,details){
  total++;if(!ok)failed++
  console.log(ok?'PASS':'FAIL',label,JSON.stringify(details))
}
const now=()=>Math.floor(Date.now()/1000)
async function profileTrial(kind,apiTime,fileTime,valid){
  const f=makeFixture()
  await f.get()
  const old=f.meta.signing_online_version,oldExpiry=f.svc.profileExpiresAt()
  const send=f.auth.agcSend,download=f.auth.agcDownload
  f.auth.agcSend=async(...a)=>{
    const response=await send(...a)
    if(!a[1].endsWith('/provision'))return response
    const body=JSON.parse(response)
    body.provisionInfo.expireTime=apiTime
    return JSON.stringify(body)
  }
  const sample=fileTime>0?'profile-renewed':'<html>download error</html>'
  f.auth.agcDownload=async url=>url.startsWith('profile-')?Buffer.from(sample):download(url)
  let parses=0
  f.transport.profileExpiry=async p=>{
    if(f.files.get(p)==='profile-A')return oldExpiry
    parses++;return fileTime
  }
  f.svc.invalidateProfile()
  let rejected=false
  try{await f.get()}catch(e){rejected=true}
  const content=f.files.get(on+'profile.p7b'),expiry=f.svc.profileExpiresAt()
  const kept=f.meta.signing_online_version===old&&content==='profile-A'&&expiry===oldExpiry
  const ok=valid?(!rejected&&content===sample&&expiry===fileTime):rejected&&kept
  check(ok,kind,{rejected,kept,parses,content,expiryInSeconds:expiry-now()})
}
async function crashTrial(){
  const f=makeFixture()
  await f.get()
  const prior={...f.meta}
  let cut
  const put=f.auth.prefs.putSync
  f.auth.prefs.putSync=(k,v)=>{
    put(k,v)
    if(k==='signing_profile_expires_at'&&f.meta.signing_source==='imported'&&!cut)
      cut={files:new Map(f.files),meta:{...f.meta}}
  }
  f.transport.profileExpiry=async()=>future+3600
  await f.importing()
  if(!cut||cut.meta.signing_imported_version)throw Error('未能截获导入指针提交前状态')
  f.files.clear();for(const [k,v] of cut.files)f.files.set(k,v)
  for(const k of Object.keys(f.meta))delete f.meta[k]
  Object.assign(f.meta,cut.meta)
  const reboot=f.restart()
  await reboot.svc.prepareStorage()
  const result={source:f.meta.signing_source,imported:reboot.svc.isImportedReady(),profile:f.files.get(imp+'profile.p7b'),expiry:reboot.svc.profileExpiresAt(),oldExpiry:Number(prior.signing_profile_expires_at)}
  const restored=result.source===prior.signing_source&&!result.imported&&result.expiry===result.oldExpiry&&f.files.get(on+'profile.p7b')==='profile-A'
  const finished=result.imported&&result.profile==='new profile'&&result.expiry===future+3600
  check(restored||finished,'从在线切到首次导入，在版本指针更新前中断并恢复',result)
}
async function expiredImported(){
  const f=makeFixture()
  await f.importing()
  const original=Date.now
  let signs=0,installs=0
  f.transport.signHap=async()=>{signs++}
  f.transport.install=async()=>{installs++;return 'ok'}
  try{
    Date.now=()=>(future+60)*1000
    try{await f.svc.signAndInstall('device','model','/mock/demo.hap','demo.hap',()=>{})}catch{}
    check(!signs&&!installs,'导入后到期的 Profile 应在调用原生签名前被拦截',{signs,installs})
  }finally{Date.now=original}
}
;(async()=>{
 await profileTrial('正常续签对照',future,future,true)
 await profileTrial('接口返回未来时间，文件解析失败',future,0,false)
 await profileTrial('接口无有效期，文件解析失败',undefined,0,false)
 await profileTrial('接口和文件均已过期',now()-600,now()-600,false)
 await profileTrial('接口时间在未来，文件实际已过期',future,now()-600,false)
 await crashTrial()
 await expiredImported()
 console.log({total,failed})
 if(failed)process.exitCode=1
})().catch(err=>{console.error(err);process.exitCode=2})
