// Executes the same ETS service and extracted page entry methods the user invokes.
// All native/HTTP/filesystem boundaries use synthetic doubles; no account or cloud.
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const root=path.resolve(__dirname,'../../../..');
const ts=require(require.resolve('typescript',{paths:[path.join(root,'apps/desktop')]}));
const ets=path.join(__dirname,'../src/main/ets');
function load(file,req){const out=ts.transpileModule(fs.readFileSync(path.join(ets,file),'utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;const exports={};new Function('exports','require','canIUse',out)(exports,req,()=>true);return exports;}
const flow=load('utils/InstallFlow.ets',()=>({}));
const guards=load('utils/PageGuards.ets',()=>({}));
const hash=(text)=>crypto.createHash('sha256').update(text).digest('hex');
const syntheticInput='/synthetic/input.hap';
const files=new Map([[syntheticInput,Buffer.from('synthetic hap bytes')],['/synthetic/cert',Buffer.from('synthetic cert contents')],['/synthetic/profile',Buffer.from('synthetic profile contents')]]);
const openFiles=new Map();let nextFd=10;
function readFile(name){const bytes=files.get(name);assert.ok(bytes,'fixture must exist: '+name);return bytes;}
const inputDigest=hash(readFile(syntheticInput));
const fakeFs={
 accessSync:()=>true,mkdirSync:()=>{},listFileSync:()=>[],unlinkSync:()=>{},rmdirSync:()=>{},
 OpenMode:{READ_ONLY:0},
 statSync:name=>({size:readFile(name).length,mtime:123,ino:1,isFile:()=>true}),
 open:async name=>{readFile(name);const fd=nextFd++;openFiles.set(fd,name);return {fd};},
 read:async (fd,buffer,{offset,length})=>{
  const bytes=readFile(openFiles.get(fd)).subarray(offset,offset+length);
  new Uint8Array(buffer).set(bytes);return bytes.length;
 },
 close:async ({fd})=>{openFiles.delete(fd);},
};
const fakeCrypto={createMd:()=>{const md=crypto.createHash('sha256');return {update:async ({data})=>{md.update(data);},digest:async ()=>({data:md.digest()})};}};
const hap=load('hap/HapStore.ets',name=>name==='@kit.CoreFileKit'?{fileIo:fakeFs}:name==='@kit.CryptoArchitectureKit'?{cryptoFramework:fakeCrypto}:{});
const http={RequestMethod:{GET:'GET',POST:'POST'},HttpDataType:{STRING:0}};
const authExports={AgcError:class extends Error{},AUTH_MODE_SERVICE_ACCOUNT:'service_account',sha256Hex:hash};
const Signing=load('services/SigningService.ets',name=>name==='@kit.CoreFileKit'?{fileIo:fakeFs}:name==='@kit.NetworkKit'?{http}:name==='./AuthService'?authExports:name==='../hap/HapStore'?hap:{});
function service(options={}){
 const calls=[];let reads=0;let changedAccount=false;
 const transport={udid:async()=>{calls.push('device');return options.changed&&++reads>=2?'changed-device':'selected-device';},hapBundleName:async()=> 'com.example.fixture',signHap:async()=>{calls.push('sign');if(options.onSigned)options.onSigned();if(options.changeAccount)changedAccount=true;return 'signed';},install:async()=>{calls.push('install');return 'Success';}};
 const auth={isStorageReady:()=>false,whenStorageReady:()=>{},principalId:()=>changedAccount?'team:replacement-subject':'team:owned-subject',certificateOwner:()=>changedAccount?'team:replacement-owner':'team:synthetic-owner',getAuthMode:()=> 'oauth',getSigningAppId:()=> 'owned-app',resolveSigningApp:async()=>{}};
 const signing=new Signing.SigningService({filesDir:'/synthetic'},transport,auth);
 const paths={dir:'/synthetic',keyPath:'/synthetic/key',certPath:'/synthetic/cert',profilePath:'/synthetic/profile',signedDir:'/synthetic/signed'};
 signing.prepareStorage=async()=>{};signing.resolveSource=()=> 'imported';signing.importedPaths=()=>paths;signing.onlinePaths=()=>paths;signing.verifyMaterialAtUse=async()=>{};signing.profileExpiresAt=()=>2000000000;signing.hasCredentials=()=>true;
 if(options.online){signing.resolveSource=()=> 'online';signing.ensureMaterialsLocked=async()=>{calls.push('materials-committed');if(options.afterMaterials)options.afterMaterials();return paths;};signing.activeVersionDir=()=>'/synthetic';signing.readVersionMeta=()=>({candidatePolicy:'',profileSha256:'',certificateSha256:''});}
 return {signing,calls};
}
// Correct brace walker: avoid decrementing depth for non-'}' tokens.
function extract(source,name){const m=new RegExp('\\n  (?:private )?(?:async )?'+name+'\\s*\\(').exec(source);assert.ok(m,name);let at=source.indexOf('{',m.index+m[0].length-1),d=0;for(let j=at;j<source.length;j++){let c=source[j];if(c==='/'&&source[j+1]==='/'){j=source.indexOf('\n',j);continue;}if(c==='\''||c==='"'||c==='`'){let q=c;while(++j<source.length&&source[j]!==q)if(source[j]==='\\')j++;continue;}if(c==='{')d++;if(c==='}'){d--;if(d===0)return source.slice(m.index+1,j+1);}}throw Error('unclosed '+name);}
const pageSource=fs.readFileSync(path.join(ets,'pages/Index.ets'),'utf8');
const code=ts.transpileModule('class Page {'+['signAndInstall','cancelInstall','handleSigningLog','pollLoginLoop','cancelHuaweiLogin'].map(n=>extract(pageSource,n)).join('\n')+'}\nexports.Page=Page;',{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const pageMod={};new Function('exports','resolveInstallTarget','installPhase','formatString','sleep','loginResultIsCurrent',code)(pageMod,guards.resolveInstallTarget,flow.installPhase,(v,args)=>String(v||'').replace('{0}',args[0]),async()=>{},flow.loginResultIsCurrent);
function page(signing){const p=new pageMod.Page();Object.assign(p,{transport:{},signing,ctx:{filesDir:'/synthetic'},hapPath:syntheticInput,hapDigest:inputDigest,hapName:'input.hap',busy:false,storageReady:true,signingSource:'imported',renewalStatus:'valid',address:'192.168.1.2:10000',connectedEndpoint:'192.168.1.2:10000',connectedModel:'Synthetic',installEpoch:0,locale:'zh',installed:false,recent:[],error:'',message:'',rejectIfStorageUnavailable:()=>false,refreshSigningState:()=>{},strings:()=>({signInstallDone:'done',signInstallFailed:'failed'}),log:()=>{},errorText:(e,f)=>e.message||f,profileDate:()=>'',goSettings:()=>{}});return p;}
test('stage checkpoints are real, finite and never invent transfer progress',()=>{assert.equal(flow.installPhase('request_profile',false).percent,45);assert.equal(flow.installPhase('installing',true).percent,85);assert.equal(flow.installPhase('installed',true).percent,100);assert.equal(flow.installPhase('raw token',false),null);assert.equal(flow.loginResultIsCurrent(1,2),false);});
test('user page entry completes only after native installation receipt',async()=>{const h=service(),p=page(h.signing);await p.signAndInstall();assert.equal(p.installed,true);assert.equal(p.installProgress,100);assert.equal(h.calls.filter(x=>x==='install').length,1);assert.equal(p.busy,false);});
test('user cancel after local sign never dispatches install',async()=>{let p;const h=service({onSigned:()=>p.cancelInstall()});p=page(h.signing);await p.signAndInstall();assert.equal(h.calls.includes('sign'),true);assert.equal(h.calls.includes('install'),false);assert.equal(p.installed,false);assert.equal(p.error,'');assert.match(p.message,/已停止后续/);});
test('imported materials cannot follow a replacement device',async()=>{const h=service({changed:true}),p=page(h.signing);await p.signAndInstall();assert.equal(h.calls.includes('sign'),false);assert.equal(h.calls.includes('install'),false);assert.match(p.error,/设备或账号已变化/);});
test('install already dispatched is not falsely labelled cancelled',()=>{const p=page(service().signing);p.busy=true;p.installStage='Installing';p.installProgress=85;p.installCancelRequested=false;p.cancelInstall();assert.equal(p.installCancelRequested,false);});
test('configured official OAuth opens only its own identity and native callback',async()=>{
 let opened='',started=null,stops=0,resolveRequest;
 const response=new Promise(r=>resolveRequest=r);
 const Auth=load('services/AuthService.ets',n=>n==='@kit.NetworkKit'?{http:{...http,createHttp:()=>({request:async()=>response,destroy:()=>{}})}}:{});
 const a=Object.create(Auth.AuthService.prototype);Object.assign(a,{loginGeneration:0,loginCommitStarted:false,clientId:'own-test-client',clientSecret:'',redirectUri:'http://127.0.0.1:17840/callback',transport:{oauthStop:()=>stops++,oauthStart:(...args)=>started=args},ctx:{openLink:async u=>opened=u},isConfigured:()=>true,generateState:async()=> 'synthetic-state',ensureBindingReady:()=>({schema:1,secret:{present:false,digest:''},sa:{present:false,digest:''},token:{present:false,digest:''}}),assertBindingConsistent:async()=>{},isSameBindingGeneration:()=>true,isStorageReady:()=>true,tokenPayload:JSON.stringify});
 let commits=0;a.commitBindingChange=async()=>{commits++;return null;};
 assert.equal(await a.beginLogin(),'auto');assert.match(opened,/client_id=own-test-client/);assert.equal(started[0],17840);assert.equal(started[1],'/callback');assert.equal(started[2],'synthetic-state');
 const pending=a.submitCode('synthetic-only-code');await new Promise(r=>setImmediate(r));assert.equal(a.cancelLogin(),true);resolveRequest({responseCode:200,result:JSON.stringify({access_token:'synthetic-only',expires_in:3600})});
 await assert.rejects(pending,/登录已取消/);assert.equal(commits,0);assert.ok(stops>=2);
 a.loginCommitStarted=true;assert.equal(a.cancelLogin(),false);
});

test('cancel waits for safe materials transaction, then starts no native signing',async()=>{let p;const h=service({online:true,afterMaterials:()=>p.cancelInstall()});p=page(h.signing);p.signingSource='online';await p.signAndInstall();assert.equal(h.calls.includes('materials-committed'),true);assert.equal(h.calls.includes('sign'),false);assert.equal(h.calls.includes('install'),false);assert.match(p.message,/已保留/);});
test('online account replacement after signing prevents native installation',async()=>{const h=service({online:true,changeAccount:true}),p=page(h.signing);p.signingSource='online';await p.signAndInstall();assert.equal(h.calls.includes('sign'),true);assert.equal(h.calls.includes('install'),false);assert.match(p.error,/设备或账号已变化/);});
test('cancelled page login ignores a late callback success',async()=>{const p=page(service().signing);let resolve;p.waitingLogin=true;p.loginEpoch=1;p.loginDeadline=Date.now()+180000;p.loggedIn=false;p.auth={cancelLogin:()=>true,pollLogin:async()=>new Promise(r=>resolve=r)};const work=p.pollLoginLoop(1);await new Promise(r=>setImmediate(r));p.cancelHuaweiLogin();resolve({kind:'success'});await work;assert.equal(p.loggedIn,false);assert.equal(p.waitingLogin,false);assert.equal(p.accountMessage,'');});

test('same-size input replacement after signing fails the real HAP hash recheck before install', async()=>{
 const bytes=readFile(syntheticInput);
 const h=service({onSigned:()=>files.set(syntheticInput,Buffer.alloc(bytes.length,0x6d))});
 try{
  const p=page(h.signing);await p.signAndInstall();
  assert.equal(h.calls.includes('sign'),true);
  assert.equal(h.calls.includes('install'),false);
  assert.match(p.error,/原 HAP 已变化/);
 }finally{files.set(syntheticInput,bytes);}
});
