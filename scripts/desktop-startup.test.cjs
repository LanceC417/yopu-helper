const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const ts = require(require.resolve('typescript', {paths:[path.resolve('apps/desktop')]}))
const source = fs.readFileSync('apps/desktop/src/startup.ts','utf8')
const out = ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS}}).outputText
const mod = {}
new Function('exports',out)(mod)
function fakeTimers() {
  let now=0,id=0
  const pending=new Map()
  return {
    setTimeout(cb,delay){pending.set(++id,{cb,at:now+delay});return id},
    clearTimeout(h){pending.delete(h)},
    tick(ms){
      const end=now+ms
      while(true){
        const items=[...pending].filter(([,v])=>v.at<=end).sort((a,b)=>a[1].at-b[1].at)
        if(!items.length)break
        const [id,v]=items[0]; pending.delete(id); now=v.at; v.cb()
      }
      now=end
    }
  }
}
test('splash is fixed even while device/auth operations remain unresolved',()=>{
  const timers=fakeTimers(),events=[]
  const pending=new Promise(()=>{})
  void pending.then(()=>events.push('deviceReady'))
  mod.scheduleDesktopSplash(timers,()=>events.push('fade'),()=>events.push('hide'))
  timers.tick(999);assert.deepEqual(events,[])
  timers.tick(1);assert.deepEqual(events,['fade'])
  timers.tick(280);assert.deepEqual(events,['fade','hide'])
})
test('cleanup prevents both pending hold and fade callbacks after unmount',()=>{
  const timers=fakeTimers(),events=[]
  const cancel=mod.scheduleDesktopSplash(timers,()=>events.push('fade'),()=>events.push('hide'))
  timers.tick(500);cancel();timers.tick(1000);assert.deepEqual(events,[])
  const cancel2=mod.scheduleDesktopSplash(timers,()=>events.push('fade'),()=>events.push('hide'))
  timers.tick(1000);cancel2();timers.tick(280);assert.deepEqual(events,['fade'])
})
