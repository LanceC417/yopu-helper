const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const ts = require(require.resolve('typescript', { paths: [path.resolve('apps/desktop')] }))
const source = fs.readFileSync('apps/desktop/src/App.vue', 'utf8')
const script = source.slice(source.indexOf('\n'), source.indexOf('</script>'))
const ast = ts.createSourceFile('App.ts', script, ts.ScriptTarget.Latest, true)
const names = new Set(['selectDevice', 'invalidateDeviceTarget', 'applyDevices', 'pickHap', 'loadPackage'])
const flow = ast.statements.filter(stmt =>
  ts.isFunctionDeclaration(stmt) && names.has(stmt.name.text) ||
  ts.isVariableStatement(stmt) && stmt.declarationList.declarations[0].name.getText() === 'packageReady'
).map(stmt => stmt.getText()).join('\n')
const program = ts.transpileModule(flow, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText

test('桌面端选择文件和拖入文件共用登录、设备门槛，换机或断连清空已选包', async () => {
  const ref = value => ({ value })
  const state = {
    authorized: ref(false), busy: ref(false), device: ref(null), devices: ref([]), changeDevice: ref(false),
    hap: ref(null), signing: ref(null), installMessage: ref(''), progress: ref(null), error: ref(''),
    deviceNotice: ref(''), confirmLogout: ref(false)
  }
  let opened = 0, parsed = 0, afterOpen = () => {}
  const context = {
    ...state, computed: fn => ({ get value() { return fn() } }), t: k => k,
    open: async () => { opened++; afterOpen(); return '/local/test.hap' },
    api: { parseHap: async file => { parsed++; return { file } } }, run: fn => fn(), home: () => {}
  }
  const app = new Function(...Object.keys(context), 'let awaitingDeviceChoice = false;\n' +
    program + '\nreturn { pickHap, loadPackage, selectDevice, applyDevices }')(...Object.values(context))
  const first = {target:'phone',udid:'first'}
  const second = {target:'phone',udid:'replacement'}
  app.applyDevices([first])
  await app.pickHap()
  state.authorized.value = true
  await app.pickHap()
  await app.loadPackage('/dropped.hap')
  assert.deepEqual([opened,parsed], [0,0])
  app.applyDevices([first])
  state.changeDevice.value = true
  await app.pickHap()
  await app.loadPackage('/dropped.hap')
  assert.deepEqual([opened,parsed], [0,0])
  app.selectDevice(first)
  await app.pickHap()
  assert.deepEqual([opened,parsed], [1,1])
  assert.ok(state.hap.value)
  app.applyDevices([])
  assert.equal(state.hap.value, null)
  app.selectDevice(first)
  afterOpen = () => app.selectDevice(second)
  await app.pickHap()
  assert.deepEqual([opened,parsed], [2,1])
  assert.equal(state.hap.value, null)
})

test('移动端回跳仅唤起助手，浏览器拒绝自动跳转时保留可点击链接', () => {
  const rust = fs.readFileSync('apps/harmony/native/hdc_bridge/src/oauth_callback.rs','utf8')
  const body = rust.match(/<a id="back" href="([^"]+)"[^>]*>返回有谱助手<\/a>[\s\S]*?<script>([\s\S]*?)<\/script>/)
  assert.ok(body)
  const [, href, js] = body
  assert.equal(href,'yopuhelper://auth/return')
  const android = fs.readFileSync('apps/android/app/src/main/AndroidManifest.xml','utf8')
  assert.match(android,/android:scheme="yopuhelper" android:host="auth" android:path="\/return"/)
  const run = new Function('window','document','history','location',js)
  const calls = []
  let onVisibility
  const win = { close: () => calls.push('close') }
  win.self = win.top = win
  const back = {href}
  const doc = {
    hidden: false, getElementById: id => id === 'back' ? back : null,
    addEventListener: (type, fn) => { if(type === 'visibilitychange') onVisibility = fn }
  }
  run(win,doc,{replaceState: (a,b,url)=>calls.push(url)}, {replace: url=>calls.push(url)})
  assert.deepEqual(calls, ['/callback', href])
  onVisibility()
  assert.equal(calls.length,2)
  doc.hidden = true
  onVisibility()
  assert.equal(calls.at(-1),'close')
  doc.hidden = false
  run(win,doc,{replaceState:()=>{}},{replace:()=>{}})
  assert.equal(doc.getElementById('back').href,href)
})
