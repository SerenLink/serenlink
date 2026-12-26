// The plugin in a real SignalK: installed as a user would, fed made-up deltas, killed twice.
// Everything it was given must be on the reference server, or lie in the last seconds before a
// kill and be declared as lost.
//
//   node run.mjs SIGNALK_DIR PLUGIN_WASM DEV_SERVER KEYS_DIR WORK_DIR
//
// SIGNALS (40), WAIT and RUN (8 and 20 seconds: before the registration, and before each kill)
// may be set in the environment.
import { spawn } from 'node:child_process'
import dgram from 'node:dgram'
import fs from 'node:fs'
import path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

const here = import.meta.dirname
const [signalk, wasm, devServer, keys, work] = process.argv.slice(2)
const PORT = 3999
const DELTAS = 4999
const SERVER = 8999
const DEVICE = 'd1'.repeat(16)
// SignalK knows a WASM plugin by its package's name.
const PLUGIN = 'signalk-serenlink-dev'
const { SIGNALS = 40, WAIT = 8, RUN = 20 } = process.env
// What a fault may take from memory (5 s), and what SignalK and the clock's grain add.
const HELD_MS = 7_000

const config = path.join(work, 'config')
fs.rmSync(work, { recursive: true, force: true })
const module_ = path.join(config, 'node_modules', PLUGIN)
fs.mkdirSync(module_, { recursive: true })
fs.mkdirSync(path.join(config, 'plugin-config-data'))
const manifest = JSON.parse(fs.readFileSync(path.join(here, '../package/package.json')))
manifest.name = PLUGIN
const write = (file, value) => fs.writeFileSync(path.join(config, file), JSON.stringify(value))
write(`node_modules/${PLUGIN}/package.json`, manifest)
fs.copyFileSync(wasm, path.join(module_, 'plugin.wasm'))
write('package.json', { name: 'config', dependencies: { [PLUGIN]: '*' } })
write('settings.json', {
  mdns: false,
  interfaces: {},
  pipedProviders: [
    {
      id: 'made-up',
      enabled: true,
      pipeElements: [
        {
          type: 'providers/simple',
          options: { type: 'SignalK', subOptions: { type: 'udp', port: String(DELTAS) } }
        }
      ]
    }
  ]
})
fs.rmSync(path.join(keys, 'device'), { force: true })
fs.rmSync(path.join(keys, 'state.json'), { force: true })

const log = (name) => fs.openSync(path.join(work, name), 'a')
const children = new Set()
function run(command, args, env, out) {
  const child = spawn(command, args, { env: { ...process.env, ...env }, stdio: ['ignore', out, out] })
  children.add(child)
  child.on('exit', () => children.delete(child))
  return child
}
process.on('exit', () => children.forEach((c) => c.kill('SIGKILL')))

let status = ''
let boots = 0
async function startSignalk() {
  const env = {
    PORT: String(PORT),
    SIGNALK_NODE_CONFIG_DIR: config,
    TIMING: path.join(work, `timing-${boots++}.json`),
    NODE_OPTIONS: `--require ${path.join(here, 'timing.cjs')}`
  }
  const child = run('node', [path.join(signalk, 'bin/signalk-server')], env, log('signalk.log'))
  status = ''
  const url = `ws://127.0.0.1:${PORT}/signalk/v1/stream?serverevents=all&subscribe=none`
  for (let i = 0; i < 60; i++) {
    await sleep(500)
    const socket = new WebSocket(url)
    const open = await new Promise((done) => {
      socket.onopen = () => done(true)
      socket.onerror = () => done(false)
    })
    if (!open) continue
    socket.onmessage = ({ data }) => {
      const event = JSON.parse(data)
      if (event.type !== 'PROVIDERSTATUS') return
      const own = event.data.find((s) => s.id === PLUGIN)
      if (own && own.message !== status) {
        status = own.message
        console.log(`${stamp()} status: ${status}`)
      }
    }
    return child
  }
  throw new Error('SignalK did not start')
}

const began = Date.now()
const stamp = () => `${((Date.now() - began) / 1000).toFixed(1)} s`
async function until(what, test, ms = 60_000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(200)) if (test()) return
  throw new Error(`waited for ${what} in vain; status: ${status}`)
}

const socket = dgram.createSocket('udp4')
const given = []
let next = 1
/** Every signal once, each value never used before. */
function play() {
  const values = Array.from({ length: Number(SIGNALS) }, (_, i) => {
    const value = next++ + 0.5
    given.push([value, Date.now()])
    return { path: `environment.madeUp.n${i}`, value }
  })
  const update = { $source: 'made-up.1', timestamp: new Date().toISOString(), values }
  socket.send(JSON.stringify({ context: 'vessels.self', updates: [update] }), DELTAS, '127.0.0.1')
}
async function playFor(ms) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(2_200)) play()
}

/** As the settings page does. A plugin that was just installed is off. */
async function configure(configuration) {
  const answer = await fetch(`http://127.0.0.1:${PORT}/skServer/plugins/${PLUGIN}/config`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ enabled: true, configuration })
  })
  if (!answer.ok) throw new Error(`configure: ${answer.status}`)
  console.log(`${stamp()} configured`)
}

const state = () => {
  try {
    return JSON.parse(fs.readFileSync(path.join(keys, 'state.json')))
  } catch {
    return undefined
  }
}

const server = run(devServer, ['serve', keys, String(SERVER)], {}, log('server.log'))
let boat = await startSignalk()
await configure({ server: `localhost:${SERVER}` })
await until('the public key', () => /public key [0-9a-f]{64}/.test(status))
await playFor(WAIT * 1000)
fs.writeFileSync(path.join(keys, 'device'), status.match(/public key ([0-9a-f]{64})/)[1])
await configure({ server: `localhost:${SERVER}`, deviceId: DEVICE })
const kills = []
for (let kill = 0; kill < 2; kill++) {
  await playFor(RUN * 1000)
  kills.push(Date.now())
  boat.kill('SIGKILL')
  console.log(`${stamp()} killed`)
  await sleep(2_000)
  boat = await startSignalk()
  await until('a status', () => status !== '')
}
await playFor(RUN * 1000)
const last = given.at(-1)[0]
await until('the last value', () => state()?.values.some((v) => v[4] === last), 90_000)
await sleep(3_000)

const { values, gaps, anchors, alerts, bytes } = state()
const held = new Set(values.map((v) => v[4]))
const lost = given.filter(([value]) => !held.has(value))
const unexplained = lost.filter(([, at]) => !kills.some((k) => at <= k && at > k - HELD_MS))
const outages = gaps.filter((g) => g.records === 0)
console.log(`given ${given.length}, on the server ${held.size}, lost before a kill ${lost.length}`)
console.log(`gaps ${JSON.stringify(gaps)}`)
console.log(`anchors ${anchors}, alerts ${JSON.stringify(alerts)}, frame bytes ${bytes}`)
for (let i = 0; i < boots; i++) {
  const { times, memory } = JSON.parse(fs.readFileSync(path.join(work, `timing-${i}.json`)))
  console.log(`start ${i}: memory ${(memory / 1048576).toFixed(1)} MiB`)
  for (const [name, all] of Object.entries(times)) {
    all.sort((a, b) => a - b)
    const at = (q) => (all[Math.floor(q * (all.length - 1))] / 1000).toFixed(2)
    console.log(`  ${name}: ${all.length} calls, median ${at(0.5)}, 99% ${at(0.99)}, most ${at(1)} ms`)
  }
}
const problems = []
if (unexplained.length) problems.push(`lost with no kill to explain it: ${unexplained.length}`)
if (outages.length < 2) problems.push(`two kills, ${outages.length} outages declared`)
if (alerts.length) problems.push('the server raised alerts')
console.log(problems.length ? `FAILED: ${problems.join('; ')}` : 'passed')
socket.close()
boat.kill('SIGKILL')
server.kill('SIGKILL')
process.exit(problems.length ? 1 : 0)
