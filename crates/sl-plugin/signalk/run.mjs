// The plugin in a real SignalK: installed as a user would, fed made-up deltas, killed twice.
// Every value it was given must be on the reference server once and under its own path, or lie in
// the last seconds before a kill and in a gap that the plugin declared.
//
//   node run.mjs SIGNALK_DIR PACKAGE_DIR DEV_SERVER KEYS_DIR WORK_DIR
//
// PACKAGE_DIR is what package.sh leaves in OUT_DIR/package, built with the keys in KEYS_DIR.
//
// SIGNALS (40), WAIT and RUN (8 and 20 seconds: before the registration, and before each kill)
// may be set in the environment. WORK_DIR is made, and must not exist. A run takes RUN three times,
// WAIT, and up to a minute at the end: that is how long the engine holds a frame that is not full.
import { spawn } from 'node:child_process'
import dgram from 'node:dgram'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

const here = import.meta.dirname
const [signalk, packed, devServer, keys, work] = process.argv.slice(2)
const PORT = 3999
const DELTAS = 4999
const SERVER = 8999
const DEVICE = 'd1'.repeat(16)
// SignalK knows a WASM plugin by its package's name.
const PLUGIN = JSON.parse(fs.readFileSync(path.join(packed, 'package.json'))).name
const { SIGNALS = 40, WAIT = 8, RUN = 20 } = process.env
// What a fault may take from memory (5 s), and what SignalK and the clock's grain add.
const HELD_MS = 7_000

const config = path.join(work, 'config')
if (fs.existsSync(work)) throw new Error(`${work} is there already`)
fs.mkdirSync(path.join(config, 'plugin-config-data'), { recursive: true })
fs.cpSync(packed, path.join(config, 'node_modules', PLUGIN), { recursive: true })
const write = (file, value) => fs.writeFileSync(path.join(config, file), JSON.stringify(value))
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
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => process.exit(1))

let status = ''
const errors = []
/** Of SignalK. The plugin has one more: it starts again when the device id is entered. */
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
        console.log(`${stamp()} ${own.type}: ${status}`)
        if (own.type === 'error') errors.push(status)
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
    const path = `environment.madeUp.n${i}`
    given.push({ value, path, at: Date.now() })
    return { path, value }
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
const last = given.at(-1).value
await until('the last value', () => state()?.values.some((v) => v[4] === last), 90_000)
await sleep(3_000)

const { values, gaps, anchors, alerts, bytes } = state()
const held = new Map()
let twice = 0
for (const [, boot, mono, path, value] of values) {
  if (!path?.startsWith('environment.madeUp.')) continue
  if (held.has(value)) twice++
  held.set(value, { boot, mono, path })
}
const misplaced = given.filter((g) => held.has(g.value) && held.get(g.value).path !== g.path)
const lost = given.filter((g) => !held.has(g.value))
const unexplained = lost.filter(({ at }) => !kills.some((k) => at <= k && at > k - HELD_MS))
// A gap with a number of records names blocks that were dropped, and its time is when they were.
const outages = gaps.filter((g) => g.records === 0)
/** Its boot and time are those of the last value that arrived before it, and the time since. */
function declared({ at }) {
  const before = given.findLast((g) => g.at < at && held.has(g.value))
  if (!before) return false
  const { boot, mono } = held.get(before.value)
  const then = mono + at - before.at
  return outages.some(
    ({ from, to }) =>
      (from[0] < boot || (from[0] === boot && from[1] <= then)) &&
      (to[0] > boot || (to[0] === boot && to[1] >= then))
  )
}
const undeclared = lost.filter((g) => !declared(g))
const started = new Set(values.map((v) => v[1])).size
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
const welcomes = fs.readFileSync(path.join(work, 'server.log'), 'utf8').match(/welcome after .*/g)
console.log(`from the server's accept: ${welcomes?.join(', ')}`)
console.log(`load ${os.loadavg().map((l) => l.toFixed(1)).join(' ')} on ${os.cpus().length} threads`)
const problems = []
if (twice) problems.push(`there twice: ${twice}`)
if (misplaced.length) problems.push(`under another path: ${misplaced.length}`)
if (unexplained.length) problems.push(`lost with no kill to explain it: ${unexplained.length}`)
if (undeclared.length) problems.push(`lost and in no gap: ${undeclared.length}`)
// A start that nobody asked for is the plugin's own, after a call that did not end.
if (started !== boots + 1) problems.push(`${started} starts, ${boots + 1} expected`)
if (errors.length) problems.push(`errors: ${errors.join('; ')}`)
if (outages.length < 2) problems.push(`two kills, ${outages.length} outages declared`)
if (alerts.length) problems.push('the server raised alerts')
console.log(problems.length ? `FAILED: ${problems.join('; ')}` : 'passed')
socket.close()
boat.kill('SIGKILL')
server.kill('SIGKILL')
process.exit(problems.length ? 1 : 0)
