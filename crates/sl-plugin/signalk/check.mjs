// Starts a built plugin once, without SignalK, and asks it what it is:
//
//   node check.mjs PLUGIN_WASM development|production
//
// A package under the release's name must not trust a development build's root certificate, and
// neither may be without a trust store. The imports below are all that the plugin may ask of
// SignalK: with any other, it does not load.
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { WASI } from 'node:wasi'

const [wasm, kind] = process.argv.slice(2)
if (!['development', 'production'].includes(kind)) throw new Error('development or production?')

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sl-plugin-'))
process.on('exit', () => fs.rmSync(root, { recursive: true, force: true }))
fs.mkdirSync(path.join(root, 'data'))

let memory
const said = []
const say = (ptr, len) => said.push(Buffer.from(memory.buffer, ptr, len).toString())
const env = {
  sk_debug: () => {},
  sk_set_status: say,
  sk_set_error: say,
  sk_get_self_path: () => 0,
  sk_tcp_create: () => -1,
  sk_tcp_connect: () => -1,
  sk_tcp_connected: () => -1,
  sk_tcp_set_line_buffering: () => -1,
  sk_tcp_send: () => -1,
  sk_tcp_recv_raw: () => 0,
  sk_tcp_close: () => {}
}
const wasi = new WASI({ version: 'preview1', preopens: { '/': root } })
const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasm), {
  ...wasi.getImportObject(),
  env
})
memory = instance.exports.memory
wasi.initialize(instance)

const config = Buffer.from('{}')
const ptr = instance.exports.allocate(config.length)
new Uint8Array(memory.buffer).set(config, ptr)
const started = instance.exports.plugin_start(ptr, config.length)
if (started === 0) instance.exports.poll()
const status = said.at(-1) ?? ''
console.log(`${kind} build: ${status}`)
const right =
  started === 0 &&
  /^Recording\. Waiting for registration, public key [0-9a-f]{64}/.test(status) &&
  status.includes('development build') === (kind === 'development')
if (!right) {
  console.error(`this is no ${kind} build`)
  process.exit(1)
}
