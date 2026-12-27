// Loaded into SignalK before anything else: times each call into the plugin, for the report.
const fs = require('fs')
const file = process.env.TIMING
const times = {}
const plain = WebAssembly.instantiate
WebAssembly.instantiate = async (source, imports) => {
  const made = await plain(source, imports)
  const instance = made.instance ?? made
  if (!instance.exports.plugin_id) return made
  const exports = {}
  for (const [name, value] of Object.entries(instance.exports)) {
    exports[name] = !['poll', 'delta_handler', 'plugin_start', 'plugin_stop'].includes(name)
      ? value
      : (...args) => {
          const from = process.hrtime.bigint()
          try {
            return value(...args)
          } finally {
            const us = Number(process.hrtime.bigint() - from) / 1000
            ;(times[name] ??= []).push(Math.round(us))
          }
        }
  }
  setInterval(() => {
    const memory = instance.exports.memory.buffer.byteLength
    // Whole or not at all: SignalK may be killed in the middle of it.
    fs.writeFileSync(`${file}.tmp`, JSON.stringify({ times, memory }))
    fs.renameSync(`${file}.tmp`, file)
  }, 1000).unref()
  const wrapped = Object.create(WebAssembly.Instance.prototype, { exports: { value: exports } })
  return made.instance ? { module: made.module, instance: wrapped } : wrapped
}
