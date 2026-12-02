import test from 'node:test'
import assert from 'node:assert/strict'
import handler, { checkCaller } from '../api/[...path].js'

const basic = (u, p) => ({ authorization: 'Basic ' + Buffer.from(`${u}:${p}`).toString('base64') })
const env = { CANARY_DASHBOARD_USER: 'u', CANARY_DASHBOARD_PASSWORD: 'pw' }

test('unset credentials: reads allowed, writes 403', () => {
  assert.equal(checkCaller({ method: 'GET', headers: {} }, {}).ok, true)
  assert.equal(checkCaller({ method: 'HEAD', headers: {} }, {}).ok, true)
  assert.equal(checkCaller({ method: 'POST', headers: {} }, {}).status, 403)
  assert.equal(checkCaller({ method: 'PUT', headers: {} }, {}).status, 403)
})

test('configured credentials: missing/wrong -> 401, correct -> ok', () => {
  assert.equal(checkCaller({ method: 'GET', headers: {} }, env).status, 401)
  assert.equal(checkCaller({ method: 'GET', headers: basic('u', 'bad') }, env).status, 401)
  assert.equal(checkCaller({ method: 'GET', headers: basic('u', 'pwlonger') }, env).status, 401)
  assert.equal(checkCaller({ method: 'POST', headers: basic('u', 'pw') }, env).ok, true)
})

test('handler sends WWW-Authenticate on 401', async () => {
  Object.assign(process.env, env)
  const out = { headers: {} }
  const res = {
    setHeader: (k, v) => { out.headers[k] = v },
    status(c) { out.status = c; return this },
    json() { return this },
  }
  await handler({ method: 'GET', headers: {}, query: {}, url: '/api/runs' }, res)
  assert.equal(out.status, 401)
  assert.equal(out.headers['WWW-Authenticate'], 'Basic realm="Canary"')
})

test('re-export route files still load', async () => {
  const { readdirSync, statSync } = await import('node:fs')
  const walk = (d) => readdirSync(d).flatMap((f) => {
    const p = `${d}/${f}`
    return statSync(p).isDirectory() ? walk(p) : [p]
  }).filter((p) => p.endsWith('.js') && !p.includes('[...path]'))
  const files = walk(new URL('../api', import.meta.url).pathname)
  assert.ok(files.length >= 10)
  for (const f of files) assert.equal(typeof (await import(f)).default, 'function', f)
})
