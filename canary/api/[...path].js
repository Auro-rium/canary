import { timingSafeEqual } from 'node:crypto'

/**
 * Vercel server-side proxy for the Canary dashboard.
 *
 * CANARY_API_URL and CANARY_API_TOKEN are server-only environment variables;
 * the browser never receives the token. Callers must authenticate with HTTP
 * Basic auth against CANARY_DASHBOARD_USER / CANARY_DASHBOARD_PASSWORD. If
 * those are unset the proxy is read-only: GET/HEAD only, writes get 403.
 */
function safeEqual(a, b) {
  const x = Buffer.from(String(a))
  const y = Buffer.from(String(b))
  // timingSafeEqual needs equal lengths; compare against self when they differ
  // so the work done is similar, then force a mismatch.
  if (x.length !== y.length) { timingSafeEqual(x, x); return false }
  return timingSafeEqual(x, y)
}

export function checkCaller(req, env = process.env) {
  const method = req.method || 'GET'
  const user = env.CANARY_DASHBOARD_USER
  const password = env.CANARY_DASHBOARD_PASSWORD
  if (!user || !password) {
    return ['GET', 'HEAD'].includes(method) ? { ok: true } : { ok: false, status: 403 }
  }
  const header = req.headers?.authorization || ''
  const [scheme, encoded] = header.split(' ')
  if (scheme !== 'Basic' || !encoded) return { ok: false, status: 401 }
  const decoded = Buffer.from(encoded, 'base64').toString('utf8')
  const i = decoded.indexOf(':')
  if (i < 0) return { ok: false, status: 401 }
  const userOk = safeEqual(decoded.slice(0, i), user)
  const passOk = safeEqual(decoded.slice(i + 1), password)
  return userOk && passOk ? { ok: true } : { ok: false, status: 401 }
}

export default async function handler(req, res) {
  const method = req.method || 'GET'
  if (!['GET', 'HEAD', 'POST', 'PUT'].includes(method)) {
    res.status(405).json({ detail: 'Method is not supported by the dashboard proxy.' })
    return
  }

  const caller = checkCaller(req)
  if (!caller.ok) {
    if (caller.status === 401) {
      res.setHeader('WWW-Authenticate', 'Basic realm="Canary"')
      res.status(401).json({ detail: 'Authentication required.' })
    } else {
      res.status(403).json({ detail: 'Write access is disabled: dashboard credentials are not configured.' })
    }
    return
  }

  const upstream = process.env.CANARY_API_URL
  const token = process.env.CANARY_API_TOKEN
  if (!upstream || !token) {
    res.status(503).json({ detail: 'Dashboard backend is not configured.' })
    return
  }

  // Vercel's Node runtime normally exposes catch-all segments as `query.path`,
  // but deployments rooted at a nested directory can omit that field. Keep
  // the proxy working in both shapes by deriving the path from the URL.
  const queryPath = req.query.path
  const hasQueryPath = (Array.isArray(queryPath) && queryPath.length > 0)
    || (typeof queryPath === 'string' && queryPath.length > 0)
  const rawPath = hasQueryPath
    ? queryPath
    : req.url.split('?')[0].startsWith('/api/') ? req.url.split('?')[0].slice(5) : ''
  const segments = Array.isArray(rawPath) ? rawPath : String(rawPath).split('/')
  const path = segments
    .filter(Boolean)
    .map((segment) => {
      try { return encodeURIComponent(decodeURIComponent(segment)) } catch { return encodeURIComponent(segment) }
    })
    .join('/')
  if (!path || path.includes('..')) {
    res.status(400).json({ detail: 'Invalid API path.' })
    return
  }
  const queryIndex = req.url.indexOf('?')
  const query = queryIndex >= 0 ? req.url.slice(queryIndex) : ''
  const upstreamUrl = `${upstream.replace(/\/$/, '')}/api/${path}${query}`

  try {
    const headers = { Authorization: `Bearer ${token}` }
    if (req.headers['content-type']) headers['Content-Type'] = req.headers['content-type']
    const body = ['GET', 'HEAD'].includes(method)
      ? undefined
      : typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body ?? {})
    const response = await fetch(upstreamUrl, { method, headers, body })
    res.status(response.status)
    const contentType = response.headers.get('content-type')
    if (contentType) res.setHeader('content-type', contentType)
    res.setHeader('cache-control', 'no-store')
    if (!response.body) {
      res.end()
      return
    }
    const reader = response.body.getReader()
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      res.write(Buffer.from(value))
    }
    res.end()
  } catch {
    res.status(502).json({ detail: 'Canary backend is unavailable.' })
  }
}
