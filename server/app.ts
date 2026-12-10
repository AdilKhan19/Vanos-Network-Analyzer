import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { HostInfo } from './parse'
import { PROFILES, type ScanProfile } from './nmap'
import { BusyError, ScanManager } from './scans'
import { checkTarget, cidrToString, type ScopeConfig } from './scope'
import type { Audit, Inventory } from './store'
import { VulnBusyError, type VulnManager } from './vuln/analyze'

export interface AppDeps {
  config: ScopeConfig
  manager: ScanManager
  inventory: Inventory
  audit: Audit
  vulns: VulnManager
  nmap: { path: string | null; version: string | null }
}

const MAX_BODY = 2048

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  const data = JSON.stringify(body)
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers })
  res.end(data)
}

function readJson(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let size = 0
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => {
      size += c.length
      if (size > MAX_BODY) { reject(Object.assign(new Error('body too large'), { status: 413 })); req.destroy(); return }
      chunks.push(c)
    })
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}) } catch { reject(Object.assign(new Error('invalid JSON'), { status: 400 })) }
    })
    req.on('error', reject)
  })
}

/**
 * The API only ever answers this machine's own browser tabs:
 *  - it listens on 127.0.0.1 (see index.ts)
 *  - the Host header must be a loopback name (blocks DNS-rebinding)
 *  - a request carrying an Origin must come from an allowed dev origin (blocks other websites)
 *  - state-changing calls need a JSON body and the X-VANOS-Client header, which forces a CORS preflight
 */
export function createApp(deps: AppDeps, port?: number): Server {
  const { config, manager, inventory, audit, nmap, vulns } = deps
  return createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    const host = (req.headers.host ?? '').toLowerCase()
    const listen = port ?? config.port
    if (host !== `localhost:${listen}` && host !== `127.0.0.1:${listen}`) return send(res, 403, { error: 'forbidden host' })
    const origin = req.headers.origin
    const cors: Record<string, string> = {}
    if (origin) {
      if (!config.allowedOrigins.includes(origin)) return send(res, 403, { error: 'forbidden origin' })
      Object.assign(cors, { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' })
    }
    if (req.method === 'OPTIONS') {
      return send(res, 204, {}, { ...cors, 'Access-Control-Allow-Methods': 'GET,POST,DELETE', 'Access-Control-Allow-Headers': 'Content-Type,X-VANOS-Client', 'Access-Control-Max-Age': '600' })
    }
    const mutating = req.method === 'POST' || req.method === 'DELETE'
    if (mutating && req.headers['x-vanos-client'] !== '1') return send(res, 403, { error: 'missing X-VANOS-Client header' }, cors)

    try {
      const path = url.pathname
      if (req.method === 'GET' && path === '/api/health') {
        return send(res, 200, {
          ok: true,
          nmap: nmap.version,
          nmapReady: !!nmap.path,
          scopes: config.allowed.map(cidrToString),
          detected: config.detected.map(cidrToString),
          profiles: PROFILES,
          warnings: config.warnings,
          running: manager.running()?.id ?? null,
        }, cors)
      }
      if (req.method === 'GET' && path === '/api/scans') return send(res, 200, manager.list(), cors)
      if (path === '/api/scans' && req.method === 'POST') {
        if (!String(req.headers['content-type'] ?? '').startsWith('application/json')) return send(res, 415, { error: 'Content-Type must be application/json' }, cors)
        const body = (await readJson(req)) as { target?: unknown; profile?: unknown }
        const profile = body.profile as ScanProfile
        const reject = (reason: string, status = 400) => {
          audit({ event: 'scan_rejected', target: String(body.target).slice(0, 60), profile: String(body.profile).slice(0, 20), reason, origin })
          return send(res, status, { error: reason }, cors)
        }
        if (!PROFILES.includes(profile)) return reject(`profile must be one of: ${PROFILES.join(', ')}`)
        const check = checkTarget(body.target, config.allowed)
        if (!check.ok) return reject(check.reason, 400)
        if (!nmap.path) return reject('nmap was not found on this machine. Install it from https://nmap.org/download and restart the server.', 503)
        try {
          const job = manager.start(check.target, profile, origin ?? '')
          return send(res, 202, { id: job.id, target: job.target, profile: job.profile }, cors)
        } catch (e) {
          if (e instanceof BusyError) return reject('a scan is already running', 409)
          throw e
        }
      }
      const one = /^\/api\/scans\/([0-9a-f-]{36})$/.exec(path)
      if (one) {
        const job = manager.get(one[1])
        if (!job) return send(res, 404, { error: 'unknown scan' }, cors)
        if (req.method === 'GET') return send(res, 200, job, cors)
        if (req.method === 'DELETE') return send(res, manager.cancel(job.id) ? 202 : 409, { cancelled: job.status !== 'done' }, cors)
      }
      if (path === '/api/inventory') {
        if (req.method === 'GET') return send(res, 200, inventory.list(), cors)
        if (req.method === 'DELETE') { inventory.clear(); audit({ event: 'inventory_cleared', origin }); return send(res, 200, { cleared: true }, cors) }
      }
      if (path === '/api/vulns' && req.method === 'POST') {
        if (!String(req.headers['content-type'] ?? '').startsWith('application/json')) return send(res, 415, { error: 'Content-Type must be application/json' }, cors)
        const body = (await readJson(req)) as { scanId?: unknown }
        // Analyse the hosts of one scan, so networks scanned earlier (e.g. at another place) are not mixed in.
        let hosts: HostInfo[] = inventory.list()
        if (body.scanId !== undefined) {
          const scan = typeof body.scanId === 'string' ? manager.get(body.scanId) : undefined
          if (!scan) return send(res, 404, { error: 'unknown scan' }, cors)
          hosts = scan.hosts
        }
        if (!hosts.length) return send(res, 400, { error: 'no hosts to analyse. Run a scan first.' }, cors)
        try {
          const job = vulns.start(hosts, origin ?? '')
          return send(res, 202, { id: job.id }, cors)
        } catch (e) {
          if (e instanceof VulnBusyError) return send(res, 409, { error: 'an analysis is already running' }, cors)
          throw e
        }
      }
      if (path === '/api/vulns/latest' && req.method === 'GET') return send(res, 200, vulns.latest() ?? null, cors)
      const vone = /^\/api\/vulns\/([0-9a-f-]{36})$/.exec(path)
      if (vone) {
        const job = vulns.get(vone[1])
        if (!job) return send(res, 404, { error: 'unknown analysis' }, cors)
        if (req.method === 'GET') return send(res, 200, job, cors)
        if (req.method === 'DELETE') return send(res, vulns.cancel(job.id) ? 202 : 409, { cancelled: job.status !== 'done' }, cors)
      }
      return send(res, 404, { error: 'not found' }, cors)
    } catch (e) {
      const err = e as Error & { status?: number }
      return send(res, err.status ?? 500, { error: err.status ? err.message : 'internal error' }, cors)
    }
  })
}
