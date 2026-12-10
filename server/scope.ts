import os from 'node:os'

/**
 * Scan scope guard. Everything that reaches nmap goes through checkTarget(), which only accepts
 * a plain IPv4 address or IPv4 CIDR (no hostnames, ranges, flags or shell characters) that is fully
 * inside an allowed scope. By default the allowed scopes are the private subnets this machine is on.
 */

export interface Cidr {
  base: number
  prefix: number
  size: number
}

export const MIN_PREFIX = 22 // at most 1,024 addresses per scan

export function parseIPv4(s: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s)
  if (!m) return null
  const parts = m.slice(1).map((p) => {
    if (p.length > 1 && p.startsWith('0')) return NaN // reject 010-style octets
    return Number(p)
  })
  if (parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return null
  return ((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3]
}

export function intToIp(n: number): string {
  return [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.')
}

/** Accepts "a.b.c.d" or "a.b.c.d/p". The address is normalised to its network base. */
export function parseCidr(raw: string): Cidr | null {
  const [addr, pfx, extra] = raw.split('/')
  if (extra !== undefined) return null
  const ip = parseIPv4(addr)
  if (ip === null) return null
  let prefix = 32
  if (pfx !== undefined) {
    if (!/^\d{1,2}$/.test(pfx)) return null
    prefix = Number(pfx)
    if (prefix > 32) return null
  }
  const size = 2 ** (32 - prefix)
  return { base: Math.floor(ip / size) * size, prefix, size }
}

export const cidrToString = (c: Cidr) => (c.prefix === 32 ? intToIp(c.base) : `${intToIp(c.base)}/${c.prefix}`)
export const contains = (outer: Cidr, inner: Cidr) => inner.base >= outer.base && inner.base + inner.size <= outer.base + outer.size

const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'].map((c) => parseCidr(c) as Cidr)
const NEVER = ['0.0.0.0/8', '127.0.0.0/8', '224.0.0.0/3'].map((c) => parseCidr(c) as Cidr) // this-host, loopback, multicast/reserved/broadcast
const overlaps = (a: Cidr, b: Cidr) => a.base < b.base + b.size && b.base < a.base + a.size
export const isPrivate = (c: Cidr) => PRIVATE.some((p) => contains(p, c))

export interface ScopeConfig {
  port: number
  /** Subnets this machine is directly connected to (private only). */
  detected: Cidr[]
  /** Everything a scan may target: detected subnets plus confirmed extra scopes. */
  allowed: Cidr[]
  warnings: string[]
  allowedOrigins: string[]
}

type Ifaces = ReturnType<typeof os.networkInterfaces>

export function detectLocalSubnets(ifaces: Ifaces = os.networkInterfaces()): Cidr[] {
  const out: Cidr[] = []
  for (const list of Object.values(ifaces)) {
    for (const i of list ?? []) {
      if (i.family !== 'IPv4' || i.internal) continue
      const ip = parseIPv4(i.address)
      const mask = parseIPv4(i.netmask)
      if (ip === null || mask === null) continue
      const bits = mask.toString(2).replace(/0/g, '').length
      const size = 2 ** (32 - bits)
      const c: Cidr = { base: Math.floor(ip / size) * size, prefix: bits, size }
      if (isPrivate(c) && !out.some((o) => o.base === c.base && o.prefix === c.prefix)) out.push(c)
    }
  }
  return out
}

/**
 * Extra scopes (for example a university network) are only honoured when SCAN_ALLOWED_CIDRS lists them
 * AND SCAN_PERMISSION_CONFIRMED=yes is set, i.e. the operator states they have written permission.
 */
export function loadConfig(env: Record<string, string | undefined> = process.env, ifaces: Ifaces = os.networkInterfaces()): ScopeConfig {
  const warnings: string[] = []
  const detected = detectLocalSubnets(ifaces)
  const allowed = [...detected]
  const extra = (env.SCAN_ALLOWED_CIDRS ?? '').split(',').map((s) => s.trim()).filter(Boolean)
  if (extra.length) {
    if (env.SCAN_PERMISSION_CONFIRMED?.toLowerCase() !== 'yes') {
      warnings.push('SCAN_ALLOWED_CIDRS ignored: set SCAN_PERMISSION_CONFIRMED=yes only if you have written permission to scan those networks.')
    } else {
      for (const e of extra) {
        const c = parseCidr(e)
        if (!c || NEVER.some((n) => overlaps(n, c))) warnings.push(`SCAN_ALLOWED_CIDRS entry "${e}" is not a valid scannable range and was ignored.`)
        else allowed.push(c)
      }
    }
  }
  if (!detected.length) warnings.push('No private network interface found. Connect to your network, or configure a scope.')
  const port = Number(env.PORT) || 8787
  const origins = ['http://localhost:5173', 'http://127.0.0.1:5173', ...(env.SCAN_ALLOWED_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean)]
  return { port, detected, allowed, warnings, allowedOrigins: origins }
}

export type TargetCheck = { ok: true; cidr: Cidr; target: string } | { ok: false; reason: string }

export function checkTarget(raw: unknown, allowed: Cidr[]): TargetCheck {
  if (typeof raw !== 'string') return { ok: false, reason: 'target must be a string' }
  const t = raw.trim()
  if (t.length === 0 || t.length > 18) return { ok: false, reason: 'target must be an IPv4 address or CIDR like 192.168.1.0/24' }
  const c = parseCidr(t)
  if (!c) return { ok: false, reason: 'target must be an IPv4 address or CIDR like 192.168.1.0/24 (no hostnames, ranges or options)' }
  if (c.prefix < MIN_PREFIX) return { ok: false, reason: `a scan may cover at most 1,024 addresses (/${MIN_PREFIX} or smaller)` }
  if (NEVER.some((n) => overlaps(n, c))) return { ok: false, reason: 'loopback, multicast and reserved ranges cannot be scanned' }
  if (!allowed.some((a) => contains(a, c))) {
    return { ok: false, reason: 'target is outside the allowed scopes. Only subnets this machine is connected to can be scanned unless extra scopes are explicitly confirmed.' }
  }
  return { ok: true, cidr: c, target: cidrToString(c) }
}
