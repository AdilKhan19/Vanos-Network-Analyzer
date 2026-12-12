import { randomUUID } from 'node:crypto'
import type { HostInfo } from '../parse'
import { cpeVariants, toCpe23 } from './cpe'
import { createNvd, loadEpss, loadKev, type Cve, type Epss, type Kev, type SourceDeps } from './sources'

export type Priority = 'urgent' | 'high' | 'medium' | 'low'

export interface Finding extends Cve {
  epss: number | null
  epssPercentile: number | null
  kev: boolean
  kevDue: string
  ransomware: boolean
  priority: Priority
}
export interface ServiceFinding {
  port: number
  protocol: string
  service: string
  product: string
  version: string
  cpe: string
  totalKnown: number
  findings: Finding[]
}
export interface HostReport {
  ip: string
  hostnames: string[]
  services: ServiceFinding[]
  /** open ports nmap could not give a product version for, so nothing could be matched */
  unmatchedPorts: number[]
  counts: { critical: number; high: number; medium: number; low: number; kev: number }
  score: number
}
export interface VulnJob {
  id: string
  status: 'running' | 'done' | 'error' | 'cancelled'
  phase: string
  progress: number
  startedAt: string
  finishedAt?: string
  hosts: HostReport[]
  warnings: string[]
  error?: string
}

/** KEV or ransomware use outranks everything; otherwise CVSS and EPSS decide. */
export function prioritise(cvss: number | null, kev: boolean, epss: number | null): Priority {
  if (kev) return 'urgent'
  if ((cvss ?? 0) >= 9 || (epss ?? 0) >= 0.5) return 'high'
  if ((cvss ?? 0) >= 7 || (epss ?? 0) >= 0.1) return 'medium'
  return 'low'
}

const WEIGHT: Record<Priority, number> = { urgent: 40, high: 15, medium: 5, low: 1 }

/** Finds the CPE to look up for an open port: nmap's own CPE first, else none (we do not guess vendor names). */
function cpeFor(p: HostInfo['ports'][number]): string | null {
  for (const c of p.cpe) {
    const n = toCpe23(c)
    if (n) return n
  }
  return null
}

export async function analyzeHosts(hosts: HostInfo[], deps: SourceDeps, job: VulnJob, isCancelled: () => boolean): Promise<void> {
  const nvd = createNvd(deps)
  const wanted = new Map<string, string[]>() // cpe23 -> variants
  for (const h of hosts) for (const p of h.ports) {
    const c = cpeFor(p)
    if (c && !wanted.has(c)) wanted.set(c, cpeVariants(c))
  }
  const queries = [...new Set([...wanted.values()].flat())]
  const byCpe = new Map<string, { cves: Cve[]; total: number }>()
  let nvdFailures = 0
  job.phase = queries.length ? `Looking up ${queries.length} software versions in NVD` : 'No versioned services to look up'
  for (const [i, q] of queries.entries()) {
    if (isCancelled()) throw new Error('cancelled')
    try {
      byCpe.set(q, await nvd(q))
    } catch (e) {
      nvdFailures++
      const msg = (e as Error).message
      if (!job.warnings.includes(msg)) job.warnings.push(msg)
      if (nvdFailures >= 3 && byCpe.size === 0) throw new Error(`NVD could not be reached: ${msg}`)
    }
    job.progress = Math.round(((i + 1) / queries.length) * 80)
  }

  job.phase = 'Checking CISA KEV and EPSS'
  let kev: Record<string, Kev> = {}
  let epss: Record<string, Epss> = {}
  try { kev = await loadKev(deps) } catch (e) { job.warnings.push(`KEV unavailable: ${(e as Error).message}`) }
  job.progress = 90
  const ids = [...new Set([...byCpe.values()].flatMap((v) => v.cves.map((c) => c.id)))]
  try { epss = await loadEpss(deps, ids) } catch (e) { job.warnings.push(`EPSS unavailable: ${(e as Error).message}`) }

  const reports: HostReport[] = []
  for (const h of hosts) {
    const r: HostReport = { ip: h.ip, hostnames: h.hostnames, services: [], unmatchedPorts: [], counts: { critical: 0, high: 0, medium: 0, low: 0, kev: 0 }, score: 0 }
    for (const p of h.ports) {
      const c = cpeFor(p)
      if (!c) { r.unmatchedPorts.push(p.port); continue }
      const seen = new Map<string, Finding>()
      let total = 0
      for (const v of wanted.get(c) ?? []) {
        const hit = byCpe.get(v)
        if (!hit) continue
        total = Math.max(total, hit.total)
        for (const cve of hit.cves) {
          if (seen.has(cve.id)) continue
          const k = kev[cve.id]
          const e = epss[cve.id]
          seen.set(cve.id, { ...cve, epss: e?.score ?? null, epssPercentile: e?.percentile ?? null, kev: !!k, kevDue: k?.due ?? '', ransomware: !!k?.ransomware, priority: prioritise(cve.cvss, !!k, e?.score ?? null) })
        }
      }
      const findings = [...seen.values()].sort((a, b) => WEIGHT[b.priority] - WEIGHT[a.priority] || (b.cvss ?? 0) - (a.cvss ?? 0))
      for (const f of findings) {
        if (f.severity !== 'none') r.counts[f.severity]++
        if (f.kev) r.counts.kev++
        r.score += WEIGHT[f.priority]
      }
      r.services.push({ port: p.port, protocol: p.protocol, service: p.service, product: p.product, version: p.version, cpe: c, totalKnown: total, findings })
    }
    r.score = Math.min(100, r.score)
    reports.push(r)
  }
  reports.sort((a, b) => b.score - a.score || a.ip.localeCompare(b.ip, undefined, { numeric: true }))
  job.hosts = reports
  job.progress = 100
  job.phase = 'Done'
}

export class VulnBusyError extends Error {}

export class VulnManager {
  private jobs = new Map<string, VulnJob>()
  private aborts = new Map<string, AbortController>()
  constructor(private readonly deps: { source: Omit<SourceDeps, 'signal'>; audit: (e: { event: 'vuln_start' | 'vuln_end'; [k: string]: unknown }) => void }) {}

  get(id: string) { return this.jobs.get(id) }
  latest() { return [...this.jobs.values()].pop() }
  running() { return [...this.jobs.values()].find((j) => j.status === 'running') }

  start(hosts: HostInfo[], origin = ''): VulnJob {
    if (this.running()) throw new VulnBusyError('an analysis is already running')
    const job: VulnJob = { id: randomUUID(), status: 'running', phase: 'Starting', progress: 0, startedAt: new Date().toISOString(), hosts: [], warnings: [] }
    const ac = new AbortController()
    this.jobs.set(job.id, job)
    this.aborts.set(job.id, ac)
    while (this.jobs.size > 10) this.jobs.delete(this.jobs.keys().next().value as string)
    this.deps.audit({ event: 'vuln_start', id: job.id, hosts: hosts.length, origin })
    analyzeHosts(hosts, { ...this.deps.source, signal: ac.signal }, job, () => ac.signal.aborted)
      .then(() => { job.status = 'done' })
      .catch((e: Error) => {
        job.status = ac.signal.aborted || e.message === 'cancelled' ? 'cancelled' : 'error'
        if (job.status === 'error') job.error = e.message
      })
      .finally(() => {
        job.finishedAt = new Date().toISOString()
        this.aborts.delete(job.id)
        this.deps.audit({ event: 'vuln_end', id: job.id, status: job.status, error: job.error })
      })
    return job
  }

  cancel(id: string) { const a = this.aborts.get(id); if (!a) return false; a.abort(); return true }
}
