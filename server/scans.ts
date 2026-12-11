import { randomUUID } from 'node:crypto'
import type { Runner, ScanProfile } from './nmap'
import { parseNmapXml, type HostInfo } from './parse'
import type { Audit, Inventory } from './store'

export type ScanStatus = 'running' | 'done' | 'error' | 'cancelled'

export interface ScanJob {
  id: string
  target: string
  profile: ScanProfile
  status: ScanStatus
  progress: number
  startedAt: string
  finishedAt?: string
  elapsedSeconds?: number
  hostsUp?: number
  hosts: HostInfo[]
  error?: string
}

export class BusyError extends Error {}

/** Runs one scan at a time and keeps the most recent jobs in memory. */
export class ScanManager {
  private jobs = new Map<string, ScanJob>()
  private aborts = new Map<string, AbortController>()

  constructor(private readonly deps: { runner: Runner; inventory: Inventory; audit: Audit; now?: () => Date }) {}

  private now() { return (this.deps.now?.() ?? new Date()).toISOString() }

  list(): ScanJob[] { return [...this.jobs.values()].reverse().map((j) => ({ ...j, hosts: [] })) }
  get(id: string): ScanJob | undefined { return this.jobs.get(id) }
  running(): ScanJob | undefined { return [...this.jobs.values()].find((j) => j.status === 'running') }

  start(target: string, profile: ScanProfile, origin = ''): ScanJob {
    if (this.running()) throw new BusyError('a scan is already running')
    const job: ScanJob = { id: randomUUID(), target, profile, status: 'running', progress: 0, startedAt: this.now(), hosts: [] }
    const ac = new AbortController()
    this.jobs.set(job.id, job)
    this.aborts.set(job.id, ac)
    while (this.jobs.size > 20) this.jobs.delete(this.jobs.keys().next().value as string)
    this.deps.audit({ event: 'scan_start', id: job.id, target, profile, origin })

    this.deps.runner(profile, target, (p) => { job.progress = Math.max(job.progress, Math.min(99, Math.round(p))) }, ac.signal)
      .then((xml) => {
        const parsed = parseNmapXml(xml)
        job.hosts = parsed.hosts
        job.hostsUp = parsed.hostsUp
        job.elapsedSeconds = parsed.elapsedSeconds
        job.progress = 100
        job.status = 'done'
        this.deps.inventory.merge(parsed.hosts, job.id, this.now())
      })
      .catch((e: Error) => {
        job.status = e.message === 'cancelled' ? 'cancelled' : 'error'
        if (job.status === 'error') job.error = e.message
      })
      .finally(() => {
        job.finishedAt = this.now()
        this.aborts.delete(job.id)
        this.deps.audit({ event: job.status === 'cancelled' ? 'scan_cancelled' : 'scan_end', id: job.id, target, profile, status: job.status, hosts: job.hosts.length, error: job.error })
      })
    return job
  }

  cancel(id: string): boolean {
    const ac = this.aborts.get(id)
    if (!ac) return false
    ac.abort()
    return true
  }
}
