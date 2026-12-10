import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import type { HostInfo } from './parse'

export interface AuditEvent {
  event: 'scan_start' | 'scan_end' | 'scan_rejected' | 'scan_cancelled' | 'inventory_cleared' | 'vuln_start' | 'vuln_end'
  [k: string]: unknown
}
export type Audit = (e: AuditEvent) => void

/** Append-only JSON-lines log: who asked for what, and what happened. */
export function fileAudit(path: string): Audit {
  mkdirSync(dirname(path), { recursive: true })
  return (e) => {
    try { appendFileSync(path, JSON.stringify({ t: new Date().toISOString(), ...e }) + '\n') } catch { /* logging must never break a scan */ }
  }
}

export interface InventoryHost extends HostInfo {
  firstSeen: string
  lastSeen: string
  lastScanId: string
}

/** Remembers every host ever found, keyed by IP. Held in memory and mirrored to a JSON file when a path is given. */
export class Inventory {
  private hosts = new Map<string, InventoryHost>()
  constructor(private readonly file?: string) {
    if (file && existsSync(file)) {
      try {
        for (const h of JSON.parse(readFileSync(file, 'utf8')) as InventoryHost[]) this.hosts.set(h.ip, h)
      } catch { /* corrupt file: start empty */ }
    }
  }
  list(): InventoryHost[] {
    return [...this.hosts.values()].sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }))
  }
  merge(found: HostInfo[], scanId: string, at: string) {
    for (const h of found) {
      const prev = this.hosts.get(h.ip)
      this.hosts.set(h.ip, { ...h, firstSeen: prev?.firstSeen ?? at, lastSeen: at, lastScanId: scanId })
    }
    this.save()
  }
  clear() {
    this.hosts.clear()
    this.save()
  }
  private save() {
    if (!this.file) return
    try {
      mkdirSync(dirname(this.file), { recursive: true })
      writeFileSync(this.file, JSON.stringify(this.list(), null, 2))
    } catch { /* keep running in memory */ }
  }
}
