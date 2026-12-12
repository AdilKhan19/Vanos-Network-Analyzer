import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

/** Small key/value cache with expiry, optionally mirrored to a JSON file so lookups survive restarts. */
export class Cache {
  private m = new Map<string, { at: number; v: unknown }>()
  constructor(private readonly file?: string, private readonly now: () => number = Date.now) {
    if (file && existsSync(file)) {
      try { for (const [k, e] of Object.entries(JSON.parse(readFileSync(file, 'utf8')) as Record<string, { at: number; v: unknown }>)) this.m.set(k, e) } catch { /* start empty */ }
    }
  }
  get<T>(key: string, ttlMs: number): T | undefined {
    const e = this.m.get(key)
    return e && this.now() - e.at < ttlMs ? (e.v as T) : undefined
  }
  set(key: string, v: unknown) {
    this.m.set(key, { at: this.now(), v })
    if (!this.file) return
    try {
      mkdirSync(dirname(this.file), { recursive: true })
      writeFileSync(this.file, JSON.stringify(Object.fromEntries(this.m)))
    } catch { /* memory only */ }
  }
}
