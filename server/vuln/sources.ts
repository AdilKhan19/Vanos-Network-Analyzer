import type { Cache } from './cache'

export type Fetcher = (url: string, init?: { headers?: Record<string, string>; signal?: AbortSignal }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>

/** The only hosts this server ever contacts for vulnerability data. */
export const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
export const EPSS_URL = 'https://api.first.org/data/v1/epss'

export interface Cve {
  id: string
  cvss: number | null
  severity: 'critical' | 'high' | 'medium' | 'low' | 'none'
  vector: string
  summary: string
  published: string
}
export interface Kev { due: string; ransomware: boolean; action: string }
export interface Epss { score: number; percentile: number }

export const DAY = 86_400_000
const MAX_CVES_PER_CPE = 40

export const severityOf = (s: number | null): Cve['severity'] =>
  s === null ? 'none' : s >= 9 ? 'critical' : s >= 7 ? 'high' : s >= 4 ? 'medium' : s > 0 ? 'low' : 'none'

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' ? (v as Record<string, unknown>) : {})
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])

export class SourceError extends Error {
  constructor(message: string, readonly status = 0) { super(message) }
}

export interface SourceDeps { fetch: Fetcher; cache: Cache; sleep: (ms: number) => Promise<void>; apiKey?: string; signal?: AbortSignal }

/** NVD allows 5 requests per 30 s without a key and 50 with one. */
export function createNvd(d: SourceDeps) {
  const gap = d.apiKey ? 700 : 6200
  let last = 0
  return async function cvesFor(cpe23: string): Promise<{ cves: Cve[]; total: number; cached: boolean }> {
    const hit = d.cache.get<{ cves: Cve[]; total: number }>(`nvd:${cpe23}`, 7 * DAY)
    if (hit) return { ...hit, cached: true }
    const url = `${NVD_URL}?${new URLSearchParams({ cpeName: cpe23, resultsPerPage: '500' })}`
    for (let attempt = 0; attempt < 3; attempt++) {
      const wait = last + gap - Date.now()
      if (wait > 0) await d.sleep(wait)
      last = Date.now()
      const res = await d.fetch(url, { headers: d.apiKey ? { apiKey: d.apiKey } : {}, signal: d.signal })
      if (res.status === 403 || res.status === 429 || res.status === 503) { await d.sleep(gap * 3 * (attempt + 1)); continue }
      if (!res.ok) throw new SourceError(`NVD answered HTTP ${res.status}`, res.status)
      const body = rec(await res.json())
      const all: Cve[] = []
      for (const item of arr(body.vulnerabilities)) {
        const c = rec(rec(item).cve)
        if (typeof c.id !== 'string' || !/^CVE-\d{4}-\d{4,}$/.test(c.id)) continue
        if (String(c.vulnStatus ?? '').toLowerCase() === 'rejected') continue
        const m = rec(c.metrics)
        const metric = rec(arr(m.cvssMetricV31)[0] ?? arr(m.cvssMetricV30)[0] ?? arr(m.cvssMetricV40)[0] ?? arr(m.cvssMetricV2)[0])
        const data = rec(metric.cvssData)
        const score = typeof data.baseScore === 'number' ? data.baseScore : null
        const en = arr(c.descriptions).map(rec).find((x) => x.lang === 'en')
        all.push({
          id: c.id,
          cvss: score,
          severity: severityOf(score),
          vector: typeof data.vectorString === 'string' ? data.vectorString.slice(0, 120) : '',
          summary: String(en?.value ?? '').slice(0, 400),
          published: typeof c.published === 'string' ? c.published.slice(0, 10) : '',
        })
      }
      all.sort((a, b) => (b.cvss ?? -1) - (a.cvss ?? -1))
      const out = { cves: all.slice(0, MAX_CVES_PER_CPE), total: all.length }
      d.cache.set(`nvd:${cpe23}`, out)
      return { ...out, cached: false }
    }
    throw new SourceError('NVD is rate-limiting this connection. Set NVD_API_KEY (free) or retry in a few minutes.', 429)
  }
}

/** CISA's list of vulnerabilities known to be exploited in the wild. */
export async function loadKev(d: SourceDeps): Promise<Record<string, Kev>> {
  const hit = d.cache.get<Record<string, Kev>>('kev', DAY)
  if (hit) return hit
  const res = await d.fetch(KEV_URL, { signal: d.signal })
  if (!res.ok) throw new SourceError(`CISA KEV answered HTTP ${res.status}`, res.status)
  const out: Record<string, Kev> = {}
  for (const v of arr(rec(await res.json()).vulnerabilities)) {
    const r = rec(v)
    if (typeof r.cveID === 'string') out[r.cveID] = { due: String(r.dueDate ?? ''), ransomware: r.knownRansomwareCampaignUse === 'Known', action: String(r.requiredAction ?? '').slice(0, 200) }
  }
  d.cache.set('kev', out)
  return out
}

/** EPSS: the modelled probability that a CVE gets exploited in the next 30 days. */
export async function loadEpss(d: SourceDeps, ids: string[]): Promise<Record<string, Epss>> {
  const out: Record<string, Epss> = {}
  const need: string[] = []
  for (const id of ids) {
    const hit = d.cache.get<Epss | false>(`epss:${id}`, DAY)
    if (hit) out[id] = hit
    else if (hit === undefined) need.push(id)
  }
  for (let i = 0; i < need.length; i += 50) {
    const chunk = need.slice(i, i + 50)
    const res = await d.fetch(`${EPSS_URL}?${new URLSearchParams({ cve: chunk.join(',') })}`, { signal: d.signal })
    if (!res.ok) throw new SourceError(`EPSS answered HTTP ${res.status}`, res.status)
    for (const row of arr(rec(await res.json()).data)) {
      const r = rec(row)
      const score = Number(r.epss)
      if (typeof r.cve === 'string' && Number.isFinite(score)) {
        const e = { score, percentile: Number(r.percentile) || 0 }
        out[r.cve] = e
        d.cache.set(`epss:${r.cve}`, e)
      }
    }
    for (const id of chunk) if (!out[id]) d.cache.set(`epss:${id}`, false) // no score published: remember that too
  }
  return out
}
