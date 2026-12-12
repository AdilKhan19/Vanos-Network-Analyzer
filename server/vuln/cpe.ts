/**
 * nmap reports CPE 2.2 URIs ("cpe:/a:openbsd:openssh:8.9p1"); the NVD API wants CPE 2.3 names.
 * The text comes from banners on remote machines, so it is validated strictly before it goes anywhere.
 */
const PART = /^[a-z0-9_.\-~+]{1,80}$/i

/** Converts an application CPE that carries a version into a full 2.3 name. Anything else gives null. */
export function toCpe23(input: string): string | null {
  const s = input.trim()
  let parts: string[]
  if (s.startsWith('cpe:2.3:')) parts = s.slice(8).split(':')
  else if (s.startsWith('cpe:/')) parts = s.slice(5).split(':')
  else return null
  const [type, vendor, product, version, update] = parts
  if (type !== 'a' || !vendor || !product || !version) return null
  for (const p of [vendor, product, version, update ?? '*']) if (p !== '*' && !PART.test(p)) return null
  if (version === '*' || version === '-') return null
  return `cpe:2.3:a:${vendor.toLowerCase()}:${product.toLowerCase()}:${version}:${update && update !== '' ? update : '*'}:*:*:*:*:*:*`
}

/** NVD often writes "8.9p1" as version 8.9, update p1. Returns the name plus that alternative spelling if there is one. */
export function cpeVariants(cpe23: string): string[] {
  const f = cpe23.split(':')
  const m = /^(\d+(?:\.\d+)*)(p|rc|beta|alpha|b|a)(\d+)$/i.exec(f[5])
  const out = [cpe23]
  if (m && f[6] === '*') {
    const g = [...f]
    g[5] = m[1]
    g[6] = `${m[2]}${m[3]}`.toLowerCase()
    out.push(g.join(':'))
  }
  return out
}
