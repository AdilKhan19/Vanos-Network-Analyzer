import { XMLParser } from 'fast-xml-parser'

export interface PortInfo {
  port: number
  protocol: string
  service: string
  product: string
  version: string
  extraInfo: string
  cpe: string[]
}

export interface HostInfo {
  ip: string
  mac: string
  vendor: string
  hostnames: string[]
  os: string
  osAccuracy: number
  latencyMs: number | null
  ports: PortInfo[]
}

export interface ParsedScan {
  hosts: HostInfo[]
  hostsUp: number
  hostsTotal: number
  elapsedSeconds: number
}

const ARRAYS = new Set(['host', 'port', 'address', 'hostname', 'cpe', 'osmatch'])
const asArray = <T,>(v: T | T[] | undefined): T[] => (v === undefined ? [] : Array.isArray(v) ? v : [v])
const str = (v: unknown) => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '')

/** Parses `nmap -oX -` output. Only hosts that are up are returned. */
export function parseNmapXml(xml: string): ParsedScan {
  const doc = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '',
    parseAttributeValue: false,
    parseTagValue: false,
    processEntities: true,
    isArray: (name) => ARRAYS.has(name),
  }).parse(xml)
  const run = doc?.nmaprun
  if (!run) throw new Error('not an nmap XML document')
  const hosts: HostInfo[] = []
  for (const h of asArray<any>(run.host)) {
    if (h.status?.state !== 'up') continue
    const addrs = asArray<any>(h.address)
    const ip = str(addrs.find((a) => a.addrtype === 'ipv4')?.addr)
    if (!ip) continue
    const mac = addrs.find((a) => a.addrtype === 'mac')
    const best = asArray<any>(h.os?.osmatch).sort((a, b) => Number(b.accuracy) - Number(a.accuracy))[0]
    const srtt = Number(h.times?.srtt)
    hosts.push({
      ip,
      mac: str(mac?.addr),
      vendor: str(mac?.vendor),
      hostnames: asArray<any>(h.hostnames?.hostname).map((x) => str(x.name)).filter(Boolean),
      os: str(best?.name),
      osAccuracy: best ? Number(best.accuracy) || 0 : 0,
      latencyMs: Number.isFinite(srtt) && srtt > 0 ? Math.round(srtt / 100) / 10 : null,
      ports: asArray<any>(h.ports?.port)
        .filter((p) => p.state?.state === 'open')
        .map((p): PortInfo => ({
          port: Number(p.portid),
          protocol: str(p.protocol),
          service: str(p.service?.name),
          product: str(p.service?.product),
          version: str(p.service?.version),
          extraInfo: str(p.service?.extrainfo),
          cpe: asArray<any>(p.service?.cpe).map(str).filter(Boolean),
        }))
        .sort((a, b) => a.port - b.port),
    })
  }
  const stats = run.runstats ?? {}
  return {
    hosts,
    hostsUp: Number(stats.hosts?.up) || hosts.length,
    hostsTotal: Number(stats.hosts?.total) || hosts.length,
    elapsedSeconds: Number(stats.finished?.elapsed) || 0,
  }
}
