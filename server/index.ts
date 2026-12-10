import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createApp } from './app'
import { createNmapRunner, findNmap, nmapVersion } from './nmap'
import { ScanManager } from './scans'
import { cidrToString, loadConfig } from './scope'
import { Inventory, fileAudit } from './store'
import { VulnManager } from './vuln/analyze'
import { Cache } from './vuln/cache'

const dir = dirname(fileURLToPath(import.meta.url))
const data = join(dir, 'data')
const config = loadConfig()
const nmapPath = findNmap()
const nmap = { path: nmapPath, version: nmapPath ? nmapVersion(nmapPath) : null }
const audit = fileAudit(join(data, 'audit.log'))
const inventory = new Inventory(join(data, 'inventory.json'))
const manager = new ScanManager({ runner: nmapPath ? createNmapRunner(nmapPath) : async () => { throw new Error('nmap not installed') }, inventory, audit })

const vulns = new VulnManager({
  audit,
  source: { fetch: (url, init) => fetch(url, { ...init, redirect: 'error' }), cache: new Cache(join(data, 'vuln-cache.json')), sleep: (ms) => new Promise((r) => setTimeout(r, ms)), apiKey: process.env.NVD_API_KEY || undefined },
})

createApp({ config, manager, inventory, audit, vulns, nmap }).listen(config.port, '127.0.0.1', () => {
  console.log(`VANOS scanner API  http://127.0.0.1:${config.port}  (loopback only)`)
  console.log(nmap.path ? `nmap ${nmap.version}  ${nmap.path}` : 'nmap NOT FOUND. Install from https://nmap.org/download, then restart.')
  console.log('Allowed scan scopes:', config.allowed.map(cidrToString).join(', ') || '(none)')
  for (const w of config.warnings) console.warn('warning:', w)
  console.log(process.env.NVD_API_KEY ? 'NVD API key: set (fast lookups)' : 'NVD API key: not set (lookups limited to ~1 per 6 s; free key at nvd.nist.gov/developers/request-an-api-key)')
  console.log(`Audit log: ${join(data, 'audit.log')}`)
})
