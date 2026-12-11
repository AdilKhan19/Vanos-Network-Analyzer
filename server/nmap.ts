import { spawn, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'

export type ScanProfile = 'quick' | 'standard' | 'deep'
export const PROFILES: ScanProfile[] = ['quick', 'standard', 'deep']

/** Fixed argument lists per profile. The target is validated by checkTarget() and added last. */
const BASE = ['-sT', '--open', '-T4', '--stats-every', '2s', '-oX', '-']
const PROFILE_ARGS: Record<ScanProfile, { args: string[]; timeoutMs: number }> = {
  quick: { args: [...BASE, '--top-ports', '20', '--host-timeout', '30s'], timeoutMs: 3 * 60_000 },
  standard: { args: [...BASE, '--top-ports', '100', '-sV', '--version-light', '--host-timeout', '90s'], timeoutMs: 10 * 60_000 },
  deep: { args: [...BASE, '--top-ports', '1000', '-sV', '--version-intensity', '5', '--host-timeout', '5m'], timeoutMs: 30 * 60_000 },
}

export function buildArgs(profile: ScanProfile, target: string): string[] {
  const p = PROFILE_ARGS[profile]
  if (!p) throw new Error(`unknown profile "${profile}"`)
  return [...p.args, target]
}

/** Resolves a scan to nmap's XML output. Injected so tests can run without nmap. */
export type Runner = (profile: ScanProfile, target: string, onProgress: (pct: number) => void, signal: AbortSignal) => Promise<string>

const WINDOWS_PATHS = ['C:\\Program Files (x86)\\Nmap\\nmap.exe', 'C:\\Program Files\\Nmap\\nmap.exe']

export function findNmap(env: Record<string, string | undefined> = process.env): string | null {
  const candidates = [env.NMAP_PATH, 'nmap', ...WINDOWS_PATHS].filter(Boolean) as string[]
  for (const c of candidates) {
    if (c !== 'nmap' && !existsSync(c)) continue
    const r = spawnSync(c, ['--version'], { windowsHide: true, timeout: 5000, shell: false })
    if (r.status === 0) return c
  }
  return null
}

export function nmapVersion(path: string): string | null {
  const r = spawnSync(path, ['--version'], { windowsHide: true, timeout: 5000, shell: false, encoding: 'utf8' })
  return r.status === 0 ? (/Nmap version ([\d.]+\S*)/.exec(r.stdout)?.[1] ?? 'unknown') : null
}

export function createNmapRunner(nmapPath: string): Runner {
  return (profile, target, onProgress, signal) =>
    new Promise<string>((resolve, reject) => {
      const { timeoutMs } = PROFILE_ARGS[profile]
      // shell: false and an argument array, so the target can never be interpreted as a command
      const child = spawn(nmapPath, buildArgs(profile, target), { windowsHide: true, shell: false })
      let out = ''
      let err = ''
      let done = false
      const finish = (fn: () => void) => { if (!done) { done = true; clearTimeout(timer); signal.removeEventListener('abort', onAbort); fn() } }
      const onAbort = () => { child.kill(); finish(() => reject(new Error('cancelled'))) }
      const timer = setTimeout(() => { child.kill(); finish(() => reject(new Error('scan timed out'))) }, timeoutMs)
      signal.addEventListener('abort', onAbort)
      child.stdout.setEncoding('utf8')
      child.stdout.on('data', (d: string) => {
        out += d
        const all = [...d.matchAll(/<taskprogress[^>]*percent="([\d.]+)"/g)]
        if (all.length) onProgress(Number(all[all.length - 1][1]))
      })
      child.stderr.setEncoding('utf8')
      child.stderr.on('data', (d: string) => { err += d })
      child.on('error', (e) => finish(() => reject(new Error(`could not start nmap: ${e.message}`))))
      child.on('close', (code) => finish(() => (code === 0 ? resolve(out) : reject(new Error(err.trim().split('\n').pop() || `nmap exited with code ${code}`)))))
    })
}
