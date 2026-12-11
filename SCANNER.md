# VANOS scanner backend (Step 1 of real-world data)

A small local API that runs **nmap** and returns real hosts, ports and service versions.
The React app does not talk to it yet (that is Step 2); you can already test it from PowerShell.

## Setup (Windows)
1. Install nmap (it also installs Npcap):  `winget install Insecure.Nmap`   (or https://nmap.org/download)
2. Close and reopen the terminal, then in the project folder:
   ```powershell
   npm install
   npm run server        # leave this running (API on http://127.0.0.1:8787)
   ```
   The start-up lines tell you the nmap version found and the **allowed scan scopes**.
3. In a second terminal, test it:
   ```powershell
   Invoke-RestMethod http://127.0.0.1:8787/api/health

   $h = @{ 'X-VANOS-Client' = '1' }
   $s = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8787/api/scans -Headers $h -ContentType 'application/json' `
        -Body '{"target":"192.168.1.0/24","profile":"quick"}'      # use YOUR subnet from /api/health "scopes"
   Invoke-RestMethod http://127.0.0.1:8787/api/scans/$($s.id)       # repeat until status is "done"
   Invoke-RestMethod http://127.0.0.1:8787/api/inventory
   ```

## Profiles
| profile  | what it does                                              |
|----------|-----------------------------------------------------------|
| quick    | TCP connect scan, top 20 ports                            |
| standard | top 100 ports + service/version detection (light)         |
| deep     | top 1000 ports + service/version detection                |

All use `-sT` (connect scan), so no administrator rights are needed.

## Safety rules (enforced in code, see server/scope.ts)
- Listens on **127.0.0.1 only**; rejects other Host headers and other websites' Origins; changing calls need `X-VANOS-Client: 1`.
- A target must be a plain IPv4 / CIDR, at most /22 (1,024 addresses), and **inside a subnet this PC is connected to**.
  Public IPs, hostnames, ranges, loopback and multicast are refused. nmap is started without a shell.
- One scan at a time. Every start, end, cancel and rejection is written to `server/data/audit.log`.
- Results are remembered in `server/data/inventory.json` (first seen / last seen per IP).

## Scanning another network (e.g. the university)
Do this **only with written permission** from the network owner (IT / security office). Scanning without it can
break university policy and the law. Once you have it, name the range and confirm:
```powershell
$env:SCAN_ALLOWED_CIDRS = "10.20.0.0/22"
$env:SCAN_PERMISSION_CONFIRMED = "yes"
npm run server
```
Without `SCAN_PERMISSION_CONFIRMED=yes` the extra range is ignored.

## Checks
`npm run verify:server` runs 40 tests without nmap or a network (scope rules, injection attempts, XML parsing, API flow).

## Vulnerability lookup (Step 4)

After a live scan, "Find vulnerabilities" matches each detected software version (nmap's CPE) against:
- NVD (CVE list and CVSS), CISA KEV (actively exploited), FIRST EPSS (exploit probability).

Needs internet. Without a key NVD allows about one lookup per 6 s. A free key makes it ~10x faster:
`$env:NVD_API_KEY="your-key"; npm run server` (request at https://nvd.nist.gov/developers/request-an-api-key).
Results are cached for a week in `server/data/vuln-cache.json`.
Matches are by version only: possible issues, not confirmed. Distro backports can cause false positives. Only hosts with a detected software version are checked, so use the Standard or Deep profile.
