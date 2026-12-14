# LXTools Network Diagnostics (iApps LX)

Network diagnostics UI for **F5 BIG-IP (TMOS)**, installed as an iApps LX RPM. It runs ping, path MTU, latency and jitter, traceroute, DNS, TCP/HTTP and TLS checks, and NTP status directly on the BIG-IP.

## About

- **Name:** LXTools Network Diagnostics
- **Subtitle:** Network diagnostics
- **Package:** `lxtools-network-diagnostics` (iApps LX, `/var/config/rest/iapps/lxtools-network-diagnostics`)
- **REST endpoint:** `/mgmt/shared/lxtools/network-diagnostics`
- **Topics:** `lxtools`, `f5`, `big-ip`, `iapps-lx`, `net-diag`

Authored by Markus Jupe. **For lab / debug use only.** This is a community tool. It is not an F5 product and F5 does not support it.

> **Disclaimer:** Independent community project. Not affiliated with, endorsed or supported by F5, Inc. BIG-IP®, TMOS®, iApps®, iRules® are trademarks of F5, Inc.

Current release: **1.0.0-11** (see [Releases](https://github.com/markusjupe/lxtools-network-diagnostics/releases)).

| Tab | What it does | Tool on the box |
|---|---|---|
| Overview | Device (hostname, version, clock vs. browser), DNS resolvers, available tools, activity log | `tmsh`, REST |
| Quick check | DNS + 4x ICMP + 3x TCP connect + TLS handshake in one run | mixed |
| Ping / MTU | ping with count, interval, size, TTL, TOS, DF; path MTU discovery (DF binary search + tracepath) | `ping`, `tracepath` |
| Latency & jitter | live RTT chart, loss, min/avg/p50/p90/p95/p99/max, jitter (IPDV + RFC 3550), loss bursts, MOS estimate, CSV export; ICMP or TCP handshake probes | `ping`, `perl` |
| Traceroute | ICMP / UDP / TCP SYN, port, max hops, queries, first TTL | `traceroute` |
| DNS | dig with type, TCP, DNSSEC (DO/AD), +trace, NSID; compare up to 8 resolvers | `dig` |
| TCP / HTTP | TCP port test (open / closed / filtered, banner); HTTP(S) timing waterfall (DNS, TCP, TLS, TTFB, transfer), `--resolve` to test a VIP / pool member, proxy | `perl`, `curl` |
| TLS | s_client handshake, SNI, ALPN, STARTTLS, OCSP stapling, version scan TLS 1.0–1.3, chain, cert expiry, hostname check | `openssl` |
| Interfaces & routes | self IPs, VLANs, route domains, Linux interfaces, host/TMM routes, ARP/NDP, neighbors, interface stats | `ip`, `tmsh` |
| Time sync | NTP status from ntpd or chronyd: selected peer, reach, offset, stratum; "synchronizing" while the first clock update is pending | `ntpq`, `chronyc` |
| Jobs & files | background jobs and their output under `/shared/tmp/lxtools-network-diagnostics` | |
| Info | About, how the page runs commands, input validation | |

**Source selection:** `auto` (routing table), the management IP, or any self IP. Route domains use `rdexec <rd>`, and targets also accept `host%RD`.

## Screenshots

Taken on a BIG-IP 21.1 lab system against public targets (`1.1.1.1`, `one.one.one.one`, `f5.com`) and the device itself.

### Overview
Device information, DNS resolvers, the tools that are present on the box and the activity log.

![Overview](docs/screenshots/01-overview.png)

### Quick check
One run that covers DNS, ICMP, TCP and TLS, with a card per check.

![Quick check](docs/screenshots/02-quick-check.png)

### Ping / MTU
ICMP echo with a per-reply table and summary. The Mode switch selects path MTU discovery.

![Ping](docs/screenshots/03-ping.png)

### Path MTU discovery
DF binary search for the largest packet that passes, followed by tracepath output.

![Path MTU](docs/screenshots/04-path-mtu.png)

### Latency & jitter
Live RTT chart with average and p95 lines (lost probes are marked in red), the distribution histogram, percentiles and the statistics cards.

![Latency and jitter](docs/screenshots/05-latency-jitter.png)

### Traceroute
Hop table with the probe RTTs per hop.

![Traceroute](docs/screenshots/06-traceroute.png)

### DNS
The BIG-IP resolver and public resolvers in one comparison table. A note states whether all servers return the same answer; otherwise the differing answers are highlighted.

![DNS](docs/screenshots/07-dns.png)

### TCP / HTTP
Port results (open, closed, filtered) on the left, HTTP(S) timing waterfall on the right.

![TCP and HTTP](docs/screenshots/08-tcp-http.png)

### TLS
Handshake result with the negotiated protocol, cipher, certificate chain and expiry.

![TLS](docs/screenshots/09-tls.png)

### Interfaces & routes
Self IPs, VLANs with route domains, Linux interfaces, and the selected route view (here: host routes).

![Interfaces and routes](docs/screenshots/10-interfaces-routes.png)

### Time sync
NTP status in its own tab: badge, status cards (stratum, offset, jitter), the configured servers, and the peer table from `ntpq -pn`. The state is "synced", "synchronizing" (a peer is selected but the first clock update is pending) or "NOT synced". Notes explain the cases, for example a free-running local clock (`.LOCL.`) as the only reference.

![Time sync](docs/screenshots/11-time-sync.png)

### Jobs & files
Background jobs with their state, start time and output files. Finished jobs can be deleted in one step.

![Jobs and files](docs/screenshots/12-jobs-files.png)

### Info
About the tool, how commands run on the device, and the input validation rules.

![Info](docs/screenshots/13-info.png)

## How it works

- The page runs every command via `POST /mgmt/tm/util/bash` with **the user's own GUI session**, so it needs the Administrator role with bash access. The package grants no extra privileges.
- The worker (`/mgmt/shared/lxtools/network-diagnostics`) runs no commands. It only registers the Applications LX entry and writes audit lines (`[lxtools-network-diagnostics][AUDIT]`) to `/var/log/restnoded/restnoded.log`.
- Every input passes a strict whitelist check. Values are single-quoted, and the script is sent base64-encoded, so no shell interpolation of user input is possible.
- Long-running tests run as detached jobs with a watchdog and SIGINT stop. Jobs survive a page reload and are deleted after 24 h.

## Build

```bash
./build.sh            # runs syntax + unit + worker tests, builds build/lxtools-network-diagnostics-<ver>-<release>.noarch.rpm
RELEASE=10 ./build.sh # different release number
```

The RPM uses a gzip payload and only rpmlib dependencies, so it installs with the rpm 4.11 on BIG-IP.

On the BIG-IP, `rpmbuild` may find its database read-only. Use a separate home with `%_dbpath` set to a writable path under `/shared/tmp`.

## Install

### Install via the GUI

1. Get the RPM (`dist/lxtools-network-diagnostics-1.0.0-11.noarch.rpm` in this repository) and check its SHA-256 against the value in the commit message of the release.
2. Log in to the BIG-IP Configuration utility as an administrator.
3. Go to **iApps › Package Management LX**.
4. Click **Import**, choose the `.rpm` file and start the import.
5. Wait until the package is listed with status **READY**. Installing can take a few seconds.
6. Open **iApps › Application Services › Applications LX › LXTools Network Diagnostics**. Or go straight to `https://<bigip>/iapps/lxtools-network-diagnostics/index.html`.

If the *Package Management LX* menu is missing, enable it once from bash: `touch /var/config/rest/iapps/enable`.

To check the SHA-256 on Windows: `certutil -hashfile lxtools-network-diagnostics-1.0.0-11.noarch.rpm SHA256`.
On Linux or macOS: `sha256sum lxtools-network-diagnostics-1.0.0-11.noarch.rpm`.

### Install via REST

```bash
F=lxtools-network-diagnostics-1.0.0-11.noarch.rpm; S=$(stat -c %s $F)
curl -sku admin -H "Content-Type: application/octet-stream" -H "Content-Range: 0-$((S-1))/$S" \
     --data-binary @$F https://<bigip>/mgmt/shared/file-transfer/uploads/$F
curl -sku admin -H "Content-Type: application/json" https://<bigip>/mgmt/shared/iapp/package-management-tasks \
     -d "{\"operation\":\"INSTALL\",\"packageFilePath\":\"/var/config/rest/downloads/$F\"}"
```

Check the SHA-256 of the RPM before installing (see above).

## Uninstall

```bash
curl -sku admin -X DELETE https://<bigip>/mgmt/shared/lxtools/network-diagnostics      # removes the Applications LX entry
curl -sku admin -H "Content-Type: application/json" https://<bigip>/mgmt/shared/iapp/package-management-tasks \
     -d '{"operation":"UNINSTALL","packageName":"lxtools-network-diagnostics-1.0.0-11.noarch"}'
rm -rf /shared/tmp/lxtools-network-diagnostics                                            # job files (bash)
```

## Tests (off-box)

```bash
node test/unit.js          # validation, parsers, statistics, NTP verdicts
node test/worker-test.js   # worker with a restnoded mock
node test/local-run.js     # runs the generated scripts with real ping/dig/curl/openssl (root)
node test/mock-bigip.js    # REST emulation; util/bash executes for real
python3 test/ui-e2e.py     # Playwright click-through of all tabs
```

## Limits

- Appliance mode (no bash) is not supported.
- Tests start on the BIG-IP host and follow host / TMM routing. They do not pass through virtual servers.
- `openssl s_client` cannot bind a source address. The route domain is honored.
- UDP services cannot be checked reliably with a plain connect test.
- Time sync reads the state that ntpd or chronyd reports. It does not measure the clock against an independent reference.
