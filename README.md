# TMOS Network Diagnostics (iApps LX)

Network diagnostics UI for **F5 BIG-IP (TMOS)**, installed as an iApps LX RPM.
Authored by Markus Jupe. **For lab / debug use only**. This is a community tool. It is not an F5 product and F5 does not support it.

| Tab | What it does | Tool on the box |
|---|---|---|
| Overview | NTP sync status (ntpd / chronyd, peers, reach, offset), device clock vs. browser, DNS resolvers, available tools | `ntpq`, `chronyc`, REST |
| Quick check | DNS + 4x ICMP + 3x TCP connect + TLS handshake in one run | mixed |
| Ping / MTU | ping with count, interval, size, TTL, TOS, DF; path MTU discovery (DF binary search + tracepath) | `ping`, `tracepath` |
| Latency & jitter | live RTT chart, loss, min/avg/p50/p90/p95/p99/max, jitter (IPDV + RFC 3550), loss bursts, MOS estimate, CSV export; ICMP or TCP handshake probes | `ping`, `perl` |
| Traceroute | ICMP / UDP / TCP SYN, port, max hops, queries, first TTL | `traceroute` |
| DNS | dig with type, TCP, DNSSEC (DO/AD), +trace, NSID; compare up to 8 resolvers | `dig` |
| TCP / HTTP | TCP port test (open / closed / filtered, banner); HTTP(S) timing waterfall (DNS, TCP, TLS, TTFB, transfer), `--resolve` to test a VIP / pool member, proxy | `perl`, `curl` |
| TLS | s_client handshake, SNI, ALPN, STARTTLS, OCSP stapling, version scan TLS 1.0–1.3, chain, cert expiry, hostname check | `openssl` |
| Packet capture | tcpdump on `0.0`, VLANs, interfaces, mgmt; TMM noise `:n` … `:nnnp`; BPF builder; live preview; top talkers; pcap download | `tcpdump` |
| Interfaces & routes | self IPs, VLANs, route domains, Linux interfaces, host/TMM routes, ARP/NDP, interface stats | `ip`, `tmsh` |
| Jobs & files | background jobs and capture files under `/shared/tmp/netdiag` | |

**Source selection:** `auto` (routing table), the management IP, or any self IP. Route domains use `rdexec <rd>`, and targets also accept `host%RD`.

## How it works

- The page runs every command via `POST /mgmt/tm/util/bash` with **the user's own GUI session**, so it needs the Administrator role with bash access. The package grants no extra privileges.
- The worker (`/mgmt/shared/net-diag`) runs no commands. It only registers the Applications LX entry and writes audit lines (`[net-diag][AUDIT]`) to `/var/log/restnoded/restnoded.log`.
- Every input passes a strict whitelist check. Values are single-quoted, and the script is sent base64-encoded, so no shell interpolation of user input is possible.
- Long-running tests run as detached jobs with a watchdog, a size limit (pcap) and SIGINT stop. Jobs survive a page reload and are deleted after 24 h.

## Build

```bash
./build.sh            # runs syntax + unit + worker tests, builds build/TMOS-net-diag-<ver>-1.noarch.rpm
RELEASE=2 ./build.sh  # different release number
```

The RPM uses a gzip payload and only rpmlib dependencies, so it installs with the rpm 4.11 on BIG-IP.

## Install

GUI: **iApps › Package Management LX › Import**. Then open **iApps › Application Services › Applications LX › TMOS Network Diagnostics**, or go straight to `https://<bigip>/iapps/TMOS-net-diag/index.html`.
If the *Package Management LX* menu is missing: `touch /var/config/rest/iapps/enable` (bash).

REST:

```bash
F=TMOS-net-diag-1.0.0-1.noarch.rpm; S=$(stat -c %s $F)
curl -sku admin -H "Content-Type: application/octet-stream" -H "Content-Range: 0-$((S-1))/$S" \
     --data-binary @$F https://<bigip>/mgmt/shared/file-transfer/uploads/$F
curl -sku admin -H "Content-Type: application/json" https://<bigip>/mgmt/shared/iapp/package-management-tasks \
     -d "{\"operation\":\"INSTALL\",\"packageFilePath\":\"/var/config/rest/downloads/$F\"}"
```

## Uninstall

```bash
curl -sku admin -X DELETE https://<bigip>/mgmt/shared/net-diag      # removes the Applications LX entry
curl -sku admin -H "Content-Type: application/json" https://<bigip>/mgmt/shared/iapp/package-management-tasks \
     -d '{"operation":"UNINSTALL","packageName":"TMOS-net-diag-1.0.0-1.noarch"}'
rm -rf /shared/tmp/netdiag                                            # job files / captures (bash)
```

## Tests (off-box)

```bash
node test/unit.js          # validation, parsers, statistics
node test/worker-test.js   # worker with a restnoded mock
node test/local-run.js     # runs the generated scripts with real ping/dig/curl/openssl/tcpdump (root)
node test/mock-bigip.js &  # REST emulation; util/bash executes for real
python3 test/ui-e2e.py     # Playwright click-through of all tabs
```

## Limits

- Appliance mode (no bash) is not supported.
- Tests start on the BIG-IP host and follow host / TMM routing. They do not pass through virtual servers.
- `openssl s_client` cannot bind a source address. The route domain is honored.
- UDP services cannot be checked reliably with a plain connect test.
- Packet captures can contain personal data. Use narrow filters and delete files after the analysis.
