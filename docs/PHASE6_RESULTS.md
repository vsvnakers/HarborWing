# Phase 6 Results — Hysteria2 Tuning, Coexistence, DoH Pooling, Full Geo/Rule-Sets & Resilience

## Current follow-up on Windows x64

Local development only. No release or remote update. Measurements below use
a loopback echo service, the same Mihomo v1.19.20 peer for both clients, one
warmup per client and alternating client order. Each response is checked for
length and content. Throughputs are individual medians. Ratios are medians of
per-round Rust / Mihomo ratios, so the two ways of aggregating need not agree.

| Build / payload | Mode | Rust MiB/s | Mihomo MiB/s | Ratio | Rust wins |
|---|---|---:|---:|---:|---:|
| Initial verification, 8 MiB | Native QUIC | 73.09 | 56.39 | 1.255 | 19/20 |
| Initial verification, 8 MiB | Salamander | 49.88 | 42.17 | 1.182 | 20/20 |
| Original binary rerun, 8 MiB | Native QUIC | 26.36 | 29.04 | 0.862 | 2/20 |
| Original binary rerun, 8 MiB | Salamander | 27.15 | 29.36 | 0.950 | 8/20 |
| With DAT reader, 8 MiB | Native QUIC | 31.58 | 35.50 | 0.897 | 5/20 |
| With DAT reader, 8 MiB | Salamander | 26.82 | 26.39 | 1.069 | 11/20 |
| With DAT reader, 32 MiB | Native QUIC | 26.44 | 27.36 | 0.959 | 3/9 |
| With DAT reader, 32 MiB | Salamander | 26.39 | 32.78 | 0.824 | 2/9 |

The same original binary crossed parity in separate runs. The change in throughput
cannot be attributed to the DAT reader from these measurements. On 32 MiB the
client CPU time per MiB of echo payload was 38.19 vs 47.80 ms and 43.24 vs 63.26 ms
respectively. This counts both directions of work per MiB sent, excludes the peer,
and includes client background activity between trials. Set HW_BENCH_MIB=32 and
HW_BENCH_ROUNDS=9 for sustained tests. Neither loopback run predicts WAN throughput.

A trial moving endpoint receive batching to a separate Tokio worker achieved
26.76 vs 31.49 MiB/s (0.887x) and 28.14 vs 32.97 MiB/s (0.839x) over nine
32 MiB pairs per mode. Client CPU rose to 53.49 and 60.17 ms/MiB. The extra
worker was discarded. Consistent sustained throughput parity remains open.

In the DAT build's 8 MiB half-close trials Rust returned every byte in 3/3 trials.
The reference returned early in 3/3, missing 64,536–184,301 bytes. The Windows
event loop logged a connection reset during teardown. The 32 MiB run without the
half-close probe had no stderr output and no lost UDP datagrams (100 per client).

### Validation scope

- 40 Rust core tests plus one separate OpenSSL-backed DoH test passed.
  Four requests shared one TLS/H2 connection. Three concurrent cold queries in
  a fresh pool also made only one connection. The traffic module passed 1/1.
- Python discovery ran 99 tests with 95 passing and 4 skipped. Both Windows owner
  table APIs returned error 5. No Wintun DLL or elevation was available. Only
  the in-memory TCP/UDP, DNS, Fake-IP and ICMP stack was verified for TUN.
- Local read-only DAT samples indexed 260 IP and 1,432 domain labels. Four
  loopback CONNECT probes matched US, JP, GitHub and Google rules and returned
  HTTP 403. This samples the datasets. It does not certify all entries.
- The download installer was exercised with synthetic responses and a bad
  checksum. The live GitHub download path was not verified here. The editor
  warns when DAT is outside the preview. Unchanged provider content advances
  its timestamp without restarting the proxy.

---

## 1. Earlier Hysteria2 Performance vs Mihomo (15-Round Interleaved Paired Benchmark)

### Optimizations Landed in `native/core/src/hysteria2.rs`
- **Fixed-destination UDP path uses native `quinn-udp` wrapped by `BatchSocket`**:
  - Keeps Windows kernel UDP GSO (`UDP_SEND_MSG_SIZE`) and GRO active.
  - Adds per-segment Salamander salt header (`+8` bytes) while preserving Quinn's segment stride; Quinn clamps a single transmit to at most 10 segments.
  - Replaced per-send `SystemRandom::new()` with `SaltStream` (a keyed BLAKE2b-512 counter PRNG seeded once from OS entropy), removing OS entropy syscall overhead from the send path.
- **Port-hopping path keeps `Hy2UdpSocket`**:
  - Unconnected UDP sends to rotating hop ports, software GRO (up to 32 same-stride datagrams coalesced per `poll_recv`) to overcome Windows `BATCH_SIZE == 1`, and `max_transmit_segments() == 1` because an unconnected hopping socket cannot atomically submit a multi-segment batch.
- **QUIC transport & congestion tuning**:
  - 64 MiB connection receive window, 32 MiB stream receive window, 64 MiB send window, 8 MiB UDP socket buffers.
  - Cubic fallback with `256 KiB` initial window (instead of BBRv1 fallback, which collapsed cwnd on reused pooled QUIC sessions under desktop CPU jitter).
  - `initial_mtu(1350)` + `MtuDiscoveryConfig`, `initial_rtt(100 ms)`, `packet_threshold(5)`, `time_threshold(1.5)`, `AckFrequencyConfig` (`ack_eliciting_threshold = 10`), `send_fairness(false)`, 256 concurrent bidi streams.
  - Datagram send/receive buffers 4 MiB, keep-alive 10 s, idle timeout 60 s.

### Final Results (`build/bench_final.jsonl`, 15 Interleaved Rounds, 8 MiB Echo Streams)

| Scenario | HarborWing Core (Rust) | Mihomo v1.19.20 | Paired Ratio / Delta |
|---|---:|---:|---|
| Hysteria2 Plain TCP (8 MiB, 15 rounds) | **70.98 MiB/s** median (15/15 wins) | 61.38 MiB/s median | **1.166× paired ratio median** |
| Hysteria2 Salamander TCP (8 MiB, 15 rounds) | **58.93 MiB/s** median (13/15 wins) | 51.37 MiB/s median | **1.161× paired ratio median** |
| Hysteria2 Salamander UDP (100 packets) | **0.611 ms** median, **0.738 ms** p95, 0 lost | 0.640 ms median, 0.786 ms p95, 0 lost | **-4.5% median, -6.1% p95** |
| Hysteria2 Half-Close Integrity (8 MiB × 3) | **3/3 complete, 0 B lost** | 0/3 complete (missing 104,445 / 50,810 / 222,568 B) | Rust preserves full tail after `FIN` |
| Working Set / Private Memory — Plain | **9.89 / 2.90 MiB** | 29.20 / 27.24 MiB | **-66% WS / -89% private RAM** |
| Working Set / Private Memory — Salamander | **9.88 / 3.32 MiB** | 29.71 / 26.88 MiB | **-67% WS / -88% private RAM** |
| Kernel Binary Size | **4.27 MiB** | 33.02 MiB | **-87.1% size** |

Run-to-run note: an earlier 15-round run of the same optimized build (`build/bench_opt1.jsonl`) measured Plain **73.27 vs 58.00 MiB/s (15/15 wins, 1.222×)** and Salamander **55.83 vs 49.11 MiB/s (14/15 wins, 1.200×)**. Absolute throughput varies with desktop load; the paired ratio stayed >1.16× in both runs.

Reproduce:

```powershell
$env:PYTHONPATH="src;tests"; $env:HW_BENCH_ROUNDS=15
python tests/compare_phase4.py --hy2-only --half-close > build/bench_final.jsonl
```

---

## 2. Multi-Proxy Coexistence & System Proxy Ownership (`src/bridge.py`, `src/inherit.py`, `src/service.py`)

### Behavior
1. **Low priority by default**: HarborWing starts in `follow` mode and never writes the Windows proxy registry; it inherits the active WinINET manual proxy and chains through it.
2. **Port auto-avoidance in all modes**: `inherit.available_port()` probes `127.0.0.1:<port>` with a real bind test and skips blocked ports (local node upstream ports, management port, active DNS port). Local/system/follow modes all shift to a free port when the preferred port is occupied (e.g. another proxy on `7890`), except a port already owned by HarborWing's own running listener during reload. `state.portShifted` now reflects this in every mode, and the UI/log shows the shifted port.
3. **System proxy ownership guard**: `bridge.system_on()` refuses to overwrite an already-active manual proxy (`ProxyEnable=1` with non-empty `ProxyServer`) and raises a clear error, leaving the other program's settings untouched. It also still blocks PAC configurations and missing/lost backups.
4. **Exit restore preserves foreign edits**: `bridge.restore()` restores the exact prior registry values only if HarborWing's values are still present; if another program changed the proxy while HarborWing was running, it preserves the foreign value, moves the backup to `wininet-conflict.json`, and raises instead of clobbering it.
5. **System bypass fixes retained**: `*domain` → `DOMAIN-SUFFIX`, `*keyword*` → `DOMAIN-KEYWORD`, partial IPv4 `172.2*` → RFC 1918 `172.20.0.0`–`172.29.255.255` (never Google `172.217.0.0/16`), `<local>`, env proxy fallback, and one-click `importSystem`.
6. **Tests added**: `test_system_proxy_ownership_guard_and_restore_conflict`, `test_live_port_conflict_auto_avoid_and_direct_proxy`.

### Coexistence checks

The regression suite holds a TCP port open, starts the core on an alternate port and
verifies a loopback HTTP response. A second test reserves only UDP. WinINET and PAC
ownership conflicts are simulated, leaving the real registry unchanged.
When another application owns WinINET, the service keeps its local listener active.
Only the active port changes. The saved preference remains unchanged.

## 3. DoH HTTP/2 Connection Reuse, Full Geo DB & Remote Rule-Sets

### DoH HTTP/2 Connection Pool (`native/core/src/dns.rs`)
- `DohPool` now stores `PooledConn { id, sender }` per `(host, port, outbound_if)` and uses a per-slot async mutex for **single-flight cold start**: concurrent cold DNS queries share one dial + TLS + HTTP/2 handshake instead of racing to open separate connections.
- Stale-connection eviction compares the connection generation `id`, so a failed fast-path connection only clears its own cached entry; the exchange retries up to 4 attempts (evict → single-flight redial).
- Verified by two tests:
  - `doh_pool_reuses_single_h2_connection` (in-memory H2 mock): sequential + concurrent queries reuse one H2 connection.
  - `doh_tls_loopback_pool_reuses_single_tls_h2_connection` (real TCP + real rustls TLS 1.3 with ALPN `h2` + h2 server, generated via OpenSSL CLI): 2 sequential + 2 concurrent queries reuse **1 TLS/H2 connection** (`connects=1`, `served=4`); a second pool with 3 concurrent cold-start queries dials **exactly one additional connection** (`connects=2`, `served=7`). Passed with:
    ```powershell
    cd native/core
    cargo test --locked --release --target-dir ../../build/rust -- --ignored doh_tls_loopback_pool_reuses_single_tls_h2_connection
    ```

### Full GeoIP / GeoSite Database (`native/core/src/geo.rs`, `src/geodata.py`, `src/filters.py`)
- Expanded to **5 databases** with external files under `%LOCALAPPDATA%\HarborWing\geo` and built-in compact fallbacks:
  - `geoip_cn` (`HARBORWING_GEOIP_CN`) — China IPv4/IPv6 CIDRs
  - `geosite_cn` (`HARBORWING_GEOSITE_CN`) — China/direct domains
  - `geosite_ads` (`HARBORWING_GEOSITE_ADS`) — ads/tracker domains
  - `geosite_proxy` (`HARBORWING_GEOSITE_PROXY`) — international/proxy domains (`geolocation-!cn` / `proxy`)
  - `geosite_gfw` (`HARBORWING_GEOSITE_GFW`) — GFW-blocked domains (`gfw`)
- Rust `GeoSiteTag` supports `cn`/`direct`, `private`, `geolocation-!cn`/`!cn`/`not-cn`, `proxy`, `gfw`, `ads`, `openai`, `gemini`, `claude`, `ai`. Python `filters.py` accepts and previews `geosite:gfw`, `geosite:proxy`, `geosite:direct`.
- Live verification: custom external files loaded by the Rust core blocked matching hosts with `403` (`test_live_external_geo_database_loading`); full download pipeline through the local proxy wrote all five files in an isolated temp directory with counts: `geoip_cn=5404`, `geosite_cn=108093`, `geosite_ads=217884`, `geosite_proxy=26908`, `geosite_gfw=4497`, all installed.

### Full DAT support

The optional full database button downloads both DAT files and their SHA-256
sidecars from the [upstream release](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest).
Both downloads must pass digest and group-index checks before installation.
The checksum detects corruption and version mismatches. It comes from the same
publisher as the data. No third-party data is embedded in the executable.

Place geoip.dat and geosite.dat in the application geo directory for offline use,
or set HARBORWING_IP_DAT and HARBORWING_SITE_DAT to read-only external sources.
Restart the Rust core after manual changes. The runtime indexes the files once,
compiles referenced groups on demand, and gives same-name DAT groups precedence.
Examples include `BLOCK geosite:github` and `DIRECT geoip:jp`.
Supported entries include IPv4/IPv6 CIDRs, keywords, regular expressions compatible
with the Rust engine, domain suffixes and exact hosts. Attribute subselectors and
MMDB are outside this implementation. The editor preview uses built-in sample data.

### Remote Rule-Set Providers & 24 h Auto Refresh (`src/geodata.py`, `src/service.py`)
- `ruleSource` supports `add` / `refresh` / `toggle` / `auto` / `remove`, YAML `payload:` and plain rule lists, cached locally and compiled ahead of user rules.
- Each refresh stages a separate cache file. On failure the previous configuration can still reload the prior cache. System mode permits rule refresh while subscription refresh remains paused.
- Refresh scheduling is centralized in `Service.refresh_due(now)`: enabled providers with `auto=True` are due after 24 h (subscriptions remain 6 h); the background loop checks every 900 s and executes due commands.
- Verified by `test_rule_source_24h_auto_refresh_schedule_and_execution`: injected timestamps confirm no refresh before 24 h, skipped when disabled or `auto=False`, exact refresh command at 24 h + 60 s, and executing the scheduled command updates the cached payload and `updated` timestamp with `refresh_due()` clearing afterwards. **No real 24-hour wall-clock wait was performed.**
- Live remote fetch check (through the local proxy, not direct GitHub access): `fetch_ruleset` on Loyalsoldier `gfw.txt` returned `4497` rules, `0` skipped, e.g. `DIRECT 000webhost.com`.

---

## 4. Prior Windows verification (earlier session)

| Capability | Host Status | Result |
|---|---|---|
| Windows Process Table (`GetExtendedTcpTable` / `GetExtendedUdpTable`) | `process: true` | ✅ **Live E2E verified**: `PROCESS-NAME` REJECT blocked the live Python test connection (`403`); DIRECT allowed traffic and connections API reported `metadata.process`; rule precedence (`geosite:ads` block before `DIRECT proc:`) and explicit process-to-node routing (`PROXY proc:python.exe` forwarded to the selected HTTP node and echoed data, connections row `rule=PROCESS-NAME`) all pass in `test_phase4.py` / `test_phase6.py`. Preflight refuses startup when process rules are configured but the process table is unavailable. |
| Native Windows System Tray / Desktop UI (`tests/check_ui.py`) | Real desktop session | ✅ Passed: Tk UI flows, rule editor, monitor table, and tray callback; `Tray callback passed, registration: True`. |
| Windows Wintun TUN Driver | `windows: true`, `driver: false`, `admin: false`, `process: true` | 🟡 **Not elevated and no Wintun DLL in this session** — `tests/check_tun_windows.py` prints the capability status; `--isolated-vm` raises `RuntimeError: Need Windows admin and a trusted Wintun DLL`. Rust TUN stack unit tests (`tun_stack_end_to_end_tcp_udp_dns_fakeip_icmp`, `tun_stack_ipv6_icmpv6_udp_and_tcp`, checksum tests) pass; real Wintun virtual NIC validation remains pending. |

### Manual TUN Verification Steps (Isolated Test VM Only)
Do **not** run this on a daily-use machine because it creates a virtual adapter and assigns a test address; it never installs default routes or changes the system proxy.

1. Open an **Administrator** PowerShell in an isolated test VM.
2. Obtain a trusted `wintun.dll` and point `HARBORWING_WINTUN` to its absolute path.
3. Run:
   ```powershell
   $env:PYTHONPATH="$PWD\src;$PWD\tests"
   $env:HARBORWING_WINTUN=".\wintun.dll"
   python tests/check_tun_windows.py --isolated-vm
   ```
4. Expected: capability JSON shows `"windows": true, "driver": true, "admin": true`, then `PASS: Wintun adapter, on-link DNS, Fake-IP and address teardown`. The adapter and test address are removed in `finally`.

---

## 5. Verification Summary & Soak Runner

- **Rust unit tests**: **39 passed, 0 failed** (1 ignored by default) in release mode. The ignored `doh_tls_loopback_pool_reuses_single_tls_h2_connection` was run explicitly with `-- --ignored` and **passed** (OpenSSL CLI available).
- **Python unit & integration tests**: **96/96 passed** (`python -m unittest discover -s tests -v`).
- **Frontend checks**: `tests/check_ui.py` passed (tray registration/callback True); `node tests/test_lab.js` PASS (27 combinations, step controls, playback, DNS, layers, latency); `node tests/test_mobile.js` PASS.
- **Short soak after final changes (`tests/soak_24h.py --seconds 30 --pause 1`)**: **19 rounds / 30.8 s**, **76/76 requests succeeded, 0 failures**, **3 hard-upstream outage cycles all recovered (12/12 fallback)**, **peak private memory 2.20 MiB**, **0 rounds with leaked active connections** (`build/soak_final.jsonl`).
- **Full 24-Hour Unattended Soak Command**:
  ```powershell
  $env:PYTHONPATH='src;tests'; python tests/soak_24h.py --hours 24 --pause 5 --out build/soak24h.jsonl
  ```

### Known Remaining Gaps
- Real Wintun TUN activation requires Administrator privileges + a trusted `wintun.dll` (not available in this session).
- The 24-hour rule-set refresh timer was verified with injected timestamps + execution, not by waiting 24 wall-clock hours; real remote downloads were verified through the local proxy because direct `raw.githubusercontent.com` access is blocked in this environment.
