# 🛡️ GKI-Tether-Shield Changelog

## Version 4.4.1
* **Phone DNS Fixed with `DOH_LOCAL`**: With **Also encrypt this phone's DNS** on, the proxy answered the phone's own lookups from the wrong address, so apps and browsers dropped every answer and nothing new would resolve (apps with open connections, like YouTube, kept working). Answers now come from the address that was asked.
* **Private DNS Note**: When Android's Private DNS is set to a provider host name, the WebUI says the phone's lookups go there and skip `DOH_LOCAL`. `ttlshield status` reports `private_dns_mode` and `private_dns_host`.
* **New Install Screen**: The installer no longer prints a second title box under the one the root manager shows, so the module's name and author appear once. Instead it draws a shield and says hello in 3D letters in Turkish, English, Spanish, Italian, German, French, Russian and Hindi, a line at a time, with a short pause after each install step (both skipped when flashing from recovery).

## Version 4.4
* **Keep Apps' Handshakes Unsplit**: `SPLIT_EXCLUDE_APPS` lists apps whose web handshakes are never split, for servers that refuse a split TLS handshake. İşCep is excluded by default. The WebUI has an app picker for it, with search and app icons.
* **Encrypted DNS for the Phone Itself**: `DOH_LOCAL` sends the phone's own DNS through the DoH proxy too, not only the hotspot clients'.
* **Fewer Dropped Connections**: Handshake splitting and decoys now skip segments that open or close a connection (TCP Fast Open, FIN), which they used to break. Idle tethered connections keep the kernel's connection-tracking timeouts instead of losing their NAT entry after 2 hours (TCP) or 60 seconds (UDP).
* **Fair Queueing on Hotspot Links Only**: `fq_codel` no longer runs on the mobile-data connection, where the modem's uplink stalls made it drop packets that were fine. Hotspot links keep it.
* **IPv6 and VoLTE Safe**: Both TTL engines leave Neighbor Discovery (hop limit 255) and hop-limit-1 traffic as they are, so the carrier's router keeps answering on IPv6 connections such as IMS.
* **Faster DNS Failures**: When no DNS upstream answers, clients get an immediate SERVFAIL instead of waiting for their own timeout.
* **Split Failure Counter**: `ttlshield status` reports `split_send_errors`, handshake pieces the kernel refused to send.

## Version 4.3
* **More TLS Desync Options**: Split TLS handshakes at custom positions, including within the SNI, send pieces out of order, and optionally block QUIC so browsers use TCP splitting.
* **Configurable Fake Packets**: Optionally send a decoy handshake before the real one, with configurable host name, TTL and fooling methods.
* **Turkish UI and Safety Warnings**: Added Turkish translations and warnings for settings that can disrupt connections.

## Version 4.2
* **Fair Queueing on Mobile Data, Hotspot or Not**: `fq_codel` (Bufferbloat QoS) now runs on the phone's mobile-data connection all the time, not only while the hotspot is on, so games, calls and browsing on the phone itself stay smooth during big downloads. It follows the connection when it changes (e.g. after a reboot or a SIM switch). Wi-Fi as the phone's own connection is left alone.
* **Safer on Multi-Queue Modems**: On connections with several transmit queues, each queue gets its own `fq_codel` instead of one queue replacing them all, so the modem's flow control keeps working.

## Version 4.1
* **Engine Picked at Install**: Every install and update now tests whether your phone can run the in-kernel (eBPF) TTL engine and switches to it if so, or to NFQUEUE if not. The installer log shows the result and, if eBPF isn't available, why. The test never touches your real network. You can still change the engine afterwards; the next update tests again.
* **Self-Test Command**: `ttlshield ebpf-selftest` runs the same check at any time (`ok`, or the reason it can't run).
* **Cleaner Updates**: Installing an update no longer starts a second copy of the service next to the running one (which caused "address already in use" errors until the next reboot). The installed version keeps running until you reboot, and a disabled module stays off.

## Version 4.0
* **In-Kernel TTL Engine (eBPF)**: New `TTL_ENGINE=ebpf` option (or the TTL engine switch in the dashboard). A small eBPF program fixes TTL / hop limit inside the kernel on every mobile-data interface, so forwarded traffic no longer makes a round trip through the daemon: faster, and easier on the CPU and battery when sharing a fast connection. Off by default; NFQUEUE stays the default.
* **Offloaded Hotspot Traffic Covered**: Android's tethering offload sends hotspot packets past iptables, so NFQUEUE never sees them. The eBPF engine fixes their TTL too.
* **Safe Fallback**: If your phone doesn't allow eBPF, the shield keeps using NFQUEUE and the dashboard shows why. Switching engines never leaves a gap in TTL fixing.
* **Splitting Unchanged**: Web handshake splitting still runs in the daemon; with eBPF on, only those first packets of each web connection go through it.

## Version 3.8
* **WebUI Button Fixed**: The KernelSU / APatch / MMRL WebUI button now shows live stats and saves settings (it previously could not reach the service).
* **Companion App Rebuilt**: Built from source; it now verifies it is talking to the real service before showing anything, pauses when in the background, opens links in your browser, and only uses plain HTTP for the local dashboard. Updates reinstall it automatically if needed.
* **Command Line**: `ttlshield config get` and `ttlshield config set '<json>'` read and change settings from a root shell.
* **New Dashboard**: Redesigned as a "plan sheet" that shows what the shield is doing right now: packets disguised, handshakes split, encrypted DNS, cache hits, HTTP/3 and fair queueing. Every setting has a "What it does" note explaining how it works and when to change it. Fully offline: fonts and styles ship inside the module.
* **Smarter Splitting**: The TLS / HTTP handshake is now cut inside the server name itself (`SPLIT_MODE=auto`, default), so no packet carries the whole name. `SPLIT_MODE=fixed` keeps the old fixed-byte split. IPv6 web connections are split too.
* **Optional HTTP/3 Block**: `BLOCK_QUIC=1` rejects QUIC (UDP 443) so browsers fall back to TCP, where splitting works. Off by default.
* **DNS Visibility**: The dashboard and API now count lookups that went out unencrypted (DoH fallback or DoH off) and flag DNS as degraded while the provider is unreachable.
* **DNS Cache Fix**: Cached answers now report their remaining lifetime instead of the original one.
* **Security**: The dashboard page itself is authenticated, not just the server behind it.

## Version 3.7
* **Every Chipset**: TTL fixing no longer depends on Qualcomm `rmnet` interface names; MediaTek, Exynos, Tensor, Unisoc and 464XLAT (CLAT) connections are covered too.
* **Settings Kept on Update**: Your configuration now survives module updates. (Updating from 3.5 to 3.6 reset it once; please re-apply your settings if needed.)
* **Self-Healing Daemon**: A watchdog restarts the daemon if it stops, and errors are logged to `daemon.log` (`ttlshield log`).
* **Live Settings**: `TARGET_TTL` and `QUEUE_NUM` are now applied to the firewall rules, and edits to `config.conf` take effect within seconds without a reboot.
* **Security**: Only the companion app (or root / ADB) can change settings; the update banner only accepts this project's release links; the DNS proxy accepts hotspot clients only, on any chipset.
* **IPv6 DNS**: Tethered clients' IPv6 DNS queries are now encrypted through the DoH proxy as well.
* **Smarter DNS Cache**: Honors record lifetimes, never caches failures, and merges identical lookups.
* **Battery**: No more stats file written every 3 seconds; the dashboard stops polling when hidden. `ttlshield status` now shows live numbers.
* **Fixed**: Thread-safety of settings shared between the packet workers and the dashboard.

## Version 3.6
* **Security**: DNS-over-HTTPS now verifies TLS certificates; the WebUI config API rejects cross-site requests, DNS rebinding and config injection; the DNS proxy is no longer reachable from the cellular network; stats moved out of the shell-writable `/data/local/tmp`.
* **Stability**: Malformed packets from hotspot clients can no longer crash the daemon.
* **IPv6 Hop Limit Fix**: Tethered IPv6 traffic is now normalized to hop limit 64.
* **Faster Packet Processing**: Four parallel NFQUEUE workers, fail-open queues, and only the first packets of each web connection go through DPI splitting.
* **Working Toggles**: Bufferbloat QoS, Wi-Fi power-save lock and TCP low-latency settings now take effect within seconds; the QoS loop no longer resets interface queues every 5 seconds.
* **DNS with DoH Off**: Turning DoH off now falls back to plain DNS instead of breaking name resolution for tethered clients.
* **Renamed Daemon**: The daemon binary is now `tether_shield`; old `nfqttl` processes and rules are cleaned up automatically on update.

## Version 3.5
* **HyperOS / MIUI Action Button Launch**: Automatically grants background activity pop-up permissions (`OP_BACKGROUND_START_ACTIVITY` via `cmd appops`) so the native manager opens reliably on Xiaomi and Redmi devices.
* **Dual Asset Release Support**: Packages both `GKI_Tether_Shield_v*.zip` and `GKI_Hotspot_Shield_v*.zip` for backward and forward compatibility.
* **Dynamic Module Path Detection**: Daemon and CLI scripts seamlessly adapt whether the module is installed under `/data/adb/modules/gki_hotspot_shield` or legacy `/data/adb/modules/nfqttl`.
* **Isolated NFQUEUE Web Ports**: BitTorrent and high-throughput P2P packets stay 100% in-kernel, preventing TCP split data corruption.
* **Transparent DoH DNS Fallback**: Automatic UDP fallback to prevent connectivity drops if upstream encrypted DNS times out.
* **Auto-Update Support**: Added native `updateJson` specification for automatic update notifications and 1-click upgrades in Magisk, KernelSU, APatch, and MMRL.

## Version 3.4
* **Selective In-Kernel Port Matching**: Routed ports 80/443 to NFQUEUE for GoodbyeDPI SNI splitting while keeping non-web traffic in-kernel.

## Version 3.3
* **Native Zero-Icon Companion Manager**: Introduced lightweight Android manager APK launched exclusively via the Magisk Action button without cluttering the app drawer.

## Version 3.2
* **BitTorrent Stability Fix**: Fixed port 53545 tracker loop and selective TTL filtering.

## Version 3.1
* **Encrypted DNS-over-HTTPS**: Implemented in-memory caching DoH proxy supporting Cloudflare, Quad9, Google, and AdGuard.

## Version 3.0
* **Initial GKI Architecture**: Pure Go daemon leveraging Netfilter Queue for real-time TTL=64 normalization and anti-bufferbloat QoS on Android 12+.
