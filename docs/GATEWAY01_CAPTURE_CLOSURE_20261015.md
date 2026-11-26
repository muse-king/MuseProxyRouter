# Gateway 01 preparation and capture boundary

Status: BLOCKED for production traffic capture. The single-upstream source change is verified; no Router deployment or host capture was performed.

## Completed

- Established a project-local Git repository, preserving the existing V2.2.0 source. Parent workspace and other projects are excluded.
- Added exclusions for credentials, private keys, DPAPI files, local runtime configurations, logs, captures, dumps, driver installation files and generated artifacts.
- Changed the Xray SOCKS outbound and credential importer to 192.168.170.10:15335. The local HTTP inbound remains 127.0.0.1:20808. No DIRECT fallback outbound was added.
- DPAPI payloads now carry a version and endpoint binding. Legacy unbound credentials and imports for the retired .134 endpoint are rejected; existing stored secrets are never overwritten.
- Release build: zero warnings/errors. Regression: 280/280, including old-upstream rejection, legacy encrypted-credential rejection, current-user DPAPI round trip, no-direct-outbound and Gateway01 anti-loop checks. These are offline/local fixture tests, not real application proxy acceptance.

Evidence: ignored artifacts/gateway01-closure-build/build.log, regression.json, regression.log and layer-capability.json. No production credentials were retrieved.

## Blocking safety boundary

The existing NETWORK-layer redirect engine associates process identity only after packet capture. WinDivert NETWORK has no processId filter; SOCKET has process identity but cannot inject modified socket events. Native WinDivertHelperCompileFilter confirmed that `processId == 1234` is rejected at NETWORK and accepted at SOCKET. This helper call opens no capture handle and loads no driver.

Official capability reference: https://github.com/basil00/WinDivert/blob/v2.2.2/doc/windivert.html (layers and filter language).

Therefore simply connecting the current production provider and deleting its ExactTestScope gate would restore broad capture. Unselected applications would enter the same user-mode queue. Updating filters after observing sockets also needs a proven first-packet and process-reuse boundary; no such mechanism exists in this source. This finding does not claim that every possible WinDivert design is impossible, only that the existing implementation cannot meet the requested exclusive capture and fail-closed guarantees by wiring its startup entry.

Current fallback behavior further prevents a full-application guarantee: preexisting connections remain direct, unidentified flows can be passed through, and the capture path is IPv4 TCP only. UDP/QUIC, IPv6 and system DNS are outside its protection. Gateway's UDP support does not supply Router-side capture support.

## Driver and recovery

Prior current-host checks found no WinDivert service (1060) or service registry entry. The existing signed WinDivert64.sys file in sibling Muse Proxy Router/native matches pinned SHA256 8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2. Loading is not yet tested. No UAC request, service creation or security-policy change was made because installing the driver would not resolve the capture boundary above.

The existing independent recovery path is qualified for bounded test instances. Its real prior trial acknowledged native close and cleanup but did not prove real forwarding. No new claim is made for persistent application capture, crash recovery or stop-time restoration.

## Next decision

The strict requirement that unrelated programs never enter capture needs a process-aware interception design with a verified first-packet boundary. Alternatively, accepting shared NETWORK capture with prompt reinjection of unmatched traffic changes that requirement and still requires explicit live safety qualification. Neither design change was silently chosen. Existing fixture-only gates remain in place.

Source rollback is Git-based; preserve the baseline and revert the Gateway01 preparation commit if needed. No running components, production settings, credentials, routes, DNS, firewall rules, driver state or server configuration were changed. No Git push or WSL.
