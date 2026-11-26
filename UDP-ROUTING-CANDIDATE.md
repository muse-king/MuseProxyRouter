# IPv4 UDP routing candidate

Base: a2142c182b0be08dd841ca040208ee75659f4429. The existing STRICT identity and bounded Accept10054 recovery remain in place. The dark UI and dynamic Gateway catalog are retained.

## Data path

TCP continues through the existing Xray HTTP CONNECT path. IPv4 UDP uses one authenticated SOCKS5 UDP ASSOCIATE per process/endpoint/destination flow directly to the selected Gateway. It reuses the existing runtime DPAPI credential binding; no credentials are persisted in packet configuration. Chrome and Edge select their configured catalog line, rather than hard-coded addresses. An unavailable line rejects its UDP requests; there is no DIRECT fallback.

Each UDP send and return rechecks process PID, creation time and image path with fresh endpoint ownership. Multiple distinct owners of a shared local UDP port are ambiguous and rejected. Unknown owners reject only that flow. Verified unconfigured applications remain DIRECT; existing explicit control exceptions prevent Router/managed-Xray recursion.

The relay must belong to the configured Gateway. A connected UDP socket pins its IP and port; returned target tuples must match the original flow. Replies are reconstructed as inbound IPv4 UDP with checksums. The authenticated TCP control lifetime governs its UDP socket. Stop, fault, EOF, identity change and 60-second inactivity retire the association. Queues, bytes and associations have per-line and global bounds to isolate stalled lines.

## Isolated verification

No production capture handle, Gateway request or network configuration change is used. Fake capture packets exercise the real Router path; authenticated loopback SOCKS fixtures exercise real TCP/UDP sockets. Tests cover two independent lines, opaque QUIC-shaped payload transport, wrong credentials, anonymous downgrade rejection, failed/stalled lines, queue isolation, reply validation, PID lifetime change, idle/EOF cleanup, Stop/Start and core fault cleanup. WinDivert helper-only filter compilation/evaluation and checksum generation do not open the driver.

Results: UDP 25/25; STRICT identity 20/20; Accept reset 19/19; capture lifecycle 26/26. These are isolated results, not live browser or Gateway acceptance.

## Known limits requiring Owner acceptance

- IPv6 and loopback are outside this capture scope. This candidate is not a complete IPv6 leak-prevention solution.
- No dedicated DNS attribution or DNS routing policy was added. Identified IPv4 UDP follows its process rule, but Windows system DNS may belong to a separate service; browser DNS privacy is not established.
- IPv4 UDP fragments, oversized datagrams and SOCKS fragmented replies are rejected; reassembly is not implemented. This can affect ordinary fragmented UDP availability too.
- No real WinDivert injection, browser QUIC handshake, HTTP/3, public Gateway egress, throughput or prolonged running acceptance was performed. A preserved binary payload is not HTTP/3 PASS.
- Native endpoint identity queries run for sends and replies. Protected or short-lived processes, ambiguous ports and table races can be rejected. Cost under real traffic is unverified.
- Sessions follow UDP tuples and process lifetime, not QUIC connection IDs. No QUIC migration guarantee or end-to-end UDP health indicator is provided.

## Independent delivery and recovery

The candidate includes GUI, Core, Xray and WinDivert dependencies, but no production rules, credentials or private configuration. Its empty catalog and candidate-local runtime paths cannot overwrite current credential bindings. Owner must separately configure/import lines and program rules before controlled acceptance. No shortcut, installed program, Router process or capture state is changed. The current version remains the recovery entry. Do not run two real capture instances concurrently.
