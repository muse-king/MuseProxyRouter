# 2.2.5 Gateway A controlled takeover

Fix: the main-list toggle previously validated exact path only while Routing was active. A stopped UI could re-enable a name-only Chrome PROXY rule and save it. All rule persistence and proxy-save paths now run the same per-rule validation as Start and the editor. Invalid toggle/save leaves disk and visible rule unchanged, with a visible field-specific error. Stop disposes the session before inspecting rules; the test mutates the configuration to an invalid path and verifies capture/core disposal still completes.

Independent release enables only curl A. Chrome full path is resolved to C:\Program Files\Google\Chrome\Application\chrome.exe but remains disabled. No ChatGPT, Codex or DOT takeover. Dark UI, A/B and exit display remain. No Gateway B recovery or configuration change.

Manual sequence:
1. Keep host Veee and current ChatGPT/Codex sessions. Stop and exit a previous Router UI yourself; never run two captures.
2. Open the new shortcut (2.2.5), approve normal Windows UAC. Verify curl exact path, A, STRICT; Chrome disabled.
3. Start Routing for the noncritical curl test only. Stop Routing after acceptance.
4. ChatGPT/Codex are NOT approved for takeover in this task. A separate approval is required, one application at a time, with new connection evidence and application-specific removal of the legacy proxy dependency. Do not change global proxy.
5. Do not close Veee until critical applications independently pass and an offline recovery route is confirmed. No such independence claim is made by curl alone.

Offline recovery: Stop Routing in this UI, exit it, keep Veee running. Open PREVIOUS-ROUTER.cmd only after stopping this instance. That file only opens the retained previous UI; it does not stop processes, enable Routing, change proxy or download anything. The old desktop shortcut also remains. If the UI is unresponsive, preserve Veee and request targeted recovery; do not start a second capture or kill unknown processes.

Production services, firewall, network, SSH and proxy settings are unchanged. Host-side alternate-source TCP denial is evidence for that tested source only; it does not replace an administrator review of every effective firewall rule or a fresh UDP-relay isolation test. A bounded successful window is not a long-term stability guarantee.

## Acceptance 2026-10-16 (Asia/Shanghai)

323/323 regression PASS; Release build 0 warnings/errors; real WPF fixture passed invalid toggle rejection, unchanged save, and stop independent of invalid rules. Final 2.2.5 EXE ran through normal Windows launch with SAC unchanged. Owner manually started and stopped.

Gateway A low-privilege SSH netstat: SOCKS 192.168.170.10:15335 PID 3660 and WireGuard UDP 38481 PID 2388 unchanged before/after. No production mutation. Four explicit Xray HTTPS checks at 04:07:55–04:09:00, then four native curl checks at 04:10:50–04:11:55 all returned 38.126.114.137. Native logs record curl PROXY_SELECTED -> 20818, bidirectional bytes, and Xray -> Gateway A 15335. Host Veee proxy returned distinct 38.126.114.134. Non-target ChatGPT/Codex/Veee selections stayed DIRECT. No Gateway B recovery/test was performed; the retained UI may show its existing offline status.

Alternate host source 192.168.31.138 -> A:15335 was blocked; authorized source succeeded. This verifies tested TCP source isolation, not a full effective-firewall re-audit or a new dynamic UDP test. After isolated test Xray Stop, STRICT A rejected and local direct canary received no connection. Native capture under an actual remote Gateway outage was not fault-injected; no production outage was caused.

Owner Stop: STOPPED/OWNER_STOP_COMPLETED; owned Xray 31708 gone, 20828/20818/20819 released; original Xray 22864 alive, Veee HTTPS PASS. The roughly four-minute sampled window had no observed SOCKS shutdown; this does not establish indefinite stability or fix Gateway runtime code.

Critical-app cutover NOT approved/performed. Veee independence confirmed only for curl A. ChatGPT/Codex new-session independence remains a separate acceptance gate, one application at a time after Owner approval. Keep Veee running.
