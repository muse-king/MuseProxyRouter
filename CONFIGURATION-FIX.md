# 2.2.3 startup configuration correction

Root cause: the editor accepted enabled PROXY chrome.exe with empty ProcessPath; DesktopRoutingSession -> SharedCapture.Validate requires an exact executable path. STRICT and A were valid; B reachability was not consulted by this gate.

Editor and startup now share per-rule validation. Startup reports only rule index and field; raw exception messages and credentials are not journaled. No automatic executable discovery or process-name capture widening. Legacy/A/B and strict rejection remain intact.

Independent release copies user rules but enables only curl A; chrome remains present and disabled. Original files are preserved. Existing name-only proxy rules require an explicit Full Path before enabling. DIRECT/disabled rules remain outside capture.

Validation: 317/317 regression PASS. Release publish PASS. Real managed Xray start/stop/restart/duplicate-start and port cleanup PASS. HTTPS via explicit Xray A returned 38.126.114.137; B failed, A succeeded again. This is upstream validation, not native transparent capture. Existing 20808 process untouched. Final EXE SAC/UAC launch and native capture require Owner manual acceptance.

Rollback: stop this version using its UI, exit it, then manually open the unchanged old-version shortcut. Never run two capture sessions. Keep host Veee. Do not modify system proxy or gateway settings. New release does not auto-start Routing. UDP/QUIC/IPv6 capture remains unsupported.

## Owner-assisted final acceptance

Owner opened final EXE via normal Windows launch/UAC and manually selected Start Routing. Final Router PID 30848 recorded RUNNING; managed Xray PID 34960 owned 20828/20818/20819. curl PID 28660 with no explicit proxy received HTTPS exit 38.126.114.137; native logs show PROXY_SELECTED, redirect, HTTP_200, tunnel 127.0.0.1:20818 and 663 sent / 3527 received. Xray connected to 192.168.170.10:15335. Non-target observations remained DIRECT_SELECTED.

Owner then clicked Stop Routing. Native state STOPPED / OWNER_STOP_COMPLETED; Xray 34960 exited; all three owned listeners released. Existing Xray 22864 remained. HTTPS through preserved host Veee returned 38.126.114.134, distinct from A. No ChatGPT/Codex/Chrome rule was enabled. SAC remained enabled and final EXE ran normally. B was intentionally offline; upstream test rejected B and rechecked A successfully, with no fallback. No Gateway or network settings changed.
