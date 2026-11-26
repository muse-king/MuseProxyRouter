# Muse Proxy Router 2.2.1 — dark dual-gateway integration

Status: PARTIAL, not a completed dual-line native-capture acceptance.

## Delivered

- The existing dark desktop UI, application editor, window placement and diagnostics are integrated with the V2 A/B routing core.
- Edit an application to choose Legacy (A), Gateway A or Gateway B. Active capture targets require an exact executable path and STRICT policy. Name-only rules are not silently promoted to qualified capture targets.
- Explicit Start owns the capture lease, validates the existing driver, starts a pinned Xray with CurrentUser DPAPI credentials, then starts the existing shared IPv4 TCP engine. Stop/close closes capture before stopping only its own Xray and releasing its lease. Failed cleanup retains ownership and requires cleanup before another Start.
- The desktop Xray uses loopback ports 20828 (Legacy), 20818 (A), 20819 (B). It never adopts or terminates the existing Xray on 20808.
- No automatic routing at launch, no startup registration, driver installation, security-policy changes or Gateway mutations.
- The Windows job owns child-core lifetime. Abrupt Router termination releases kernel capture handles and ends its children; this restores the original network, rather than providing a system-wide persistent deny policy.

## Validation and limits

314/314 offline/regression checks pass, including duplicate capture lease rejection, start-order and startup-failure rollback. Real WPF tests cover A/B persistence, DIRECT conversion and the dark application editor. The managed Xray starts, rejects duplicate process creation, stops, restarts and releases its independent ports using the actual DPAPI credentials.

Fresh public HTTPS: A returned 207.174.5.39. B timed out against both api.ipify.org and checkip.amazonaws.com. Those failures were retained; neither B's current exit nor public failure-isolation acceptance is claimed. Local A/B failure-isolation regression passes.

The existing Router holds the global capture lease. No new native capture was opened. Real A/B PID capture and recovery after an Owner switch remain pending. Existing historical transparent TCP results are not reported as acceptance of this binary.

IPv4 TCP only. IPv6, UDP/QUIC and DNS traffic are outside capture. Existing connections, local control, Router/Xray self-traffic and upstream connections retain existing exclusions. Unidentified ownership is not sent to a guessed proxy. STRICT applies to identified, selected, captured IPv4 TCP flows, not every protocol of an application.

SAC remained enabled. Normal execution of the tested build was allowed; it is unsigned and this does not guarantee acceptance of another binary or machine. Stop if Windows blocks it; do not change security policies.

## Local release and credentials

The release contains the app, .NET dependencies, pinned Xray and WinDivert DLL, default curl-only configuration, runtime binding, hashes and evidence. This host already has the required .NET 8 Desktop runtime. No SDK is required to run it.

Gateway secrets are outside the release and Git at `%LOCALAPPDATA%\MuseProxyRouterIntegrated\private`, encrypted with CurrentUser DPAPI and restricted to the current user and SYSTEM. The runtime binding contains paths and hashes only. It must run under this same Windows account; an unrelated Administrator account cannot decrypt these credentials.

The release's Configuration directory is independent of both the running legacy configuration and the earlier light development UI. Opening the new shortcut only opens the UI. Administrator approval is required for an explicit Start; the app does not elevate itself.

## Owner switching and recovery — not performed

Do not switch ChatGPT/Codex while the B timeout and native-capture acceptance remain open. Keep the current Router running.

When a test window is separately approved:

1. Keep the independent old shortcut and current Xray on 20808. Do not change global proxy settings or Gateway configuration.
2. Owner stops Routing in the old UI, then opens the integrated candidate as the same user with local administrator approval. Never run two captures simultaneously.
3. Initially use only the exact curl executable, STRICT, one selected line; then test a second noncritical executable on the other line. Do not enable ChatGPT, Codex or DOT yet.
4. The candidate refuses startup if the capture lease, verified installed driver, credentials, config or any of its three local ports fail checks. It does not automatically install a missing driver.
5. For rollback, Stop Routing/close only the new candidate, confirm its capture lease and local ports are released, then use **Muse Router【旧版·当前使用】** and manually Start Routing. The old configuration and existing Xray on 20808 are untouched. Do not terminate unidentified processes.
6. If new cleanup reports incomplete, stop and investigate that owned candidate before starting another capture. Do not override the lease or disable protection.

No automatic production switch, remote deployment or Git push is included.
