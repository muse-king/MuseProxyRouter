# Muse Proxy Router 2.3.0 — dynamic gateways candidate

Base: 2.2.6, commit `70b8924a49a11e31c4034cfe7feab25ec1f326d9`.

## Scope

The dark main window retains its layout. “管理 Gateway 线路…” adds/edits/deletes named IPv4 SOCKS5 endpoints with username/password. Application rules select any configured gateway or DIRECT. An existing rule referencing a gateway (including a disabled proxy rule or Legacy → A) blocks deletion. All edits apply on the next manual Start; the live rule snapshot, Xray and connections are not reloaded.

Gateway IDs are stable numeric keys. Legacy/A/B identifiers are retained solely for migration and existing fixtures. New desktop sessions use a per-start endpoint map and dynamically generated Xray configuration. Missing/unreadable credentials produce a blackhole for that gateway; other valid gateways still start. Unknown rule references are rejected before capture, with no silent A/DIRECT fallback. The unchanged capture engine still covers IPv4 TCP only; IPv6, UDP, QUIC and external DNS are outside its capture scope.

No changes were made to `Capture/Router.cs`, `ConnectTunnel.cs`, `PacketCapture.cs`, `SharedCapture.cs`, `Native.cs` or the WinDivert binary. Only the routing configuration model accepts dynamic IDs and carries the immutable endpoint map. Existing process recognition and TCP relaying are reused.

## Credentials and migration

First open migrates the original A/B **references**, not the encrypted files. The candidate has a separate Configuration directory. Old configuration and credentials are never rewritten. New/edited credentials use fresh files under `%LOCALAPPDATA%\MuseProxyRouter\GatewayVault`, current-user DPAPI, and protected ACLs for the current user and SYSTEM. A successful edit atomically switches the candidate catalog reference, preserving prior encrypted material. Changing an endpoint explicitly rebinds the saved secret to that endpoint. A blank password on edit means retain the existing password; unreadable originals require new input.

The catalog is replaced atomically with a `.bak`. Deleting an unreferenced gateway removes only its catalog entry, retaining encrypted history for recovery. Credentials are never passed in process arguments or logged. Xray receives its generated configuration through stdin. This is a same-Windows-user candidate; it does not migrate DPAPI across accounts.

## Validation and limits

- Release solution build and publish: PASS, zero warnings/errors.
- Catalog / DPAPI / endpoint snapshot / existing desktop lifecycle targeted checks: **30/30 PASS**.
- Real WPF editor and full dark window checks: **10/10 PASS**. Includes add, edit, validation, referenced-delete refusal, arbitrary program selection, DIRECT, and preserving a disabled rule.
- Real isolated dual-line TCP/TLS: **9/9 PASS**. Two independent authenticated loopback SOCKS gateways, implemented by the existing Xray binary, returned HTTPS 200. Invalid credentials were refused. Stopping test A left test B usable, and vice versa; failed requests did not reach the target directly. Test listeners and owned processes were released. These are local fixtures, **not** two public egress gateways or WinDivert acceptance.
- Independent Xray using the existing A binding: HTTPS public IPv4 **38.126.114.137** on 2026-10-16 (UTC 09:02 and 09:09 windows).
- Existing B `192.168.170.11:15335`: HTTPS timeout. Owner confirmed no replacement binding is currently available and requested candidate delivery with public dual-line acceptance pending.
- No new WinDivert handle opened. Actual candidate capture, production desktop EXE/SAC acceptance, and two real public exits remain **OWNER_ACCEPTANCE_PENDING**.
- An early live harness checked CONNECT establishment and later HTTP response classification incompletely; its `FailedLineNoDirect=false` is **not a proven direct bypass**. Do not use it as an acceptance result. Fault isolation evidence is the final isolated TLS test with target request counters and valid HTTP response checks.
- Original Router PID 10368 / Xray PID 31472 later exited. Owner explicitly confirmed manually stopping/exiting them. No task operation stopped or restarted those processes. Original Xray PID 22864 was still present at the final read-only observation.

Test SOCKS inbound configuration follows the [official Xray SOCKS documentation](https://xtls.github.io/config/inbounds/socks.html). Windows fixture TLS uses a generated test certificate; only the exact fixture certificate is trusted by its test client, without changing system trust.

## Manual use (no automatic cutover)

1. Keep the old version and recovery network available. Open the candidate under the same Windows user and approve normal UAC; if Windows application control blocks it, stop and retain the message.
2. Open “管理 Gateway 线路…”, add/edit connection information, then choose the gateway or DIRECT in each application’s Edit dialog. Review migrated rules before starting; saving does not switch current traffic.
3. In an Owner-approved switch window, manually stop the previous Router before clicking Start on the candidate. Begin with curl only. Two capture instances must not run together.

## Rollback

Stop this candidate with its Stop Routing button, then close it. Use `OPEN-PREVIOUS-2.2.6.cmd` to open the original version and manually Start it. The script only opens the original UI; it does not stop processes or start capture. Keep the existing encrypted credentials and original release directory. A failed candidate start must complete owned-resource cleanup before another capture session. No service, firewall, proxy, VM or Gateway rollback is required because none were changed by this task.

The local release runtime binding contains an absolute path to its own Xray binary. Use the delivered directory as-is; moving it requires updating that non-secret binding before use. Do not replace the currently deployed Router with this candidate automatically.

Overall: **PARTIAL — implementation and isolated qualification complete; Owner desktop/capture and two-public-gateway acceptance pending**.
