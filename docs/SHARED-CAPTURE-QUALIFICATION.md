# Shared NETWORK capture qualification

The owner authorized a shared WinDivert NETWORK queue on 2026-10-15. This
checkpoint adds a bounded native fixture mode; it does not enable persistent
capture from the UI or claim live ChatGPT/Codex routing.

The shared filter handles outbound IPv4 TCP, excluding fragments, impostors and
loopback. An exact executable path and Strict Proxy are required for each target.
Existing connections remain preserved. Non-target connections are reinjected.
Unresolved owners are recorded and bypassed for that connection, without retries
blocking the queue; therefore the strict guarantee applies only to identified
target connections. UDP/QUIC, IPv6 and system DNS are outside this capture scope.

Native tests retain the existing independent recovery process and scheduled
watchdog with a maximum 60-second lifetime. The fixture process, host, and recovery
component identities remain checked. The normal UI capture gate remains closed
until live validation and persistent recovery are qualified.

Validation completed: Release build with zero warnings/errors; 285/285 existing
and additional offline/mock/lifetime regression checks. This is not a live traffic
PASS. A separately elevated driver probe opened and closed a `false` filter with
NO_INSTALL; no business packets matched. The driver service was created explicitly
with its verified path and manual start, and has an ownership-checked rollback in
`Qualify-SharedCaptureDriver.ps1 -Rollback` using its original receipt.

Live acceptance requires the Gateway01 credential encrypted with Windows
CurrentUser DPAPI. Import uses stdin, never command-line secrets or plaintext
configuration files. Do not commit the encrypted store or diagnostic artifacts.
The acceptance fixture checks an HTTPS direct control before and during capture,
then requires the proxy fixture's actual TLS response and native close receipt.
Gateway authentication, actual proxy egress, failure injection, and application
qualification remain pending until their live evidence exists.
