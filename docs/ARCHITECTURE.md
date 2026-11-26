# Muse Proxy Router V2

Standard .NET 8 WPF local rule-management application. Solution layout:
src/Core, src/App, tests, docs. No proxy protocol, SOCKS server, forwarding,
capture, injection, WFP, driver or alternative loader.

Fixed proxy target: 127.0.0.1:10808. Configuration stores enabled state,
per-process rule enabled state and optional current-user login startup.
Config: %LOCALAPPDATA%\MuseProxyRouterV2\config.json; atomic saves and backup.

Start/Stop enable or pause the manager's rule matching and periodic local TCP
listener/process-name observation. They DO NOT alter network paths or start or
stop v2rayN/Xray. The listener is checked through standard .NET active endpoint
enumeration, without connection probes. Service identity/protocol remains
unverified. A matching PID is not evidence of proxied traffic.

Transparent routing is not possible from a JSON rule and a proxy port alone.
Applying these rules to already running processes requires an external provider;
none is configured or changed. No proxy-aware launcher is included in V2.

Current-user Windows login startup is opt-in in the UI, defaults OFF and writes
only this application's HKCU Run value. It uses the normal local EXE with a
visible window, no service/task or hidden execution. Tests must not register it.

Native apphost, assembly/file/product version 2.0.0, framework-dependent builds.
Single-file, trimming and self-contained publication are disabled. No installer
or publish package. Smart App Control acceptance is tested, never guaranteed
by these settings; a block is recorded without alternate startup or policy edits.
