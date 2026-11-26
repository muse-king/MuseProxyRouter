# 2.2.6 credential path diagnosis and safe failure handling

Observed original 2.2.5 log: XrayCredentials / DirectoryNotFoundException / 0x80070003. No exception stack or A/B distinction was recorded. Current xray-runtime.json references C:\Users\MrNeu\AppData\Local\MuseProxyRouterIntegrated\private\gateway-a.dpapi and gateway-b.dpapi. Both files and parent directories exist. The shortcut target and working directory match 2.2.5. No exact historically missing ancestor can be established from that log.

Same normal administrator executable launch, read-only credential loading: both A and B PASS, including current-user DPAPI decryption and endpoint binding. Independent Xray Start/Stop/Restart PASS using these files. The error did not reproduce. No claim that a transient external deletion/path condition was fixed.

Changes: distinguish XrayCredentials.A/B.ReadFile, Decrypt and ValidateBinding. MissingDirectory, MissingFile, AccessDenied and DecryptionFailed carry safe path/operation metadata and exception stack (no exception message or credential value). Missing credentials remain fail-closed. No automatic directory or placeholder credential creation, password generation, credential overwrite, alternate-account DPAPI fallback or production import. Config generation stays in memory and is delivered to Xray stdin. The read-only --verify-credentials diagnostic does not start Xray or capture.

Validation: 326/326 tests PASS; Release publish PASS; final 2.2.6 normal administrator launch read-only A/B credential probe PASS; independent managed Xray duplicate-start/stop/restart/port cleanup PASS. Existing 20808 Xray untouched. No Routing started. No Gateway, Veee, old Router, system proxy, network, SAC or UAC changes.

Release is independent, with its own components/xray.exe and app-owned diagnostics. Existing encrypted credentials remain referenced externally without copying into release or Git. Runtime ports retain the existing exclusive lease behavior; do not run two capture sessions.

Manual acceptance: keep Veee, exit the previous failed UI yourself, open the updated new-version desktop shortcut. Start Routing only when ready. If failure recurs, retain Configuration/start-failures.jsonl; it now identifies the actual path and operation. Never send credentials. To recover, Stop Routing, exit this version and use the retained previous-version UI or old shortcut. No automatic switching.
