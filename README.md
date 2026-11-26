# Muse Proxy Router V2

**Muse Proxy Router V2** is a Windows desktop application (.NET 8 + WPF) for **process-level IPv4 TCP/UDP proxy routing**, built on `WinDivert` packet interception and managed `Xray` / `sing-box` upstream gateways.

## Key Features

- **Per-Process Routing**: Route specific Windows applications through a proxy (`PROXY`) or bypass directly (`DIRECT`), with full-path and process-name matching.
- **Live Rule Hot-Reload**: Adding, editing, deleting, or toggling application rules takes effect immediately on the running router without requiring a manual Stop/Start cycle.
- **Resilient App Update Matching**: Preserves routing rules for Microsoft Store / MSIX packaged apps (such as `OpenAI.Codex` and `OpenAI.ChatGPT-Desktop`) across version-directory upgrades.
- **Dual-Line Gateway Management**: Supports Line A / Line B gateway configuration with encrypted credential storage (DPAPI) and public IPv4 verification.
- **16:9 Clean Desktop UI**: Standard `1280×720` dark-themed WPF interface with unified status bar, aligned gateway controls, and collapsible network diagnostics.
- **Safety & Diagnostics**: Strict failure policies (`STRICT_PROXY` / `FAIL_OPEN_DIRECT`), redacted diagnostic report export, and isolated recovery tooling.

## Repository Structure

- `src/MuseProxyRouterV2.App` — WPF desktop UI and application entry point
- `src/MuseProxyRouterV2.Core` — Core routing engine, `WinDivert` capture integration, rule snapshots, and diagnostics
- `src/MuseProxyRouterV2.Recovery` — Standalone recovery helper
- `tests/MuseProxyRouterV2.Tests` — Offline unit and lifecycle test suites
- `native/` — `WinDivert.dll` and `LICENSE`
- `docs/` — Architecture notes and verification scripts

## Prerequisites

- Windows 10 / 11 (x64)
- [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (`8.0.423` pinned in `global.json`)
- Administrator privileges (required at runtime for `WinDivert` packet capture)

## Build & Test

```powershell
# Build the entire solution
dotnet build MuseProxyRouterV2.sln

# Run the desktop application
.\Run.ps1

# Run offline unit tests
dotnet run --project tests\MuseProxyRouterV2.Tests\MuseProxyRouterV2.Tests.csproj
```

## License

See `native/LICENSE` for `WinDivert` licensing terms.
