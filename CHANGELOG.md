# Changelog

All notable changes to Pane are listed here. Versions follow [Semantic Versioning](https://semver.org/); before 1.0, a minor version may change behaviour.

## [V. 2.0] - 2027-01-01

### Added
- Default-gateway and active-DNS block guard: Pane inspects active network adapters (`GetAdaptersAddresses`) and asks for explicit confirmation before blocking your router or active DNS server (`HTTP 409` with `confirm_required: true` and an in-page confirmation bar).
- Short-lived process naming in Full detail mode: subscribes to `Microsoft-Windows-Kernel-Process` (`ProcessStart`, keyword `0x10`) and maps NT device paths to Win32 drive paths (`QueryDosDeviceW`), so sub-second programs like `curl.exe` and `nslookup.exe` keep their real name, parent process and signature check even if they exit before network events flush.
- Direct `gh attestation verify` command and link to GitHub Build Provenance Attestations right under the Release badge in `README.md`.

### Known limitations
- Release files are not code-signed yet, so Windows SmartScreen warns on first run.
- In Standard mode (without Administrator rights), programs that run for a fraction of a second before the 2-second poll can still be missed or appear briefly by PID.

## [0.1.0] - 2026-12-31

First public release.

### Added
- Live list of every program connecting out, with digital-signature checks (embedded and catalog) and plain-English descriptions.
- Destination names from built-in tables and the Windows DNS cache, with CNAME-cloaked tracker detection.
- Plain-English flags with severity, meaning and suggested action; "Looks fine" to dismiss.
- Full detail mode as Administrator: per-app data amounts and live DNS attribution from kernel tracing (ETW).
- Timed blocking of programs or addresses as Administrator, through a dynamic Windows Filtering Platform session that Windows removes when Pane exits. Core Windows processes, Pane itself and loopback addresses cannot be blocked.
- Per-app history (7, 30 or 90 days) with a one-line summary, first-seen date and newly contacted companies.
- Windows notifications for new high-priority flags.
- History & privacy settings: connection log on or off, retention of 1 to 90 days, clear history.
- Built-in guide ("How to read this"), also in docs/GUIDE.md.
- Read-only MCP server for AI agents (`pane mcp`), supporting MCP 2026-07-28 and earlier handshake versions.
- Command line: `status`, `apps`, `anomalies`, `check`, each with `--json`.
- Release builds for x64 and ARM64 with SHA-256 checksums and build provenance attestations.

### Known limitations
- Release files are not code-signed yet, so Windows SmartScreen warns on first run.
- Programs that run for a fraction of a second can appear as `pid-1234` instead of by name.
