# Changelog

All notable changes to Pane are listed here. Versions follow [Semantic Versioning](https://semver.org/); before 1.0, a minor version may change behaviour.

## [0.1.0] - unreleased (preview)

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
