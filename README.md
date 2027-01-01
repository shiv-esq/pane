# Pane

[![Build & Test (Windows)](https://github.com/shiv-esq/pane/actions/workflows/ci.yml/badge.svg)](https://github.com/shiv-esq/pane/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/shiv-esq/pane?label=release)](https://github.com/shiv-esq/pane/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Verify any release download against [GitHub Build Provenance Attestations](https://github.com/shiv-esq/pane/attestations): `gh attestation verify pane-x86_64.exe --repo shiv-esq/pane`

Every connection your Windows PC makes, explained in plain English.

Pane shows which programs on your PC are talking to the internet, who they are talking to, how much data they send and whether anything looks unusual. Everything stays on your PC: no account, no cloud service, no telemetry.

It is written for two kinds of reader at once: people who want a clear answer ("is this normal?"), and technical users or AI agents who want the underlying detail. A built-in guide explains every label, flag and number.

> Status: V. 2.0. Pane works and has been tested live on Windows 11, but the download is not code-signed yet, so Windows will warn you the first time you run it (see [First run](#first-run)). Please report problems in Issues.

![Pane main window showing live apps and 5-minute connection activity](docs/screenshots/pane-main.png)

![Pane address unmasker revealing a CNAME-cloaked third-party tracker](docs/screenshots/pane-unmasker.png)

## What it does

- Lists every program that connects out, with who made it (digital signature check) and what each one is for, including short-lived command-line tools in Full detail mode.
- Names the other end: the website or company behind each address, including hidden trackers that disguise themselves under a site's own name (CNAME cloaking).
- Flags things worth a look in plain language, such as an unsigned program, a broken signature or an app sending far more than it receives. Each flag says what it means and what you can do.
- Per-app history over 7, 30 or 90 days, with a one-line summary such as "Made about 4 times more connections than usual this week".
- Windows notifications for new high-priority flags (once per flag, at most one a minute, Do Not Disturb respected).
- Timed blocking (Administrator only): cut off a program or an address for a set time. Blocks lift on their own when the timer ends or Pane closes, and Pane asks for confirmation before blocking your active router or DNS server so a mistake cannot cut off your PC.
- A read-only interface for AI agents (MCP), so an assistant can explain your PC's connections without being able to change anything.

## Download

Get `pane-x86_64.exe` (most PCs) or `pane-arm64.exe` (Windows on ARM) from [Releases](https://github.com/shiv-esq/pane/releases). Pane is a single program file: there is no installer.

Each file comes with a `.sha256` checksum and a build provenance attestation, which proves the file was built by this repository's public workflow from the published source:

```powershell
gh attestation verify pane-x86_64.exe --repo shiv-esq/pane
```

## First run

1. Double-click `pane.exe`, or run it from a terminal.
2. Because the file is not code-signed yet, Windows may show "Windows protected your PC". Click "More info", then "Run anyway". If you would rather not, check the attestation above first, or build Pane yourself (below). On PCs where Smart App Control is on, Windows may block unsigned programs outright.
3. Pane opens a private page in your browser. The link works only on this PC and changes every launch, so bookmarking it will not work next time.

### Standard mode and Full detail

Pane works without Administrator rights. Running it as Administrator adds data amounts, live tracker unmasking and blocking.

| | Standard (no admin) | Full detail (Administrator) |
|---|---|---|
| Which apps connect, and where | Yes | Yes |
| Who made each app | Yes, except protected Windows processes | Yes |
| Hidden trackers (address unmasking) | From the Windows address cache | Live |
| Data amounts per app | Not measured | Yes |
| Timed blocking | No | Yes |

When run as Administrator, Pane does not open a browser itself (that browser would also run as Administrator). It copies the link to the clipboard instead, marked so it stays out of clipboard history and cloud sync, for you to paste into your normal browser.

Only one Pane window can use the live kernel trace at a time. A second window runs in Standard mode and says why.

## How to read Pane

The page has a "How to read this" tab, and "?" links next to labels, covering modes, signatures, destinations, hidden trackers, every flag, history, notifications, blocking and privacy. The same text is in [docs/GUIDE.md](docs/GUIDE.md) and is built into the program.

## History and privacy

- Data folder: `%LOCALAPPDATA%\Pane`, or `%ProgramData%\Pane` (locked to Administrators) when run as Administrator.
- Connection log: on by default, at most 25,000 entries. You can switch it off under "History & privacy"; daily per-app totals are still kept.
- Keep history for 1, 7, 30 or 90 days (default 90). Older entries are deleted at start-up and every hour.
- Clear history deletes the log, daily totals and per-app history.
- Pane sends nothing about you anywhere. While it watches, it names addresses from built-in tables and from what Windows has already looked up. The only lookups it makes itself are ordinary DNS queries, and only when you run `pane check` or start the agent server with `--allow-live-dns`.

## Command line

```text
pane                      Start Pane and open its page (--port N, --no-open)
pane status [--json]      Overview: mode, active apps, hidden trackers, flags
pane apps [--json]        Every app currently connecting out
pane anomalies [--json]   Current flags, in plain English
pane check <domain>       Who is behind a domain, and is it a disguised tracker (live DNS lookup)
pane mcp                  Read-only MCP server for AI agents (stdio)
```

## AI agents (MCP)

```json
{ "mcpServers": { "pane": { "command": "C:\\path\\to\\pane.exe", "args": ["mcp"] } } }
```

- Tools: `pane_guide`, `pane_summary`, `pane_list_apps`, `pane_anomalies`, `pane_inspect_app`, `pane_app_history`, `pane_check_domain`. All are read-only and marked `readOnlyHint: true`.
- Supports MCP 2026-07-28 (stateless) and the earlier `initialize` handshake versions (2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05).
- Agents receive short reading rules with the server instructions, and the full guide from `pane_guide`.
- `pane_check_domain` answers from caches only. Start the server with `pane mcp --allow-live-dns` to allow live DNS lookups.

## Build from source

Pane builds with the Rust toolchain alone: no Visual Studio, no C compiler.

```powershell
rustup target add x86_64-pc-windows-gnu
cargo build --locked --release --target x86_64-pc-windows-gnu
cargo test --locked --target x86_64-pc-windows-gnu
```

The program is written to `target\x86_64-pc-windows-gnu\release\pane.exe`. The ARM64 build uses the `aarch64-pc-windows-gnullvm` target with the llvm-mingw linker; see [.github/workflows/ci.yml](.github/workflows/ci.yml).

## Known limitations

- Not code-signed yet (see First run).
- Data amounts, live unmasking and blocking need Administrator rights.
- A program that runs for a fraction of a second (for example a single `curl` command) can show as `pid-1234` instead of its name, because Windows delivers network events in batches and the program has already exited.
- Pane is a visibility tool, not antivirus: malware already running as Administrator can hide from it. See [SECURITY.md](SECURITY.md) for the full threat model.

## How Pane was made

Pane was designed and directed by its maintainer (`shiv-esq`) and built with Neon and Opus from the Gemini and Claude model families. All changes were reviewed and tested across both Standard and Administrator modes on Windows 11.

## Licence

Pane is released under the [MIT Licence](LICENSE). The program includes open-source Rust crates whose notices are in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). Where Pane's built-in reference data comes from is described in [DATA-SOURCES.md](DATA-SOURCES.md).

To report a security problem, see [SECURITY.md](SECURITY.md).

## Disclaimer

Pane is provided on an "as is" basis, without warranty or liability of any kind, express or implied, as set out in the [MIT Licence](LICENSE). Nothing in this repository, its documentation or any linked pages constitutes legal advice, creates an attorney-client or advocate-client relationship, or amounts to solicitation or advertisement of legal services of any kind.
