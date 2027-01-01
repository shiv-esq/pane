# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

- Use GitHub's **Report a vulnerability** button (Security tab → Advisories), or
- if you cannot use GitHub, open an issue asking for a private contact, without any details of the problem.

Include the Pane version (`pane --version`), Windows version, whether Pane ran as Administrator, and steps to reproduce. We aim to acknowledge within 3 working days and to ship a fix or a mitigation within 30 days for anything rated high. We will credit you in the release notes unless you prefer otherwise.

Only the latest release is supported.

## What Pane is designed to resist

Pane runs on one PC and serves one person. The design assumes:

| Threat | How Pane handles it |
|---|---|
| A **web page** in any browser tries to read Pane's data or press its buttons | The UI listens on `127.0.0.1` only and needs a 256-bit token that changes every launch. The token travels in the URL fragment (never sent over the network or in `Referer`) and then in a header. The server also checks `Host` (DNS rebinding), `Origin` on every POST (cross-site requests), and `Content-Type: application/json`. Nothing is sent with `Access-Control-Allow-*` headers. |
| **Script injection** through a hostile domain name, CNAME or process name shown in the UI | Every value is escaped before display. The Content-Security-Policy allows only the page's own nonce-tagged `<script>` and `<style>` (no `unsafe-inline`, no inline handlers or style attributes), `connect-src 'self'`, and `frame-ancestors 'none'`. |
| A **local program** floods or stalls the UI server | Custom HTTP server (`src/http.rs`): 16 KB header cap, 64 headers, 64 KB body cap, `Content-Length` only (chunked and conflicting lengths are refused), per-read timeout and a 10-second overall deadline, four workers with a bounded queue (503 when full), non-loopback peers dropped. |
| An **AI agent** connected over MCP is manipulated by content it reads | The MCP server is read-only: no blocking, unblocking, dismissing or settings changes. Domain checks answer from caches unless the person starts it with `--allow-live-dns`. Inputs are length-capped; lines over 1 MiB are discarded. |
| A **standard user** plants files that an elevated Pane later trusts or writes through | Elevated Pane stores data in `%ProgramData%\Pane` and resets that folder's ACL to SYSTEM + Administrators; standard Pane uses `%LOCALAPPDATA%\Pane`. Writes are atomic (temp file + rename) and refuse hard-linked targets. |
| A **renamed or tampered program** pretends to be from a known publisher | Signatures are checked with WinVerifyTrust (embedded, then catalog). A broken signature is shown as "Signature does not check out" and raised as a high flag, never treated as "unsigned". |
| **Blocks** outliving Pane and cutting a PC off | Blocks use a dynamic WFP session: Windows removes them when Pane exits or crashes. Core OS processes, Pane itself, and loopback, unspecified, multicast and broadcast addresses cannot be blocked. Blocking an active default gateway (router) or DNS server requires explicit confirmation (`confirm_infra: true` after HTTP 409) before any filter is installed, and still lifts automatically when the timer ends or Pane closes. |
| Two Pane instances fighting over the kernel trace | A global mutex makes one process the owner of the ETW session; others run in Standard mode and say why. |

### Out of scope

- Malware already running as Administrator or SYSTEM on the same PC. It can kill, patch or blind Pane; Pane is a visibility tool, not an anti-malware product.
- Anyone with physical access, or another user account with Administrator rights.
- Privacy of the data on disk from other software that runs as the same user (it uses normal per-user ACLs). Use **History & privacy → Clear history** or turn the log off.

## Supply chain

- Dependencies: a small set of pure-Rust crates, no C compilation, no network crates. `cargo deny` runs on every push (`deny.toml`): RustSec advisories, yanked crates, licence allow-list, banned crates, crates.io only.
- Dependabot opens weekly update PRs for crates and for the GitHub Actions, which are pinned to full commit SHAs.
- Release binaries come with SHA-256 files and a **build provenance attestation** (Sigstore). Check a download with:

  ```
  gh attestation verify pane-x86_64.exe --repo shiv-esq/pane
  ```

## Code signing

Release binaries are not Authenticode-signed yet, so Windows SmartScreen may warn on first run. To add signing, obtain a code-signing certificate (or Azure Trusted Signing), store it as an encrypted repository secret, and add a signing step to the `release` job **before** the attestation step, so the attested hash is the signed file. Pane's own signature check will then show "Made by <publisher> (verified)" for itself.
