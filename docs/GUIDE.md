# How to read Pane

Pane shows which programs on this PC talk to the internet, who they talk to, and anything that looks unusual. Everything stays on this PC. This guide explains every label, colour and number. Each part starts with the plain-English meaning, followed by the technical detail.

The same guide is built into Pane's agent connection (the `pane_guide` tool), so an AI agent reads Pane the same way you do.

## The short version {#summary}

- A **green dot** next to an app means nothing about it needs your attention.
- An **amber dot** means Pane noticed something worth a look, but it is often harmless.
- A **red dot** means something you should check: an unverified program, a broken signature, or a hidden tracker.
- **"To look at"** collects everything Pane flagged. Each flag says why it was raised, what it may share, and what you can do. Choose **Looks fine** to hide a flag you recognise.
- Pane only **observes**. It never changes anything unless you press a **Block** button, and blocks are temporary.

## Modes: Standard and Full detail {#modes}

**Plain English.** Pane works without administrator rights, but Windows shows a standard user less. Run Pane as Administrator for full detail.

| | Standard (no admin) | Full detail (Administrator) |
|---|---|---|
| Which apps connect, and where | Yes | Yes |
| Who made each app (signature) | Yes, except protected Windows processes | Yes |
| Hidden trackers (address unmasking) | Yes, from the Windows address cache | Yes, live |
| How much data each app sends and receives | **Not measured** | Yes |
| Timed blocking | No | Yes |

**Technical.** Standard mode polls the Windows TCP tables (`GetExtendedTcpTable`) and the DNS client cache. With Administrator rights Pane starts a real-time ETW session (`PaneNetworkTrace`: Microsoft-Windows-Kernel-Network and DNS-Client) and opens a dynamic Windows Filtering Platform session for blocks. Only one Pane can own the kernel trace at a time. A second elevated Pane runs in Standard mode and says so instead of taking the trace away from the first.

## Apps {#apps}

Each row is one program, identified by its file location. Several copies of the same program merge into one row (their process IDs are listed in the details).

- **Name and publisher.** The program file name and the company that digitally signed it (see [Publisher and signature](#signature)).
- **Hosts.** For Windows service hosts (`svchost.exe`), the Windows services running inside that process, so you can tell "Windows Update" apart from "DNS Client".
- **Activity line.** Five minutes of activity in five-second steps. Bars above the line are data sent, bars below are data received. In Standard mode, where amounts are not measured, a small mark only shows that a connection was active.
- **Sent / received.** Totals since Pane started. "Not measured" in Standard mode.
- **Destinations.** How many different servers the program has contacted.
- **Started by.** The program that launched it (its parent process), which helps spot something launched by an unexpected program.

## Publisher and signature {#signature}

**Plain English.** Software companies digitally sign their programs, so Windows can confirm who made a program and that nobody changed it since. Pane checks this signature itself and never trusts a program because of the folder it sits in.

| Label | Meaning | What to do |
|---|---|---|
| **Company name** (verified) | A valid signature from a certificate Windows trusts. | Nothing. |
| **Unverified (no signature)** | The file carries no signature. Common for small tools, scripts and games; also for malware. | Fine if you know the program. Otherwise look it up before trusting it. |
| **Signature does not check out** | A signature is present but broken: the file was changed after signing, the certificate expired without a timestamp, or the signer is not trusted by Windows. | Treat as suspicious unless you know why. Genuine software rarely looks like this. |
| **Checking…** | The check is still running in the background. | Wait a moment. |
| **Unknown** | Pane could not examine the file. Usually a protected Windows process seen without admin rights, or a program that already closed. The reason is shown on hover and in the details. | Run Pane as Administrator to verify it. |

**Technical.** `WinVerifyTrust` is tried on the embedded Authenticode signature first, then on Windows security catalogs (`CryptCATAdmin*`, SHA-256 then SHA-1). The check runs offline (`WTD_CACHE_ONLY_URL_RETRIEVAL`, no revocation check). The publisher is the leaf certificate of the validated chain. A chain that cannot be completed offline is reported as Unknown, not as broken, to avoid false alarms. JSON field `signer.status`: `signed` (with `publisher`), `unsigned`, `invalid` (with `reason`), `checking`, `unknown` (with optional `reason`).

## History {#history}

**Plain English.** Open any app and scroll to **History** to see how it behaved over the last 7, 30 or 90 days. The chart shows one bar per day. A sentence on top says what stands out, for example "Made about 4 times more connections than usual this week". Below it you see when Pane first saw the app, and which companies it started talking to during the period. A new company can be harmless (an update adding a service) or worth a look (a new analytics or advertising company). Open **Day by day** for the exact numbers.

- When Pane runs as Administrator the chart shows data sent (above the line) and received (below). Without it, data amounts are not measured, so the chart counts new connections instead.
- History only covers days when Pane was running, and only as far back as **Keep history for** allows. "Usual" means the app's average week before the last 7 days, and is only compared when Pane has at least 14 days for it.
- Days follow this PC's clock and time zone. Nothing leaves the PC, and **Clear history** deletes it.

**Technical.** Stored in `state.json`: data totals and new-connection counts per local day per app, plus each app's first-seen time and the first time it contacted each named company (owners from Pane's offline tables; unnamed "External Network" addresses and private addresses are not listed). Limits: 50,000 day-entries per map, 5,000 apps, 300 companies per app. Companies first seen on the app's own first day are not shown as new. Agents read the same data with `pane_app_history`.

## Destinations {#destinations}

Open an app to see every server it contacted.

- **Destination.** The web address the program looked up (for example `api.example.com`) when Pane saw the lookup. Otherwise the company that owns the server's network.
- **Company / service.** The owner of the network, from an offline list that ships with Pane (Cloudflare, Microsoft, Google, Amazon and others), plus any ranges you add in `ip-ranges.csv`. A content delivery network (CDN) such as Cloudflare or Akamai serves many unrelated websites, so "Cloudflare" means "a website behind Cloudflare", not "Cloudflare itself".
- **What it does.** A plain-English description of the connection.
- **Technical line.** IP address, port, protocol and connection state. Port 443 is encrypted web traffic (HTTPS), 80 is unencrypted web traffic, 53 is address lookup (DNS). `ESTABLISHED` means connected now; `TIME_WAIT` means recently closed.

## Hidden trackers (address unmasking) {#trackers}

**Plain English.** Some websites and apps give a tracking company an address that looks like their own, such as `metrics.yoursite.com`. Behind the scenes, that address forwards to the tracking company. Ordinary blockers miss it because the address looks first-party. Pane follows the forwarding and tells you where it really ends up.

- **Clean.** The address does not forward anywhere unusual.
- **Known tracker.** The address belongs to a known analytics, advertising or telemetry company.
- **Hidden third-party tracker.** The address looks like the app's own but forwards to a tracking company. Pane flags this in red.

**Technical.** Pane resolves the CNAME chain (`DnsQuery_W`) and matches each hop against an offline list of tracker domains. In the background it reads only the Windows DNS cache (`DNS_QUERY_NO_WIRE_QUERY`), so watching sends nothing over the network. A live lookup happens only when you press **Check address**. Agent lookups are cache-only unless Pane was started with `--allow-live-dns`; the `lookup` field says which.

## Flags ("To look at") {#flags}

Pane raises a flag when a pattern is worth a human look. **A flag is not a verdict.** Most flags on a normal PC have an innocent explanation, which each flag states.

- **Severity.** `high` (red) means check soon. `medium` (amber) means worth a look. `info` (grey) means good to know.
- **Looks fine.** Hides that flag for that program on this PC. Pane remembers this choice.

### Unverified program {#flag-unsigned}
A program with no digital signature is talking to servers on the internet. Common for open-source tools and games. Check that you recognise and installed the program. *Kind: `not_signed`.*

### Signature does not check out {#flag-broken-signature}
The program's signature is present but invalid (see [signature](#signature)). Treat as suspicious unless you know the reason. *Kind: `broken_signature`.*

### Hidden third-party tracker {#flag-tracker}
The program uses an address that looks like its own but forwards to a tracking company. Usually analytics or advertising; sometimes fraud prevention, which can trigger extra login checks if blocked. *Kind: `disguised_via_cname`.*

### Checks in on a strict repeating timer {#flag-beacon}
The program reconnects to the same server at very regular intervals (at least five check-ins, timing within about 18%). Sync clients, updaters and chat apps do this, and so does malware waiting for instructions. Worth a look if you do not recognise the program. *Kind: `fixed_schedule_beacon`.*

### Sending far more than it receives {#flag-upload}
The program uploaded at least 128 KB and more than five times what it downloaded. Normal while you back up or upload files. Unusual otherwise. Needs Administrator, because Standard mode does not measure amounts. *Kind: `sent_far_more_than_got`.*

### Connecting directly by number {#flag-direct-ip}
The program connected to a raw internet address without a matching name lookup. Browsers using private DNS (DNS over HTTPS) do this normally. Shown only in Full detail mode. *Kind: `direct_ip_without_dns`.*

## Notifications {#notifications}

**Plain English.** While Pane's window is running, it shows a Windows notification when something new needs a look. Only "Check this" (high-priority) flags notify, each one only once, and at most one notification a minute (several flags are grouped into one). Flags already present when Pane starts do not notify, because you will see them on the page. Clicking the notification opens Pane. If Do Not Disturb or Focus Assist is on, Windows holds notifications back as you have set it to. Turn notifications off, or send a test, under **History & privacy**.

**Technical.** Pane adds an icon to the notification area and uses its balloon, which Windows 10 and 11 show as a notification (with `NIIF_RESPECT_QUIET_TIME`). It checks for new high flags every 5 seconds and stays quiet for the first 20 seconds after start. Dismissed flags never notify. When Pane runs as Administrator, clicking a notification does not open a browser, since that browser would run as Administrator too. The MCP server and the one-shot commands never notify.

## Blocking {#blocking}

**Plain English.** In Full detail mode you can block an app, or one server, for 15 minutes, an hour, or until you allow it again. Blocks are deliberately temporary. If Pane closes or crashes, Windows removes them automatically, so your internet never stays broken.

**Technical.** Blocks are Windows Filtering Platform filters in Pane's own sub-layer, inside a dynamic session (`FWPM_SESSION_FLAG_DYNAMIC`). Only programs and addresses Pane has actually seen connecting can be blocked. Pane refuses to block itself, core Windows processes in the Windows folder, and loopback or local addresses.

## History and privacy {#privacy}

- Pane makes **no cloud calls**, needs **no account**, and has **no telemetry**. Its page listens only on `127.0.0.1` and opens only through the private link printed when it starts. The link changes on every launch.
- On disk Pane keeps a connection log (up to 25,000 entries) and daily totals per app, for 1, 7, 30 or 90 days (your choice). You can switch the connection log off, or clear everything, under **History & privacy**.
- Location: `%LOCALAPPDATA%\Pane` normally; `%ProgramData%\Pane` (readable only by administrators) when Pane runs as Administrator.

## For AI agents {#agents}

Read these rules before interpreting Pane data for a person.

1. **Flags are prompts, not proof.** Never call a program malicious from a single flag. Weigh the publisher, the destinations, and the stated innocent explanations, and say how confident you are.
2. **Check the mode first.** If `bytes_measured` is false, every byte figure is 0 because it was not measured. Do not report "no traffic". Signature `unknown` with a reason about administrator rights means "could not check", not "unsigned".
3. **Respect `lookup`.** `pane_check_domain` results with `"lookup": "cache_only"` only reflect what Windows already had cached. An empty chain there means "not cached", not "clean".
4. **CDN owners are not endpoints.** "Cloudflare", "Akamai", "Fastly" or "Amazon CloudFront" name the delivery network, not the service the app is using. Use the domain when present.
5. **Pane over MCP is read-only.** You can inspect, but not block, unblock, dismiss flags, or change settings. If action is warranted, tell the person what to press in Pane's window.
6. **Explain like the person is not technical**, unless they ask for detail: lead with what it means for them, then the evidence (program, publisher, destination, flag kind).

Field reference: `apps[].signer.status`, `apps[].services`, `apps[].endpoints[].{domain, org, category, remote_ip, remote_port, state, is_cname_cloaked, cname_target, plain_meaning}`, `anomalies[].{kind, severity, title, detail, why, shares, action_advice, first_seen, last_seen}`, snapshot `{mode, bytes_measured, etw_events_dropped, etw_note, history}`, `pane_app_history` `{days[].{date, sent, recv, connections}, first_seen, new_companies[].{org, first_seen}, bytes_recorded, retention_days, summary}` (when `bytes_recorded` is false, sent and received are 0 because they were not measured). Times are Unix seconds (UTC); history dates are local `YYYY-MM-DD`.
