# Data sources

Pane works offline. To name the companies and trackers behind connections, it ships two small reference tables in its source code. This file records where they come from.

## Tracker list (`src/intel/trackers.rs`)

A hand-curated list of about 50 tracker entries (domain suffixes), each with a vendor name, a category and a short description written for Pane.

- The domain names and vendor names are factual identifiers. The descriptions are Pane's own wording.
- The section on CNAME-cloaked trackers was informed by public research on CNAME cloaking (including AdGuard's MIT-licensed [cname-trackers](https://github.com/AdguardTeam/cname-trackers) research and public NextDNS CNAME-cloaking write-ups). Pane does not include or copy any third-party list files; all entries and descriptions in `trackers.rs` were written by hand for Pane.

## Company address ranges (`src/intel/ip_orgs.rs`)

About 115 network ranges (for example Cloudflare, Google, Microsoft, Amazon, Anthropic), each labelled with the operator's name and a category. These are the operators' publicly announced address ranges, written out by hand. No commercial IP database (such as MaxMind or IPinfo) is included.

## Your own ranges

You can add ranges by placing `ip-ranges.csv` (`cidr,org,category`) in Pane's data folder. Pane reads it locally and never uploads it.

## Rust crates

The open-source libraries compiled into `pane.exe`, and their licence notices, are listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). Regenerate it with `scripts/third-party-notices.ps1` after any dependency change.
