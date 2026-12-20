# Security and responsible use

## Use

area analyzes software to find weaknesses. Run it only on software you own or have written permission
to test. The skill asks for this confirmation on the first command, and `scan` refuses to run without
`--authorized`. Passing the flag is your statement that the permission exists.

Reports describe weaknesses and fixes. They do not contain exploitation steps.

## What area does with a target

- It reads the target and never runs it.
- Scans, reports, fixes and diffs make no network requests, with one exception: `scan <url>` makes plain GET
  requests to the site you name (its page, the same-origin scripts the page declares and their source maps; at
  most 150 files and 60 MB, no crawling, no path guessing, no forms, no script execution). Only scan sites you own
  or may test. Otherwise only two commands use the network, and only when you run them: `setup` downloads Node.js, JADX and REA from nodejs.org, github.com and npm, and
  `deep --osv` sends public Maven coordinates (group:artifact:version) to api.osv.dev to look up known
  vulnerabilities. Nothing about the target, its name or its owner is sent.
- It writes only the files you ask for: scan JSON, reports and evidence bundles.
- Archives and manifests are treated as untrusted input: entity declarations are rejected, entry
  sizes are capped, and damaged files are rejected instead of guessed at.

## Secrets

Secret values found in a target are masked in every output. `area audit-masking` checks files for
leaks, and `report` and `evidence create` refuse to write output that contains one. Secrets without a
recognizable shape (a plain password) cannot be detected this way. Do not paste raw target data into
tickets or chats.

## Reporting a problem in area

Open an issue in this repository. Do not include real secrets or customer binaries.
