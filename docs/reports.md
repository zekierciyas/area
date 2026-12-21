# Reports

```bash
area report <scan.json> -f <format> [--audience developer|executive] [-o file]
```

| Format | Use it for | Notes |
|---|---|---|
| `md` (default) | Pull requests, tickets, notes | Plain Markdown. Printed to the screen without `-o`. |
| `html` | Reading in a browser, sharing | One file, no scripts, dark mode, prints well. |
| `pdf` | A report to send or archive | The AREA design. Needs `-o`. |
| `docx` | Editing in Word | Needs `-o`. |
| `json` | Other tools | The scan result as it is. |
| `sarif` | GitHub code scanning, IDEs | SARIF 2.1.0. Accepted risks become suppressions. |

## Audiences

- **developer** (default): every finding with evidence, impact and the fix with code.
- **executive**: the summary, both scores, top risks and quick wins. No evidence, no code.

## The PDF

A dark cover with the AREA wordmark, a radar, the two score rings (RE resistance and dependency risk)
and a severity bar. Then light pages: the summary with category bars, one card per finding with a
colored severity strip and code boxes, the MASVS table, accepted risks and the scope notes. Every page
has a header band and a footer with the page number, the area version and the analysis mode.

`--print` gives a light cover with the same layout, for printing.

The PDF is written without any library, with built-in fonts and vector drawing, so it looks the same on
every machine.

## What is always true

- Secret values are masked. If a report would contain a full secret (for example in a baseline reason),
  it is not written. `area audit-masking <file>` checks any file.
- The report says which analysis ran: "built-in checks only" or "hybrid" (with REA).
- Both scores are shown, with the reason when one is capped.

## SARIF in GitHub Actions

```yaml
- run: area ci app.apk --fail-on high --sarif area.sarif --authorized
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: area.sarif
```

`area ci` exits 1 when a finding at the given severity or worse exists. Accepted risks and inconclusive
findings do not count.

## Evidence bundle

`area evidence create scan.json -o bundle.zip` packs the scan, a Markdown report and one masked evidence
file per finding with a SHA-256 manifest. The manifest shows edits to single files. It is not a
signature, so record its hash somewhere separate.
