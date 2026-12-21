# Scoring

The scores are deterministic: the same findings give the same scores. Scoring version: 5.

A scan has two scores. They answer different questions, so they are not mixed.

- **RE resistance** (the overall score): how hard the target is to reverse engineer or tamper with.
- **Dependency risk**: known vulnerabilities and unpinned versions in what the target depends on.

A strong target with an old, vulnerable dependency should read "RE resistance A, dependency risk F",
not one misleading grade.

## RE resistance

### Categories and weights

| Category | Weight |
|---|---|
| Obfuscation | 20 |
| Anti-tamper | 15 |
| Anti-debug and anti-hook | 15 |
| Secrets and keys | 15 |
| Network security | 10 |
| Data storage | 10 |
| Exposed surface | 10 |

### Category score

Each assessed category starts at 100. Every finding in it subtracts a penalty:

| Severity | Penalty |
|---|---|
| critical | 40 |
| high | 25 |
| medium | 12 |
| low | 5 |
| info | 0 |

The penalty is multiplied by the finding's confidence (0 to 1). The category score is floored at 0.

### Overall score

The weighted average of the assessed categories, then the caps below.

Grades: A 90 and above, B 80, C 70, D 60, F below 60.

### Coverage

Coverage is the share of the RE-resistance weight that was assessed. Read the score together with
coverage: a high score over low coverage says little.

## Dependency risk

The third-party category on its own. Its score starts at 100 and loses the same penalties, scaled by
confidence, and the same caps apply to it. It is only assessed when the dependencies were checked
against a vulnerability database (`area deep --osv`). A dependency list without that check is
inconclusive, because versions that were only listed were not judged. The score is "not assessed"
when no dependency check ran.

A vulnerability finding rests on a version match, not on proof that the vulnerable code is
reachable, so its confidence is 0.7.

## Caps

A finding limits the score it belongs to, and a finding we are sure of limits it harder. A finding
counts as confirmed at a confidence of 80% or more. The lowest ceiling that applies wins.

| Severity | Confirmed (80%+) only | Ceiling |
|---|---|---|
| critical | yes | 59 |
| critical | no | 79 |
| high | yes | 79 |
| high | no | 89 |

For example, a critical finding at 70% confidence caps the score at 79 (at most 79). The same finding
at 90% confidence caps it at 59 (at most 59). A confirmed high finding caps at 79, an unconfirmed one
at 89 (at most 89). Evidence that raises confidence, for example a REA verdict with basis `traced`,
makes the cap harder. A refuted finding leaves the score.

## Unreadable names: the blind cap

Some rules decide from the names of classes, methods and fields (`isRooted`, a PIN gate, `verifyOtp`,
`isPremium`). An obfuscator such as R8 renames them, and those rules then cannot run. Their silence is not
a clean result. When fewer than half of the class and method names in the app's own code are readable
(a name of one or two characters counts as unreadable), the scan records the rules that could not run
(`score.blind`), shows them in the report, and caps the RE resistance score at 89, so it cannot be an A.
`score.blind.rule_coverage` is the share of code rules that could run.

Pass the build's mapping file (`--mapping mapping.txt`, from R8 or ProGuard) and the names are restored
before the code checks. The rules then run, the cap does not apply, and a clean result means what it says.

## Not assessed and inconclusive

- A category with no check for the target type is **not assessed**.
- A category where a check could not decide (an encrypted iOS binary, too few classes, an unreadable
  manifest, no Electron binary for the fuses, dependencies that were listed but not checked) is
  **inconclusive**. An info finding says why.

Both are left out of the scores. They never count as clean.

## Baselines

A baseline accepts known risks. Accepted findings leave the scores but stay in the report under
"Accepted risks" with their reason and expiry date. An expired entry counts again. Accepting a risk is
not fixing it: `diff` and `verify` keep treating an accepted finding as open.

## What the scores do not mean

They measure how many known, detectable weaknesses a target has, not a guarantee. A high RE
resistance score does not mean the target resists a determined attacker.
