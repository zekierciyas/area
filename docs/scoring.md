# Scoring

The score is deterministic: the same findings give the same score. Scoring version: 3.

## Categories and weights

| Category | Weight |
|---|---|
| Obfuscation | 20 |
| Anti-tamper | 15 |
| Anti-debug and anti-hook | 15 |
| Secrets and keys | 15 |
| Network security | 10 |
| Data storage | 10 |
| Exposed surface | 10 |
| Third-party code | 5 |

## Category score

Each assessed category starts at 100. Every finding in it subtracts a penalty:

| Severity | Penalty |
|---|---|
| critical | 40 |
| high | 25 |
| medium | 12 |
| low | 5 |
| info | 0 |

The penalty is multiplied by the finding's confidence (0 to 1). The category score is floored at 0.

## Overall score

The weighted average of the assessed categories, using their weights. Then caps apply:

- If any critical finding exists, the overall score is at most 59.
- Otherwise, if any high finding exists, it is at most 79.

Grades: A 90 and above, B 80, C 70, D 60, F below 60.

## Coverage

Coverage is the share of the total weight that was assessed. A scan that assessed every category
except third-party code has 95% coverage. Read the score together with coverage: a high score over
low coverage says little.

## Not assessed and inconclusive

- A category with no check for the target type is **not assessed**.
- A category where a check could not decide (an encrypted iOS binary, too few classes, an unreadable
  manifest, no Electron binary for the fuses) is **inconclusive**. An info finding says why.

Both are left out of the weighted average. They never count as clean.

## Baselines

A baseline accepts known risks. Accepted findings leave the score but stay in the report under
"Accepted risks" with their reason and expiry date. An expired entry counts again. Accepting a risk is
not fixing it: `diff` and `verify` keep treating an accepted finding as open.

## What the score does not mean

It is a measure of how many known, detectable weaknesses a target has, not a guarantee. A high score
does not mean the target resists a determined attacker.
