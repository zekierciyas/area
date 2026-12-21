# Example: logic review of a demo shop

A worked example of [the logic review flow](../../docs/logic-review.md): a small shop front end with
logic flaws **added on purpose**, the findings file an agent should produce for it, and the commands that
merge the review into area's report. `tests/test_logic_review_example.py` runs these steps, so the example
stays correct.

```
examples/logic-review/
├── target/               the demo shop (index.html, app.js, package.json); fictional API, do not deploy
├── logic-findings.json   the expected agent output: 9 findings, 1 verdict, 2 reviewer notes
└── prompt.md             the prompt used with the agent
```

## 1. The built-in scan sees almost nothing

```bash
area scan examples/logic-review/target --level quick --authorized -o out/shop.json
```

```
AREA-JS-001  high  Source code is readable  app.js
```

That is all a pattern scan can say: every line of `app.js` is ordinary code.

## 2. The agent reviews the flows

In Claude Code, with the skill installed (`area skill install`):

```
/area-logic-review
```

or paste [prompt.md](prompt.md). The agent reads `out/shop.json` and `target/app.js`, follows the checkout,
coupon, login and admin flows and writes `logic-findings.json`. The expected result is in this folder:

| Id | Severity | Flaw |
|---|---|---|
| REA-LOGIC-003 | critical | the login code and the user's token reach the browser before the code is verified |
| REA-LOGIC-001 | high | order total and item prices computed in the browser and sent to the server |
| REA-LOGIC-002 | high | every coupon code, including a 100% staff code, shipped to the browser |
| REA-LOGIC-009 | high | chain of 001 and 002: the buyer controls the price |
| REA-LOGIC-004 | medium | admin access decided by a role kept in the browser (needs server check) |
| REA-LOGIC-005 | medium | confirmation step carries no proof of payment (needs server check) |
| REA-LOGIC-006 | medium | orders loaded by id with no sign of an ownership check (needs server check) |
| REA-LOGIC-007 | medium | redirect after login to any address in `next` |
| REA-LOGIC-008 | low | session token and role kept in localStorage |

Each finding has its numbered flow, for example REA-LOGIC-003:

```
1. source  app.js:62  sessionStorage.setItem("pendingCode", data.code);
2. call    app.js:67  if (entered === sessionStorage.getItem("pendingCode")) {
3. assign  app.js:69  session = { token: user.token, role: user.role, id: user.id };
4. sink    app.js:70  localStorage.setItem("session", JSON.stringify(session));
```

## 3. Merge and report

```bash
area import out/shop.json examples/logic-review/logic-findings.json -o out/shop.logic.json
area report out/shop.logic.json -f md -o out/shop-review.md --audience reviewer
```

```
imported 9 finding(s)
verdicts: 0 confirmed, 0 refuted, 1 context
reviewer notes: 2 added
```

The score drops from 89 to 59 and is capped by the critical finding. The reviewer report shows the flows in
section 5 ("Flow findings"), the chain in section 6 and the findings that need a server to confirm in
section 11.

## 4. After the fix

Fix the code, rescan, and let the agent recheck its own findings against the new code (it drops the ones
that are gone). Then compare:

```bash
area diff out/shop.logic.json out/shop-v2.logic.json --fail-on-regression
```
