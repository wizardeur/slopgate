# Changelog

All notable changes to SlopGate. Versions follow the tag names; the floating
`v1` tag does not exist, so a consumer pins an exact version and must move it
deliberately.

## v1.10.11

### Fixed

- **A markdown document counted as an executable test.** Measured 2026-12-14
  (dsh-nerve PR #981, card 4353b041): trimming 30 lines of prose from
  `rules/per-persona/test-failures.md` was refused with `Mass test deletions
  detected (30 deleted test lines, 0 replacements)`. `isTestFile` matched a
  `test` path segment regardless of extension, so a documentation file was
  counted as a test file. Documents (`.md`, `.mdx`, `.markdown`, `.rst`,
  `.txt`, `.adoc`) are now excluded before the segment match. Executable paths
  are unchanged: `.spec.ts`, `.test.ts`, `tests/`, `main_test.go` still count,
  and the segment-boundary guard that keeps `src/latest.js` and `contest.py`
  out of the shield exemption still holds. Both directions pinned in
  `test/run.js`.

## v1.10.10

### Fixed

- **`ignorePaths` did not reach the per-file hygiene pass.** Measured 2026-12-06
  (wolfe PR #19): `.slopgate.json` named a PDF fixture and the gate still
  reported `Found shell escaping artifacts` inside it. The per-file hygiene
  loop predates `isSkippedFile`, so an ignore entry changed the shields and left
  the hygiene pass reading the same bytes. It now skips binary, generated and
  config-ignored files through the one predicate that already decides both.

## v1.10.9

### Fixed

- **A binary file's diff body reached the hygiene pass.** Measured 2026-12-06
  (wolfe PR #19): a committed PDF fixture red with `Found shell escaping
  artifacts: \pNYT ...` - compressed bytes inside a `GIT binary patch`, matched
  by `\\[a-zA-Z_0-9]+`. git declares the file binary in the header; the parser
  now records that and skips the body, and the engine treats a binary file like
  a generated one (counted in metrics, never scanned). Not config: git says
  binary, the gate believes it. Both directions pinned: a binary body no longer
  trips hygiene, and the same bytes in a `.md` file still do.

## v1.10.8

### Fixed

- **SG-SEC-001 blocked a parameterized statement that interpolated only a constant
  identifier.** Measured 2026-11-19 (card `10b0c3a6`, `dsh-nerve`): the dominant SQL
  shape there is a module-constant table name with `$n` bind parameters,
  `` `SELECT * FROM ${MAILBOX_TABLE} WHERE id LIKE $1 ORDER BY id` ``. Nothing in
  that statement is built from data, but the rule fired because an interpolation
  marker and a SQL verb shared a line, so every new statement carried an inline
  `slopgate-ignore` marker. A two-file fixture (constant identifier plus `$n` vs a
  value concatenated into the SQL) reported BOTH files as hits before the change.
  The rule now reads WHAT is interpolated: a statement whose only dynamic parts are
  `$n` bind parameters and bare `SCREAMING_SNAKE_CASE` identifier names (in a SQL
  name position, or named `..._TABLE` / `..._COLUMNS` / `..._SCHEMA`) is not a hit.
  A value interpolated or concatenated into the statement still blocks, and the
  finding now NAMES the expression (`"userId"`, `"this.table"`). Not exempt, on
  purpose: `f"..."`, `% var` and `.format()` (the gate cannot read which identifier
  a placeholder receives), member expressions such as `${this.table}` (the gate
  cannot see where the value was validated), and any statement without a `$n` bind
  parameter. Consumers can delete the SG-SEC-001 markers on statements of the first
  shape; every site that stays a hit is one of the listed exceptions.

## v1.10.7

### Fixed

- **A merge-base diff over 1 MiB was reported as "cannot compute a diff against the
  base branch".** Measured on `dsh-org` PR #632 (2026-11-04): that PR's diff is
  1,080,625 bytes, `execSync` WITHOUT a `maxBuffer` inherits Node's default ceiling of
  1 MiB, the throw (ENOBUFS) was caught by the same handler that catches a missing
  merge base, and the gate failed with the shallow-checkout message - sending the
  consumer through five checkout-side fixes (fetch-depth 0, an explicit base ref,
  `--unshallow`, moving HEAD onto the PR head) for a problem that was never the
  checkout. Two changes, neither of which turns a red into a green:
  - the ceiling is RAISED to 64 MiB, explicit and on the record;
  - the read SPLITS as a backstop: when the whole-range read still fails, the SAME
    three-dot merge-base range is re-read in batches of the changed paths and the
    chunks are concatenated - byte-identical to the whole read, pinned by test across
    a batch boundary and on a filename that needs shell quoting.
  Fail-closed semantics are preserved and pinned: a missing merge base fails every
  batch the same way it fails the whole read; an empty changed-path list (head ==
  base) yields no batches and still returns null; any failed batch returns null. The
  one honest limit left: a single path whose own diff exceeds the ceiling still fails
  closed - a diff that cannot be read must not be scanned partially.

### Changed

- **`package.json` now carries the released version.** The field had drifted since
  v1.10.4 - the v1.10.6 release note recorded the drift as "worth a decision rather
  than a habit"; this release makes the decision: the field tracks the tag.

## v1.10.6

### Fixed

- **A well-formed ANSI SGR sequence was read as a raw control character, and cost a
  clean diff its whole hygiene allowance.** Measured on `dsh-org` PR #618
  (2026-11-02): two FIXTURE logs whose purpose is to be fed to a parser that matches
  `/\x1b\[1m(.*?)\x1b\[0m/` carry `ESC[1m` by construction, so `checkHygiene`
  charged the full 40-point hygiene penalty and the PR blocked at Engineering Score
  exactly 60 - the same class, at the same number, as the `\dms` case in v1.10.5.
  ESC is now exempt ONLY inside a well-formed SGR sequence; a lone ESC or an ESC
  before any other byte is still an artifact. Both directions are pinned.
- **A control character was reported once per matching rule.** Two overlapping range
  tests each pushed the same message; the second is gone.

### Changed

- **The score is no longer reported as if it were a measurement.** `slopScore` is a
  fixed value per class (security 70/90, slop markers 85, test deletions 75, hygiene
  40), so `AI Slop Score 40%` named a class and told a reader nothing about what to
  fix. The verdict now carries a "What the score is made of" table listing every
  class that fired with the detail the engine had already computed.
- **Hygiene runs per file, and names the file.** It used to run on the joined diff
  text, so "control characters" could not say which file carried them and a reader
  had to re-run `checkHygiene()` by hand to find out.

## v1.10.5

### Fixed

- **A regex class with a suffix was read as a shell-escaping artifact, and cost a
  clean diff its whole hygiene allowance.** Measured on `dsh-org` PR #565: ONE added
  line of 864, `!/\dms\b/.test(specA)`, matched `\\[a-zA-Z_0-9]+` as `\dms`, and the
  artifact branch charged the diff the full 40-point penalty, taking Engineering
  Score from 100 to 60 - exactly its pass threshold - so a PR whose 12-shield
  security verdict was 100% green came back `BLOCKED` at `60/100 >= 60/100`.

  `\d` is a character class and `ms` is a literal suffix. Both predicates missed it
  because `validEscape` is anchored to the WHOLE match and `regexClass` wants exactly
  one letter, so a class followed by anything was neither shape.

  The narrowing is scoped to **regex literals**, not to the escape list: adding `s`,
  `d`, `w`, `b` to `validEscape` would have fixed the same line in one character and
  turned the rule into a rubber stamp for every consumer repo. An artifact in code is
  still an artifact.

- **A comment that talks about an escape was read as an artifact.** The fix for the
  false alarm above was itself blocked by that same false alarm: the comments
  documenting the rule were matched as four artifacts (`\dms`, `\wizz`, `\data`). A
  line whose content starts with `//`, `/*`, `*`, `#` or `<!--` never reaches a shell,
  so an escape written there is being talked about, not executed. This is the line the
  file already drew for escaped backticks, finished rather than half-made.

### Known limit

- `\t` and `\n` still swallow a glued suffix (`\to`, `\thing`), because `validEscape`
  is case-insensitive and anchored to the prefix. Pre-existing, and a separate change.

## v1.10.4

### Fixed

- **SG-SEC-001 joined two statements into one and called it SQL injection.**
  `blockMatch` searched a `[\s\S]{0,240}?` window, which walks through `;`, `)`
  and newlines. In dsh-org PR 551 a **fully parameterized** query

      UPDATE session_identity SET preset_origin = $1 ... , [v, id]

  sat 222 characters from `say(\`wrote : \${wrote}\`)` - a log line, a separate
  statement, after an `await db.end()` - and the rule reported "unparameterized
  SQL injection" at line 1 with the approx flag, blocking the PR. Both findings
  on that file were this one joint.

  The window no longer crosses a statement boundary: the gap between the SQL verb
  and the interpolation may contain no `;` and no `)`.

- **`}` is allowed in the gap.** The first version of this fix forbade it and lost
  `.format()`, whose placeholder `{}` is written INSIDE the query. Measured:
  `.format` went 1 -> 0 and only the brace was responsible.

### Also in this release (from 1.10.2, which never ran)

- SG-SEC-009 and the diff's CONTEXT lines (see 1.10.2).

### Not weakened

Four true-positive classes are pinned by tests: `\${}` inside the query,
string concatenation, `%s`, `.format()`, and Python f-strings. Reverting the
window reds the suite.

## v1.10.3

**v1.10.2 could not run at all.** It shipped a `node_modules` symlink.

### Fixed

- **`node_modules` was committed in v1.10.2 and every consumer's run failed
  before the gate ran.** A worktree convenience link (`node_modules ->
  /some/checkout/node_modules`, the same symlink `.gitignore` was supposed to
  cover) slipped into the release commit: `.gitignore` listed `node_modules/`
  with a trailing slash, and a trailing slash matches a DIRECTORY, not a symlink
  of the same name. GitHub Actions then tried to stage the action repository and
  died on

      Could not find file '.../_staging/slopgate-.../node_modules'

  measured on dsh-org PR 552 at 2026-10-30T05:54:24Z, before any finding was
  produced. The link is removed and `.gitignore` now carries the bare name as
  well, with the reason written next to it.

### What v1.10.2 was for, unchanged

The SG-SEC-009 context-line fix is in this release exactly as it was in 1.10.2;
1.10.2 never got to run, so this is the first release that carries it to a
consumer. See the 1.10.2 entry for the mechanism.

## v1.10.2

**v1.10.1 did not fix the case it was released for.** Released the same night,
after v1.10.1 was measured still failing on the exact shape it targeted.

### Fixed

- **SG-SEC-009 kept firing on `env:` when the `env:` header was a CONTEXT line.**
  v1.10.1 taught the rule the YAML block a changed line sits in, but the engine
  built that block map from the diff's **added** lines only. A workflow that
  already has an `env:` block and adds a key under it - which is what closing an
  injection looks like in an existing file - has the `env:` header as CONTEXT,
  so the new key read as "unknown block", and an unknown block means "fire as
  before". The rule fired on its own remediation, one release after the release
  meant to stop it.

  Hunks now retain their context lines and the block map is built from both.
  Measured on the real shape (dsh-org PR 552, `.github/workflows/checks.yml:146`):
  zero findings; the same body inline in `run:` still fires; `head.ref` under
  `env:` still fires.

### Why the tests did not catch it

The v1.10.1 fixture added `env:` itself, so the header was an ADDED line and the
map saw it. The fixture reproduced a workflow being created, not one being
repaired. Two fixtures now pin both: `env:` as context (must NOT fire) and
`run:` as context (must fire), and reverting the context feed reds the suite.

## v1.10.1

One consumer-observable change, and it removes a false alarm.

### Fixed

- **SG-SEC-009 no longer fires on its own remediation.** The rule tells you to
  pass untrusted `github.event.*` fields through environment variables, and then
  reported the line that does it:

      env:
        BODY: ${{ github.event.comment.body }}     <- was CWE-426 CRITICAL
        run: echo "${{ github.event.comment.body }}"   <- still is

  Both are one line to a matcher that only sees text. The engine now supplies the
  YAML block each changed line sits in (`env`, `run`, `with`, or unknown), and the
  rule stays silent only inside `env:`/`with:`. **If your workflow was red on the
  `env:` shape, that red goes away.** Inside `run:`, or where the block cannot be
  determined, it fires exactly as before.

### Not weakened

- `github.event.pull_request.head.sha` and `.head.ref` still fire in every block,
  `env:` included: routing a head ref through an environment variable changes
  where it is evaluated, not what it is worth, and a checked-out head ref runs
  attacker code.
- `github.head_ref` - the alias - is now matched explicitly. It was silently NOT
  matched per line before this release: the pattern only knew the dotted
  `github.event.<field>` form. That is a gap this release closes, not inherits.

### Verified

106 checks before, 116 after. Three mutations, each restored, each reddening the
suite: removing the `env:`/`with:` exception, reverting "a named key is its own
block", and removing the `head_ref` branch.

## v1.10.0

Twelve commits since v1.9.2. Two of them change something a consumer can
observe; the rest are internal.

### Changed

- **SG-SEC-005 is now advisory (LOW) instead of a blocking finding**, for the
  documented-swallow shape. A `catch` that swallows an error on purpose, with a
  comment saying so, was being reported as a finding and failing the gate. It is
  now reported at LOW severity and does not fail the build. **If your gate was
  green-by-exception on this rule, or red because of it, the red goes away.**
  Nothing else about the rule moved: an UNDOCUMENTED swallow is still reported at
  its original severity.

- **The action runs on `node24`** (`action.yml` `runs.using`), not `node20`.
  GitHub is retiring the node20 runtime for actions, and an action that still
  declares node20 gets a dated failure that lands in the CONSUMER's CI, not
  here.

### What deliberately did NOT change

- **`engines.node` stays `>=20`.** The runtime GitHub ships and the
  compatibility the library promises are two different promises, and this
  release moves only the first. The test job still pins `node-version: '20'`
  so the suite keeps exercising the oldest supported line; a runtime bump
  cannot hide an API that needs something newer.

- No new inputs, no removed inputs, no rename, no changed default. A workflow
  that pinned `@v1.9.2` and moves to `@v1.10.0` changes nothing except the two
  items above.

### Verified

Under node v24.13.0: the suite reports 106 checks passed, the same count it
reports on 20, and `node bin/slopgate.js --help` exits 0.