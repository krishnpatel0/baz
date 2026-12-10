---
name: shared-memory
description: Shared memory across runs and targets — campaign agents re-test proven bug patterns on a new target, scribe agents store new patterns and target facts, every entry backed by evidence and a death condition
---

# Shared memory: campaigns and the scribe

Baz remembers across runs with the `memory` tool. A bug proven on one target
becomes a **pattern** that every later scan, on any target, re-tests. What was
learned about one target becomes a **fact** the next scan of that target starts
from. The memory is only worth trusting if nothing false gets in and nothing
stale stays in, so:

- **No evidence, no entry.** A pattern cites a filed finding (`report:<id>`)
  that the reviewers did not reject; a fact cites a finding or a non-empty file
  under `/workspace` (`file:/workspace/recon/example.com/waf_bypass.txt`). The
  tool checks both and refuses the rest.
- **Every entry says how it dies.** `control` is the normal behaviour it was
  measured against; `dies_when` is the observation that would make it false
  ("the endpoint returns 403 for a foreign id", "WAF blocks `<svg/onload>`",
  "the reset token is now 32 random bytes"). When that observation happens,
  `kill` it with the proof.
- **Hit rates decide what is worth time.** `recall` shows each pattern's
  "found on N of M targets tested"; `confirm` and `miss` keep that honest.

## Campaign agent (start of the scan)

Spawned by the root when the task says live patterns are untested here.

1. `memory(action="recall", kind="pattern")`, then again with `query` set to the
   target's stack and features once recon has some (`graphql`, `next.js`,
   `stripe`, `invite`, `s3`, ...). Read this target's facts:
   `memory(action="recall", kind="fact")`.
2. For each untested pattern, decide from its `signature` whether this target
   could have it: the same technology, endpoint shape, flow or parameter. Read
   the recon notes (`list_notes(tags=["recon"])`) and the recon files; wait for the URL agent's files if they
   are not there yet. A pattern whose signature cannot fit (a WordPress bug on a
   Go API) gets a `miss` with that reason, without testing.
3. Test the ones that fit, highest hit rate first, exactly as `test` says,
   with the `control` alongside. Use the test accounts (`test_accounts(list)`).
4. Found: file it as usual (`create_vulnerability_report` with full evidence),
   then `memory(action="confirm", entry_id=..., evidence=["report:<id>"])`.
   Not present: `memory(action="miss", entry_id=..., reason="what was sent and
   what came back", evidence=["file:/workspace/..."])` when you saved the
   responses.
5. A fact that is no longer true here (its `dies_when` happened): `kill` it with
   the file that shows it.
6. Finish with a short report: patterns found again, missed, not applicable.

Record coverage rows for what you tested like any tester, so the matrix knows.

## Scribe (before the scan finishes)

Spawned by the root after the last testing wave, before the chain and
threat-model reviews. It reads `list_reports`, the notes and the coverage rows,
and writes memory.

**A pattern per proven finding** whose review status is not `rejected` (skip the
ones that are only true of this target's data, e.g. a leaked key). Write it so
an agent on a different target can use it cold:

- `title`: the bug in one line, without the target's name.
- `bug_class`: lower case (`idor`, `ssrf`, `xss`, `auth`, `business_logic`,
  `race`, `cors`, `takeover`, `info_disclosure`, ...).
- `signature`: what makes another target a candidate: technology and version
  range, endpoint shape (`/api/v*/orgs/{id}/members`), parameter
  (`redirect_uri`, `next`), flow (invite acceptance, email change, export),
  response tell (`X-Powered-By: Express`, GraphQL introspection on).
- `test`: the exact requests and steps with placeholders (`{victim_id}`,
  `{attacker_session}`), and what a positive and a negative look like.
- `control` and `dies_when`.
- `text`: what made it work and what did not work first (filters, the encoding
  that passed).
- `evidence`: `["report:<id>"]`.

No hostnames, user ids, tokens or cookies of this target in `signature` or
`test`; the tool redacts secrets, but the pattern must stand on its own anyway.

**Facts about this target**, each with a file as evidence (write the file first
if the proof only lives in a tool output): the WAF and what passed it, the auth
flow and session shape, rate limits met, endpoints that need a special header,
which hosts are the real app and which are static, dead ends that cost time
(with what was tried), the test accounts' roles (never passwords). One fact per
entry, `kind="fact"`, a `dies_when` on each.

**Corrections**: confirm a pattern again where this scan found it (`confirm`),
and kill facts this scan disproved.

Report back how many patterns and facts you stored, confirmed and killed.
