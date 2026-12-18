# Fix commits from repository advisories: tighter link rules, measured (18 Dec 2026)

The blind hand check in `docs/evidence/staging-2026-12-19-repo-advisories/` (#105) measured the fix commits that
`github-repo-advisories` adds at strict precision **0.750** (75 of 100, Wilson 95% [0.657, 0.825]). This folder
measures the rules of this PR on three sets:

1. the same 100 rows (seed 2026121901), using #105's settled verdicts;
2. a fresh holdout of 120 advisories the rules were not tuned on, judged blind;
3. the bench's GHSA-only bugs.

It also explains why 58 of the bench's 120 GHSA-only bugs are not in staging (§5).

Everything was read on 18 Dec 2026, 13:00–14:40 UTC:

- GitHub with `gh api`: read-only REST, about 1,100 requests, 0.3–0.4 s apart;
- staging D1 with `wrangler d1 execute … --remote --json`: SELECTs only.

No local server or database was run, and nothing was written to staging. The advisory and commit text in the
packets is third-party text, so it is not committed. Its sha256 hashes are (`*/packets.sha256`).

## 1. The rules

`linkMentions` (`packages/core/src/advisory-text.ts`) reads the advisory text one sentence at a time. Each PR or
commit link gets one of three roles:

| Role | When | What is stored |
| --- | --- | --- |
| **fix** | The nearest cue before the link is "fixed", "fix", "patched", "resolved", "addressed", "mitigated", "remediated" or "closed". Failing that, the first cue after the link is a fix cue about the link: only "which", "that", "is", "was", "has been", "for the", "contains the" and the like stand between them ("#12 fixes", "#12, which fixed", "see #12 for the fix"), or the cue sits in a parenthesis that opens right after the link ("PR #12 (token lifetime, GHSA fix)"). A cue in another clause does not count ("#12 made the route public, upgrade to the patched release"). Failing that, the link sits under a Fix, Fix commits, Patches, Resolution, Mitigation or Remediation heading (not "Suggested …"). | The commit, or the PR's merge commit, as `ref_fix`: **medium**. The PR as `pr` (low). |
| **ambiguous** | Anything else: a References list, a table row, a link after "deployed" or "revision". | A commit link as `ref_web`, a merge commit as `ref_other`: **low**. The PR as `pr` (low). |
| **context** | The sentence says "introduced", "root cause", "regression", "incomplete", "until", "original(ly)", "earlier", "previous", "prior", "sibling", "precedent", "mirror", "nearest", "added in", "found during", "caused by", "predates" or "related". Or it names a GHSA or CVE id other than the advisory's own. Or the link sits under a Root cause, Background, History, Credits or Related heading with no fix cue. | Nothing. |

The rules also cover the following:

- **Bare `#N`.** It is a PR only when its role is fix or context. A bare `#N` with no fix or context wording is not
  read as a PR at all: list numbers, stack frames, anchors (`](#3-0)`) and finding numbers looked like PRs before.
- **A link named twice.** It takes the strongest role: context over fix over ambiguous.
- **Confirmed by GitHub.** A PR is used only when `GET /repos/{repo}/pulls/{n}` shows it merged. That endpoint only
  returns that repository's own PRs; an issue number gives 404.
- **Merge age.** A PR named as the fix that merged more than 365 days before the advisory was published counts as
  ambiguous.
- **The derive** (`deriveFixCommits`). A `github-repo-advisories` link is medium only as `ref_fix`. The "one
  record's commits all in one repo, at most 3" rule no longer lifts it. `GET /v1/fixes` serves medium and above by
  default, so it never serves an ambiguous link.
- **The pattern.** It reads PRs named as the fix first and never reads PRs named as context. It keeps `merged_at`.
  `RULES_VERSION` makes it list every repo once more, so stored advisories are parsed again under these rules (§6).

## 2. The same 100 rows (#105 sample, seed 2026121901)

`rerun.mts` is bundled with esbuild from a checkout, so it runs that checkout's pattern, parser, linker and derive.
It was run on `main` (`113b93e`) and on this branch over the 95 advisories of the sample. The GitHub answers came
from `fetch.py`.

**The old rules reproduce staging's confidence for 98 of the 100 rows.** The other two, r4 and r72, are low in
staging because staging's key has other records' commits, and medium in a per-advisory run. Neither changes the
result: r72 is not served under the new rules, and r4 is `ref_fix`, which is medium whatever else is stored.

| | Rows served (medium+) | Y | Strict precision | Wilson 95% |
| --- | ---: | ---: | ---: | --- |
| **Before** (#105, settled) | 100 | 75 | **0.750** | [0.657, 0.825] |
| **After** (this PR) | 75 | 72 | **0.960** | [0.889, 0.986] |

These rows hold the following (`sample/rerun-results.json`):

- **Failures removed: 22 of 25.** All 22 N rows are gone:
  - 5 `#N` that is not a PR;
  - 10 PRs named as the origin or context;
  - 6 earlier or sibling fixes;
  - 1 deploy revision.
- **Still served: 3 P rows** (r46, r79, r81). Each is a companion commit that the advisory itself lists under "Fix".
  Wording cannot tell these apart.
- **Correct fixes moved below medium: 3 of 75** (r21, r27, r84). They stay stored as `low`. Each sits only in a
  References list with no fix wording ("[#1028: Update the container runtime …](…)"), so it is ambiguous by these
  rules.

These rules were written after reading this sample's failures, so the numbers above are **in-sample** and
optimistic. §3 measures them on advisories they were not tuned on.

On these 95 advisories, the new rules also serve 2 rows the old rules did not:

- GHSA-j8f7 `94859df33a`;
- GHSA-48gp `4a1e410702`, the fix PR #3683 that #105 named for r99.

Both were judged blind with the holdout (h29, h45): **both Y**.

## 3. Holdout: 120 advisories the rules were not tuned on

**Frame.** `holdout_draw.py` takes the 355 `github-repo-advisories` advisories in staging `fix_refs` that are not
among the sample's 95. It draws 120 of them with seed 2026121902.

**Rows.** `holdout_fetch.py` and `rerun.mts` ran old and new rules over them:

- Old rules: **131 medium rows**.
- New rules (`981417e`): **106 medium rows**. 105 of them were already medium, and 1 is new.
- 26 rows were medium before and are not now.

**Packets.** `packets.py` drew 50 of the 106 kept rows (seed 2026121903). It added all 26 dropped rows and the 2 new
sample rows of §2. That makes 78 packets, shuffled (seed 2026121904), as #105 built them: advisory text capped at
8,000 characters, commit message, file stat and diff capped at 14,000. They carry no group, kind, confidence or how
the link was found.

**Judges.** Two blind judges (A and B) judged every packet. Each was four fresh-context agents of about 20 packets.
They saw only `RULES.md` (#105's, unchanged) and their packets. In #105, judge 1 was the session that ran the check.
Here both judges are fresh agents, because this session wrote the rules.

**Agreement: 78 of 78.**

| Holdout rows (rules `981417e`) | n | Y / P / N | Strict precision | Wilson 95% |
| --- | ---: | --- | ---: | --- |
| **Kept at medium** (random 50 of 106) | 50 | 49 / 1 / 0 | **0.980** | [0.895, 0.996] |
| **Dropped** (all 26) | 26 | 5 / 0 / 21 | 0.192 | [0.085, 0.379] |

- **What the old rules served on this frame.** The kept rate (0.980 × 105) plus the 5 correct dropped rows, out of
  131, gives an estimated **0.82**. That matches #105's 0.750 within its interval.
- **The 21 dropped N rows** are the following:
  - 7 commits the advisory names as introducing the bug;
  - 5 earlier, prior, incomplete or sibling fixes;
  - 1 commit in another repo, cited as bypassable;
  - 1 PR merged 16 months before publication (h71). The age guard is the only rule that removed it.
  - 7 unrelated commits, such as README badges, CI changes and UI components, that a bare `#N` or a passing PR link
    had pulled in.
- **The 5 correct dropped rows.** Three of them (h0, h13, h52) sat under a maintainer's "Remediation" heading.
  - The rules were changed after the holdout was judged: a heading that starts with "Remediation" or "Mitigation"
    counts as a Fix heading.
    - The first version of this change (`a2b1baf`) matched the word anywhere in a heading and not after
      "Suggested", "Recommended" or "Proposed". It lifted one more row on a sample advisory: GHSA-6whf `2bc37b1999`,
      under "### Affected versions and remediation". Both judges said N (packet `x0`, `judges/extra-judge-*.tsv`).
    - The final rule needs the word first. Compared with the judged rules (`981417e`), it changes exactly h0, h13
      and h52 (all judged Y) and no row of the sample or the bench.
  - **2 correct holdout fixes stay below medium.** h19 is a bare PR URL at the end of the impact paragraph. h35's
    sentence also says "introduced in".
  - The change was made after seeing those verdicts, so the holdout is no longer fully held out for this one rule.
- **The P row** (h37) is a companion PR that the advisory names next to the fix.

## 4. The bench's GHSA-only bugs

The bench file is #105's `bench/bench-ghsa-only.json`: 120 bugs and 136 GHSA ids, taken from `Motiontic/agentic-bench`
at `3633fc2`.

- One bench repo was corrected: GHSA-m6pq is published in `siyuan-note/siyuan`, not `siyuan-note/siyuan-harmony`.
- All 136 advisories were fetched from GitHub, so the 58 not yet in staging are counted too.
- `bench/rows-*.json` hold the rows that old and new rules derive.

| | Bugs whose bench fix commit is served (medium+) | Bugs with a served row that is not the bench fix |
| --- | ---: | ---: |
| Old rules | 95 | 23 |
| New rules | 80 | 18 |

**The 15 bench fixes no longer served were judged blind.** Both judges judged all 15 (`bench_packets.py`, seed
2026121905). They agreed on all 15:

- **14 are N.** Each bench label is a commit that the advisory text names as something other than the fix. Six
  examples:
  - "Introduced in `132cc0a` (#700)";
  - "main at `eb3237d`" (the affected version);
  - "introduced deliberately by SSRF-hardening commit #5826";
  - "a remaining path from issue #566 / PR #567";
  - the Host/Origin guards "added for #4510 and #4517 … does not cover";
  - another advisory's PR.

  These labels look like they were taken from the same text links, so **the bench's fix label is wrong for these 14
  bugs**. They are listed in `bench/packets-key.json`, and the reasons are in `judges/bench-judge-*.tsv`.
- **1 is Y**: GHSA-gjf9's "Follow-up commit" `1eca4ce5`. It is now low, because "follow-up" is not fix wording.

**Correct bench fixes lost: 1** (95 − 14 wrong labels = 81 correct before; 80 now).

## 5. Why 58 of the 120 bench bugs are not in staging (#105 §6)

The inputs are the staging cursor of `github-repo-advisories` (`gap/cursor-staging.json`, written 18 Dec 12:29 UTC),
its runs and the watchlist. `gap58.py` puts each bug in one bucket (`gap/gap58.json`):

| Reason | Bugs |
| --- | ---: |
| **The first pass has not reached the repo yet** | **57** |
| Not in D1: CVE-keyed, and the CVE has no record in staging yet | 1 |
| Repo not on the watchlist | 0 |
| A skip (parse failure, `since`, withdrawn) | 0 |

- **First pass not finished.** The source has had one run, on 18 Dec from 12:01 to 12:30. It ended
  `github-deferred` at the hourly GitHub cap (4,000) after 97 steps, with the cursor at `at: 166` of the
  watchlist's 225 repos. The 57 bugs sit in 12 of the 59 repos not reached yet:

  | Repo | Bugs |
  | --- | ---: |
  | `siyuan-note/siyuan` | 21 |
  | `pipeboard-co/meta-ads-mcp` | 7 |
  | `ruvnet/ruflo` | 7 |
  | `stacklok/toolhive` | 7 |
  | `xorbitsai/inference` | 4 |
  | `pinepaper/mcp-server` | 3 |
  | `zereight/gitlab-mcp` | 3 |
  | Five others | 1 each |

  The source is `daily`, and a daily source is due once 23.5 hours have passed since its last success (`isDue` in
  `apps/collector/src/planner.ts`). The 18 Dec 14:45 UTC tick came under three hours after the 12:01 run, so it
  started nothing, and no run was recorded after it (checked 15:15 UTC). The next run is the 14:45 UTC tick on 19 Dec,
  and it carries on from repo 166. The hourly continue cron (`CONTINUE_CRON`) resumes only git sources.
- **The one bug in a repo already passed** is `NousResearch/hermes-agent` GHSA-rfch-f32v-386j.
  - The cursor's mark for that repo (`2026-12-16T19:22:09Z GHSA-jhq9…`) is later than the advisory's `updated_at`,
    so the pattern handed it on.
  - It names CVE-2026-153028, which has no `vulns` row in staging.
  - The linker keeps a CVE-keyed advisory out of the hot tables when no record of that CVE is in view
    (`packages/linker/src/link.ts`, the "CVE-keyed hub" rule): MTI cannot tell a real CVE from a reserved one.
  - The same holds for the repo's GHSA-jhq9 (CVE-2026-153026). Both load once CVE List publishes the CVE.
  - This is by design and is not changed here.
- **The bench's `siyuan-note/siyuan-harmony` row** is GHSA-m6pq, published in `siyuan-note/siyuan` (on the
  watchlist, not reached yet). So no bench bug depends on a repo that is missing from the watchlist.

## 6. Prefer the commit in the patched range: measured, not used as a gate

`cmp.py` asked GitHub's compare API (`/compare/{tag}...{sha}`, tags `v<ver>` and `<ver>`) whether each sampled
commit is in a patched release. The output is `sample/patched-range.json`.

- A gate of "in no patched tag means not medium" would remove 2 failures: r79 (a 0.14.0 follow-up for a 0.3.0
  advisory) and r98 (the v2 fix for a v1 advisory).
- It would also remove 4 correct fixes, r16, r53, r67 and r95: mainline commits whose patched version is a
  backport tag.
- 22 of the 100 rows have no patched tag that resolves.
- It would also cost 1–2 GitHub requests per row.

So it is not used. The 365-day merge-age guard is the cheap form of the same idea. On these sets it fired once
(holdout h71, N).

## 7. What happens on deploy

- **The pattern lists every repo once more.** `RULES_VERSION` is 2. A cursor without `v: 2` keeps its place (`at`)
  but forgets the per-repo marks.
  - The current pass finishes from repo 166, then the next pass lists repos 0–165 again from their first pages.
  - Every stored advisory is parsed again, and `fixRefWrites` replaces its `fix_refs` rows with the new ones.
  - Cost: about one first pass, about 316 list pages plus PR reads. Fewer PRs are read than before, because bare
    `#N` and context PRs are no longer read. That is one or two daily runs under the GitHub cap.
- **Stored `fix_commits` rows.** None come from repository advisories yet (#105 §1: the in-Worker derive is
  missing). When the derive fix lands, rows are derived from the re-parsed refs.
- **Until the re-pass reaches a repo,** its stored `ref_other`/`ref_web` refs are already low under the new derive,
  because they are not `ref_fix`. So nothing ambiguous is served in between.

## 8. Review follow-up: a fix cue after the link must be about the link

The review of #106 found that a fix cue anywhere after a link made the link the fix: in "#12 made the route
public, upgrade to the patched release", #12 was read as the fix. Now a cue after the link counts only as §1 says.
Re-run on the same inputs (no new GitHub reads):

| Set | Before this change | After |
| --- | --- | --- |
| **#105's 100 rows** | 72 / 75 = 0.960 [0.889, 0.986] | **72 / 75 = 0.960** [0.889, 0.986]: no row changed |
| **Holdout**, 120 advisories | 109 medium rows | **109 medium rows**, the same rows; one `low` row is no longer read |
| **Bench**, 120 GHSA-only bugs | 78 exact fixes served, 18 bugs with another row served (this script's count) | **78 and 18** |

- **The first form of the change lost one correct row.** GHSA-fjgc (`744c36e581`, PR #13699) is named under
  "Credit" as "PR #13699 (token lifetime, GHSA fix)". A Credits heading makes a link context unless its sentence
  calls it the fix. The parenthesis rule restores it. No sample, holdout or bench row changes because of the
  parenthesis rule otherwise.
- **The bench changed in two rows, and both were checked by hand (not blind).**
  - GHSA-3jqg `571e2b3dd8` (PR #4971) is no longer served: "The line came in with #4971 …, whose description lists
    it under 'Characterized (pinned, not fixed)'". That is the bug's origin, not its fix. It was not the bench fix.
  - GHSA-f3r7 `77d1bf3fea` (PR #5628) became medium: with one PR fewer taken as the fix, the pattern read PR #5628
    as well. The text says "Two related closed pull requests are [#4723 — fix(git): …] and [#5628 — fix(git): …]",
    and `77d1bf3fea` is the bench fix of the sibling advisory GHSA-3whj. "related" is now a context cue, which takes
    it out again. On the sample and the holdout, "related" changes no row.
- **Precision did not drop, so the stricter rule stays.** Rows: `sample/rows-new.json`, `holdout/rows-new.json`,
  `bench/rows-new.json` (regenerated).

## Reproduce

```sh
EV=docs/evidence/repo-advisory-fix-precision-2026-12-19
export DATA=/path/outside/the/repo     # GitHub answers and packets (third-party text, not committed)
python3 $EV/fetch.py docs/evidence/staging-2026-12-19-repo-advisories/handcheck/sample.json $DATA
# In each checkout (main 113b93e, this branch): bundle and run the re-run
esbuild $EV/rerun.mts --bundle --platform=node --format=esm --outfile=$DATA/rerun-new.mjs
node $DATA/rerun-new.mjs docs/evidence/staging-2026-12-19-repo-advisories/handcheck/sample.json $DATA $DATA/rows-new.json
python3 $EV/score.py
# Holdout: frame from staging fix_refs / advisories (SELECTs in holdout_draw.py's header), then
python3 $EV/holdout_draw.py refs.json advisories.json <#105 sample.json> $DATA/holdout-advisories.json
python3 $EV/holdout_fetch.py $DATA/holdout-advisories.json $DATA/holdout
python3 $EV/packets.py; python3 $EV/bench_packets.py
python3 $EV/gap58.py <#105 bench-ghsa-only.json> gap/watchlist.json gap/cursor-staging.json gap/missing-advisories.json gap/gap58.json
```
