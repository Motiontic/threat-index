# GitHub fair share and the CVE List big-commit path (2026-12-18)

Two problems were still open after #93 reached staging (`docs/evidence/staging-2026-12-18/README.md` §7, PR #94):

1. OpenSSF's backlog used the whole GitHub hourly cap in hour 00 and failed. No other GitHub reader got a request that hour.
2. CVE List's E2B `big-file` job failed at 03:00 with "download refused: status 429".

The measurements in §2 were taken on 18 Dec 2026 around 19:00 UTC from a laptop, with a personal GitHub token. They were
read-only. Nothing was sent to staging or production.

## 1. Hour 00: one source took the whole cap

From §7 of the staging evidence:

| Hour (UTC, 18 Dec) | GitHub requests (`github_budget`) | Note |
| --- | --- | --- |
| 00 | **4,000** (= `GITHUB_HOURLY_CAP`) | OpenSSF failed at 00:29: "github-budget: … refused (hourly cap reached…)", after 1,119 found and 2,155 written. The reachability tick at 00:20 got no requests. |
| 01 | 150 | |
| 02 | 150 | |
| 03 (to 03:25) | 1,511 | OpenSSF resumed at 03:00 from its saved cursor (`done` 80) |

- `rate_remaining` stayed at 2,327 or more, so GitHub itself never refused. The guard's own cap did.
- Outside a backlog, the busiest steady hour used about 300 requests.

**Change.**

- Each reader now gets at most `GITHUB_SOURCE_HOURLY_SHARE` = **1,000** requests an hour. A reader is a source id, or
  `fix-reach` for the reachability job. The share is a quarter of the 4,000 cap, so at least 3,000 are always left
  for the other readers. It is about three times the busiest steady hour.
- The hour is split in two pools: source file reads together get at most **3,000**. The other **1,000** go to head,
  compare and commit-list calls, `fix-reach` and requests with no reader, and file reads can never take them.
  - Without this split, nine git sources at 1,000 each could still fill the hour.
  - `fix-reach` skips a tick once the hour is busy, and that rule would have starved it and every head and compare
    call.
  - With the split, three busy sources fill the file pool and a fourth waits for the next hour. Head, compare and
    `fix-reach` keep the floor. `fix-reach` starts while the floor has used under 500, and it sends at most 150 a
    tick.
- One reservation enforces the cap, the pool and the share, in the same D1 batch (migration `control/0006`). The Workers
  test makes 1,040 reservations for one reader in parallel: exactly 1,000 are granted, and other readers can still
  reserve.
- A request refused for the share or the cap is `github-deferred`: the run is paced, not failed.
  - With progress, the run ends `ok`; with none, it ends `skipped`.
  - Its cursor stays where the last step saved it, so at most one step's reads (40 files or fewer) are repeated.
- The collector's hourly `20 * * * *` tick now also continues a paused git run: a git source whose saved cursor is
  mid-range, with a success behind it, and no run that is still running or has failed. OpenSSF's backlog therefore
  drains at up to 1,000 requests an hour, instead of one cycle every 3 hours.

Hour 00 under this rule:

- OpenSSF would stop at 1,000 and continue at 01:20.
- The other 3,000 requests of the hour stay open. The reachability tick at 00:20 is in the 1,000-request floor
  pool, which source file reads cannot use.

## 2. The 03:00 CVE List 429 came from codeload, not raw

PR #94 attributed the 429 to raw.githubusercontent.com. The error text shows it did not come from there:

- `"download refused: status N"` is the error of the E2B `download()` helper. The file, changelist and **archive**
  job shapes use it.
- The git-file shape reads a single raw file through `fetchDocument`, whose error is `"fetch refused: …"`.

So the 03:00 job was the archive path. When compare lists 300 files and narrowing to one commit still lists 300, the
git pattern handed E2B `github.com/CVEProject/cvelistV5/archive/{sha}.tar.gz`, which redirects to
`codeload.github.com`.

Measured:

| Request | Result |
| --- | --- |
| `GET api.github.com/repos/CVEProject/cvelistV5/tarball/{sha}` with the token | **302** to `codeload.github.com/…/legacy.tar.gz/{sha}`. The redirect has no token in it. Counts 1 against `core` (rate-limit headers present). A bad token gets 401. |
| `GET codeload.github.com/…` with no token, a bad token and a good token | **200** for all three. No `x-ratelimit-*` headers. |
| Size of the cvelistV5 tarball | **230,597,698 bytes**, downloaded in 42.9 s |

- codeload is anonymous whatever is sent, so it is limited per IP like raw.
  - The API tarball endpoint only adds one budgeted request before the same anonymous download.
  - Neither path can be authenticated or budgeted.
  - E2B also runs from shared egress IPs.
- The contents API is the authenticated, budgeted path (`docs/evidence/raw-github-429-2026-12-18.md` §2). It serves
  one file, not a whole tree.

**What a big commit looks like.** cvelistV5 had 170 commits in the 24 hours to 18 Dec 19:00 UTC:

- 5 had more than 100 files. They had at least 800, 500, 400, 600 and 200 files (lower bounds).
- All 5 were under the 3,000 files that the Get-a-commit API lists.

**Change.** A single commit that compare cannot list is now read in the Worker, through the guard:

- The commit's file list is paged with `GET /repos/{repo}/commits/{sha}?per_page=50&page=N`.
- Each data file is read through the contents API. The usual step limit of 40 items applies.
- The cursor records the position in the commit's file list (`{base, head, done, tip, commit: true}`), so a step
  resumes mid-page.

Cost:

- About one list request per step, plus one contents request per data file.
- A 900-file commit costs about **920 requests**, under one hour's 1,000 share. If it needs more, the run defers and
  continues the next hour.
- It no longer downloads a 230.6 MB tarball, anonymously, from a shared IP.

The archive stays only as a fallback, in two cases:

- the narrowed range is not one commit on top of base, so base is not the commit's parent (a merge);
- the commit has more than 2,950 files: its `Link` last page is 60, and the API cuts a list at 3,000, so a full
  60th page cannot be told apart from a cut one.

## 3. What is left

- A single file over the 5 MiB a Worker reads still goes to E2B as a `big-file` for that one file, read from raw.
  CVE records are a few KB each, so this does not happen in cvelistV5's normal traffic.
- The first load (no cursor) is still a codeload archive in E2B, as before. It runs once per environment.
