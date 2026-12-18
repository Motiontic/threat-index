# Verdict rules (fix-commit hand check)

The rules of `docs/evidence/staging-2026-12-18b/handcheck/RULES.md`, with "CVE" read as "advisory": these packets
name a GitHub repository security advisory, with a CVE id only when it has one.

Each packet names one vulnerability (advisory id, CVE id if any, summary, description) and one commit (repo, SHA,
message, file stat, capped diff). Decide whether this commit fixes this vulnerability.

- **Y**: the commit is the fix, a backport of the fix (for example a stable-branch copy), or one commit of a fix that
  spans several commits and does real fixing work for this vulnerability.
- **P**: partial, companion or preparatory: tests only, docs only, a refactor that the fix needs, a follow-up that
  is not itself the fix.
- **N**: not the fix: a different bug, the commit that introduced the bug, an unrelated change.
- **U**: cannot tell from the packet (the commit could not be fetched, or the text is too thin to decide).

Judge from the packet only. Do not look anything up. Use the description's component, function, file and bug class,
and the commit's message and diff. A link in the description to the commit or its PR is a lead, not proof: the diff
must make the change the advisory describes (right repository, right change). A merge or squash commit counts as the
fix when its diff carries the fix.

Output: one TSV line per packet, `row<TAB>verdict<TAB>one-sentence reason`, for example `r12	Y	Adds the missing bounds check in foo_parse() that the advisory describes.`
