/**
 * The tables an inbox chunk may write. Inbox data comes from a sandbox, so nothing in ti_control can be
 * written from it: not licence switches (`sources`), cursors, run and job bookkeeping, or the budget meter.
 * `affected`, `package_advisories` and the four software-registry tables (`tools`, `tool_names`, `tool_vulns`,
 * `tool_terms`) are written by the linker and by a backfill job, and so is `fix_refs`. `fix_commits` is never
 * here: `writeRows` derives it from `fix_refs` (packages/db/src/fix-commits.ts), so a sandbox cannot write it. The stack tables (ti_users) are never here.
 */
export const INBOX_TABLES: ReadonlySet<string> = new Set([
  'vulns',
  'epss',
  'epss_history',
  'epss_days',
  'vulnrichment',
  'advisories',
  'signals',
  'changes',
  'techniques',
  'vuln_techniques',
  'companies',
  'breach_notices',
  'breach_events',
  'incidents',
  'affected',
  'package_advisories',
  'fix_refs',
  'tools',
  'tool_names',
  'tool_vulns',
  'tool_terms',
  // The CPE dictionary's first load is an E2B job (tar-json), so its rows arrive through the inbox.
  'cpe_products',
]);
