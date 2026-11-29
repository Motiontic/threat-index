/**
 * The tables an inbox chunk may write. Inbox data comes from a sandbox, so nothing in ti_control can be
 * written from it: not licence switches (`sources`), cursors, run and job bookkeeping, or the budget meter.
 * `affected`, `package_advisories` and the four software-registry tables (`tools`, `tool_names`, `tool_vulns`,
 * `tool_terms`) are written by the linker and by a backfill job. The stack tables (ti_users) are never here.
 */
export const INBOX_TABLES: ReadonlySet<string> = new Set([
  'vulns',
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
  'tools',
  'tool_names',
  'tool_vulns',
  'tool_terms',
]);
