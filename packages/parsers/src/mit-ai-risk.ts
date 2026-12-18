import type { ParseResult, TechniqueRecord } from '@ti/core/types';
import { clip, SUMMARY_MAX } from './cve-json5';
import { readCsv } from './exploit-db';

/**
 * MIT AI Risk Repository: the "AI Risk Database" tab of the release's Google Sheet, as CSV
 * (`/export?format=csv&gid=…`). Gives `airisk` techniques:
 *
 *   - a domain per `domain_code` 1-7: `AIR-2` "Privacy & Security";
 *   - a subdomain per `subdomain_code`: `AIR-2.2` (parent `AIR-2`), `AIR-2.X` for "not elsewhere classified";
 *   - a risk per row whose `is_risk` is TRUE: `AIR-<entry_id>` (parent its subdomain), the risk's name, and its
 *     description as the summary.
 *
 * Code `X` ("Domain not coded", "Subdomain not coded") makes no technique; such a risk has no parent. Document,
 * group and evidence rows are skipped. Licence CC BY 4.0. No Node-only imports.
 */

export const MAX_AIR_ROWS = 50_000;
const NAME_MAX = 200;
/** The header sits under a few lines of notes; it must appear in the first rows. */
const HEADER_WITHIN = 20;

const REQUIRED = ['entry_id', 'entry_type', 'name', 'is_risk', 'domain_code', 'subdomain_code'] as const;
const KNOWN = new Set<string>([
  ...REQUIRED,
  'parent_entry_id',
  'is_leaf',
  'document_title',
  'document_ref',
  'document_id',
  'description',
  'description_page',
  'evidence_text',
  'evidence_quote',
  'evidence_number',
  'evidence_page',
  'causal_entity',
  'causal_intent',
  'causal_timing',
  'domain_name',
  'subdomain_name',
]);

/** `01.01.00` up to `101.01.02.03.04.05` in V5 (17 Dec 2026): two or three digits, then two to five more parts. */
const ENTRY_ID = /^\d{2,3}(\.\d{2}){2,5}$/;
const DOMAIN = /^[1-9]$/;
const SUBDOMAIN = /^([1-9])\.([1-9]|X)$/;

/** Whitespace collapsed, and the quote marks the sheet wraps quoted text in removed. */
function tidy(s: string | undefined): string {
  return (s ?? '')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^["\u201c]/, '')
    .replace(/["\u201d]$/, '')
    .trim();
}

export function parseMitAiRisk(input: unknown): ParseResult<TechniqueRecord> & { skipped: number } {
  if (typeof input !== 'string') throw new Error('mit-ai-risk: input must be CSV text');
  const table = readCsv(input.charCodeAt(0) === 0xfeff ? input.slice(1) : input, 'mit-ai-risk', MAX_AIR_ROWS);
  const at = table.slice(0, HEADER_WITHIN).findIndex((row) => row.includes('entry_id'));
  const header = at < 0 ? undefined : table[at];
  // A release that moves the tab makes the export another tab: fail, so /sources shows `failing`.
  if (!header || !REQUIRED.every((h) => header.includes(h)))
    throw new Error(`mit-ai-risk: no AI Risk Database header (${REQUIRED.join(', ')}) in the first rows`);
  const col = (name: string) => header.indexOf(name);
  const unknownFields = header.filter((h) => h !== '' && !KNOWN.has(h));

  const domains = new Map<string, TechniqueRecord>();
  const subdomains = new Map<string, TechniqueRecord>();
  const risks: TechniqueRecord[] = [];
  const seen = new Set<string>();
  let skipped = 0;

  for (const cells of table.slice(at + 1)) {
    const get = (name: string) => (col(name) < 0 ? '' : (cells[col(name)] ?? ''));
    if (get('is_risk').trim().toUpperCase() !== 'TRUE' || get('entry_type').trim() !== 'risk') continue;
    const entry = get('entry_id').trim();
    const name = clip(tidy(get('name')), NAME_MAX);
    if (!ENTRY_ID.test(entry) || !name || seen.has(entry)) {
      skipped++;
      continue;
    }
    seen.add(entry);

    const domainCode = get('domain_code').trim();
    const domainName = clip(tidy(get('domain_name')), NAME_MAX);
    if (DOMAIN.test(domainCode) && domainName && !domains.has(domainCode))
      domains.set(domainCode, { id: `AIR-${domainCode}`, framework: 'airisk', name: domainName });

    const subCode = get('subdomain_code').trim();
    const subName = clip(tidy(get('subdomain_name')), NAME_MAX);
    const sub = SUBDOMAIN.exec(subCode);
    let parent: string | undefined;
    if (sub && sub[1] === domainCode && subName && domains.has(domainCode)) {
      parent = `AIR-${subCode}`;
      if (!subdomains.has(subCode))
        subdomains.set(subCode, {
          id: parent,
          framework: 'airisk',
          name: subName,
          parent: `AIR-${domainCode}`,
        });
    }

    const summary = clip(tidy(get('description')), SUMMARY_MAX);
    risks.push({
      id: `AIR-${entry}`,
      framework: 'airisk',
      name,
      ...(parent ? { parent } : {}),
      ...(summary ? { summary } : {}),
    });
  }

  const byId = (a: TechniqueRecord, b: TechniqueRecord) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  return {
    records: [...[...domains.values()].sort(byId), ...[...subdomains.values()].sort(byId), ...risks],
    unknownFields,
    skipped,
  };
}

export const parse = (input: unknown) => parseMitAiRisk(input);
