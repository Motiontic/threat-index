import type { InboxRow } from '@ti/core/inbox';
import type { ParsedRecord, ParseResult } from '@ti/core/types';
import { dropNoOps } from '@ti/db/no-op';
import { planWrites } from '@ti/db/plan';
import { link } from '@ti/linker/link';
import { makeFake } from '@ti/linker/testing/fake-deps';
import { loadParser } from '@ti/parsers/load';
import { describe, expect, it } from 'vitest';
import { fixture } from '../../../test/fixtures';

/**
 * 18 Dec 2026 on staging: CVE List's 06:10 archive load sent 240,155 rows and the D1 meter rose 242,393, though the
 * 00:26 load had stored the same archive. A sandbox reads only vulns, advisories and signals, so the linker skips
 * unchanged rows there, but not the CISA-ADP rows (`vulnrichment`), one per CVE. These tests replay that on a real
 * cvelistV5 record: the job's rows as it builds them, then what the loader keeps.
 */
const SANDBOX_READS = new Set(['vulns', 'advisories', 'signals']);
const PACKAGE = new Set(['affected', 'package_advisories', 'fix_refs']);

async function records(file: string): Promise<ParsedRecord[]> {
  const out = (await loadParser('cve-json5')).parse(fixture('cve-list', file)) as ParseResult<ParsedRecord>;
  return out.records;
}

/** The rows an archive load (update mode) sends: the linker's rows less package rows and announcements. */
async function archiveRows(recs: ParsedRecord[], fake: ReturnType<typeof makeFake>): Promise<InboxRow[]> {
  const deps = {
    ...fake.deps,
    read: (t: string, k: Record<string, unknown>[]) =>
      SANDBOX_READS.has(t) ? fake.deps.read(t, k) : Promise.resolve([]),
  };
  const out = await link(recs, deps);
  return out.rows.filter(
    (r) => !PACKAGE.has(r.table) && !(r.table === 'changes' && r.row.kind === 'new_advisory'),
  );
}

const storedOf = (fake: ReturnType<typeof makeFake>) => ({
  vulnrichment: [...fake.pkg.vulnrichment.values()],
  affected: [...fake.pkg.affected.values()],
});

describe('a re-sent CVE List archive (CVE-2024-3400, real)', () => {
  it('sends its ADP row again, which the loader drops before it is metered', async () => {
    const recs = await records('CVE-2024-3400.json');
    const fake = makeFake();
    const first = await archiveRows(recs, fake);
    fake.apply(first);
    expect(first.some((r) => r.table === 'vulnrichment')).toBe(true);

    const again = await archiveRows(recs, fake);
    // Before this fix the loader wrote and metered exactly these rows.
    expect(again.map((r) => r.table)).toEqual(['vulnrichment']);
    expect(planWrites(again).cost).toBeGreaterThan(0);

    const kept = dropNoOps(again, storedOf(fake));
    expect(kept.rows).toEqual([]);
    expect(kept.dropped).toEqual({ vulnrichment: 1 });
  });

  it('a record whose ADP container was updated still loads its row', async () => {
    const recs = await records('CVE-2024-3400.json');
    const fake = makeFake();
    fake.apply(await archiveRows(recs, fake));
    const doc = JSON.parse(fixture('cve-list', 'CVE-2024-3400.json')) as {
      containers: { adp: { providerMetadata: { orgId: string; dateUpdated?: string } }[] };
    };
    for (const a of doc.containers.adp)
      if (a.providerMetadata.orgId === '134c704f-9b21-4f2e-91b3-4a467353bcc0')
        a.providerMetadata.dateUpdated = '2027-01-01T00:00:00.000Z';
    const newer = ((await loadParser('cve-json5')).parse(JSON.stringify(doc)) as ParseResult<ParsedRecord>)
      .records;
    const kept = dropNoOps(await archiveRows(newer, fake), storedOf(fake));
    expect(kept.rows.map((r) => r.table)).toEqual(['vulnrichment']);
  });
});
