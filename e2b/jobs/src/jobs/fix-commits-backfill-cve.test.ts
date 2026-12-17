import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';
import { KERNEL_STABLE_REPO } from '@ti/core/fix-commits';
import { inboxChunkKey, inboxManifestKey } from '@ti/core/inbox';
import { describe, expect, it } from 'vitest';
import { type FakeApi, fakeApi, fakeCtx, job, makeTar } from '../test-support.ts';
import {
  backfillCve,
  type CveBackfillCounts,
  type CveBackfillState,
  EGRESS_PROBES,
  feedItems,
  KERNEL_SNAPSHOT,
  nvdFeedUrl,
  parseState,
  STATE_KEY,
} from './fix-commits-backfill-cve.ts';

// ---------- inputs: a kernel snapshot of 5 records and one trimmed NVD feed ----------

const FIX = join(__dirname, '../../../../fixtures');
const kernelReal = JSON.parse(readFileSync(join(FIX, 'cve-list/cve-kernel.json'), 'utf8'));
const nvdReal = JSON.parse(readFileSync(join(FIX, 'nvd/patch-refs.json'), 'utf8')).vulnerabilities[0];
const hex = (n: number, c: string) => `${c.repeat(39)}${n.toString(16)}`.slice(-40);

/** A kernel record like the real one, with its own id and `n` stable fixes. */
function kernelRecord(id: string, n: number, salt: string) {
  const rec = structuredClone(kernelReal);
  rec.cveMetadata.cveId = id;
  rec.containers.cna.affected[0].versions = Array.from({ length: n }, (_, i) => ({
    version: hex(i, 'f'),
    lessThan: hex(i, salt),
    status: 'affected',
    versionType: 'git',
  }));
  rec.containers.cna.references = [];
  return rec;
}
const KERNEL = [
  kernelReal, // CVE-2024-14027: 3 fixes
  kernelRecord('CVE-2024-50001', 2, 'a'),
  kernelRecord('CVE-2025-50002', 1, 'b'),
  kernelRecord('CVE-2025-50003', 4, 'c'),
  kernelRecord('CVE-2026-59999', 1, 'd'), // NVD has no dates for it
];
const tarball = gzipSync(
  makeTar([
    { path: 'vulns-master/', type: '5' },
    ...KERNEL.map((r) => ({
      path: `vulns-master/cve/published/${r.cveMetadata.cveId.slice(4, 8)}/${r.cveMetadata.cveId}.json`,
      data: JSON.stringify(r),
    })),
    { path: 'vulns-master/cve/published/2024/CVE-2024-14027.mbox', data: 'From: x' },
    { path: 'vulns-master/cve/review/CVE-2024-50009.json', data: JSON.stringify(KERNEL[1]) },
  ]),
);

const dated = (id: string) => ({
  cve: {
    id,
    sourceIdentifier: 'kernel',
    published: '2024-06-01T10:00:00.000',
    lastModified: '2025-01-02T10:00:00.000',
    vulnStatus: 'Analyzed',
    descriptions: [{ lang: 'en', value: 'A kernel bug, with "quoted {braces}" and \\ escapes.' }],
    references: [{ url: 'https://git.kernel.org/stable/c/0123', source: 'kernel' }],
  },
});
const rejected = structuredClone(nvdReal);
rejected.cve.id = 'CVE-2024-60001';
rejected.cve.vulnStatus = 'Rejected';
const FEED = {
  resultsPerPage: 6,
  startIndex: 0,
  totalResults: 6,
  format: 'NVD_CVE',
  version: '2.0',
  timestamp: '2026-12-10T03:04:02.9249711',
  vulnerabilities: [
    nvdReal, // CVE-2024-29041: 2 patch commits
    rejected,
    dated('CVE-2024-14027'),
    dated('CVE-2024-50001'),
    dated('CVE-2025-50002'),
    dated('CVE-2025-50003'),
  ],
};
const LAST_YEAR = 2024;

function network(reach: string[] = []) {
  const calls: string[] = [];
  const fn = (async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    if (reach.includes(url)) return new Response('hello');
    if (EGRESS_PROBES.includes(url)) throw new TypeError('blocked');
    if (url === KERNEL_SNAPSHOT) return new Response(new Uint8Array(tarball));
    if (url === nvdFeedUrl(LAST_YEAR)) return new Response(new Uint8Array(gzipSync(JSON.stringify(FEED))));
    if (url.startsWith('https://nvd.nist.gov/feeds/')) return new Response('', { status: 404 });
    throw new Error(`unexpected fetch: ${url}`);
  }) as typeof fetch;
  return { fn, calls };
}
let clock = Date.parse('2026-12-05T10:00:00Z');
const deps = (fetchFn: typeof fetch = network().fn) => ({
  fetch: fetchFn,
  sleep: async () => {},
  now: () => new Date(clock),
});
const limits = (cap = 300_000) => ({ dailyWriteCap: cap, runBudgetMs: 40 * 60 * 1000, lastYear: LAST_YEAR });
const J = (n: number) => `01J000000000000000000000${String(n).padStart(2, '0')}`;
const KIND = 'fix-commits-backfill-cve' as const;

const readJson = <T>(api: FakeApi, key: string) =>
  JSON.parse(new TextDecoder().decode(api.store.get(key))) as T;
const counts = (api: FakeApi, id: string) => readJson<CveBackfillCounts>(api, `jobs/${id}/counts.json`);
const sent = (api: FakeApi, id: string) =>
  readJson<{ chunks: { key: string }[] }>(api, inboxManifestKey(id)).chunks.flatMap((_, n) =>
    gunzipSync(api.store.get(inboxChunkKey(id, n)) as Uint8Array)
      .toString('utf8')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { table: string; op: string; row: Record<string, unknown> }),
  );
/** The loader, as far as this job can see it: upserts land in fix_refs, deletes leave it. */
function load(api: FakeApi, id: string) {
  for (const w of sent(api, id)) {
    const same = (r: Record<string, unknown>) =>
      ['source', 'source_id', 'repo', 'ref'].every((k) => r[k] === w.row[k]);
    api.tables.fix_refs = api.tables.fix_refs.filter((r) => !same(r));
    if (w.op === 'upsert') api.tables.fix_refs.push(w.row);
  }
}
const run = async (
  api: FakeApi,
  id: string,
  opts: { dryRun?: boolean; cap?: number; fetch?: typeof fetch } = {},
) => {
  const { ctx, logs } = fakeCtx(api);
  await backfillCve(job({ id, kind: KIND }), ctx, deps(opts.fetch), limits(opts.cap), {
    ...(opts.dryRun ? { dryRun: true } : {}),
  });
  return logs;
};
const sortRows = (rows: Record<string, unknown>[]) => rows.map((r) => JSON.stringify(r)).sort();

describe('fix-commits-backfill-cve (SPEC fix-sources-cve AC10)', () => {
  // protects=a dry run reads every input and writes only counts.json and the empty manifest, never the state;
  // fails_when=it queues a row, writes the state, or miscounts the inputs; no_claim=real-data totals (staging).
  it('dry run counts kernel and NVD records and writes nothing else', async () => {
    const api = fakeApi();
    await run(api, J(1), { dryRun: true });
    expect(api.puts.sort()).toEqual([inboxManifestKey(J(1)), `jobs/${J(1)}/counts.json`].sort());
    const c = counts(api, J(1));
    expect(c.bySource['cve-list']).toMatchObject({ records: 5, recordsWithFixes: 4, parseFailures: 0 });
    expect(c.bySource['cve-list'].refsByKind.git_range).toBe(10);
    expect(c.bySource.nvd).toMatchObject({ records: 6, recordsWithFixes: 1 });
    expect(c.bySource.nvd.refsByKind.ref_fix).toBe(2);
    expect(c.noDate).toBe(1);
    expect(c.missingYears).toHaveLength(LAST_YEAR - 2002);
    // 2 units for the fix_refs row, 3 for the derived fix_commits row (row + 2 indexes; 0007 adds no index).
    expect(c.writes).toBe(12 * (2 + 3));
    expect(c.derivedSince2024?.cna_git.high).toBe(10);
    expect(c.derivedSince2024?.patch_ref.medium).toBe(2);
    // Grades (owner decision 2026-12-17): cna_git commits are gold, patch_ref commits silver.
    expect(c.gradesSince2024?.gold).toBe(c.derivedSince2024?.cna_git.high);
    expect(c.gradesSince2024?.silver).toBe(c.derivedSince2024?.patch_ref.medium);
    expect(c.complete).toBe(true);
  });

  // protects=a real run queues exactly the parsed rows, marks the state done, and a second walk writes 0;
  // fails_when=a row is missing, extra, or re-sent; no_claim=the loader's own SQL (Workers tests).
  it('a real run writes the expected fix_refs; walking again writes nothing', async () => {
    const api = fakeApi();
    await run(api, J(2));
    const rows = sent(api, J(2));
    expect(rows).toHaveLength(12);
    expect(new Set(rows.map((r) => r.op))).toEqual(new Set(['upsert']));
    const kernel = rows.filter((r) => r.row.source === 'cve-list');
    expect(kernel).toHaveLength(10);
    expect(new Set(kernel.map((r) => r.row.repo))).toEqual(new Set([KERNEL_STABLE_REPO]));
    expect(kernel.find((r) => r.row.source_id === 'CVE-2024-14027')?.row).toMatchObject({
      kind: 'git_range',
      ecosystem: null,
      published: '2024-06-01T10:00:00.000Z',
      record_modified: '2025-01-02T10:00:00.000Z',
    });
    expect(rows.filter((r) => r.row.source === 'nvd').map((r) => r.row.ref)).toEqual([
      '0867302ddbde0e9463d0564fea5861feb708c2dd',
      '0b746953c4bd8e377123527db11f9cd866e39f94',
    ]);
    expect(readJson<CveBackfillState>(api, STATE_KEY)).toMatchObject({
      done: true,
      writesToday: 12 * (2 + 3),
    });

    load(api, J(2));
    api.store.delete(STATE_KEY);
    await run(api, J(3));
    expect(sent(api, J(3))).toEqual([]);
    expect(counts(api, J(3)).writes).toBe(0);
  });

  // protects=a run stopped by the cap resumes where it stopped, and the stored rows end equal to one run's;
  // fails_when=a record is skipped or sent twice across runs; no_claim=E2B's own process kill.
  it('stopping at the cap and resuming the next day ends equal to one run', async () => {
    const one = fakeApi();
    await run(one, J(4));
    load(one, J(4));

    const api = fakeApi();
    clock = Date.parse('2026-12-06T10:00:00Z');
    await run(api, J(5), { cap: 25 });
    load(api, J(5));
    const first = readJson<CveBackfillState>(api, STATE_KEY);
    expect(first.done).toBe(false);
    expect(first.writesToday).toBeLessThanOrEqual(25);
    for (let d = 7, n = 6; !readJson<CveBackfillState>(api, STATE_KEY).done && d < 20; d++, n++) {
      clock = Date.parse(`2026-12-${String(d).padStart(2, '0')}T10:00:00Z`);
      await run(api, J(n), { cap: 25 });
      load(api, J(n));
    }
    expect(readJson<CveBackfillState>(api, STATE_KEY).done).toBe(true);
    expect(sortRows(api.tables.fix_refs)).toEqual(sortRows(one.tables.fix_refs));
  });

  // protects=AC10/AC11: the job refuses to start when GitHub or the open internet answers, before any download;
  // fails_when=it downloads anything first or carries on; no_claim=the sandbox's real network policy (E2B).
  it('refuses to start when github.com answers', async () => {
    const net = network(['https://github.com/']);
    await expect(run(fakeApi(), J(30), { fetch: net.fn })).rejects.toThrow(
      'fix-commits-backfill-cve: egress not restricted (github.com answered)',
    );
    expect(net.calls).toEqual(['https://github.com/']);
    const all = network();
    await run(fakeApi(), J(31), { fetch: all.fn });
    expect(all.calls.some((u) => /github/i.test(u))).toBe(true); // only the probe
    expect(all.calls.filter((u) => /github/i.test(u))).toEqual(['https://github.com/']);
  });

  // protects=a malformed state stops the job instead of rewalking or skipping; fails_when=one is accepted;
  // no_claim=none beyond protects.
  it('rejects a malformed state', () => {
    const enc = (o: unknown) => new TextEncoder().encode(JSON.stringify(o));
    const good = { v: 1, day: '2026-12-05', writesToday: 0, after: 'nvd\u0000CVE-2024-1', done: false };
    expect(parseState(enc(good))).toEqual(good);
    for (const bad of [
      { ...good, v: 2 },
      { ...good, after: 'osv\u0000CVE-2024-1' },
      { ...good, after: '' },
      { ...good, writesToday: -1 },
      { ...good, done: 'no' },
    ])
      expect(() => parseState(enc(bad))).toThrow(/malformed state/);
  });
});

async function* stream(chunks: Buffer[]): AsyncGenerator<Buffer> {
  for (const c of chunks) yield c;
}

describe('feedItems', () => {
  // protects=streaming the NVD feed one CVE at a time, whatever the chunking; fails_when=a brace or quote in a
  // string, an escaped quote, or a chunk boundary splits or merges items; no_claim=feeds over the size tested.
  it('yields each vulnerabilities element, across any chunk boundary', async () => {
    const doc = JSON.stringify(FEED);
    const want = FEED.vulnerabilities.map((v) => JSON.stringify(v));
    for (const size of [1, 7, 64, doc.length]) {
      const chunks = Array.from({ length: Math.ceil(doc.length / size) }, (_, i) =>
        Buffer.from(doc.slice(i * size, (i + 1) * size)),
      );
      const got: string[] = [];
      for await (const t of feedItems(stream(chunks))) got.push(t);
      expect(got).toEqual(want);
    }
    const truncated = [Buffer.from(doc.slice(0, doc.length - 3))];
    await expect(async () => {
      for await (const _ of feedItems(stream(truncated))) void _;
    }).rejects.toThrow(/truncated NVD feed/);
    const huge = `{"vulnerabilities":[{"cve":{"d":"${'x'.repeat(9 * 1024 * 1024)}"}}]}`;
    await expect(async () => {
      for await (const _ of feedItems(
        stream([Buffer.from(huge.slice(0, 5_000_000)), Buffer.from(huge.slice(5_000_000))]),
      ))
        void _;
    }).rejects.toThrow(/over the size limit/);
  });
});
