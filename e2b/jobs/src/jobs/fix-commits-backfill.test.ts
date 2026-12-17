import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync, gunzipSync, crc32 as nodeCrc32 } from 'node:zlib';
import { inboxChunkKey, inboxManifestKey } from '@ti/core/inbox';
import { jobPrefix } from '@ti/core/r2-keys';
import { SOURCE_BY_ID, type SourceConfig } from '@ti/sources/registry';
import { afterAll, describe, expect, it } from 'vitest';
import { crc32, openZip } from '../lib/zip.ts';
import { type FakeApi, fakeApi, fakeCtx, job } from '../test-support.ts';
import {
  type BackfillCounts,
  type BackfillState,
  backfill,
  ECOSYSTEMS,
  EGRESS_PROBES,
  entryId,
  fixParsers,
  parseState,
  routeOf,
  run,
  STATE_KEY,
  WALK_ROUND,
  zipUrl,
} from './fix-commits-backfill.ts';

// ---------- a zip writer for tests ----------

interface ZipSpec {
  name: string;
  data: string | Buffer;
  method?: number; // 0 stored, 8 deflate (default), anything else is written as stored bytes
  flags?: number;
  crc?: number;
  size?: number; // declared uncompressed size override
  compSize?: number; // declared compressed size override
}
function makeZip(specs: ZipSpec[], opts: { zip64Locator?: boolean } = {}): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const s of specs) {
    const data = Buffer.isBuffer(s.data) ? s.data : Buffer.from(s.data);
    const method = s.method ?? 8;
    const body = method === 8 ? deflateRawSync(data) : data;
    const name = Buffer.from(s.name);
    const crc = s.crc ?? nodeCrc32(data);
    const size = s.size ?? data.length;
    const compSize = s.compSize ?? body.length;
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(s.flags ?? 0, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc >>> 0, 14);
    lh.writeUInt32LE(compSize >>> 0, 18);
    lh.writeUInt32LE(size >>> 0, 22);
    lh.writeUInt16LE(name.length, 26);
    locals.push(lh, name, body);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(s.flags ?? 0, 8);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc >>> 0, 16);
    ch.writeUInt32LE(compSize >>> 0, 20);
    ch.writeUInt32LE(size >>> 0, 24);
    ch.writeUInt16LE(name.length, 28);
    ch.writeUInt32LE(offset, 42);
    centrals.push(ch, name);
    offset += 30 + name.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const parts = [...locals, cd];
  if (opts.zip64Locator) {
    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0);
    parts.push(loc);
  }
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(specs.length, 8);
  eocd.writeUInt16LE(specs.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  parts.push(eocd);
  return Buffer.concat(parts);
}

const scratch = mkdtempSync(join(tmpdir(), 'fcb-test-'));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));
let fileN = 0;
const onDisk = (bytes: Buffer): string => {
  const p = join(scratch, `${fileN++}.zip`);
  writeFileSync(p, bytes);
  return p;
};

// ---------- the sample: three ecosystem zips, ~1,700 records ----------

const hex = (n: number, salt: string) => {
  let h = '';
  let x = n * 2654435761 + salt.charCodeAt(0) * 97;
  while (h.length < 40) {
    x = (x * 1103515245 + 12345) % 2147483648;
    h += x.toString(16).padStart(8, '0');
  }
  return h.slice(0, 40);
};
const GHSA_ALPHA = '23456789cfghjmpqrvwx';
const g4 = (n: number) => {
  let s = '';
  let x = n;
  for (let i = 0; i < 4; i++) {
    s = (GHSA_ALPHA[x % 20] as string) + s;
    x = Math.floor(x / 20);
  }
  return s;
};
const ghsaId = (n: number, salt = 0) => `GHSA-${g4(n)}-${g4(n + 400 + salt)}-${g4(n + 800)}`;
const pad = (n: number) => String(n).padStart(4, '0');
const MODIFIED = '2026-11-20T00:00:00Z';

type Doc = Record<string, unknown>;
const pkg = (eco: string, name: string) => ({
  package: { ecosystem: eco, name },
  ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.0.0' }] }],
});
const N_PY24 = 400;
const N_PY19 = 300;
const N_GHSA = 500;
const N_GHSA_DUP = 30;
const N_GO = 300;
const N_HOT_BY_KEY = 10;
const cve19 = (n: number) => `CVE-2019-${10000 + n}`;

function pysec2024(n: number): Doc {
  const repo = `https://github.com/py/pkg${n}`;
  const fixed = [{ fixed: hex(n, 'a') }, { fixed: hex(n, 'b') }];
  if (n <= 5) fixed.push({ fixed: 'abc1234' }); // not 40 hex: skipped, counted as badSha
  return {
    id: `PYSEC-2024-${pad(n)}`,
    modified: MODIFIED,
    published: '2024-03-01T00:00:00Z',
    aliases: [`CVE-2024-${10000 + n}`],
    affected: [
      {
        ...pkg('PyPI', `py${n}`),
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.0.0' }] },
          { type: 'GIT', repo: `${repo}.git`, events: [{ introduced: hex(n, 'i') }, ...fixed] },
        ],
      },
    ],
  };
}
const pysec2019 = (n: number): Doc => ({
  id: `PYSEC-2019-${pad(n)}`,
  modified: MODIFIED,
  published: '2019-05-01T00:00:00Z',
  aliases: [cve19(n)],
  affected: [pkg('PyPI', `old${n}`)],
  references: [{ type: 'FIX', url: `https://github.com/old/pkg${n}/commit/${hex(n, 'f')}` }],
});
const ghsa = (n: number, reviewed = true): Doc => ({
  id: reviewed ? ghsaId(n) : ghsaId(n, 1),
  modified: MODIFIED,
  published: '2025-02-01T00:00:00Z',
  aliases: [`CVE-2025-${10000 + n}`],
  affected: [pkg('npm', `js${n}`)],
  references: [
    { type: 'WEB', url: `https://github.com/js/pkg${n}/commit/${hex(n, 'w')}` },
    { type: 'WEB', url: `https://github.com/js/pkg${n}/pull/${n + 1}` },
  ],
  database_specific: { github_reviewed: reviewed },
});
const goVuln = (n: number): Doc => ({
  id: `GO-2022-${pad(n)}`,
  modified: MODIFIED,
  published: '2022-01-01T00:00:00Z',
  affected: [pkg('Go', `example.com/go${n}`)],
  references: [
    { type: 'ARTICLE', url: `https://gitlab.com/go/pkg${n}/-/commit/${hex(n, 'g')}` },
    { type: 'INTRODUCED', url: `https://gitlab.com/go/pkg${n}/-/commit/${hex(n, 'x')}` },
  ],
});
const mal = (n: number, eco: string): Doc => ({
  id: `MAL-2024-${pad(n)}`,
  modified: MODIFIED,
  affected: [pkg(eco, `evil${n}`)],
});

const range = (n: number) => Array.from({ length: n }, (_, i) => i + 1);
const entries = (docs: Doc[]) =>
  docs.map((d) => ({ name: `${d.id as string}.json`, data: JSON.stringify(d) }));
function sampleZips(): Record<string, Buffer> {
  return {
    PyPI: makeZip(
      entries([
        ...range(N_PY24).map(pysec2024),
        ...range(N_PY19).map(pysec2019),
        ...range(N_GHSA_DUP).map((n) => ghsa(n)),
        ...range(20).map((n) => ghsa(n, false)),
        ...range(50).map((n) => mal(n, 'PyPI')),
      ]).reverse(), // directory order is not id order
    ),
    npm: makeZip(
      entries([...range(N_GHSA).map((n) => ghsa(n)), ...range(50).map((n) => mal(100 + n, 'npm'))]),
    ),
    Go: makeZip(entries(range(N_GO).map(goVuln))),
  };
}
const ZIPS = sampleZips();

// Rows the sample must produce, written out from the generator, not from the code under test.
type RowKey = string;
const rk = (source: string, sourceId: string, repo: string, ref: string, kind: string, vulnKey: string) =>
  [source, sourceId, repo, ref, kind, vulnKey].join('|');
function expectedRows(): Set<RowKey> {
  const out = new Set<RowKey>();
  for (const n of range(N_PY24)) {
    const repo = `https://github.com/py/pkg${n}`;
    for (const s of ['a', 'b'])
      out.add(rk('osv', `PYSEC-2024-${pad(n)}`, repo, hex(n, s), 'git_range', `CVE-2024-${10000 + n}`));
  }
  for (const n of range(N_PY19))
    out.add(
      rk('osv', `PYSEC-2019-${pad(n)}`, `https://github.com/old/pkg${n}`, hex(n, 'f'), 'ref_fix', cve19(n)),
    );
  for (const n of range(N_GHSA)) {
    const repo = `https://github.com/js/pkg${n}`;
    const vk = `CVE-2025-${10000 + n}`;
    out.add(rk('github-advisory-db', ghsaId(n), repo, hex(n, 'w'), 'ref_web', vk));
    out.add(rk('github-advisory-db', ghsaId(n), repo, `pr:${n + 1}`, 'pr', vk));
  }
  for (const n of range(N_GO))
    out.add(
      rk(
        'osv',
        `GO-2022-${pad(n)}`,
        `https://gitlab.com/go/pkg${n}`,
        hex(n, 'g'),
        'ref_other',
        `GO-2022-${pad(n)}`,
      ),
    );
  return out;
}
const EXPECTED = expectedRows();
const tableKeys = (api: FakeApi): Set<RowKey> =>
  new Set(
    api.tables.fix_refs.map((r) =>
      rk(
        r.source as string,
        r.source_id as string,
        r.repo as string,
        r.ref as string,
        r.kind as string,
        r.vuln_key as string,
      ),
    ),
  );
const isHotId = (id: string) =>
  id.startsWith('PYSEC-2024-') ||
  id.startsWith('GHSA-') ||
  (id.startsWith('PYSEC-2019-') && Number(id.slice(-4)) <= N_HOT_BY_KEY);

// A stored row that no record names any more (deleted by the run) and one that already matches (not re-sent).
const STALE = {
  source: 'osv',
  source_id: 'PYSEC-2024-0001',
  repo: 'https://github.com/py/pkg1',
  ref: '0'.repeat(40),
  vuln_key: 'CVE-2024-10001',
  kind: 'git_range',
  ecosystem: 'PyPI',
  published: '2024-03-01T00:00:00.000Z',
  record_modified: '2026-01-01T00:00:00.000Z',
};
function seeded(): FakeApi {
  const api = fakeApi({ vulns: range(N_HOT_BY_KEY).map((n) => ({ key: cve19(n) })) });
  api.tables.fix_refs.push({ ...STALE });
  return api;
}

// ---------- fake network, fake loader ----------

function network(reach: string[] = []) {
  const calls: string[] = [];
  const fn = (async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    if (reach.includes(url)) return new Response('hello');
    if (EGRESS_PROBES.includes(url)) throw new TypeError('blocked');
    const eco = ECOSYSTEMS.find((e) => zipUrl(e) === url);
    if (!eco) throw new Error(`unexpected fetch: ${url}`);
    const z = ZIPS[eco];
    return z ? new Response(new Uint8Array(z)) : new Response('no such key', { status: 404 });
  }) as typeof fetch;
  return { fn, calls };
}
const day = (d: string) => Date.parse(`${d}T10:00:00Z`);
let clock = day('2026-12-05');
const deps = (fetchFn: typeof fetch = network().fn, now = () => new Date(clock)) => ({
  fetch: fetchFn,
  sleep: async () => {},
  now,
});
const limits = (cap: number, ms = 40 * 60 * 1000) => ({ dailyWriteCap: cap, runBudgetMs: ms });
const J = (n: number) => `01J000000000000000000000${String(n).padStart(2, '0')}`;
const KIND = 'fix-commits-backfill' as const;

const readJson = <T>(api: FakeApi, key: string) =>
  JSON.parse(new TextDecoder().decode(api.store.get(key))) as T;
const state = (api: FakeApi) => readJson<BackfillState>(api, STATE_KEY);
const counts = (api: FakeApi, id: string) => readJson<BackfillCounts>(api, `jobs/${id}/counts.json`);
const manifest = (api: FakeApi, id: string) =>
  readJson<{ chunks: { key: string; rows: number }[] }>(api, inboxManifestKey(id));
const chunk = (api: FakeApi, id: string, n: number) =>
  gunzipSync(api.store.get(inboxChunkKey(id, n)) as Uint8Array)
    .toString()
    .trim()
    .split('\n')
    .map((l) => JSON.parse(l) as { table: string; op: string; row: Record<string, unknown> });
const sentRows = (api: FakeApi, id: string) => manifest(api, id).chunks.flatMap((_, n) => chunk(api, id, n));

/** What ti-load does with a job's queued chunks, for `fix_refs` only (it derives `fix_commits` itself). */
function applyInbox(api: FakeApi, id: string): void {
  const keyOf = (r: Record<string, unknown>) => [r.source, r.source_id, r.repo, r.ref].join('|');
  for (const r of sentRows(api, id)) {
    expect(r.table).toBe('fix_refs');
    const k = keyOf(r.row);
    api.tables.fix_refs = api.tables.fix_refs.filter((x) => keyOf(x) !== k);
    if (r.op === 'upsert') api.tables.fix_refs.push({ ...r.row });
    else expect(r.op).toBe('delete');
  }
}

async function writeRun(api: FakeApi, n: number, cap = 1_000_000, d = deps()) {
  const { ctx, logs } = fakeCtx(api);
  await backfill(job({ id: J(n), kind: KIND }), ctx, d, limits(cap));
  return logs;
}

/** An uninterrupted fill: one run with room for everything. Its table is the reference. */
async function reference(): Promise<Set<RowKey>> {
  const api = seeded();
  await writeRun(api, 1);
  applyInbox(api, J(1));
  return tableKeys(api);
}

// ---------- the job ----------

describe('fix-commits-backfill', () => {
  it('dry run writes only counts.json (and the empty manifest every job ends with)', async () => {
    // protects=AC12 dry run: counts of the sample, no rows, no state; and R6: units include the derived
    // fix_commits estimate (3 a row sent); fails_when=a dry run queues a chunk, writes state, miscounts
    // records/refs/units, or counts fix_refs units alone; no_claim=the counts match real OSV data (staging dry run
    // checks that), or that the derived estimate is exact (it is an estimate; the loader meters the real writes)
    clock = day('2026-12-05');
    const api = seeded();
    const { ctx } = fakeCtx(api);
    await backfill(job({ id: J(0), kind: KIND }), ctx, deps(), limits(1000), { dryRun: true });
    expect(api.puts).toEqual([inboxManifestKey(J(0)), `jobs/${J(0)}/counts.json`]);
    expect(manifest(api, J(0)).chunks).toEqual([]);
    expect(api.store.has(STATE_KEY)).toBe(false);
    const c = counts(api, J(0));
    expect(c.dryRun).toBe(true);
    expect(c.records).toBe(N_PY24 + N_PY19 + N_GHSA + N_GO);
    expect(c.recordsWithFixes).toBe(c.records);
    expect(c.refsByKind).toEqual({ git_range: 800, ref_fix: 300, ref_web: 500, ref_other: 300, pr: 500 });
    expect(c.skipped).toEqual({ badSha: 5, badRepo: 0, introducedRef: N_GO, overCap: 0 });
    expect(c.byEcosystem.PyPI).toMatchObject({ mal: 50, dropped: 20, parseFailures: 0, missing: false });
    expect(c.byEcosystem.npm).toMatchObject({ mal: 50, records: N_GHSA - N_GHSA_DUP });
    expect(c.byEcosystem.Maven).toMatchObject({ missing: true, records: 0 });
    // 2,400 rows, minus 0 already stored, plus the stale row's delete: 2,401 rows at 2 units, plus an estimated
    // derived fix_commits row at 3 units for each: 5 units a row.
    expect(c.writes).toBe(2401 * 5);
    expect(c.derivedUnits).toBe(2401 * 3);
    expect(c.byPass).toEqual({
      hot: { records: N_PY24 + N_GHSA + N_HOT_BY_KEY, writes: 5 * (800 + 1 + 1000 + N_HOT_BY_KEY) },
      rest: { records: N_PY19 - N_HOT_BY_KEY + N_GO, writes: 5 * (N_PY19 - N_HOT_BY_KEY + N_GO) },
    });
    expect(c.remainingEstimate).toEqual({ units: 12_005, days: 13 });
    // CVEs published since 2024: the PYSEC GIT-range ones are high, the lone GHSA WEB commits medium.
    expect(c.confidenceSince2024).toEqual({ high: N_PY24, medium: N_GHSA, low: 0, prOnly: 0 });
    expect(c.complete).toBe(true);
  });

  it('a real run writes the expected fix_refs rows, deletes the stale one, and never names fix_commits', async () => {
    // protects=AC12 real run: the rows a full fill sends equal the generator's list; fails_when=a MAL, unreviewed
    // GHSA or INTRODUCED commit is sent, a GHSA in two zips is sent twice, a stale row is kept, or a chunk is
    // over 500 rows; no_claim=the loader's derive of fix_commits (loader tests cover that)
    clock = day('2026-12-05');
    const api = seeded();
    await writeRun(api, 1);
    const rows = sentRows(api, J(1));
    expect(rows.every((r) => r.table === 'fix_refs')).toBe(true);
    expect(rows.filter((r) => r.op === 'delete').map((r) => r.row)).toEqual([
      { source: 'osv', source_id: 'PYSEC-2024-0001', repo: STALE.repo, ref: STALE.ref },
    ]);
    expect(rows.filter((r) => r.op === 'upsert')).toHaveLength(EXPECTED.size);
    for (const c of manifest(api, J(1)).chunks) expect(c.rows).toBeLessThanOrEqual(500);
    applyInbox(api, J(1));
    expect(tableKeys(api)).toEqual(EXPECTED);
    const st = state(api);
    expect(st.pass).toBe('done');
    expect(st.writesToday).toBe(12_005);
    expect(counts(api, J(1))).toMatchObject({
      pass: 'done',
      writes: 12_005,
      derivedUnits: 7203,
      remainingEstimate: { units: 0 },
    });
  });

  it('a second run writes 0 rows, whether the state says done or was deleted', async () => {
    // protects=AC12 idempotency: re-running sends nothing for records whose stored rows match; fails_when=any
    // upsert or delete is queued on a re-run; no_claim=a record changed upstream is corrected (fixRefWrites tests)
    clock = day('2026-12-05');
    const api = seeded();
    await writeRun(api, 1);
    applyInbox(api, J(1));
    await writeRun(api, 2);
    expect(manifest(api, J(2)).chunks).toEqual([]);
    api.store.delete(STATE_KEY);
    clock = day('2026-12-06');
    await writeRun(api, 3);
    expect(manifest(api, J(3)).chunks).toEqual([]);
    expect(state(api)).toMatchObject({ pass: 'done', writesToday: 0 });
    expect(counts(api, J(3)).writes).toBe(0);
  });

  it('a new round walks again once and upserts exactly the rows stored without cves (rows from before 0007)', async () => {
    // protects=task own_record backfill: a done round-1 state starts the walk again, sends every row whose stored
    // cves is NULL with its count, nothing else, keeps the day's spend, and the next run sends nothing; fails_when=a
    // done state is never walked again, rows that match are re-sent, cves stays NULL, or the round repeats;
    // no_claim=the loader's derive of own_record from these rows (core deriveFixCommits tests cover that)
    clock = day('2026-12-05');
    const api = seeded();
    await writeRun(api, 1);
    applyInbox(api, J(1));
    const filled = api.tables.fix_refs.length;
    // As stored before migration 0007: no cves on any row, and a round-1 state that says done.
    api.tables.fix_refs = api.tables.fix_refs.map((r) => ({ ...r, cves: null }));
    const old = state(api);
    expect(old.round).toBe(WALK_ROUND);
    const { round: _r, ...roundOne } = { ...old, writesToday: 40 };
    await api.putObject(STATE_KEY, JSON.stringify(roundOne), 'application/json');
    const logs = await writeRun(api, 2);
    expect(logs.find((l) => l.msg === 'new round')?.extra).toEqual({ from: 1, to: WALK_ROUND, pass: 'done' });
    const rows = sentRows(api, J(2));
    expect(rows.filter((r) => r.op === 'delete')).toEqual([]);
    expect(rows).toHaveLength(filled);
    for (const r of rows) expect(typeof r.row.cves).toBe('number');
    expect(state(api)).toMatchObject({ round: WALK_ROUND, pass: 'done', writesToday: 40 + filled * 5 });
    applyInbox(api, J(2));
    expect(api.tables.fix_refs.every((r) => typeof r.cves === 'number')).toBe(true);
    // The round is not repeated.
    await writeRun(api, 3);
    expect(manifest(api, J(3)).chunks).toEqual([]);
  });

  it('hot set first, then the rest, under the daily cap, resuming from after across days', async () => {
    // protects=hot-first order, the daily cap and resume from `after`; fails_when=a rest record is sent before
    // the hot pass ends, a run spends more than its cap, or the split fill ends with other rows than one run;
    // no_claim=wall-clock duration of a real fill
    const ref = await reference();
    clock = day('2026-12-05');
    const api = seeded();
    const cap = 1000;
    let n = 10;
    const perRun: { ids: string[]; units: number; pass: string }[] = [];
    while (!api.store.has(STATE_KEY) || state(api).pass !== 'done') {
      await writeRun(api, n, cap);
      // Same day again: only what is left of that day's cap.
      await writeRun(api, n + 50, cap);
      const rows = [...sentRows(api, J(n)), ...sentRows(api, J(n + 50))];
      perRun.push({
        ids: rows.map((r) => r.row.source_id as string),
        units: counts(api, J(n)).writes + counts(api, J(n + 50)).writes,
        pass: state(api).pass,
      });
      expect(state(api).writesToday).toBeLessThanOrEqual(cap);
      applyInbox(api, J(n));
      applyInbox(api, J(n + 50));
      clock += 24 * 3600 * 1000;
      n++;
      expect(n).toBeLessThan(30);
    }
    expect(perRun.every((r) => r.units <= cap)).toBe(true);
    expect(perRun.length).toBeGreaterThanOrEqual(5);
    // While the hot pass is not done, every row sent belongs to a hot record.
    const hotDays = perRun.filter((r) => r.pass === 'hot');
    expect(hotDays.length).toBeGreaterThanOrEqual(3);
    expect(hotDays.flatMap((r) => r.ids).every(isHotId)).toBe(true);
    expect(perRun.at(-1)?.ids.some((id) => !isHotId(id))).toBe(true);
    expect(tableKeys(api)).toEqual(ref);
  });

  it('killed after its first chunk, then restarted, ends with the same table as an uninterrupted run', async () => {
    // protects=AC12 kill-and-resume and R5: chunks go up during the walk, a run that dies mid-walk leaves no
    // state and no queued rows, and one that dies after queueing but before its state re-sends harmlessly;
    // fails_when=chunks are held until the walk ends, a state is written ahead of the manifest, or the restarted
    // fill misses or duplicates a row; no_claim=behaviour when R2 itself loses a written state object, or a
    // `complete` that fails after the state is written (runbook: set `after` back to the logged `from`)
    const ref = await reference();
    clock = day('2026-12-05');

    // Dies uploading its second chunk, mid-walk: the manifest is never written, so nothing was queued.
    const api = seeded();
    const events: string[] = [];
    const net = network();
    const watched = (async (input: RequestInfo | URL) => {
      events.push(`fetch ${String(input)}`);
      return net.fn(input);
    }) as typeof fetch;
    const killed: FakeApi = {
      ...api,
      async putObject(key, body, type) {
        events.push(`put ${key}`);
        if (key === inboxChunkKey(J(20), 1)) throw new Error('killed');
        return api.putObject(key, body, type);
      },
    };
    const { ctx } = fakeCtx(killed);
    await expect(
      backfill(job({ id: J(20), kind: KIND }), ctx, deps(watched), limits(1_000_000)),
    ).rejects.toThrow('killed');
    // The first chunk (filled in PyPI) went up before the npm zip was fetched: uploads stream with the walk.
    const firstPut = events.indexOf(`put ${inboxChunkKey(J(20), 0)}`);
    expect(firstPut).toBeGreaterThan(-1);
    expect(firstPut).toBeLessThan(events.indexOf(`fetch ${zipUrl('npm')}`));
    expect(api.store.has(inboxChunkKey(J(20), 0))).toBe(true);
    expect(api.store.has(inboxManifestKey(J(20)))).toBe(false);
    expect(api.store.has(STATE_KEY)).toBe(false);
    await writeRun(api, 21);
    applyInbox(api, J(21));
    expect(tableKeys(api)).toEqual(ref);

    // Dies after its manifest (the API queues it) but before the state: the restart sends the rest only.
    const api2 = seeded();
    let refused = false;
    const late: FakeApi = {
      ...api2,
      async putObject(key, body, type) {
        if (key === STATE_KEY && !refused) {
          refused = true;
          throw new Error('killed');
        }
        return api2.putObject(key, body, type);
      },
    };
    await expect(
      backfill(job({ id: J(22), kind: KIND }), fakeCtx(late).ctx, deps(), limits(3000)),
    ).rejects.toThrow('killed');
    applyInbox(api2, J(22));
    expect(api2.store.has(STATE_KEY)).toBe(false);
    await writeRun(api2, 23, 1_000_000);
    const resent = sentRows(api2, J(23)).length;
    expect(resent).toBeLessThan(EXPECTED.size);
    applyInbox(api2, J(23));
    expect(tableKeys(api2)).toEqual(ref);
  });

  it('refuses to start when github.com answers, before reading anything or fetching a zip', async () => {
    // protects=AC13 and the rule "no request to any GitHub host": the job needs the sandbox's network limit;
    // fails_when=the job reads state, downloads a zip or writes anything with GitHub reachable;
    // no_claim=that E2B enforces the allow list (the launcher test checks the list is sent)
    const api = seeded();
    const net = network(['https://github.com/']);
    const { ctx } = fakeCtx(api);
    await expect(backfill(job({ id: J(30), kind: KIND }), ctx, deps(net.fn), limits(1000))).rejects.toThrow(
      'fix-commits-backfill: egress not restricted (github.com answered)',
    );
    expect(net.calls).toEqual(['https://github.com/']);
    expect(api.puts).toEqual([]);
    // 1.1.1.1 answering stops it too.
    const open = network(['https://1.1.1.1/']);
    await expect(backfill(job({ id: J(31), kind: KIND }), ctx, deps(open.fn), limits(1000))).rejects.toThrow(
      /egress not restricted \(1\.1\.1\.1 answered\)/,
    );
    expect(api.puts).toEqual([]);
    // A normal run touches no GitHub host except the probe, and only the GCS host otherwise.
    const ok = network();
    await writeRun(seeded(), 32, 1_000_000, deps(ok.fn));
    const hosts = new Set(ok.calls.map((u) => new URL(u).host));
    expect(hosts).toEqual(new Set(['github.com', '1.1.1.1', 'osv-vulnerabilities.storage.googleapis.com']));
    expect(ok.calls.filter((u) => new URL(u).host === 'github.com')).toEqual(['https://github.com/']);
  });

  it('stops at the time budget and saves its place', async () => {
    // protects=the 40-minute run budget; fails_when=a run past its budget keeps going or loses its place;
    // no_claim=the real budget value suits a 50-minute sandbox (constant reviewed by hand)
    let t = day('2026-12-05');
    const ticking = () => {
      t += 1000;
      return new Date(t);
    };
    const api = seeded();
    const { ctx } = fakeCtx(api);
    await backfill(
      job({ id: J(40), kind: KIND }),
      ctx,
      deps(network().fn, ticking),
      limits(1_000_000, 500_000),
    );
    const st = state(api);
    expect(st.pass).toBe('hot');
    const started = Object.values(st.ecosystems).filter((e) => e.after !== null);
    expect(started.length).toBeGreaterThan(0);
    expect(counts(api, J(40)).complete).toBe(false);
  });

  it('run reads dryRun from request.json and fails closed when it is missing or bad', async () => {
    // protects=the operator's dryRun reaches the job; fails_when=a missing or malformed request falls back to
    // a write run; no_claim=the API's own validation of dryRun (internal-jobs workers test)
    clock = day('2026-12-05');
    const missing = seeded();
    await expect(run(job({ id: J(50), kind: KIND }), fakeCtx(missing).ctx, deps())).rejects.toThrow(
      /request\.json is missing/,
    );
    const bad = seeded();
    await bad.putObject(
      `${jobPrefix(J(51))}request.json`,
      JSON.stringify({ dryRun: 'yes' }),
      'application/json',
    );
    await expect(run(job({ id: J(51), kind: KIND }), fakeCtx(bad).ctx, deps())).rejects.toThrow(
      /dryRun must be/,
    );
    expect(bad.store.has(STATE_KEY)).toBe(false);
    const dry = seeded();
    await dry.putObject(
      `${jobPrefix(J(52))}request.json`,
      JSON.stringify({ kind: KIND, reason: 't', dryRun: true }),
      'application/json',
    );
    await run(job({ id: J(52), kind: KIND }), fakeCtx(dry).ctx, deps());
    expect(dry.store.has(STATE_KEY)).toBe(false);
    expect(counts(dry, J(52)).dryRun).toBe(true);
  });
});

describe('fix-commits-backfill routing', () => {
  it('routes reviewed GHSA to github-advisory-db, other ids to osv, drops unreviewed GHSA and MAL', () => {
    // protects=SPEC D routing; fails_when=an unreviewed GHSA or a MAL record is kept, or a PYSEC goes to the GHSA
    // source; no_claim=the osv profile's own keep rule (parser tests)
    expect(routeOf({ id: 'GHSA-2222-3333-4444', database_specific: { github_reviewed: true } })).toBe(
      'github-advisory-db',
    );
    expect(routeOf({ id: 'GHSA-2222-3333-4444', database_specific: { github_reviewed: false } })).toBeNull();
    expect(routeOf({ id: 'GHSA-2222-3333-4444' })).toBeNull();
    expect(routeOf({ id: 'PYSEC-2024-1' })).toBe('osv');
    expect(routeOf({ id: 'GO-2024-1' })).toBe('osv');
    expect(routeOf({ id: 'MAL-2024-1' })).toBeNull();
    expect(routeOf(null)).toBeNull();
    expect(routeOf({ id: 7 })).toBeNull();
  });

  it('end to end: only the reviewed GHSA and the PYSEC record give rows, each under its own source', async () => {
    // protects=routing through the real parsers; fails_when=rows carry the wrong source or come from the
    // unreviewed GHSA or MAL entry; no_claim=every OSV id prefix (only the four kinds in the spec)
    clock = day('2026-12-05');
    const zip = makeZip(
      entries([ghsa(1), ghsa(2, false), pysec2019(1), mal(1, 'PyPI'), { id: 'MAL-2024-9999', broken: true }]),
    );
    const api = fakeApi();
    const fetchFn = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (EGRESS_PROBES.includes(url)) throw new TypeError('blocked');
      return url === zipUrl('PyPI') ? new Response(new Uint8Array(zip)) : new Response('', { status: 404 });
    }) as typeof fetch;
    await writeRun(api, 60, 1_000_000, deps(fetchFn));
    const rows = sentRows(api, J(60));
    expect(new Set(rows.map((r) => `${r.row.source} ${r.row.source_id}`))).toEqual(
      new Set([`github-advisory-db ${ghsaId(1)}`, 'osv PYSEC-2019-0001']),
    );
    expect(counts(api, J(60)).byEcosystem.PyPI).toMatchObject({ mal: 2, dropped: 1, records: 2 });
  });

  it('skips a source whose licence does not allow ingesting', async () => {
    // protects=the licence gate (REVIEW.md: a source that is off is never stored); fails_when=a source with
    // canIngest false still gets a parser; no_claim=the registry's current licence values
    const off = new Map<string, SourceConfig>(SOURCE_BY_ID);
    off.set('osv', { ...(SOURCE_BY_ID.get('osv') as SourceConfig), licence: 'wait' });
    expect([...(await fixParsers(off)).keys()]).toEqual(['github-advisory-db']);
    expect([...(await fixParsers()).keys()].sort()).toEqual(['github-advisory-db', 'osv']);
  });

  it('names the GCS zip of each ecosystem, URL-encoded, and reads record ids from entry names', () => {
    // protects=the input URL; fails_when=an ecosystem with a space or a dot builds a broken URL, or a non-JSON
    // entry is read as a record; no_claim=that GCS serves every ecosystem (a 404 is counted as missing)
    expect(zipUrl('GitHub Actions')).toBe(
      'https://osv-vulnerabilities.storage.googleapis.com/GitHub%20Actions/all.zip',
    );
    expect(zipUrl('crates.io')).toBe('https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip');
    expect(ECOSYSTEMS).toHaveLength(19);
    expect(entryId('PYSEC-2021-1.json')).toBe('PYSEC-2021-1');
    expect(entryId('dir/GO-2022-0001.json')).toBe('GO-2022-0001');
    expect(entryId('dir/')).toBeNull();
    expect(entryId('.json')).toBeNull();
    expect(entryId('README.md')).toBeNull();
  });
});

describe('fix-commits-backfill state', () => {
  const good = {
    v: 1,
    round: 2,
    day: '2026-12-05',
    writesToday: 12,
    pass: 'rest',
    ecosystems: { PyPI: { after: 'PYSEC-2019-0004', done: false, records: 3, refs: 4, writes: 8 } },
  };
  const enc = (o: unknown) => new TextEncoder().encode(JSON.stringify(o));

  it('parses a good state and rejects every malformed field', () => {
    // protects=the hand-written state check; fails_when=a malformed state is accepted and the walk resumes from a
    // wrong place; no_claim=R2 durability
    expect(parseState(enc(good))).toEqual(good);
    // A state written before rounds is round 1.
    const { round: _r, ...noRound } = good;
    expect(parseState(enc(noRound))).toEqual({ ...good, round: 1 });
    const bad: unknown[] = [
      null,
      [],
      { ...good, v: 2 },
      { ...good, round: 0 },
      { ...good, round: 1.5 },
      { ...good, round: '2' },
      { ...good, round: WALK_ROUND + 1 },
      { ...good, day: '5 Dec' },
      { ...good, writesToday: -1 },
      { ...good, writesToday: 1.5 },
      { ...good, pass: 'cold' },
      { ...good, ecosystems: [] },
      { ...good, ecosystems: { Debian: good.ecosystems.PyPI } },
      { ...good, ecosystems: { PyPI: { ...good.ecosystems.PyPI, after: 5 } } },
      { ...good, ecosystems: { PyPI: { ...good.ecosystems.PyPI, after: '' } } },
      { ...good, ecosystems: { PyPI: { ...good.ecosystems.PyPI, done: 'no' } } },
      { ...good, ecosystems: { PyPI: { ...good.ecosystems.PyPI, refs: null } } },
    ];
    for (const b of bad) expect(() => parseState(enc(b)), JSON.stringify(b)).toThrow(/malformed state/);
    expect(() => parseState(new TextEncoder().encode('nope'))).toThrow(/malformed state \(not JSON\)/);
  });

  it('a run with a malformed state fails before writing anything', async () => {
    // protects=fail closed on a bad state; fails_when=the run starts over from nothing and re-spends the cap;
    // no_claim=recovery steps in the runbook
    const api = seeded();
    await api.putObject(STATE_KEY, JSON.stringify({ ...good, pass: 'x' }), 'application/json');
    const before = api.puts.length;
    await expect(writeRun(api, 70)).rejects.toThrow(/malformed state/);
    expect(api.puts.length).toBe(before);
  });
});

describe('zip reader', () => {
  it('reads stored and deflated entries, one at a time, with their names', () => {
    // protects=the reader the job depends on; fails_when=an entry's bytes differ from what was zipped;
    // no_claim=every zip writer's output (OSV's zips use deflate, which this covers)
    const big = 'x'.repeat(100_000);
    const z = openZip(
      onDisk(
        makeZip([
          { name: 'a.json', data: '{"id":"A"}', method: 0 },
          { name: 'dir/', data: '', method: 0 },
          { name: 'b.json', data: big },
        ]),
      ),
    );
    try {
      expect(z.entries.map((e) => e.name)).toEqual(['a.json', 'dir/', 'b.json']);
      expect(z.read(z.entries[0] as never).toString()).toBe('{"id":"A"}');
      expect(z.read(z.entries[2] as never).toString()).toBe(big);
    } finally {
      z.close();
    }
    expect(crc32(Buffer.from('hello'))).toBe(nodeCrc32('hello'));
  });

  it('refuses broken zip64, encryption, other methods, oversized entries, too many entries, bad sizes or CRCs', () => {
    // protects=the reader's refusals (SPEC D: clear errors, capped size and count); fails_when=a hostile or
    // unsupported archive is read instead of refused; no_claim=well-formed zip64 reads (src/lib/zip.test.ts)
    const ok = { name: 'a.json', data: '{"id":"A"}' };
    // A zip64 locator that points at a local header, not at a zip64 end record.
    expect(() => openZip(onDisk(makeZip([ok], { zip64Locator: true })))).toThrow(
      'zip: bad zip64 end of central directory',
    );
    // A 32-bit sentinel with no zip64 extra field to hold the real value.
    expect(() => openZip(onDisk(makeZip([{ ...ok, size: 0xffffffff }])))).toThrow(
      /zip64 extra field is missing or short/,
    );
    expect(() => openZip(onDisk(makeZip([{ ...ok, flags: 1 }])))).toThrow(
      /encrypted entries are not supported/,
    );
    expect(() => openZip(onDisk(makeZip([{ ...ok, method: 12 }])))).toThrow(/compression method 12/);
    expect(() => openZip(onDisk(makeZip([ok, ok, ok])), { maxEntries: 2 })).toThrow(/more than 2 entries/);
    expect(() => openZip(onDisk(Buffer.from('not a zip at all, just text................')))).toThrow(
      /not a zip file/,
    );
    expect(() => openZip(onDisk(Buffer.from('tiny')))).toThrow(/too short/);
    const read = (spec: ZipSpec, max?: number) => {
      const z = openZip(onDisk(makeZip([spec])), max ? { maxEntryBytes: max } : {});
      try {
        return z.read(z.entries[0] as never);
      } finally {
        z.close();
      }
    };
    expect(() => read({ name: 'big.json', data: 'y'.repeat(5000) }, 1000)).toThrow(/over the size limit/);
    // Declared small, inflates bigger: stopped by the output cap, not trusted.
    expect(() => read({ name: 'bomb.json', data: 'z'.repeat(50_000), size: 10 })).toThrow(
      /could not inflate|size does not match/,
    );
    expect(() => read({ ...ok, crc: 1234 })).toThrow(/CRC-32 does not match/);
    expect(() => read({ ...ok, method: 0, size: 3 })).toThrow(/size does not match/);
    expect(read(ok).toString()).toBe('{"id":"A"}');
  });

  it('an archive that fails mid-walk fails the job with the zip error', async () => {
    // protects=a broken input stops the run instead of silently skipping records; fails_when=a CRC error is
    // swallowed and the ecosystem marked done; no_claim=retrying a corrupt download (the next run re-downloads)
    clock = day('2026-12-05');
    const broken = makeZip([{ name: 'PYSEC-2019-0001.json', data: JSON.stringify(pysec2019(1)), crc: 1 }]);
    const fetchFn = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (EGRESS_PROBES.includes(url)) throw new TypeError('blocked');
      return url === zipUrl('PyPI')
        ? new Response(new Uint8Array(broken))
        : new Response('', { status: 404 });
    }) as typeof fetch;
    const api = fakeApi();
    await expect(writeRun(api, 80, 1000, deps(fetchFn))).rejects.toThrow(/CRC-32 does not match/);
    expect(api.store.has(STATE_KEY)).toBe(false);
  });
});
