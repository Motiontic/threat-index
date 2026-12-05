import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync, crc32 as nodeCrc32 } from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import { openZip } from './zip.ts';

// ---------- a zip64 writer for tests ----------
// Written from APPNOTE 6.3.x §4.3.12–4.3.15 and §4.5.3, not from the reader under test.

interface Entry {
  name: string;
  data: string | Buffer;
  method?: 0 | 8 | 12; // 12 is written as stored bytes, to test the refusal
  flags?: number;
  /** Fields moved to the 0x0001 extra field (their 32-bit slot gets the sentinel). */
  x?: { size?: boolean; comp?: boolean; offset?: boolean; disk?: boolean };
  /** Overrides of the 64-bit values written in the extra field. */
  x64?: { size?: bigint; comp?: bigint; offset?: bigint; disk?: number };
  /** Cut the 0x0001 field's data to this many bytes. */
  xLen?: number;
  /** An unrelated extra field (0x5455, extended timestamp) before the 0x0001 one. */
  foreignExtraFirst?: boolean;
  /** Claim an extra block longer than what follows (the field runs past the entry). */
  badExtraLen?: boolean;
}
interface Opts {
  /** Write the zip64 end record and locator (default true). */
  zip64Eocd?: boolean;
  /** Classic end record: all sentinels (Go-style, default) or the real values where they fit (Python-style). */
  classic?: 'sentinel' | 'real';
  classicTotal?: number;
  locatorOffset?: bigint;
  locatorDisks?: number;
  recordSig?: number;
  recordLen?: bigint;
  recordDisk?: number;
  total64?: bigint;
  cdSize64?: bigint;
  cdOffset64?: bigint;
}

const u16 = (v: number) => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(v);
  return b;
};
const u32 = (v: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(v >>> 0);
  return b;
};
const u64 = (v: bigint) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(v);
  return b;
};

function zip64(entries: Entry[], o: Opts = {}): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const data = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data);
    const method = e.method ?? 8;
    const body = method === 8 ? deflateRawSync(data) : data;
    const name = Buffer.from(e.name);
    const crc = nodeCrc32(data);
    const x = e.x ?? {};
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(45, 4);
    lh.writeUInt16LE(e.flags ?? 0, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc >>> 0, 14);
    lh.writeUInt32LE(body.length, 18);
    lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(name.length, 26);
    locals.push(lh, name, body);

    const fields: Buffer[] = [];
    if (x.size) fields.push(u64(e.x64?.size ?? BigInt(data.length)));
    if (x.comp) fields.push(u64(e.x64?.comp ?? BigInt(body.length)));
    if (x.offset) fields.push(u64(e.x64?.offset ?? BigInt(offset)));
    if (x.disk) fields.push(u32(e.x64?.disk ?? 0));
    let z = Buffer.concat(fields);
    if (e.xLen !== undefined) z = z.subarray(0, e.xLen);
    const extras: Buffer[] = [];
    if (e.foreignExtraFirst) extras.push(u16(0x5455), u16(5), Buffer.from([1, 0, 0, 0, 0]));
    if (fields.length > 0) extras.push(u16(0x0001), u16(z.length), z);
    let extra = Buffer.concat(extras);
    if (e.badExtraLen) extra = Buffer.concat([u16(0x0001), u16(200), Buffer.alloc(4)]);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(45, 4);
    ch.writeUInt16LE(45, 6);
    ch.writeUInt16LE(e.flags ?? 0, 8);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc >>> 0, 16);
    ch.writeUInt32LE(x.comp ? 0xffffffff : body.length, 20);
    ch.writeUInt32LE(x.size ? 0xffffffff : data.length, 24);
    ch.writeUInt16LE(name.length, 28);
    ch.writeUInt16LE(extra.length, 30);
    ch.writeUInt16LE(x.disk ? 0xffff : 0, 34);
    ch.writeUInt32LE(x.offset ? 0xffffffff : offset, 42);
    centrals.push(ch, name, extra);
    offset += 30 + name.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const n = entries.length;
  const parts = [...locals, cd];
  const recordAt = offset + cd.length;
  if (o.zip64Eocd !== false) {
    const rec = Buffer.concat([
      u32(o.recordSig ?? 0x06064b50),
      u64(o.recordLen ?? 44n),
      u16(45),
      u16(45),
      u32(o.recordDisk ?? 0),
      u32(0),
      u64(o.total64 ?? BigInt(n)),
      u64(o.total64 ?? BigInt(n)),
      u64(o.cdSize64 ?? BigInt(cd.length)),
      u64(o.cdOffset64 ?? BigInt(offset)),
    ]);
    const loc = Buffer.concat([
      u32(0x07064b50),
      u32(0),
      u64(o.locatorOffset ?? BigInt(recordAt)),
      u32(o.locatorDisks ?? 1),
    ]);
    parts.push(rec, loc);
  }
  const real = o.classic === 'real';
  const total16 = o.classicTotal ?? (real ? Math.min(n, 0xffff) : 0xffff);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(total16, 8);
  eocd.writeUInt16LE(total16, 10);
  eocd.writeUInt32LE(real ? cd.length : 0xffffffff, 12);
  eocd.writeUInt32LE(real ? offset : 0xffffffff, 16);
  parts.push(eocd);
  return Buffer.concat(parts);
}

const scratch = mkdtempSync(join(tmpdir(), 'zip64-test-'));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));
let fileN = 0;
const onDisk = (bytes: Buffer): string => {
  const p = join(scratch, `${fileN++}.zip`);
  writeFileSync(p, bytes);
  return p;
};
const readAll = (bytes: Buffer, limits = {}) => {
  const z = openZip(onDisk(bytes), limits);
  try {
    return z.entries.map((e) => ({ name: e.name, data: z.read(e) }));
  } finally {
    z.close();
  }
};

const ALL = { size: true, comp: true, offset: true, disk: true };
const big = Buffer.from(`${'q'.repeat(70_000)}end`);
const sample = (x: Entry['x'] = ALL): Entry[] => [
  { name: 'a.json', data: '{"id":"A"}', method: 0, x },
  { name: 'dir/', data: '', method: 0, x },
  { name: 'b.json', data: big, x, foreignExtraFirst: true },
  { name: 'c.json', data: '{"id":"C"}', x: { offset: true } },
];

describe('zip reader: zip64', () => {
  it('reads a zip64 archive (sentinel end record, every field in 0x0001) byte for byte', () => {
    // protects=R2 zip64 support: OSV's all.zip with >65,535 entries is written as zip64; fails_when=the reader
    // refuses zip64, reads the wrong field order from 0x0001 (size, compressed, offset, disk), stops at a foreign
    // extra field, or returns bytes that differ from what was zipped; no_claim=archives over 4 GiB on disk (the
    // offsets here are small values written in the 64-bit form)
    const got = readAll(zip64(sample()));
    expect(got.map((g) => g.name)).toEqual(['a.json', 'dir/', 'b.json', 'c.json']);
    expect(got[0]?.data.toString()).toBe('{"id":"A"}');
    expect(got[1]?.data.length).toBe(0);
    expect(Buffer.compare(got[2]?.data as Buffer, big)).toBe(0);
    expect(got[3]?.data.toString()).toBe('{"id":"C"}');
  });

  it('reads the other zip64 forms: real values in the classic record, end record only, extra field only', () => {
    // protects=R2 across writers: Python keeps real values where they fit, some writers use zip64 for the end
    // record only or for one entry only; fails_when=any of these forms is refused or misread; no_claim=every
    // zip writer in use (OSV's exporter output is checked by the staging dry run)
    const want = ['{"id":"A"}', '', big.toString(), '{"id":"C"}'];
    const text = (bytes: Buffer) => readAll(bytes).map((g) => g.data.toString());
    expect(text(zip64(sample(), { classic: 'real' }))).toEqual(want);
    expect(text(zip64(sample({}), { classic: 'real' }))).toEqual(want);
    expect(text(zip64(sample({}), {}))).toEqual(want);
    // Entries with only the size, or only the offset, in 0x0001, and no zip64 end record at all.
    expect(text(zip64(sample({ size: true }), { zip64Eocd: false, classic: 'real' }))).toEqual(want);
    expect(text(zip64(sample({ offset: true }), { zip64Eocd: false, classic: 'real' }))).toEqual(want);
  });

  it('reads more than 65,535 entries, and still applies the entry-count cap to the zip64 count', () => {
    // protects=R2 the real case (an ecosystem zip past the 16-bit count) and the maxEntries cap; fails_when=the
    // count is taken from the 16-bit sentinel, entries past 65,535 are lost, or the cap is skipped for zip64;
    // no_claim=memory use at OSV's full size (2,000,000 entries cap is reviewed by hand)
    const n = 66_000;
    const many: Entry[] = Array.from({ length: n }, (_, i) => ({
      name: `E-${i}.json`,
      data: `${i}`,
      method: 0,
    }));
    const bytes = zip64(many);
    const z = openZip(onDisk(bytes));
    try {
      expect(z.entries).toHaveLength(n);
      for (const i of [0, 65_534, 65_535, 65_536, n - 1]) {
        const e = z.entries[i];
        expect(e?.name).toBe(`E-${i}.json`);
        expect(z.read(e as never).toString()).toBe(`${i}`);
      }
    } finally {
      z.close();
    }
    expect(() => openZip(onDisk(bytes), { maxEntries: 65_999 })).toThrow('zip: more than 65999 entries');
  });

  it('refuses a malformed zip64 end record or locator', () => {
    // protects=R2 clear refusals for inconsistent or out-of-range zip64 offsets; fails_when=a sentinel without a
    // locator, a locator pointing at the wrong place or past itself, a directory overlapping the zip64 record, a
    // count that disagrees with the classic one, a 64-bit value past 2^53 or a second disk is read instead of
    // refused; no_claim=recovering a damaged archive (the job fails and the next run re-downloads)
    const s = sample();
    expect(() => readAll(zip64(s, { zip64Eocd: false }))).toThrow(
      'zip64 end of central directory locator is missing',
    );
    expect(() => readAll(zip64(s, { locatorOffset: 0n }))).toThrow('zip: bad zip64 end of central directory');
    expect(() => readAll(zip64(s, { locatorOffset: 1n << 40n }))).toThrow(
      /zip64 end of central directory is out of bounds/,
    );
    expect(() => readAll(zip64(s, { recordLen: 1000n }))).toThrow(
      /zip64 end of central directory is out of bounds/,
    );
    expect(() => readAll(zip64(s, { recordSig: 0x12345678 }))).toThrow(/bad zip64 end of central directory/);
    expect(() => readAll(zip64(s, { cdSize64: 1_000_000n }))).toThrow(/central directory is out of bounds/);
    expect(() => readAll(zip64(s, { cdOffset64: 1n << 60n }))).toThrow(
      /zip64 central directory offset is out of range/,
    );
    expect(() => readAll(zip64(s, { total64: 1n << 60n }))).toThrow(/zip64 entry count is out of range/);
    expect(() => readAll(zip64(s, { classic: 'real', classicTotal: 3 }))).toThrow(
      /does not match the classic one/,
    );
    expect(() => readAll(zip64(s, { total64: 9n }))).toThrow(/bad central directory entry/);
    expect(() => readAll(zip64(s, { recordDisk: 1 }))).toThrow(/multi-disk archives are not supported/);
    expect(() => readAll(zip64(s, { locatorDisks: 2 }))).toThrow(/multi-disk archives are not supported/);
  });

  it('refuses a malformed zip64 extra field, and keeps the entry, encryption and method checks', () => {
    // protects=R2 per-entry zip64 values are checked like 32-bit ones; fails_when=a sentinel with no or a short
    // 0x0001 field, an extra block running past the entry, an offset past the directory, a disk other than 0, a
    // size past 2^53 or past maxEntryBytes, an encrypted entry or another method is read; no_claim=zip64 local
    // header extras (the reader takes sizes from the central directory only)
    const one = (e: Partial<Entry>) => zip64([{ name: 'x.json', data: '{"id":"X"}', ...e }]);
    expect(() => readAll(one({ x: { size: true }, xLen: 0 }))).toThrow(
      'zip: zip64 extra field is missing or short (x.json)',
    );
    expect(() => readAll(one({ x: { size: true, offset: true }, xLen: 8 }))).toThrow(
      /extra field is missing or short/,
    );
    expect(() => readAll(one({ x: { size: true }, badExtraLen: true }))).toThrow(
      /bad extra field \(x\.json\)/,
    );
    expect(() => readAll(one({ x: { offset: true }, x64: { offset: 1n << 32n } }))).toThrow(
      /entry is out of bounds/,
    );
    expect(() => readAll(one({ x: { disk: true }, x64: { disk: 1 } }))).toThrow(
      /multi-disk archives are not supported \(x\.json\)/,
    );
    expect(() => readAll(one({ x: { size: true }, x64: { size: 1n << 60n } }))).toThrow(
      /entry size \(x\.json\) is out of range/,
    );
    expect(() => readAll(one({ x: { size: true, comp: true }, x64: { size: 5n << 30n } }))).toThrow(
      /over the size limit/,
    );
    expect(() => readAll(one({ x: ALL, flags: 1 }))).toThrow(/encrypted entries are not supported/);
    expect(() => readAll(one({ x: ALL, method: 12 }))).toThrow(/compression method 12 is not supported/);
    expect(readAll(one({ x: ALL }))[0]?.data.toString()).toBe('{"id":"X"}');
  });
});
