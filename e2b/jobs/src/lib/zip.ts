/**
 * A small zip reader for files on disk (OSV's `all.zip`), on `node:zlib` alone. It reads the central directory
 * once, then inflates one entry at a time on request, so a large archive never sits in memory.
 *
 * Supported: a single-disk archive, entries stored (method 0) or deflated (method 8), and zip64 (the zip64 end
 * record and locator, used when the classic end record holds a 0xFFFF / 0xFFFFFFFF sentinel or a locator
 * precedes it; the zip64 extra field 0x0001 of a central entry, for whichever of uncompressed size, compressed
 * size, local header offset and disk number hold the sentinel). OSV's bigger zips have more than 65,535 entries,
 * so their writers use zip64. Refused with a clear error: multi-disk, encrypted entries, other methods, an entry
 * over `maxEntryBytes` (declared or actual), more than `maxEntries` entries, a central directory over
 * `maxDirectoryBytes`, a zip64 record or extra field that is missing, short, out of place or disagrees with the
 * classic record, any 64-bit value past 2^53, and any size, offset or CRC-32 that does not match.
 */
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { inflateRawSync } from 'node:zlib';

export const MAX_ENTRY_BYTES = 32 * 1024 * 1024;
export const MAX_ENTRIES = 2_000_000;
export const MAX_DIRECTORY_BYTES = 512 * 1024 * 1024;

const EOCD_SIG = 0x06054b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const ZIP64_LOCATOR_SIZE = 20;
/** The fixed part of the zip64 end record (its extensible data, if any, is not read). */
const ZIP64_EOCD_SIZE = 56;
const ZIP64_EXTRA_ID = 0x0001;
const CENTRAL_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;
const EOCD_SIZE = 22;
const MAX_COMMENT = 0xffff;
const CENTRAL_SIZE = 46;
const LOCAL_SIZE = 30;

export interface ZipLimits {
  maxEntryBytes: number;
  maxEntries: number;
  maxDirectoryBytes: number;
}
const DEFAULT_LIMITS: ZipLimits = {
  maxEntryBytes: MAX_ENTRY_BYTES,
  maxEntries: MAX_ENTRIES,
  maxDirectoryBytes: MAX_DIRECTORY_BYTES,
};

export interface ZipEntry {
  name: string;
  method: number;
  compressedSize: number;
  size: number;
  crc32: number;
  /** Offset of the entry's local header. */
  offset: number;
}

export interface ZipFile {
  /** Every entry of the central directory, in directory order. Directories (names ending `/`) included. */
  readonly entries: readonly ZipEntry[];
  /** The entry's bytes, inflated and checked. */
  read(entry: ZipEntry): Buffer;
  close(): void;
}

const fail = (why: string): never => {
  throw new Error(`zip: ${why}`);
};

let CRC_TABLE: Uint32Array | null = null;
/** CRC-32 (IEEE), as zip stores it. */
export function crc32(buf: Uint8Array): number {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      CRC_TABLE[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = (CRC_TABLE[(c ^ (buf[i] as number)) & 0xff] as number) ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function readAt(fd: number, offset: number, length: number): Buffer {
  const buf = Buffer.alloc(length);
  let got = 0;
  while (got < length) {
    const n = readSync(fd, buf, got, length - got, offset + got);
    if (n === 0) fail('unexpected end of file');
    got += n;
  }
  return buf;
}

/** Opens `path` and reads its central directory. The caller closes it. */
export function openZip(path: string, limits: Partial<ZipLimits> = {}): ZipFile {
  const lim: ZipLimits = { ...DEFAULT_LIMITS, ...limits };
  const fd = openSync(path, 'r');
  try {
    return readDirectory(fd, lim);
  } catch (err) {
    closeSync(fd);
    throw err;
  }
}

/** A 64-bit little-endian field as a number; fails when it does not fit a safe integer. */
function u64(buf: Buffer, at: number, what: string): number {
  const v = buf.readBigUInt64LE(at);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) fail(`${what} is out of range`);
  return Number(v);
}

interface Directory {
  total: number;
  cdSize: number;
  cdOffset: number;
  /** Where the central directory must end: the zip64 record, or else the classic end record. */
  cdEnd: number;
}

/**
 * The central directory's place and size, from the classic end record, or from the zip64 end record when the
 * classic one holds a 0xFFFF / 0xFFFFFFFF sentinel or a zip64 locator precedes it.
 */
function findDirectory(fd: number, fileSize: number): Directory {
  const tailLen = Math.min(fileSize, EOCD_SIZE + MAX_COMMENT);
  const tailStart = fileSize - tailLen;
  const tail = readAt(fd, tailStart, tailLen);
  let eocd = -1;
  for (let i = tailLen - EOCD_SIZE; i >= 0; i--) {
    if (tail.readUInt32LE(i) === EOCD_SIG && i + EOCD_SIZE + tail.readUInt16LE(i + 20) === tailLen) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) fail('not a zip file (no end of central directory)');
  const eocdAt = tailStart + eocd;
  const disk = tail.readUInt16LE(eocd + 4);
  const cdDisk = tail.readUInt16LE(eocd + 6);
  const onDisk = tail.readUInt16LE(eocd + 8);
  const total = tail.readUInt16LE(eocd + 10);
  const cdSize = tail.readUInt32LE(eocd + 12);
  const cdOffset = tail.readUInt32LE(eocd + 16);

  const locatorAt = eocdAt - ZIP64_LOCATOR_SIZE;
  const locator = locatorAt >= 0 ? readAt(fd, locatorAt, ZIP64_LOCATOR_SIZE) : null;
  const hasLocator = locator !== null && locator.readUInt32LE(0) === ZIP64_LOCATOR_SIG;
  const sentinel =
    disk === 0xffff ||
    cdDisk === 0xffff ||
    onDisk === 0xffff ||
    total === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff;
  if (!hasLocator) {
    if (sentinel) fail('zip64 end of central directory locator is missing');
    if (disk !== 0 || cdDisk !== 0 || onDisk !== total) fail('multi-disk archives are not supported');
    return { total, cdSize, cdOffset, cdEnd: eocdAt };
  }

  // Zip64: locator → zip64 end record, which must lie wholly before the locator.
  const loc = locator as Buffer;
  const recordDisk = loc.readUInt32LE(4);
  const disks = loc.readUInt32LE(16);
  if (recordDisk !== 0 || disks > 1) fail('multi-disk archives are not supported');
  const recordAt = u64(loc, 8, 'zip64 end of central directory offset');
  if (recordAt + ZIP64_EOCD_SIZE > locatorAt) fail('zip64 end of central directory is out of bounds');
  const rec = readAt(fd, recordAt, ZIP64_EOCD_SIZE);
  if (rec.readUInt32LE(0) !== ZIP64_EOCD_SIG) fail('bad zip64 end of central directory');
  const recordLen = u64(rec, 4, 'zip64 end of central directory size');
  if (recordLen < ZIP64_EOCD_SIZE - 12 || recordAt + 12 + recordLen > locatorAt)
    fail('zip64 end of central directory is out of bounds');
  const disk64 = rec.readUInt32LE(16);
  const cdDisk64 = rec.readUInt32LE(20);
  const onDisk64 = u64(rec, 24, 'zip64 entry count');
  const total64 = u64(rec, 32, 'zip64 entry count');
  const cdSize64 = u64(rec, 40, 'zip64 central directory size');
  const cdOffset64 = u64(rec, 48, 'zip64 central directory offset');
  if (disk64 !== 0 || cdDisk64 !== 0 || onDisk64 !== total64) fail('multi-disk archives are not supported');
  // A classic field that is not a sentinel must agree with its zip64 value.
  if (
    (total !== 0xffff && total !== total64) ||
    (onDisk !== 0xffff && onDisk !== onDisk64) ||
    (cdSize !== 0xffffffff && cdSize !== cdSize64) ||
    (cdOffset !== 0xffffffff && cdOffset !== cdOffset64) ||
    (disk !== 0xffff && disk !== 0) ||
    (cdDisk !== 0xffff && cdDisk !== 0)
  )
    fail('zip64 end of central directory does not match the classic one');
  return { total: total64, cdSize: cdSize64, cdOffset: cdOffset64, cdEnd: recordAt };
}

/** The zip64 extended-information extra field (0x0001) of a central entry, or null when it has none. */
function zip64Extra(cd: Buffer, start: number, end: number, name: string): Buffer | null {
  let q = start;
  while (q + 4 <= end) {
    const id = cd.readUInt16LE(q);
    const len = cd.readUInt16LE(q + 2);
    if (q + 4 + len > end) fail(`bad extra field (${name})`);
    if (id === ZIP64_EXTRA_ID) return cd.subarray(q + 4, q + 4 + len);
    q += 4 + len;
  }
  return null;
}

function readDirectory(fd: number, lim: ZipLimits): ZipFile {
  const fileSize = fstatSync(fd).size;
  if (fileSize < EOCD_SIZE) fail('not a zip file (too short)');
  const { total, cdSize, cdOffset, cdEnd } = findDirectory(fd, fileSize);
  if (total > lim.maxEntries) fail(`more than ${lim.maxEntries} entries`);
  if (cdSize > lim.maxDirectoryBytes) fail('central directory is over the size limit');
  if (cdOffset + cdSize > cdEnd) fail('central directory is out of bounds');

  const cd = readAt(fd, cdOffset, cdSize);
  const entries: ZipEntry[] = [];
  let p = 0;
  for (let n = 0; n < total; n++) {
    if (p + CENTRAL_SIZE > cd.length || cd.readUInt32LE(p) !== CENTRAL_SIG)
      fail('bad central directory entry');
    const flags = cd.readUInt16LE(p + 8);
    const method = cd.readUInt16LE(p + 10);
    const crc = cd.readUInt32LE(p + 16);
    let compressedSize = cd.readUInt32LE(p + 20);
    let size = cd.readUInt32LE(p + 24);
    const nameLen = cd.readUInt16LE(p + 28);
    const extraLen = cd.readUInt16LE(p + 30);
    const commentLen = cd.readUInt16LE(p + 32);
    let startDisk = cd.readUInt16LE(p + 34);
    let offset = cd.readUInt32LE(p + 42);
    const next = p + CENTRAL_SIZE + nameLen + extraLen + commentLen;
    if (next > cd.length) fail('bad central directory entry');
    const name = cd.toString('utf8', p + CENTRAL_SIZE, p + CENTRAL_SIZE + nameLen);
    const shown = name.slice(0, 100);
    const needSize = size === 0xffffffff;
    const needComp = compressedSize === 0xffffffff;
    const needOffset = offset === 0xffffffff;
    const needDisk = startDisk === 0xffff;
    if (needSize || needComp || needOffset || needDisk) {
      // Only the fields whose 32-bit value is the sentinel are present, in this order.
      const extraStart = p + CENTRAL_SIZE + nameLen;
      const x = zip64Extra(cd, extraStart, extraStart + extraLen, shown);
      const want = (needSize ? 8 : 0) + (needComp ? 8 : 0) + (needOffset ? 8 : 0) + (needDisk ? 4 : 0);
      if (!x || x.length < want) fail(`zip64 extra field is missing or short (${shown})`);
      const z = x as Buffer;
      let at = 0;
      if (needSize) {
        size = u64(z, at, `entry size (${shown})`);
        at += 8;
      }
      if (needComp) {
        compressedSize = u64(z, at, `entry compressed size (${shown})`);
        at += 8;
      }
      if (needOffset) {
        offset = u64(z, at, `entry offset (${shown})`);
        at += 8;
      }
      if (needDisk) startDisk = z.readUInt32LE(at);
    }
    if (startDisk !== 0) fail(`multi-disk archives are not supported (${shown})`);
    // Bit 0: encrypted; bit 6: strong encryption; bit 13: encrypted central directory.
    if (flags & 0x2041) fail(`encrypted entries are not supported (${shown})`);
    if (method !== 0 && method !== 8) fail(`compression method ${method} is not supported (${shown})`);
    if (offset >= cdOffset) fail(`entry is out of bounds (${shown})`);
    entries.push({ name, method, compressedSize, size, crc32: crc, offset });
    p = next;
  }

  let closed = false;
  return {
    entries,
    read(entry) {
      if (closed) fail('archive is closed');
      if (entry.size > lim.maxEntryBytes || entry.compressedSize > lim.maxEntryBytes)
        fail(`entry is over the size limit (${entry.name.slice(0, 100)})`);
      const local = readAt(fd, entry.offset, LOCAL_SIZE);
      if (local.readUInt32LE(0) !== LOCAL_SIG) fail(`bad local header (${entry.name.slice(0, 100)})`);
      const dataStart = entry.offset + LOCAL_SIZE + local.readUInt16LE(26) + local.readUInt16LE(28);
      if (dataStart + entry.compressedSize > cdOffset)
        fail(`entry is out of bounds (${entry.name.slice(0, 100)})`);
      const raw = readAt(fd, dataStart, entry.compressedSize);
      let data: Buffer;
      if (entry.method === 0) data = raw;
      else {
        try {
          // One byte over the limit: a bigger output than declared is caught below, not truncated silently.
          data = inflateRawSync(raw, { maxOutputLength: Math.max(entry.size, 1) + 1 });
        } catch {
          return fail(`could not inflate (${entry.name.slice(0, 100)})`);
        }
      }
      if (data.length !== entry.size) fail(`size does not match (${entry.name.slice(0, 100)})`);
      if (crc32(data) !== entry.crc32) fail(`CRC-32 does not match (${entry.name.slice(0, 100)})`);
      return data;
    },
    close() {
      if (closed) return;
      closed = true;
      closeSync(fd);
    },
  };
}

/**
 * The one document inside a zip that wraps a single file, such as CWE's `cwec_latest.xml.zip` (2.1 MB holding the
 * 19.2 MB `cwec_v5.1.xml`, 18 Dec 2026). `ext`, when given, is the extension the document must have (`xml` for
 * `….xml.zip`). Directories are ignored. Fails unless exactly one file matches. The archive stays on disk; only
 * the chosen entry is inflated (bounded by `limits.maxEntryBytes`).
 */
export function readSingleFile(
  path: string,
  ext: string | null,
  limits: Partial<ZipLimits> = {},
): { name: string; data: Buffer } {
  const zip = openZip(path, limits);
  try {
    const files = zip.entries.filter((e) => !e.name.endsWith('/'));
    const want = ext ? files.filter((e) => e.name.toLowerCase().endsWith(`.${ext.toLowerCase()}`)) : files;
    if (want.length !== 1)
      fail(
        `expected one ${ext ? `.${ext} ` : ''}file in the archive, found ${want.length} (of ${files.length})`,
      );
    const entry = want[0] as ZipEntry;
    return { name: entry.name, data: zip.read(entry) };
  } finally {
    zip.close();
  }
}
