/**
 * A small zip reader for files on disk (OSV's `all.zip`), on `node:zlib` alone. It reads the central directory
 * once, then inflates one entry at a time on request, so a large archive never sits in memory.
 *
 * Supported: a single-disk archive, entries stored (method 0) or deflated (method 8). Refused with a clear
 * error: zip64, multi-disk, encrypted entries, other methods, an entry over `maxEntryBytes` (declared or
 * actual), more than `maxEntries` entries, a central directory over `maxDirectoryBytes`, and any size, offset
 * or CRC-32 that does not match.
 */
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { inflateRawSync } from 'node:zlib';

export const MAX_ENTRY_BYTES = 32 * 1024 * 1024;
export const MAX_ENTRIES = 2_000_000;
export const MAX_DIRECTORY_BYTES = 512 * 1024 * 1024;

const EOCD_SIG = 0x06054b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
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

function readDirectory(fd: number, lim: ZipLimits): ZipFile {
  const fileSize = fstatSync(fd).size;
  if (fileSize < EOCD_SIZE) fail('not a zip file (too short)');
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
  if (eocd >= 20 && tail.readUInt32LE(eocd - 20) === ZIP64_LOCATOR_SIG) fail('zip64 is not supported');
  const disk = tail.readUInt16LE(eocd + 4);
  const cdDisk = tail.readUInt16LE(eocd + 6);
  const onDisk = tail.readUInt16LE(eocd + 8);
  const total = tail.readUInt16LE(eocd + 10);
  const cdSize = tail.readUInt32LE(eocd + 12);
  const cdOffset = tail.readUInt32LE(eocd + 16);
  if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) fail('zip64 is not supported');
  if (disk !== 0 || cdDisk !== 0 || onDisk !== total) fail('multi-disk archives are not supported');
  if (total > lim.maxEntries) fail(`more than ${lim.maxEntries} entries`);
  if (cdSize > lim.maxDirectoryBytes) fail('central directory is over the size limit');
  const cdEnd = tailStart + eocd;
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
    const compressedSize = cd.readUInt32LE(p + 20);
    const size = cd.readUInt32LE(p + 24);
    const nameLen = cd.readUInt16LE(p + 28);
    const extraLen = cd.readUInt16LE(p + 30);
    const commentLen = cd.readUInt16LE(p + 32);
    const startDisk = cd.readUInt16LE(p + 34);
    const offset = cd.readUInt32LE(p + 42);
    const next = p + CENTRAL_SIZE + nameLen + extraLen + commentLen;
    if (next > cd.length) fail('bad central directory entry');
    const name = cd.toString('utf8', p + CENTRAL_SIZE, p + CENTRAL_SIZE + nameLen);
    if (compressedSize === 0xffffffff || size === 0xffffffff || offset === 0xffffffff || startDisk === 0xffff)
      fail(`zip64 is not supported (${name.slice(0, 100)})`);
    // Bit 0: encrypted; bit 6: strong encryption; bit 13: encrypted central directory.
    if (flags & 0x2041) fail(`encrypted entries are not supported (${name.slice(0, 100)})`);
    if (method !== 0 && method !== 8)
      fail(`compression method ${method} is not supported (${name.slice(0, 100)})`);
    if (offset >= cdOffset) fail(`entry is out of bounds (${name.slice(0, 100)})`);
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
