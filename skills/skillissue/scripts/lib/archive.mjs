// Read tar, tar.gz and zip archives from memory. Nothing is written to disk
// and nothing is executed, which is the point: a skill can be inspected
// without ever landing on the machine.
import { createGunzip, gunzipSync, inflateRawSync } from 'node:zlib';

export const LIMITS = {
  maxEntries: 20000,
  maxFileBytes: 64 * 1024 * 1024,
  maxTotalBytes: 400 * 1024 * 1024,
};

export class ArchiveError extends Error {}

const cstr = (buf, start, len) => {
  let end = start;
  const stop = Math.min(buf.length, start + len);
  while (end < stop && buf[end] !== 0) end++;
  return buf.toString('utf8', start, end);
};

function octal(buf, start, len) {
  // Large sizes use a base-256 form flagged by the top bit.
  if (buf[start] & 0x80) {
    let n = 0;
    for (let i = start + 1; i < start + len; i++) n = n * 256 + buf[i];
    return n;
  }
  const s = cstr(buf, start, len).trim();
  return s ? parseInt(s, 8) || 0 : 0;
}

function parsePax(buf) {
  const out = {};
  let i = 0;
  while (i < buf.length) {
    const sp = buf.indexOf(0x20, i);
    if (sp === -1) break;
    const len = parseInt(buf.toString('utf8', i, sp), 10);
    if (!len || len < 0) break;
    const rec = buf.toString('utf8', sp + 1, i + len - 1);
    const eq = rec.indexOf('=');
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    i += len;
  }
  return out;
}

// Returns { entries: [{ path, type, size, data, linkTarget, mode }], commit }.
// type is file, dir, symlink, hardlink or other.
export function readTar(buf, limits = LIMITS) {
  const entries = [];
  let offset = 0;
  let total = 0;
  let longName = null;
  let longLink = null;
  let pax = null;
  let commit = null;

  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const size = octal(header, 124, 12);
    const typeflag = String.fromCharCode(header[156] || 0x30);
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (size < 0 || dataEnd > buf.length) throw new ArchiveError('Truncated or malformed tar archive');
    offset = dataStart + Math.ceil(size / 512) * 512;

    if (typeflag === 'g') {
      const g = parsePax(buf.subarray(dataStart, dataEnd));
      if (g.comment && /^[0-9a-f]{40}$/i.test(g.comment.trim())) commit = g.comment.trim();
      continue;
    }
    if (typeflag === 'x') {
      pax = parsePax(buf.subarray(dataStart, dataEnd));
      continue;
    }
    if (typeflag === 'L') {
      longName = cstr(buf, dataStart, size);
      continue;
    }
    if (typeflag === 'K') {
      longLink = cstr(buf, dataStart, size);
      continue;
    }

    let name = cstr(header, 0, 100);
    const prefix = cstr(header, 345, 155);
    const isUstar = cstr(header, 257, 5) === 'ustar';
    if (isUstar && prefix) name = `${prefix}/${name}`;
    if (longName) name = longName;
    if (pax?.path) name = pax.path;
    let linkTarget = cstr(header, 157, 100);
    if (longLink) linkTarget = longLink;
    if (pax?.linkpath) linkTarget = pax.linkpath;
    longName = null;
    longLink = null;
    pax = null;

    const type =
      typeflag === '0' || typeflag === '\0' || typeflag === '7' ? 'file'
      : typeflag === '5' ? 'dir'
      : typeflag === '2' ? 'symlink'
      : typeflag === '1' ? 'hardlink'
      : 'other';

    if (entries.length >= limits.maxEntries) throw new ArchiveError(`Archive has more than ${limits.maxEntries} entries`);
    total += size;
    if (total > limits.maxTotalBytes) throw new ArchiveError('Archive unpacks to more than the size limit');

    entries.push({
      path: name,
      type,
      size,
      mode: octal(header, 100, 8),
      linkTarget: type === 'symlink' || type === 'hardlink' ? linkTarget : undefined,
      data: type === 'file' && size <= limits.maxFileBytes ? buf.subarray(dataStart, dataEnd) : undefined,
    });
  }
  return { entries, commit };
}

export function readTarGz(buf, limits = LIMITS) {
  let raw;
  try {
    raw = gunzipSync(buf, { maxOutputLength: limits.maxTotalBytes });
  } catch (err) {
    throw new ArchiveError(`Could not decompress archive: ${err.code || err.message}`);
  }
  return readTar(raw, limits);
}

// Limits for a whole repository read as a stream. Nothing here bounds what a
// repository may contain; it bounds what is kept in memory while looking.
export const STREAM_LIMITS = {
  maxEntries: 150000,
  maxFileBytes: 8 * 1024 * 1024,      // kept whole up to this size
  headBytes: 1536 * 1024,             // larger files: only this much is kept
  maxKeptBytes: 900 * 1024 * 1024,    // past this, only the first 64 KB of each file
  maxTotalBytes: 8 * 1024 * 1024 * 1024,
};

// Same result shape as readTarGz, but the archive is inflated piece by
// piece and each file's bytes are dropped once they are past what the
// scanner will read. A repository of any realistic size fits.
export async function readTarGzStream(buf, limits = STREAM_LIMITS) {
  const entries = [];
  let commit = null;
  let longName = null;
  let longLink = null;
  let pax = null;
  let total = 0;
  let kept = 0;
  let partial = false;

  const hdr = Buffer.alloc(512);
  let hdrFill = 0;
  let remaining = 0;
  let pad = 0;
  let cur = null;

  const finish = () => {
    const e = cur;
    cur = null;
    const data = e.chunks.length === 1 ? Buffer.from(e.chunks[0]) : Buffer.concat(e.chunks);
    if (e.typeflag === 'g') {
      const g = parsePax(data);
      if (g.comment && /^[0-9a-f]{40}$/i.test(g.comment.trim())) commit = g.comment.trim();
      return;
    }
    if (e.typeflag === 'x') return void (pax = parsePax(data));
    if (e.typeflag === 'L') return void (longName = cstr(data, 0, data.length));
    if (e.typeflag === 'K') return void (longLink = cstr(data, 0, data.length));
    let name = e.name;
    if (longName) name = longName;
    if (pax?.path) name = pax.path;
    let linkTarget = e.linkTarget;
    if (longLink) linkTarget = longLink;
    if (pax?.linkpath) linkTarget = pax.linkpath;
    longName = null;
    longLink = null;
    pax = null;
    if (entries.length >= limits.maxEntries) throw new ArchiveError(`Archive has more than ${limits.maxEntries} entries`);
    kept += data.length;
    entries.push({
      path: name,
      type: e.type,
      size: e.size,
      mode: e.mode,
      linkTarget: e.type === 'symlink' || e.type === 'hardlink' ? linkTarget : undefined,
      data: e.type === 'file' ? data : undefined,
    });
  };

  const start = () => {
    const size = octal(hdr, 124, 12);
    if (!(size >= 0)) throw new ArchiveError('Truncated or malformed tar archive');
    const typeflag = String.fromCharCode(hdr[156] || 0x30);
    let name = cstr(hdr, 0, 100);
    const prefix = cstr(hdr, 345, 155);
    if (cstr(hdr, 257, 5) === 'ustar' && prefix) name = `${prefix}/${name}`;
    const type =
      typeflag === '0' || typeflag === '\0' || typeflag === '7' ? 'file'
      : typeflag === '5' ? 'dir'
      : typeflag === '2' ? 'symlink'
      : typeflag === '1' ? 'hardlink'
      : 'other';
    const meta = 'gxLK'.includes(typeflag);
    let want = 0;
    if (meta) want = Math.min(size, 1024 * 1024);
    else if (type === 'file') {
      want = size <= limits.maxFileBytes ? size : limits.headBytes;
      if (kept > limits.maxKeptBytes) {
        want = Math.min(want, 64 * 1024);
        partial = true;
      }
    }
    total += size;
    if (total > limits.maxTotalBytes) throw new ArchiveError('Archive unpacks to more than the size limit');
    cur = { typeflag, type, size, name, mode: octal(hdr, 100, 8), linkTarget: cstr(hdr, 157, 100), want, got: 0, chunks: [] };
    remaining = size;
    pad = (512 - (size % 512)) % 512;
    if (remaining === 0) finish();
  };

  const gunzip = createGunzip({ chunkSize: 1024 * 1024 });
  const done = new Promise((resolve, reject) => {
    let ended = false;
    gunzip.on('data', (chunk) => {
      if (ended) return;
      try {
        let i = 0;
        while (i < chunk.length) {
          if (remaining > 0) {
            const n = Math.min(remaining, chunk.length - i);
            if (cur.got < cur.want) {
              const k = Math.min(n, cur.want - cur.got);
              cur.chunks.push(chunk.subarray(i, i + k));
              cur.got += k;
            }
            remaining -= n;
            i += n;
            if (remaining === 0) finish();
          } else if (pad > 0) {
            const n = Math.min(pad, chunk.length - i);
            pad -= n;
            i += n;
          } else {
            const n = Math.min(512 - hdrFill, chunk.length - i);
            chunk.copy(hdr, hdrFill, i, i + n);
            hdrFill += n;
            i += n;
            if (hdrFill === 512) {
              hdrFill = 0;
              if (hdr.every((b) => b === 0)) {
                ended = true;
                break;
              }
              start();
            }
          }
        }
      } catch (err) {
        ended = true;
        gunzip.destroy();
        reject(err);
      }
    });
    gunzip.on('end', resolve);
    gunzip.on('close', resolve);
    gunzip.on('error', (err) => reject(new ArchiveError(`Could not decompress archive: ${err.code || err.message}`)));
  });
  gunzip.end(buf);
  await done;
  if (remaining > 0 && cur) throw new ArchiveError('Truncated or malformed tar archive');
  return { entries, commit, partial };
}

// Zip reader: central directory only, stored and deflate methods.
export function readZip(buf, limits = LIMITS) {
  const EOCD = 0x06054b50;
  let eocd = -1;
  const minPos = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minPos; i--) {
    if (buf.readUInt32LE(i) === EOCD) {
      eocd = i;
      break;
    }
  }
  if (eocd === -1) throw new ArchiveError('Not a zip archive (no end record)');
  const count = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || cdOffset === 0xffffffff) throw new ArchiveError('Zip64 archives are not supported');
  if (cdOffset + cdSize > buf.length) throw new ArchiveError('Malformed zip archive');
  if (count > limits.maxEntries) throw new ArchiveError(`Archive has more than ${limits.maxEntries} entries`);

  const entries = [];
  let p = cdOffset;
  let total = 0;
  for (let i = 0; i < count; i++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new ArchiveError('Malformed zip directory');
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const external = buf.readUInt32LE(p + 38);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nameLen);
    p += 46 + nameLen + extraLen + commentLen;

    const unixMode = external >>> 16;
    const isDir = name.endsWith('/') || (unixMode & 0o170000) === 0o040000;
    const isLink = (unixMode & 0o170000) === 0o120000;
    const encrypted = (flags & 1) === 1;
    const entry = {
      path: name,
      type: isDir ? 'dir' : isLink ? 'symlink' : 'file',
      size,
      mode: unixMode & 0o7777,
      encrypted,
    };

    if (entry.type !== 'dir') {
      total += size;
      if (total > limits.maxTotalBytes) throw new ArchiveError('Archive unpacks to more than the size limit');
      if (!encrypted && size <= limits.maxFileBytes && localOffset + 30 <= buf.length) {
        const lNameLen = buf.readUInt16LE(localOffset + 26);
        const lExtraLen = buf.readUInt16LE(localOffset + 28);
        const start = localOffset + 30 + lNameLen + lExtraLen;
        const raw = buf.subarray(start, start + compSize);
        try {
          if (method === 0) entry.data = raw;
          else if (method === 8) entry.data = inflateRawSync(raw, { maxOutputLength: Math.max(size, 1) + 1024 });
          else entry.unsupported = true;
        } catch {
          entry.unsupported = true;
        }
        if (isLink && entry.data) entry.linkTarget = entry.data.toString('utf8');
      }
    }
    entries.push(entry);
  }
  return { entries };
}

// Open any supported archive by looking at its first bytes.
export function readArchive(buf, limits = LIMITS) {
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b) return { kind: 'zip', ...readZip(buf, limits) };
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) return { kind: 'tar.gz', ...readTarGz(buf, limits) };
  if (buf.length >= 262 && buf.toString('latin1', 257, 262) === 'ustar') return { kind: 'tar', ...readTar(buf, limits) };
  throw new ArchiveError('Unrecognised archive format');
}

export function isArchiveBuffer(buf) {
  if (!buf || buf.length < 4) return false;
  if (buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05)) return true;
  if (buf[0] === 0x1f && buf[1] === 0x8b) return true;
  return buf.length >= 262 && buf.toString('latin1', 257, 262) === 'ustar';
}
