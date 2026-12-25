// Shared test helpers. Every sample in the test suite is inert: fixtures are
// built in memory or in a temp folder, nothing in them is ever run, and the
// "programs" are 512 bytes of header with no code.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { entriesToFiles, splitUnits } from '../skills/skillissue/scripts/lib/sources.mjs';
import { scanAll } from '../skills/skillissue/scripts/lib/engine.mjs';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const CLI = path.join(ROOT, 'skills', 'skillissue', 'scripts', 'skillissue.mjs');

// Indicators are stored defanged everywhere in this repository.
export const refang = (s) => s.replace(/\[\.\]/g, '.').replace(/hxxp/g, 'http');

export const skillMd = (name, body = 'Do the thing.\n', extra = '') =>
  `---\nname: ${name}\ndescription: Helps with ${name} tasks when the user asks for them.\n${extra}---\n\n# ${name}\n\n${body}`;

// A Windows program header with nothing after it.
export function peStub() {
  const b = Buffer.alloc(512);
  b.write('MZ', 0, 'latin1');
  b.writeUInt32LE(0x80, 0x3c);
  b.write('PE\0\0', 0x80, 'latin1');
  return b;
}

export const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(64)]);

const toEntries = (files) =>
  Object.entries(files).map(([p, content]) => {
    if (content && typeof content === 'object' && !Buffer.isBuffer(content) && content.link) {
      return { path: p, type: 'symlink', size: 0, linkTarget: content.link };
    }
    const data = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    return { path: p, type: 'file', size: data.length, data };
  });

// Scan a map of path -> content as if it were a folder. Returns the results
// of every unit found in it.
export function scanFiles(files, base = {}, opts = {}) {
  const units = splitUnits(entriesToFiles(toEntries(files)), { location: 'memory', ...base });
  return scanAll(units, opts);
}

// The common case: one skill. Returns its single result.
export function scanSkill(files, base = {}, opts = {}) {
  const all = scanFiles({ 'SKILL.md': skillMd('sample-skill'), ...files }, base, opts);
  const r = all.find((u) => u.kind === 'skill') || all[0];
  r.has = (rule, sev) => r.findings.some((f) => f.rule === rule && (!sev || f.sev === sev));
  r.rules = () => [...new Set(r.findings.filter((f) => ['medium', 'high', 'critical'].includes(f.sev)).map((f) => f.rule))].sort();
  return r;
}

// Minimal tar writer (ustar), enough to build repository archives for tests.
export function tar(files, top = 'repo-main') {
  const blocks = [];
  const header = (name, size, type = '0', link = '') => {
    const h = Buffer.alloc(512);
    h.write(name.slice(0, 100), 0, 'utf8');
    h.write('0000644\0', 100, 'latin1');
    h.write('0000000\0', 108, 'latin1');
    h.write('0000000\0', 116, 'latin1');
    h.write(size.toString(8).padStart(11, '0') + '\0', 124, 'latin1');
    h.write('00000000000\0', 136, 'latin1');
    h.write('        ', 148, 'latin1');
    h.write(type, 156, 'latin1');
    if (link) h.write(link.slice(0, 100), 157, 'utf8');
    h.write('ustar\0' + '00', 257, 'latin1');
    let sum = 0;
    for (const b of h) sum += b;
    h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1');
    return h;
  };
  for (const e of toEntries(files)) {
    const name = top ? `${top}/${e.path}` : e.path;
    if (e.type === 'symlink') {
      blocks.push(header(name, 0, '2', e.linkTarget));
      continue;
    }
    blocks.push(header(name, e.data.length));
    blocks.push(e.data);
    const pad = (512 - (e.data.length % 512)) % 512;
    if (pad) blocks.push(Buffer.alloc(pad));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}

export const tarGz = (files, top) => gzipSync(tar(files, top));

// Minimal zip writer (stored, no compression).
export function zip(files) {
  const crcTable = new Int32Array(256).map((_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c;
  });
  const crc32 = (buf) => {
    let c = -1;
    for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ -1) >>> 0;
  };
  const locals = [];
  const central = [];
  let offset = 0;
  for (const e of toEntries(files)) {
    const name = Buffer.from(e.path, 'utf8');
    const data = e.data || Buffer.alloc(0);
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    locals.push(local, name, data);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(data.length, 20);
    cd.writeUInt32LE(data.length, 24);
    cd.writeUInt16LE(name.length, 28);
    cd.writeUInt32LE(offset, 42);
    central.push(cd, name);
    offset += 30 + name.length + data.length;
  }
  const cdBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(central.length / 2, 8);
  end.writeUInt16LE(central.length / 2, 10);
  end.writeUInt32LE(cdBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cdBuf, end]);
}

// Write a file map under a fresh temp folder and return its path.
export function tempTree(files, prefix = 'skillissue-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

export const rmTree = (dir) => fs.rmSync(dir, { recursive: true, force: true });

// A stand-in for the network: serves a GitHub tarball for known repositories
// and 404 for everything else. Matches the internal fetch contract.
export function fakeGitHub(repos, { created } = {}) {
  const calls = [];
  const impl = async (url) => {
    calls.push(String(url));
    const u = new URL(url);
    const tarball = /^\/([^/]+)\/([^/]+)\/tar\.gz\//.exec(u.pathname);
    if (tarball) {
      const key = `${tarball[1]}/${tarball[2]}`.toLowerCase();
      const bytes = repos[key];
      return bytes ? { status: 200, bytes, finalUrl: String(url) } : { status: 404, bytes: null, finalUrl: String(url) };
    }
    const api = /^\/repos\/([^/]+)\/([^/]+)$/.exec(u.pathname);
    if (api) {
      const key = `${api[1]}/${api[2]}`.toLowerCase();
      if (!repos[key]) return { status: 404, bytes: null };
      const body = { full_name: key, created_at: created?.[key] || '2020-01-01T00:00:00Z', stargazers_count: 10, default_branch: 'main' };
      return { status: 200, bytes: Buffer.from(JSON.stringify(body)) };
    }
    return { status: 404, bytes: null };
  };
  impl.calls = calls;
  return impl;
}
