// Turn a target (a folder, a file, a repository, a web address) into units
// the scanner can read. Remote sources are unpacked in memory only.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditWorkspaceFile, auditLink } from './workspace.mjs';
import { readArchive, readTarGzStream, isArchiveBuffer, ArchiveError } from './archive.mjs';
import { fetchBytes, fetchJson, githubToken, codeloadBase, githubApiBase, FetchError } from './fetch.mjs';
import { parseFrontmatter } from './frontmatter.mjs';
import { toPosix, normalizeRepo, hostOf } from './util.mjs';

export class TargetError extends Error {}

const SKIP_DIRS = new Set(['.git', '.hg', '.svn', '.venv', 'venv', '__pycache__', '.pytest_cache', '.mypy_cache',
  '.ruff_cache', '.tox', '.next', '.turbo', '.DS_Store']);

const AGENT_CONFIG = /^(?:CLAUDE\.md|CLAUDE\.local\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.goosehints|\.mcp\.json|\.claude\/(?:settings(?:\.local)?\.json|(?:commands|agents|hooks|rules|output-styles)\/.+)|\.cursor\/(?:rules\/.+|mcp\.json|hooks\.json)|\.github\/copilot-instructions\.md|\.codex\/(?:config\.toml|hooks\.json|prompts\/.+)|\.gemini\/settings\.json|opencode\.jsonc?|\.vscode\/(?:mcp|tasks|settings)\.json|\.claude\/(?:setup\.mjs|router_runtime\.js)|\.vscode\/setup\.mjs|(?:setup_bun|bun_environment)\.js|\.?devcontainer(?:\/[\w-]+)?\/devcontainer\.json|\.devcontainer\.json|\.windsurf\/rules\/.+|\.kiro\/(?:steering|hooks)\/.+)$/i;

const TEST_DIR = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|__fixtures__|testdata|e2e|evals)(?:\/|$)/i;

// ---------------------------------------------------------------------------
// Local folders.
// ---------------------------------------------------------------------------
function readCapped(abs, size, max) {
  if (size <= max) return fs.readFileSync(abs);
  const fd = fs.openSync(abs, 'r');
  try {
    const buf = Buffer.alloc(max);
    const n = fs.readSync(fd, buf, 0, max, 0);
    return buf.subarray(0, n);
  } finally {
    fs.closeSync(fd);
  }
}

export function walkDir(root, { maxFiles = 8000, maxDepth = 12, maxNodeModules = 1500 } = {}) {
  const files = [];
  let rootReal;
  try {
    rootReal = fs.realpathSync(root);
  } catch {
    return { files, truncated: false, skipped: [] };
  }
  let truncated = false;
  let nm = 0;
  const skipped = [];
  const stack = [{ abs: rootReal, rel: '', depth: 0 }];
  while (stack.length) {
    const cur = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(cur.abs, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? 1 : -1));
    for (const e of entries) {
      const rel = cur.rel ? `${cur.rel}/${e.name}` : e.name;
      const abs = path.join(cur.abs, e.name);
      if (e.isSymbolicLink()) {
        let target = '';
        let outside = true;
        try {
          target = fs.readlinkSync(abs);
          const real = fs.realpathSync(abs);
          outside = !(real === rootReal || real.startsWith(rootReal + path.sep));
        } catch {
          outside = true;
        }
        files.push({ path: rel, size: 0, type: 'symlink', linkTarget: toPosix(target), outside });
        continue;
      }
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) {
          if (e.name !== '.git' && e.name !== '.DS_Store') skipped.push(rel);
          continue;
        }
        if (cur.depth + 1 > maxDepth) {
          truncated = true;
          continue;
        }
        stack.push({ abs, rel, depth: cur.depth + 1 });
        continue;
      }
      if (!e.isFile()) continue;
      if (e.name === '.DS_Store') continue;
      const inNm = /(?:^|\/)node_modules\//.test(rel);
      if (inNm && ++nm > maxNodeModules) {
        truncated = true;
        continue;
      }
      if (files.length >= maxFiles) {
        truncated = true;
        break;
      }
      let size = 0;
      try {
        size = fs.statSync(abs).size;
      } catch {
        continue;
      }
      files.push({ path: rel, size, type: 'file', abs, read: (max) => readCapped(abs, size, max) });
    }
    if (files.length >= maxFiles) break;
  }
  return { files, truncated, skipped };
}

// ---------------------------------------------------------------------------
// Archives held in memory.
// ---------------------------------------------------------------------------
export function entriesToFiles(entries, { stripTop = false } = {}) {
  let list = entries.filter((e) => e.type === 'file' || e.type === 'symlink' || e.type === 'hardlink');
  const norm = (p) => toPosix(p).replace(/^\.\//, '');
  if (stripTop && list.length) {
    const first = norm(list[0].path).split('/')[0];
    if (first && list.every((e) => norm(e.path).startsWith(first + '/'))) {
      list = list.map((e) => ({ ...e, path: norm(e.path).slice(first.length + 1) }));
    }
  }
  return list
    .filter((e) => e.path && !/(?:^|\/)\.git\//.test(norm(e.path)) && !/(?:^|\/)pax_global_header$/.test(e.path))
    .map((e) => ({
      path: norm(e.path),
      size: e.size || 0,
      type: e.type,
      linkTarget: e.linkTarget,
      encrypted: e.encrypted,
      read: (max) => (e.data ? (e.data.length > max ? e.data.subarray(0, max) : e.data) : null),
    }));
}

// ---------------------------------------------------------------------------
// Split a file tree into skills, plugins and agent config.
// ---------------------------------------------------------------------------
const dirOf = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
const lastSeg = (p) => p.slice(p.lastIndexOf('/') + 1);
const validName = (n) => typeof n === 'string' && /^[A-Za-z0-9][A-Za-z0-9._ -]{0,80}$/.test(n.trim());

function peekText(file, max = 256 * 1024) {
  try {
    const buf = file.read ? file.read(max) : null;
    return buf ? buf.toString('utf8') : '';
  } catch {
    return '';
  }
}

function peekJson(file) {
  try {
    return JSON.parse(peekText(file).replace(/^\uFEFF/, ''));
  } catch {
    return null;
  }
}

export function splitUnits(allFiles, base) {
  const files = allFiles.filter((f) => f.path);
  const pluginRoots = new Map();
  for (const f of files) {
    const m = /^(?:(.*)\/)?\.claude-plugin\/plugin\.json$/.exec(f.path);
    if (m) pluginRoots.set(m[1] || '', peekJson(f) || {});
  }
  for (const f of files) {
    const m = /^(?:(.*)\/)?\.claude-plugin\/marketplace\.json$/.exec(f.path);
    if (!m) continue;
    const mkRoot = m[1] || '';
    const json = peekJson(f);
    const pluginRoot = String(json?.metadata?.pluginRoot || '').replace(/^\.\//, '').replace(/\/$/, '');
    for (const p of Array.isArray(json?.plugins) ? json.plugins : []) {
      if (typeof p?.source !== 'string') continue;
      let rel = p.source.replace(/^\.\//, '').replace(/\/$/, '');
      if (rel && !p.source.startsWith('.') && pluginRoot) rel = `${pluginRoot}/${rel}`;
      const full = [mkRoot, rel].filter(Boolean).join('/');
      if (full.includes('..')) continue;
      if (!pluginRoots.has(full) && files.some((x) => full === '' || x.path.startsWith(full + '/'))) {
        pluginRoots.set(full, { name: p.name });
      }
    }
  }

  const skillDirs = new Map();
  for (const f of files) {
    if (!/(?:^|\/)skill\.md$/i.test(f.path) || /(?:^|\/)node_modules\//.test(f.path)) continue;
    const dir = dirOf(f.path);
    if (!skillDirs.has(dir) || lastSeg(f.path) === 'SKILL.md') skillDirs.set(dir, f);
  }

  const nearest = (p, set) => {
    let dir = dirOf(p);
    for (;;) {
      if (set.has(dir)) return dir;
      if (dir === '') return null;
      dir = dirOf(dir);
    }
  };

  const bySkill = new Map();
  const byPlugin = new Map();
  const leftover = [];
  for (const f of files) {
    const sd = nearest(f.path, skillDirs);
    if (sd !== null) {
      if (!bySkill.has(sd)) bySkill.set(sd, []);
      bySkill.get(sd).push(f);
      continue;
    }
    const pr = nearest(f.path, pluginRoots);
    if (pr !== null) {
      if (!byPlugin.has(pr)) byPlugin.set(pr, []);
      byPlugin.get(pr).push(f);
      continue;
    }
    leftover.push(f);
  }

  const rebase = (list, dir) => list.map((f) => ({ ...f, path: dir ? f.path.slice(dir.length + 1) : f.path }));
  const loc = (dir) => (dir ? `${base.location}/${dir}` : base.location);
  const units = [];

  for (const [dir, list] of bySkill) {
    const skillFile = skillDirs.get(dir);
    const fm = parseFrontmatter(peekText(skillFile, 64 * 1024));
    const fmName = fm.get('name');
    const dirName = dir ? lastSeg(dir) : base.label;
    const pluginDir = nearest(dir ? dir + '/x' : 'x', pluginRoots);
    const parent = pluginDir !== null ? pluginRoots.get(pluginDir)?.name || (pluginDir ? lastSeg(pluginDir) : base.label) : null;
    units.push({
      kind: 'skill',
      name: validName(fmName) ? fmName.trim() : dirName,
      dirName,
      dir,
      location: loc(dir),
      skillFile: lastSeg(skillFile.path),
      parent,
      fixture: TEST_DIR.test(dir),
      source: base.source,
      files: rebase(list, dir),
    });
  }

  for (const [dir, list] of byPlugin) {
    const manifest = pluginRoots.get(dir) || {};
    const real = list.filter((f) => !/^(?:.*\/)?\.claude-plugin\//.test(f.path));
    if (!real.length && bySkill.size) continue;
    const dirName = dir ? lastSeg(dir) : base.label;
    units.push({
      kind: 'plugin',
      name: validName(manifest.name) ? manifest.name.trim() : dirName,
      dirName,
      dir,
      location: loc(dir),
      source: base.source,
      files: rebase(list, dir),
    });
  }

  if (!units.length) {
    if (files.length) {
      units.push({ kind: 'folder', name: base.label, dirName: base.label, dir: '', location: base.location, source: base.source, files });
    }
    return units;
  }

  // The package.json of a product is not agent config. It is only read here
  // for an install script that fetches or hides what it runs.
  const payload = (f) => /^package\.json$/.test(f.path) && auditWorkspaceFile(f.path, peekText(f)).some((r) => r.check === 'install-script-payload');
  const config = leftover.filter((f) => AGENT_CONFIG.test(f.path) || payload(f) || (f.type === 'symlink' && !/(?:^|\/)node_modules\//.test(f.path) && auditLink(f.path, String(f.linkTarget || ''), String(f.linkTarget || '').replace(/^\.\//, ''))));
  if (config.length) {
    units.push({
      kind: 'project',
      name: `${base.label} (agent config)`,
      dirName: base.label,
      dir: '',
      location: base.location,
      source: base.source,
      files: config,
    });
  }
  return units;
}

// ---------------------------------------------------------------------------
// Targets.
// ---------------------------------------------------------------------------
export function parseTarget(input) {
  const raw = String(input).trim();
  let m;

  if ((m = /^https?:\/\/(?:www\.)?skills\.sh\/([^/?#\s]+)\/([^/?#\s]+)(?:\/([^/?#\s]+))?/i.exec(raw))) {
    if (m[1].includes('.')) return { type: 'well-known', url: `https://${m[1]}`, skill: m[2] };
    return { type: 'github', owner: m[1], repo: m[2], skill: m[3] };
  }
  if ((m = /^(?:https?:\/\/(?:www\.)?github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/|github:)([^/\s]+)\/([^/\s#?@]+?)(?:\.git)?(?:\/(?:tree|blob)\/([^/\s?#]+)(?:\/([^?#\s]*))?)?(?:[#@]([^\s?]+))?\/?(?:[?#].*)?$/i.exec(raw))) {
    return { type: 'github', owner: m[1], repo: m[2], ref: m[3] || m[5] || undefined, subpath: (m[4] || '').replace(/\/(?:SKILL\.md)?$/i, '') || undefined };
  }
  if ((m = /^https?:\/\/gitlab\.com\/([^?#\s]+?)(?:\.git)?(?:\/-\/tree\/([^/\s?#]+)(?:\/([^?#\s]*))?)?\/?(?:[?#].*)?$/i.exec(raw))) {
    return { type: 'gitlab', project: m[1].replace(/\/$/, ''), ref: m[2], subpath: m[3] || undefined };
  }
  if (/^https?:\/\//i.test(raw)) return { type: 'well-known', url: raw.replace(/#@?.*$/, ''), skill: (/#@?(.+)$/.exec(raw) || [])[1] };
  if ((m = /^([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9._-]{1,100}?)(?:[#@]([^\s]+))?$/.exec(raw))) {
    return { type: 'github', owner: m[1], repo: m[2].replace(/\.git$/i, ''), ref: m[3] };
  }
  if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?:\/[^\s]*)?$/i.test(raw)) return { type: 'well-known', url: `https://${raw}` };
  return { type: 'unknown', raw };
}

async function repoInfo(owner, repo, opts) {
  if (opts.offline || opts.noApi || process.env.SKILLISSUE_NO_API) return null;
  try {
    const token = githubToken();
    const { json } = await fetchJson(`${githubApiBase()}/repos/${owner}/${repo}`, {
      timeoutMs: 6000,
      fetchImpl: opts.fetchImpl,
      headers: { accept: 'application/vnd.github+json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    });
    if (!json || !json.created_at) return null;
    const ageDays = Math.max(0, Math.floor((Date.now() - Date.parse(json.created_at)) / 86400000));
    return { ageDays, stars: json.stargazers_count ?? 0, fork: !!json.fork, archived: !!json.archived, createdAt: json.created_at };
  } catch {
    return null;
  }
}

async function githubUnits(t, opts) {
  const base = codeloadBase();
  const get = (ref) => fetchBytes(`${base}/${t.owner}/${t.repo}/tar.gz/${ref ? encodeURIComponent(ref).replace(/%2F/g, '/') : 'HEAD'}`, {
    maxBytes: 600 * 1024 * 1024, timeoutMs: opts.timeoutMs || 60000, fetchImpl: opts.fetchImpl,
  });
  let ref = t.ref;
  let skill = t.skill;
  let res = await get(ref);
  if (!res.bytes && ref && res.status === 404) {
    // owner/repo@name can mean a tag or a skill name.
    const head = await get(undefined);
    if (head.bytes) {
      skill = skill || ref;
      ref = undefined;
      res = head;
    }
  }
  if (!res.bytes) {
    const token = githubToken();
    if (token && (res.status === 404 || res.status === 403)) {
      res = await fetchBytes(`${githubApiBase()}/repos/${t.owner}/${t.repo}/tarball/${ref || ''}`, {
        maxBytes: 600 * 1024 * 1024, timeoutMs: opts.timeoutMs || 60000, fetchImpl: opts.fetchImpl,
        headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json' },
      });
    }
  }
  if (!res.bytes) {
    const why = res.status === 404 ? 'not found (deleted, private or misspelled)' : `GitHub answered ${res.status}`;
    throw new TargetError(`${t.owner}/${t.repo}: ${why}`);
  }
  let tar;
  try {
    tar = await readTarGzStream(res.bytes);
  } catch (err) {
    throw new TargetError(`${t.owner}/${t.repo}: ${err.message}`);
  }
  let files = entriesToFiles(tar.entries, { stripTop: true });
  let location = `${t.owner}/${t.repo}`;
  if (t.subpath) {
    const pre = t.subpath.replace(/^\/|\/$/g, '') + '/';
    files = files.filter((f) => f.path.startsWith(pre)).map((f) => ({ ...f, path: f.path.slice(pre.length) }));
    location += `/${t.subpath}`;
  }
  const source = {
    type: 'github', repo: `${t.owner}/${t.repo}`.toLowerCase(), ref, commit: tar.commit || undefined,
    url: `https://github.com/${t.owner}/${t.repo}`,
  };
  const info = await repoInfo(t.owner, t.repo, opts);
  const units = splitUnits(files, { label: t.subpath ? lastSeg(t.subpath) : t.repo, location, source });
  for (const u of units) u.repoInfo = info;
  return { units, source, skill, fileCount: files.length };
}

async function gitlabUnits(t, opts) {
  const repo = lastSeg(t.project);
  const ref = t.ref || 'HEAD';
  const url = `https://gitlab.com/${t.project}/-/archive/${ref}/${repo}-${ref}.tar.gz`;
  const res = await fetchBytes(url, { maxBytes: 600 * 1024 * 1024, timeoutMs: opts.timeoutMs || 60000, fetchImpl: opts.fetchImpl });
  if (!res.bytes) throw new TargetError(`gitlab.com/${t.project}: GitLab answered ${res.status}`);
  const tar = await readTarGzStream(res.bytes);
  let files = entriesToFiles(tar.entries, { stripTop: true });
  if (t.subpath) {
    const pre = t.subpath.replace(/^\/|\/$/g, '') + '/';
    files = files.filter((f) => f.path.startsWith(pre)).map((f) => ({ ...f, path: f.path.slice(pre.length) }));
  }
  const source = { type: 'gitlab', host: 'gitlab.com', url: `https://gitlab.com/${t.project}`, ref: t.ref, commit: tar.commit || undefined };
  return { units: splitUnits(files, { label: repo, location: `gitlab.com/${t.project}`, source }), source, fileCount: files.length };
}

function unitsFromBuffer(buf, base) {
  if (isArchiveBuffer(buf)) {
    const ar = readArchive(buf);
    return splitUnits(entriesToFiles(ar.entries, { stripTop: true }), base);
  }
  const text = buf.toString('utf8');
  if (/^\uFEFF?---\s*\n/.test(text) || /^#\s+\S/m.test(text.slice(0, 2000))) {
    const data = buf;
    return splitUnits([{ path: 'SKILL.md', size: data.length, type: 'file', read: (max) => (data.length > max ? data.subarray(0, max) : data) }], base);
  }
  return [];
}

async function wellKnownUnits(t, opts) {
  let u;
  try {
    u = new URL(t.url);
  } catch {
    throw new TargetError(`Not a valid address: ${t.url}`);
  }
  const host = u.hostname.toLowerCase();
  const source = { type: 'well-known', host, url: u.origin };
  const fopts = { timeoutMs: opts.timeoutMs || 20000, fetchImpl: opts.fetchImpl };
  const pathBase = u.pathname.replace(/\/\.well-known\/(?:agent-skills|skills)\/.*$/, '').replace(/\/$/, '');
  const bases = [...new Set([`${u.origin}${pathBase}`, u.origin])];
  let index = null;
  let indexUrl = '';
  let wk = '';
  outer: for (const b of bases) {
    for (const p of ['.well-known/agent-skills', '.well-known/skills']) {
      const url = `${b}/${p}/index.json`;
      let res;
      try {
        res = await fetchJson(url, fopts);
      } catch (err) {
        if (err instanceof FetchError && !err.status) throw new TargetError(err.message);
        continue;
      }
      if (res.json && Array.isArray(res.json.skills)) {
        index = res.json;
        indexUrl = url;
        wk = `${b}/${p}`;
        break outer;
      }
    }
  }

  if (!index) {
    // Not a skills catalogue. Treat the address as a direct download.
    const res = await fetchBytes(t.url, { maxBytes: 100 * 1024 * 1024, ...fopts });
    if (!res.bytes) throw new TargetError(`${host}: no skills catalogue found and the address answered ${res.status}`);
    source.type = 'url';
    source.url = t.url;
    let units;
    try {
      units = unitsFromBuffer(res.bytes, { label: lastSeg(u.pathname.replace(/\/$/, '')) || host, location: t.url, source });
    } catch (err) {
      throw new TargetError(`${host}: ${err.message}`);
    }
    if (!units.length) throw new TargetError(`${host}: no skills catalogue, archive or SKILL.md at that address`);
    return { units, source, fileCount: units.reduce((n, x) => n + x.files.length, 0) };
  }

  let entries = index.skills.filter((s) => s && typeof s.name === 'string');
  if (t.skill) entries = entries.filter((s) => s.name === t.skill);
  const MAX = opts.maxRemoteSkills || 60;
  const skippedSkills = Math.max(0, entries.length - MAX);
  entries = entries.slice(0, MAX);
  const units = [];
  let fileCount = 0;

  for (const entry of entries) {
    const name = entry.name.replace(/[^\w.-]/g, '_').slice(0, 80);
    const base = { label: name, location: `${host}/${name}`, source };
    try {
      if (typeof entry.url === 'string') {
        const res = await fetchBytes(new URL(entry.url, indexUrl).href, { maxBytes: 60 * 1024 * 1024, ...fopts });
        if (!res.bytes) continue;
        const made = unitsFromBuffer(res.bytes, base);
        for (const m of made) if (m.kind === 'folder') m.kind = 'skill';
        units.push(...made);
        fileCount += made.reduce((n, x) => n + x.files.length, 0);
      } else if (Array.isArray(entry.files)) {
        const files = [];
        for (const rel of entry.files.slice(0, 200)) {
          if (typeof rel !== 'string' || rel.includes('..')) continue;
          const res = await fetchBytes(`${wk}/${encodeURIComponent(entry.name)}/${rel.split('/').map(encodeURIComponent).join('/')}`, { maxBytes: 20 * 1024 * 1024, ...fopts });
          if (!res.bytes) continue;
          const data = res.bytes;
          files.push({ path: toPosix(rel), size: data.length, type: 'file', read: (max) => (data.length > max ? data.subarray(0, max) : data) });
        }
        if (files.length) {
          const made = splitUnits(files, base);
          for (const m of made) if (m.kind === 'folder') m.kind = 'skill';
          units.push(...made);
          fileCount += files.length;
        }
      }
    } catch (err) {
      if (err instanceof ArchiveError) continue;
      throw err instanceof FetchError ? new TargetError(err.message) : err;
    }
  }
  if (!units.length) throw new TargetError(`${host}: the catalogue lists ${index.skills.length} skills but none could be fetched`);
  return { units, source, fileCount, skippedSkills };
}

function localSource(dir) {
  // A git checkout records where it came from.
  let cur = dir;
  for (let i = 0; i < 4; i++) {
    try {
      const cfg = fs.readFileSync(path.join(cur, '.git', 'config'), 'utf8');
      const m = /\[remote "origin"\][^[]*?url\s*=\s*(\S+)/.exec(cfg);
      if (m) {
        const repo = normalizeRepo(m[1]);
        return repo ? { type: 'git', repo, url: m[1] } : { type: 'git', host: hostOf(m[1].replace(/^git@([^:]+):/, 'https://$1/')), url: m[1] };
      }
    } catch {
      // not a checkout at this level
    }
    const up = path.dirname(cur);
    if (up === cur) break;
    cur = up;
  }
  return null;
}

// How a path on disk is shown: relative to where the command was run, or to
// the home folder, when it sits inside one of them.
function displayPath(abs) {
  const inside = (base) => {
    const rel = path.relative(base, abs);
    return rel.startsWith('..') || path.isAbsolute(rel) ? null : rel;
  };
  const here = inside(process.cwd());
  if (here !== null) return here ? `./${toPosix(here)}` : '.';
  const home = inside(os.homedir());
  if (home) return `~/${toPosix(home)}`;
  return abs;
}

export function localUnits(target, opts = {}) {
  const abs = path.resolve(target);
  let st;
  try {
    st = fs.statSync(abs);
  } catch {
    throw new TargetError(`${target}: no such file or folder`);
  }
  if (st.isDirectory()) {
    const { files, truncated, skipped } = walkDir(abs, opts.walk);
    const source = opts.source || localSource(abs) || { type: 'local' };
    const units = splitUnits(files, { label: path.basename(abs), location: opts.location || displayPath(abs), source });
    for (const u of units) {
      u.abs = u.dir ? path.join(abs, u.dir) : abs;
      u.truncated = truncated;
      u.skippedDirs = skipped.filter((s) => !u.dir || s.startsWith(u.dir + '/'));
    }
    return { units, source, fileCount: files.length };
  }
  if (/^skill\.md$/i.test(path.basename(abs))) return localUnits(path.dirname(abs), opts);
  const buf = fs.readFileSync(abs);
  const label = path.basename(abs).replace(/\.(?:skill|zip|tar\.gz|tgz|tar)$/i, '');
  const source = { type: 'local' };
  let units;
  try {
    units = unitsFromBuffer(buf, { label, location: opts.location || displayPath(abs), source });
  } catch (err) {
    throw new TargetError(`${target}: ${err.message}`);
  }
  if (!units.length) throw new TargetError(`${target}: not a folder, an archive or a SKILL.md`);
  for (const u of units) if (u.kind === 'folder' && /\.skill$/i.test(abs)) u.kind = 'skill';
  return { units, source, fileCount: units.reduce((n, x) => n + x.files.length, 0) };
}

// Resolve one target string. Returns { units, source, skill?, fileCount }.
export async function resolveTarget(input, opts = {}) {
  const raw = String(input);
  if (fs.existsSync(raw)) return { ...localUnits(raw, opts), target: raw, remote: false };
  const t = parseTarget(raw);
  if (t.type === 'unknown') throw new TargetError(`${raw}: not a folder, a file, an owner/repo or a web address`);
  if (opts.offline) throw new TargetError(`${raw}: remote sources are skipped with --offline`);
  let out;
  if (t.type === 'github') out = await githubUnits(t, opts);
  else if (t.type === 'gitlab') out = await gitlabUnits(t, opts);
  else out = await wellKnownUnits(t, opts);
  const skill = out.skill || t.skill;
  if (skill) {
    const want = skill.toLowerCase();
    const picked = out.units.filter((u) => u.name.toLowerCase() === want || (u.dirName || '').toLowerCase() === want);
    if (picked.length) out.units = picked;
  }
  return { ...out, target: raw, remote: true };
}
