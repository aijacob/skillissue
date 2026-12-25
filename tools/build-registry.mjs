#!/usr/bin/env node
// Rebuilds the identity registry: which repository publishes which skill name.
//
//   node tools/build-registry.mjs            rebuild and write the file
//   node tools/build-registry.mjs --dry-run  print what would change
//
// Every repository in tools/registry-sources.txt is checked again on each
// run. Its star count and age come from the GitHub search API (through the
// gh CLI when it is installed, otherwise with GITHUB_TOKEN), and its skills
// are read from a tarball held in memory. Nothing is cloned and nothing from
// the repositories is run.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import { promisify } from 'node:util';
import { resolveTarget } from '../skills/skillissue/scripts/lib/sources.mjs';

const run = promisify(execFile);
const MIN_STARS = 1500;
const ORIGIN_MIN_STARS = 200;
const MIN_AGE_DAYS = 120;
const TOP_STARS = 20000;
const TOP_MAX_NAMES = 60;
const OUT = new URL('../skills/skillissue/scripts/data/known-skills.json', import.meta.url);
const SOURCES = new URL('./registry-sources.txt', import.meta.url);
const dry = process.argv.includes('--dry-run');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function readSources() {
  const repos = [];
  const origins = new Set();
  const collections = [];
  for (const raw of fs.readFileSync(SOURCES, 'utf8').split('\n')) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const m = /^(?:(collection|origin)\s+)?([\w.-]+\/[\w.-]+)$/.exec(line);
    if (!m) {
      console.error(`skipping unreadable line: ${raw}`);
      continue;
    }
    if (m[1] === 'collection') collections.push(m[2]);
    else repos.push(m[2]);
    if (m[1] === 'origin') origins.add(m[2]);
  }
  return { repos, origins, collections };
}

async function search(q) {
  try {
    const { stdout } = await run('gh', ['api', '-X', 'GET', 'search/repositories', '-f', `q=${q}`, '-f', 'per_page=50'], { maxBuffer: 16 * 1024 * 1024 });
    return JSON.parse(stdout).items || [];
  } catch (err) {
    if (err.code !== 'ENOENT') throw new Error(`GitHub search failed for "${q}"`);
  }
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  const res = await fetch(`https://api.github.com/search/repositories?per_page=50&q=${encodeURIComponent(q)}`, {
    headers: { accept: 'application/vnd.github+json', 'user-agent': 'skillissue-registry', ...(token ? { authorization: `Bearer ${token}` } : {}) },
  });
  if (!res.ok) throw new Error(`GitHub search answered ${res.status}`);
  return (await res.json()).items || [];
}

async function metadata(repos) {
  const meta = new Map();
  const take = (items) => {
    for (const it of items) {
      meta.set(it.full_name.toLowerCase(), {
        fullName: it.full_name,
        stars: it.stargazers_count,
        ageDays: Math.floor((Date.now() - Date.parse(it.created_at)) / 86400000),
        archived: it.archived,
        fork: it.fork,
      });
    }
  };
  for (let i = 0; i < repos.length; i += 5) {
    const batch = repos.slice(i, i + 5);
    try {
      take(await search(batch.map((r) => `repo:${r}`).join(' ')));
    } catch {
      // The search API rejects the whole query when one repository in it
      // does not exist. Ask for each one on its own.
      for (const r of batch) {
        await sleep(2300);
        try {
          take(await search(`repo:${r}`));
        } catch {
          // gone, renamed or private: reported as not found below
        }
      }
    }
    await sleep(2300);
  }
  return meta;
}

const SLUG = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const inDotFolder = (dir) => /(?:^|\/)\.[^/]+(?:\/|$)/.test(dir || '');

async function namesOf(repo) {
  const res = await resolveTarget(repo, { noApi: true, timeoutMs: 120000 });
  const units = res.units.filter((u) => (u.kind === 'skill' && !u.fixture) || u.kind === 'plugin');
  // Skills kept in a dot-folder are usually the project's own working
  // skills. Count them only when the repository publishes nothing else.
  const open = units.filter((u) => !inDotFolder(u.dir));
  const names = new Set();
  for (const u of open.length ? open : units) {
    for (const n of [u.name, u.dirName]) {
      const name = String(n || '').toLowerCase().trim();
      if (SLUG.test(name)) names.add(name);
    }
  }
  return [...names].sort();
}

const { repos, origins, collections } = readSources();
console.error(`checking ${repos.length} repositories and ${collections.length} collections`);
const meta = await metadata([...repos, ...collections]);

const admitted = (repo, floor = MIN_STARS) => {
  const m = meta.get(repo.toLowerCase());
  if (!m) return { ok: false, why: 'not found' };
  if (m.archived) return { ok: false, why: 'archived' };
  if (m.fork) return { ok: false, why: 'a fork' };
  if (m.stars < floor) return { ok: false, why: `${m.stars} stars` };
  if (m.ageDays < MIN_AGE_DAYS) return { ok: false, why: `${m.ageDays} days old` };
  return { ok: true, meta: m };
};

const sources = [];
for (const repo of repos) {
  const origin = origins.has(repo);
  const a = admitted(repo, origin ? ORIGIN_MIN_STARS : MIN_STARS);
  if (!a.ok) {
    console.error(`  drop  ${repo}: ${a.why}`);
    continue;
  }
  try {
    const names = await namesOf(a.meta.fullName);
    if (!names.length) {
      console.error(`  drop  ${repo}: no skills found`);
      continue;
    }
    // "top" marks the names worth imitating: the vendor's or original
    // author's, and those of focused, heavily starred repositories. A pack
    // of hundreds of descriptive names is neither.
    const top = origin || (a.meta.stars >= TOP_STARS && names.length <= TOP_MAX_NAMES);
    sources.push({ repo: a.meta.fullName.toLowerCase(), ...(origin ? { origin: true } : {}), ...(top ? { top: true } : {}), names });
    console.error(`  keep  ${repo}: ${names.length} names`);
  } catch (err) {
    console.error(`  drop  ${repo}: ${err.message}`);
  }
}

const keptCollections = [];
for (const repo of collections) {
  const a = admitted(repo);
  if (a.ok) keptCollections.push(a.meta.fullName.toLowerCase());
  else console.error(`  drop  collection ${repo}: ${a.why}`);
}

// A source that mostly re-hosts names owned by others belongs on the
// collection list. Report it so the list can be corrected by hand.
const owners = new Map();
for (const s of sources) for (const n of s.names) owners.set(n, (owners.get(n) || new Set()).add(s.repo.split('/')[0]));
for (const s of sources) {
  if (s.origin) continue;
  const shared = s.names.filter((n) => owners.get(n).size > 1).length;
  if (shared >= 10 && shared / s.names.length >= 0.25) console.error(`  note  ${s.repo} shares ${shared} of ${s.names.length} names with other publishers. Is it a collection?`);
}

const out = {
  updated: new Date().toISOString().slice(0, 10),
  criteria: { minStars: MIN_STARS, originMinStars: ORIGIN_MIN_STARS, minAgeDays: MIN_AGE_DAYS, topStars: TOP_STARS, topMaxNames: TOP_MAX_NAMES },
  sources,
  collections: keptCollections.sort(),
};
const total = sources.reduce((n, s) => n + s.names.length, 0);
console.error(`${sources.length} sources, ${total} names, ${keptCollections.length} collections`);
if (dry) console.log(JSON.stringify(out, null, 1));
else {
  const body = JSON.stringify(out, null, 1).replace(/\[\n\s+("[^\]]*?)\n\s+\]/g, (m, inner) => `[${inner.replace(/\n\s+/g, ' ')}]`);
  fs.writeFileSync(OUT, body + '\n');
  console.error(`wrote ${OUT.pathname}`);
}
