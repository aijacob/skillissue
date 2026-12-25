// Is this the skill it says it is? Both December 2026 campaigns worked by
// copying the names of popular skills. The registry in data/known-skills.json
// maps well-known skill and plugin names to the repository that publishes
// them, so a look-alike from somewhere else can be called out.
import { readFileSync } from 'node:fs';
import { levenshtein } from './util.mjs';

// Names too common to belong to anyone.
const GENERIC = new Set(`pdf docx xlsx pptx review test tests testing debug debugging commit deploy docs seo tdd setup
  init help plan planning build lint format release refactor brainstorm brainstorming research browser design
  frontend backend security code-review git github api database docker python react typescript javascript nextjs
  tailwind supabase fastapi stripe postgres mongodb redis aws azure gcp vercel cloudflare kubernetes terraform
  writing editor memory search analytics marketing email slack notion linear jira figma excel word powerpoint
  changelog readme documentation onboarding migration performance accessibility i18n logging monitoring
  authentication payments deployment skills skill agents agent plugin plugins tools utils common core shared base
  example examples template templates demo hello-world getting-started quickstart`.split(/\s+/).filter(Boolean));

const AFFIX = /^(?:official-|the-|new-|real-|best-|super-|ultimate-)|(?:-official|-pro|-plus|-kit|-skills?|-plugin|-v\d+|-latest|-new|-fixed|-enhanced|-ultimate|-max|-next|-ai|-\d+)$/;

let cache = null;

export function loadRegistry(path) {
  if (cache && !path) return cache;
  let raw;
  try {
    raw = JSON.parse(readFileSync(path || new URL('../data/known-skills.json', import.meta.url), 'utf8'));
  } catch {
    raw = { sources: [] };
  }
  const repos = new Set();
  const top = new Set();
  const origin = new Set();
  const byName = new Map();
  for (const src of raw.sources || []) {
    const repo = String(src.repo || '').toLowerCase();
    if (!repo.includes('/')) continue;
    repos.add(repo);
    if (src.top) top.add(repo);
    if (src.origin) origin.add(repo);
    for (const n of src.names || []) {
      const name = String(n).toLowerCase();
      if (!byName.has(name)) byName.set(name, new Set());
      byName.get(name).add(repo);
    }
  }
  // A name is distinctive when it has one owner and is neither short nor a
  // common word. When several publishers carry it, the vendor or original
  // author (an "origin" source) owns it, as long as there is only one. A
  // single word ("linkedin", "playwright") belongs to nobody unless it is the
  // name of the repository itself ("ponytail", "humanizer").
  // "famous" is the subset worth imitating: names from origin sources and
  // from focused, heavily starred repositories. Only those raise a warning.
  const distinctive = new Map();
  const famous = new Map();
  const ownerOf = (r) => r.split('/')[0];
  const plain = (x) => x.replace(/[^a-z0-9]/g, '');
  for (const [name, set] of byName) {
    if (name.length < 6 || GENERIC.has(name)) continue;
    let holders = [...set];
    if (new Set(holders.map(ownerOf)).size > 1) holders = holders.filter((r) => origin.has(r));
    if (new Set(holders.map(ownerOf)).size !== 1) continue;
    const eponymous = holders.some((r) => r.split('/').some((part) => plain(part) === plain(name)));
    if (!/[-_.]/.test(name) && !eponymous) continue;
    // Sources are listed in priority order, so the first holder is the home.
    const repo = holders.find((r) => top.has(r)) || holders[0];
    distinctive.set(name, repo);
    if (top.has(repo)) famous.set(name, repo);
  }
  const collections = new Set((raw.collections || []).map((r) => String(r).toLowerCase()));
  const reg = { updated: raw.updated || '', repos, byName, distinctive, famous, collections, count: (raw.sources || []).length };
  if (!path) cache = reg;
  return reg;
}

function isTransposition(a, b) {
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  return i < a.length - 1 && a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
}

export function stripAffixes(name) {
  let n = name;
  for (let i = 0; i < 3; i++) {
    const next = n.replace(AFFIX, '');
    if (next === n || next.length < 6) break;
    n = next;
  }
  return n;
}

// Returns { official, findings[] }. `names` are the names the unit goes by
// (front matter name, folder name), `source` is where it came from if known.
export function checkIdentity({ names, source }, registry = loadRegistry()) {
  const out = { official: false, collection: false, canonical: null, findings: [] };
  const srcRepo = (source?.repo || '').toLowerCase() || null;
  const srcHost = (source?.host || '').toLowerCase() || null;
  if (srcRepo && registry.repos.has(srcRepo)) {
    out.official = true;
    out.canonical = srcRepo;
    return out;
  }
  // A known curated list re-hosts other people's skills by design.
  if (srcRepo && registry.collections.has(srcRepo)) {
    out.collection = true;
    return out;
  }
  const from = srcRepo || srcHost || null;
  const seen = new Set();

  for (const raw of names) {
    const name = String(raw || '').toLowerCase().trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);

    const exact = registry.distinctive.get(name);
    if (exact) {
      out.canonical = exact;
      const wellKnown = registry.famous.has(name);
      if (from && wellKnown) {
        const fork = srcRepo && srcRepo.split('/')[1] === exact.split('/')[1];
        out.findings.push({
          rule: 'ID-001',
          detail: `"${name}" is published by ${exact}. This ${fork ? 'is a fork or copy from' : 'one comes from'} ${from}.`,
          match: exact,
        });
      } else if (from) {
        out.findings.push({
          rule: 'ID-001',
          sev: 'low',
          title: 'Shares its name with another published skill',
          detail: `"${name}" is also published by ${exact}. This one comes from ${from}.`,
        });
      } else {
        out.findings.push({
          rule: 'ID-001',
          sev: 'info',
          title: 'Shares its name with a well-known skill',
          detail: `"${name}" is published by ${exact}. This copy has no recorded source to compare.`,
        });
      }
      return out;
    }

    const stripped = stripAffixes(name);
    if (stripped !== name && stripped.length >= 8 && registry.famous.has(stripped)) {
      const repo = registry.famous.get(stripped);
      out.canonical = repo;
      out.findings.push({
        rule: 'ID-001',
        title: 'Name is a decorated copy of a well-known skill name',
        detail: `"${name}" looks like "${stripped}" from ${repo}${from ? `, but comes from ${from}` : ''}.`,
        match: repo,
      });
      return out;
    }

    // A typo-squat is one slip away from the real name: a dropped, doubled
    // or swapped letter. Two names that differ by a whole word are just two
    // skills.
    if (name.length >= 8) {
      for (const [known, repo] of registry.famous) {
        if (Math.abs(known.length - name.length) > 1) continue;
        if (known[0] !== name[0] && known.at(-1) !== name.at(-1)) continue;
        const swapped = known.length === name.length && isTransposition(name, known);
        const d = swapped ? 1 : levenshtein(name, known, 1);
        if (d === 1) {
          out.canonical = repo;
          out.findings.push({
            rule: 'ID-001',
            title: 'Name is a near miss of a well-known skill name',
            detail: `"${name}" is one ${swapped ? 'swapped pair of letters' : 'character'} away from "${known}" (${repo}).`,
            match: repo,
          });
          return out;
        }
      }
    }
  }
  return out;
}

// Repository-level pattern: one unfamiliar source offering its own copies of
// skills that belong to several different official publishers.
export function checkPackPattern(results) {
  const bySource = new Map();
  for (const r of results) {
    const key = r.source?.repo || r.source?.host;
    if (!key || r.identity?.official || r.identity?.collection) continue;
    if (!bySource.has(key)) bySource.set(key, []);
    bySource.get(key).push(r);
  }
  const flagged = [];
  for (const [key, list] of bySource) {
    const publishers = new Set();
    const hits = [];
    for (const r of list) {
      const f = r.findings.find((x) => x.rule === 'ID-001' && x.match);
      if (f) {
        publishers.add(f.match);
        hits.push(r);
      }
    }
    if (hits.length >= 3 && publishers.size >= 3) flagged.push({ source: key, units: hits, publishers: [...publishers] });
  }
  return flagged;
}
