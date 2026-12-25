// Orchestration: resolve targets or discover installs, scan every unit, add
// identity checks, and build one result object for the reporters.
import { scanUnit } from './scan.mjs';
import { checkIdentity, checkPackPattern, loadRegistry } from './identity.mjs';
import { resolveTarget, TargetError } from './sources.mjs';
import { FetchError } from './fetch.mjs';
import { ArchiveError } from './archive.mjs';
import { discover } from './discover.mjs';
import { hostCheck } from './hostcheck.mjs';
import { summarize, overallVerdict } from './report.mjs';
import { metaOf, IOC } from './rules.mjs';
import { verdictFor, sevRank, sanitize } from './util.mjs';
import { VERSION } from './version.mjs';

const mkFinding = (f) => {
  const meta = metaOf(f.rule);
  return {
    rule: f.rule,
    sev: f.sev || meta.sev,
    cat: meta.cat,
    title: f.title || meta.title,
    file: '',
    line: 0,
    excerpt: '',
    detail: sanitize(f.detail || '', 240),
    match: f.match,
  };
};

const sortFindings = (list) =>
  list.sort((a, b) => sevRank(b.sev) - sevRank(a.sev) || a.file.localeCompare(b.file) || a.line - b.line);

export function scanAll(units, opts = {}) {
  const registry = loadRegistry();
  const results = [];
  for (const unit of units) {
    const r = scanUnit(unit, opts);
    if (r.kind === 'skill' || r.kind === 'plugin') {
      const id = checkIdentity({ names: [r.skillName, r.name, r.dirName], source: r.source }, registry);
      r.identity = { official: id.official, collection: id.collection, canonical: id.canonical };
      for (const f of id.findings) if (!opts.ignore?.has(f.rule)) r.findings.push(mkFinding(f));
    } else if (r.source?.type === 'github' && r.source.repo && !r.dir) {
      // A repository with no skill in it can still wear the name of a famous
      // one. Look-alike shells that point people at a download are built
      // exactly like that.
      const id = checkIdentity({ names: [r.source.repo.split('/')[1]], source: r.source }, registry);
      r.identity = { official: id.official, collection: id.collection, canonical: id.canonical };
      for (const f of id.findings) {
        if (f.sev === 'info' || opts.ignore?.has(f.rule)) continue;
        const known = id.canonical || f.match;
        r.findings.push(mkFinding({
          ...f,
          title: f.sev ? f.title : 'Repository uses the name of a well-known skill, and is not it',
          detail: known ? `Not ${known}, which publishes the well-known "${known.split('/')[1]}". No skill in here.` : f.detail,
        }));
      }
    }
    sortFindings(r.findings);
    r.verdict = verdictFor(r.findings);
    results.push(r);
  }
  if (!opts.ignore?.has('ID-004')) {
    for (const pack of checkPackPattern(results)) {
      // Collections that re-host other people's skills are common and mostly
      // harmless. One that is also brand new is the campaign pattern.
      const fresh = pack.units.some((r) => r.findings.some((f) => f.rule === 'ID-003'));
      for (const r of pack.units) {
        if (fresh) for (const f of r.findings) if (f.rule === 'ID-001' && sevRank(f.sev) < sevRank('high')) f.sev = 'high';
        r.findings.push(mkFinding({
          rule: 'ID-004',
          sev: fresh ? 'high' : 'medium',
          detail: `${pack.source} carries its own copies of skills from ${pack.publishers.slice(0, 4).join(', ')}${pack.publishers.length > 4 ? ' and others' : ''}`,
        }));
        sortFindings(r.findings);
        r.verdict = verdictFor(r.findings);
      }
    }
  }
  for (const r of results) for (const f of r.findings) delete f.match;
  return results;
}

function build({ mode, targets, units, errors, host, places, notes }) {
  const summary = summarize(units);
  return {
    tool: { name: 'skillissue', version: VERSION, rulesUpdated: IOC.updated },
    mode,
    targets,
    generatedAt: new Date().toISOString(),
    verdict: overallVerdict(units, host),
    summary,
    errors,
    notes: notes || [],
    places: places || [],
    host: host || null,
    units,
  };
}

export async function vetTargets(targets, opts = {}) {
  const units = [];
  const errors = [];
  const notes = [];
  for (const target of targets) {
    try {
      const res = await resolveTarget(target, opts);
      let list = res.units;
      if (opts.skill) {
        const want = String(opts.skill).toLowerCase();
        const picked = list.filter((u) => u.name.toLowerCase() === want || (u.dirName || '').toLowerCase() === want);
        if (!picked.length) {
          errors.push({ target, message: `no skill named ${sanitize(opts.skill, 60)} in that source` });
          continue;
        }
        list = picked;
      }
      if (!list.length) {
        errors.push({ target, message: 'nothing to check there (no files found)' });
        continue;
      }
      if (res.skippedSkills) notes.push(`${target}: ${res.skippedSkills} more skills in the catalogue were not fetched`);
      if (!list.some((u) => u.kind === 'skill' || u.kind === 'plugin')) {
        notes.push(`${target}: no skill or plugin was found there. Its files were checked as plain files.`);
      }
      for (const u of list) units.push({ ...u, target });
    } catch (err) {
      if (err instanceof TargetError || err instanceof FetchError || err instanceof ArchiveError) {
        errors.push({ target, message: err.message });
      } else throw err;
    }
  }
  return build({ mode: 'vet', targets, units: scanAll(units, opts), errors, notes });
}

export function audit(opts = {}) {
  const found = discover({
    home: opts.home,
    cwd: opts.cwd,
    env: opts.env || process.env,
    platform: opts.platform || process.platform,
    includeProject: opts.project !== false,
  });
  const units = scanAll(found.units, opts);
  const host = opts.hostCheck === false ? null : hostCheck({ env: opts.env || process.env, platform: opts.platform || process.platform, mountRoot: opts.mountRoot });
  return build({ mode: 'audit', targets: [], units, errors: [], host, places: found.places });
}
