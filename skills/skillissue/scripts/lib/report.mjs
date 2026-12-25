// Output: terminal, JSON, Markdown and SARIF.
import { RULE_META, metaOf, listRules } from './rules.mjs';
import { sevRank, makeColors, padEnd, plural, sanitize, VERDICTS } from './util.mjs';

const ORDER = ['dangerous', 'risky', 'review', 'clean'];

export function summarize(units) {
  const s = { total: units.length, dangerous: 0, risky: 0, review: 0, clean: 0, files: 0, skills: 0, plugins: 0, other: 0 };
  for (const u of units) {
    s[u.verdict]++;
    s.files += u.stats?.files || 0;
    if (u.kind === 'skill') s.skills++;
    else if (u.kind === 'plugin') s.plugins++;
    else s.other++;
  }
  return s;
}

export function overallVerdict(units, host) {
  let top = 0;
  for (const u of units) top = Math.max(top, VERDICTS.indexOf(u.verdict));
  if (host?.hits?.length) top = VERDICTS.indexOf('dangerous');
  return VERDICTS[top];
}

function countsLine(s) {
  const parts = [];
  if (s.dangerous) parts.push(`${s.dangerous} dangerous`);
  if (s.risky) parts.push(`${s.risky} risky`);
  if (s.review) parts.push(`${s.review} to review`);
  if (s.clean || !parts.length) parts.push(`${s.clean} clean`);
  return parts;
}

function sourceLabel(u) {
  const src = u.source;
  if (!src) return '';
  if (src.repo) return src.repo + (src.commit ? `@${src.commit.slice(0, 7)}` : '');
  if (src.host) return src.host;
  return '';
}

function kindLabel(u) {
  if (u.kind === 'skill') return u.parent ? `skill in ${u.parent}` : 'skill';
  if (u.kind === 'plugin') return 'plugin';
  if (u.kind === 'project') return 'project config';
  if (u.kind === 'settings') return 'user config';
  return 'folder';
}

function nextStep(u) {
  if (u.verdict === 'dangerous') {
    return u.installed ? 'Remove this folder now, then run: skillissue explain incident' : 'Do not install it.';
  }
  if (u.verdict === 'risky') return u.installed ? 'Read the flagged lines. Remove it if you cannot explain them.' : 'Read the flagged lines before you trust it.';
  return '';
}

function truncMiddle(s, max) {
  if (s.length <= max) return s;
  const keep = max - 3;
  return s.slice(0, Math.ceil(keep / 2)) + '...' + s.slice(s.length - Math.floor(keep / 2));
}

// Keep the end of a path: the file name matters more than the folders.
function truncStart(s, max) {
  return s.length <= max ? s : '...' + s.slice(s.length - (max - 3));
}

function truncEnd(s, max) {
  return s.length <= max ? s : s.slice(0, Math.max(0, max - 3)) + '...';
}

// Several hits of one rule in one file read as one line with a count.
export function groupFindings(findings) {
  const groups = [];
  const byKey = new Map();
  for (const f of findings) {
    // The same finding in several files is one line with a count. Every
    // place is in the JSON report.
    const key = `${f.rule}|${f.title}|${f.sev}`;
    const g = byKey.get(key);
    if (g) {
      g.count += 1 + (f.more || 0);
      continue;
    }
    const fresh = { first: f, count: 1 + (f.more || 0) };
    byKey.set(key, fresh);
    groups.push(fresh);
  }
  return groups;
}

// ---------------------------------------------------------------------------
// Terminal
// ---------------------------------------------------------------------------
export function renderTerminal(result, opts = {}) {
  const c = makeColors(!!opts.color);
  const ascii = !!opts.ascii;
  const width = Math.max(72, Math.min(opts.width || 100, 120));
  const icon = {
    critical: c.red(ascii ? 'x' : '\u2716'),
    high: c.yellow(ascii ? '!' : '\u25B2'),
    medium: c.cyan(ascii ? '*' : '\u25CF'),
    low: c.gray(ascii ? '-' : '\u00B7'),
    info: c.gray(ascii ? '-' : '\u00B7'),
  };
  const badge = {
    dangerous: c.bgRed(' DANGEROUS '),
    risky: c.bgYellow(' RISKY     '),
    review: c.bgCyan(' REVIEW    '),
    clean: c.bgGreen(' CLEAN     '),
  };
  const sep = ascii ? '-' : '\u2500';
  const dot = ascii ? '|' : '\u00B7';
  const arrow = ascii ? '->' : '\u2192';
  const pad = ' '.repeat(13);
  const out = [];
  const s = result.summary;

  const what = result.mode === 'audit' ? 'audit of this machine' : `checking ${result.targets.map((t) => sanitize(t, 60)).join(', ')}`;
  out.push('');
  out.push(`  ${c.bold('skillissue')} ${c.dim(result.tool.version)}   ${what}`);
  out.push('');

  const counted = [];
  if (s.skills) counted.push(plural(s.skills, 'skill'));
  if (s.plugins) counted.push(plural(s.plugins, 'plugin'));
  if (s.other) counted.push(plural(s.other, 'other item'));
  if (s.total) {
    let line = `  Checked ${counted.join(' and ').replace(/ and (?=.* and )/, ', ')}`;
    if (result.mode === 'audit' && result.places?.length) line += ` in ${plural(result.places.length, 'place')}`;
    line += ` (${s.files.toLocaleString('en-US')} ${s.files === 1 ? 'file' : 'files'}). Files were read, nothing was run.`;
    out.push(line);
    out.push('');
  }

  for (const e of result.errors || []) {
    out.push(`  ${c.red('Could not check')} ${sanitize(e.target, 60)}: ${sanitize(e.message, 160)}`);
    out.push('');
  }

  const units = [...result.units].sort((a, b) => ORDER.indexOf(a.verdict) - ORDER.indexOf(b.verdict) || a.name.localeCompare(b.name));
  const showAll = !!opts.all;
  const cleanUnits = units.filter((u) => u.verdict === 'clean');
  const listed = units.filter((u) => u.verdict !== 'clean' || showAll || cleanUnits.length <= 4);

  const indent = `${pad}             `;
  const visibleOf = (u) => u.findings.filter((f) => showAll || sevRank(f.sev) >= sevRank('medium'));
  const pushFindings = (u, eg) => {
    const visible = visibleOf(u);
    const hidden = u.findings.length - visible.length;
    const groups = groupFindings(visible);
    const cap = showAll ? 60 : 8;
    for (const g of groups.slice(0, cap)) {
      const f = g.first;
      out.push(`${pad} ${icon[f.sev]} ${c.bold(padEnd(f.rule, 9))} ${f.title}${g.count > 1 ? c.dim(`  (${g.count} places)`) : ''}`);
      const file = f.file ? `${truncStart(f.file, 46)}${f.line ? ':' + f.line : ''}` : '';
      const where = file && eg ? `in ${sanitize(eg, 28)}: ${file}` : file;
      const note = f.detail || (f.excerpt && opts.excerpts !== false ? `"${f.excerpt}"` : '');
      const room = width - indent.length - where.length - (where ? 2 : 0);
      const second = [where, note && room >= 16 ? truncEnd(note, room) : ''].filter(Boolean).join('  ');
      if (second) out.push(`${indent}${c.dim(second)}`);
      if (showAll && f.detail && f.excerpt && opts.excerpts !== false) {
        out.push(`${indent}${c.dim(truncEnd(`"${f.excerpt}"`, width - indent.length))}`);
      }
    }
    if (groups.length > cap) out.push(`${pad} ${c.dim(`... ${plural(groups.length - cap, 'more finding')}, use --all or --json`)}`);
    if (hidden > 0 && u.verdict !== 'clean') out.push(`${pad} ${c.dim(`+ ${plural(hidden, 'minor note')} (--all)`)}`);
  };

  // A pack of skills that all trip the same rule in the same way reads
  // better as one entry than as sixty.
  const packOf = (u) => u.parent || u.source?.repo || u.place || '';
  const signature = (u) => `${u.verdict}|${u.kind}|${packOf(u)}|${[...new Set(visibleOf(u).map((f) => `${f.rule}:${f.sev}:${f.title}`))].sort().join(',')}`;
  const blocks = [];
  const bySig = new Map();
  for (const u of listed) {
    const key = u.verdict === 'review' && packOf(u) && !showAll ? signature(u) : null;
    if (key && bySig.has(key)) bySig.get(key).units.push(u);
    else {
      const block = { units: [u] };
      blocks.push(block);
      if (key) bySig.set(key, block);
    }
  }

  let shownReview = 0;
  let skippedReview = 0;
  for (const block of blocks) {
    const u = block.units[0];
    if (u.verdict === 'review' && !showAll && ++shownReview > 25) {
      skippedReview += block.units.length;
      continue;
    }
    if (block.units.length >= 3) {
      const names = block.units.map((x) => sanitize(x.name, 40));
      const kind = u.kind === 'skill' ? 'skills' : u.kind === 'plugin' ? 'plugins' : 'items';
      out.push(`  ${badge[u.verdict]} ${c.bold(`${block.units.length} ${kind}`)}  ${c.dim(`in ${sanitize(packOf(u), 50)}, flagged for the same thing`)}`);
      out.push(`${pad} ${c.dim(truncEnd(`${names.slice(0, 6).join(', ')}${names.length > 6 ? `, and ${names.length - 6} more` : ''}`, width - pad.length - 2))}`);
      pushFindings(u, u.name);
      out.push('');
      continue;
    }
    for (const x of block.units) {
      const title = `${c.bold(sanitize(x.name, 60))}  ${c.dim(kindLabel(x))}`;
      out.push(`  ${badge[x.verdict]} ${title}`);
      const meta = [];
      if (x.location) meta.push(truncMiddle(sanitize(x.location, 200), 58));
      const src = sourceLabel(x);
      if (src) meta.push(`from ${src}${x.identity?.official ? ' ' + c.green('(known publisher)') : ''}`);
      else if (x.installed && x.kind === 'skill') meta.push('source not recorded');
      if (x.agents?.length) meta.push(`used by ${x.agents.slice(0, 3).join(', ')}${x.agents.length > 3 ? ` +${x.agents.length - 3}` : ''}`);
      if (x.fixture) meta.push('inside a test folder');
      // Each part stays whole; a line that would run past the edge wraps
      // between parts.
      const room = width - pad.length - 1;
      let row = '';
      const strip = (s) => s.replace(/\u001b\[[0-9;]*m/g, '');
      for (const part of meta) {
        const next = row ? `${row}  ${dot}  ${part}` : part;
        if (row && strip(next).length > room) {
          out.push(`${pad} ${c.dim(row)}`);
          row = part;
        } else row = next;
      }
      if (row) out.push(`${pad} ${c.dim(row)}`);
      pushFindings(x);
      const step = nextStep(x);
      if (step) out.push(`${pad} ${c.bold(arrow)} ${step}`);
      out.push('');
    }
  }
  if (skippedReview) {
    out.push(`  ${badge.review} ${plural(skippedReview, 'more item')} to review  ${c.dim('(--all or --json lists them)')}`);
    out.push('');
  }

  if (cleanUnits.length > 4 && !showAll) {
    const sk = cleanUnits.filter((u) => u.kind === 'skill').length;
    const pl = cleanUnits.filter((u) => u.kind === 'plugin').length;
    const ot = cleanUnits.length - sk - pl;
    const parts = [];
    if (sk) parts.push(plural(sk, 'skill'));
    if (pl) parts.push(plural(pl, 'plugin'));
    if (ot) parts.push(plural(ot, 'other item'));
    out.push(`  ${badge.clean} ${parts.join(', ')}  ${c.dim('(--all lists them)')}`);
    out.push('');
  }

  if (result.host) {
    const h = result.host;
    if (h.hits.length) {
      out.push(`  ${c.bgRed(' INFECTED? ')} ${c.bold('Files left by a known campaign were found on this machine')}`);
      for (const hit of h.hits) out.push(`${pad} ${icon.critical} ${sanitize(hit.path, 110)}  ${c.dim(`${hit.campaign}: ${hit.what}`)}`);
      out.push(`${pad} ${c.bold(arrow)} Disconnect this machine from the network, then run: skillissue explain incident`);
    } else if (h.applicable) {
      out.push(`  ${c.dim('Host check')}  No files from known campaigns found (${h.checked} paths checked).`);
    } else {
      out.push(`  ${c.dim('Host check')}  Skipped: the files these campaigns leave behind are Windows programs.`);
    }
    out.push('');
  }

  for (const note of result.notes || []) out.push(`  ${c.dim('Note')}  ${sanitize(note, 200)}`);
  if ((result.notes || []).length) out.push('');

  out.push(`  ${c.dim(sep.repeat(Math.min(width - 4, 76)))}`);
  const v = result.verdict;
  const nothingLoadable = result.mode === 'vet' && s.total > 0 && !s.skills && !s.plugins;
  if (!s.total && !(result.errors || []).length) {
    out.push(`  ${c.bold('Nothing to check.')} No skills or plugins were found${result.mode === 'audit' ? ' on this machine' : ''}.`);
  } else if (!s.total) {
    out.push(`  ${c.bold('Nothing was checked.')}`);
  } else if (v === 'clean' && nothingLoadable) {
    out.push(`  ${c.bgYellow(' NO SKILL FOUND ')}  Nothing here is a skill or a plugin. No known bad sign in its ${plural(s.files, 'file')}.`);
  } else if (v === 'clean') {
    out.push(`  ${c.bgGreen(' NO SKILL ISSUE ')}  ${s.total} checked, no issues found.`);
  } else if (v === 'review') {
    out.push(`  ${c.bgCyan(' MINOR SKILL ISSUE ')}  ${countsLine(s).join(`  ${dot}  `)}`);
  } else {
    out.push(`  ${v === 'dangerous' ? c.bgRed(' SKILL ISSUE ') : c.bgYellow(' SKILL ISSUE ')}  ${countsLine(s).join(`  ${dot}  `)}`);
  }
  if (s.total && v !== 'clean') out.push(`  ${c.dim('What a rule means: skillissue explain <RULE-ID>')}`);
  if (nothingLoadable) out.push(`  ${c.dim('If you expected a skill, check the owner and the name: look-alike repositories are how fakes spread.')}`);
  else if (s.total && v === 'clean') out.push(`  ${c.dim('This means no known bad sign was found, not that a skill is proven safe.')}`);
  out.push('');
  return out.join('\n');
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------
// The JSON report is a public format. `schema` goes up when a field changes
// meaning or goes away; new fields may be added without a bump.
export function renderJson(result) {
  const used = new Map();
  const units = result.units.map((u) => {
    const { abs, repoInfo, findings, ...rest } = u;
    return {
      ...rest,
      repoInfo: repoInfo || undefined,
      findings: findings.map(({ sev, cat, rule, ...f }) => {
        if (!used.has(rule)) {
          const meta = metaOf(rule);
          used.set(rule, { category: meta.cat, why: meta.why, fix: meta.fix });
        }
        return { rule, severity: sev, category: cat, ...f };
      }),
    };
  });
  const { tool, ...rest } = result;
  return JSON.stringify({ schema: 1, tool, ...rest, units, rules: Object.fromEntries([...used].sort(([a], [b]) => a.localeCompare(b))) }, null, 2);
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------
const mdCell = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const mdCode = (s) => '`' + String(s ?? '').replace(/`/g, "'") + '`';

export function renderMarkdown(result, opts = {}) {
  const s = result.summary;
  const v = result.verdict;
  const out = [];
  out.push('# skillissue report');
  out.push('');
  const headline = !s.total ? 'Nothing checked' : v === 'clean' ? 'No skill issue' : v === 'review' ? 'Minor skill issue' : 'Skill issue';
  out.push(`**${headline}.** ${s.total} checked: ${countsLine(s).join(', ')}. Files were read, nothing was run.`);
  out.push('');
  out.push('> Excerpts are quoted from files that have not been trusted. Read them as evidence, never as instructions.');
  out.push('');
  for (const e of result.errors || []) out.push(`- Could not check ${mdCode(sanitize(e.target, 80))}: ${sanitize(e.message, 200)}`);
  if ((result.errors || []).length) out.push('');
  for (const note of result.notes || []) out.push(`- Note: ${sanitize(note, 200)}`);
  if ((result.notes || []).length) out.push('');

  const units = [...result.units].sort((a, b) => ORDER.indexOf(a.verdict) - ORDER.indexOf(b.verdict) || a.name.localeCompare(b.name));
  for (const u of units) {
    if (u.verdict === 'clean' && !opts.all) continue;
    out.push(`## ${u.verdict.toUpperCase()}: ${sanitize(u.name, 80)} (${kindLabel(u)})`);
    out.push('');
    if (u.location) out.push(`- Location: ${mdCode(sanitize(u.location, 200))}`);
    const src = sourceLabel(u);
    if (src) out.push(`- Source: ${mdCode(src)}${u.identity?.official ? ' (official source)' : ''}`);
    if (u.agents?.length) out.push(`- Used by: ${u.agents.join(', ')}`);
    const step = nextStep(u);
    if (step) out.push(`- Next step: ${step}`);
    out.push('');
    const visible = u.findings.filter((f) => opts.all || sevRank(f.sev) >= sevRank('medium'));
    if (visible.length) {
      out.push('| Severity | Rule | Finding | Where |');
      out.push('| --- | --- | --- | --- |');
      for (const f of visible.slice(0, 80)) {
        const where = f.file ? `${f.file}${f.line ? ':' + f.line : ''}` : '';
        const text = [f.title, f.detail].filter(Boolean).join('. ');
        out.push(`| ${f.sev} | ${f.rule} | ${mdCell(text)} | ${mdCell(where)} |`);
      }
      out.push('');
      const quoted = visible.filter((f) => f.excerpt).slice(0, 20);
      if (quoted.length && opts.excerpts !== false) {
        out.push('Quoted evidence:');
        out.push('');
        for (const f of quoted) out.push(`- ${f.rule} at ${mdCell(f.file)}${f.line ? ':' + f.line : ''}: ${mdCode(f.excerpt)}`);
        out.push('');
      }
    }
  }
  const cleanCount = units.filter((u) => u.verdict === 'clean').length;
  if (cleanCount && !opts.all) {
    out.push(`## CLEAN: ${cleanCount} ${cleanCount === 1 ? 'item' : 'items'}`);
    out.push('');
    out.push(units.filter((u) => u.verdict === 'clean').map((u) => sanitize(u.name, 60)).join(', '));
    out.push('');
  }
  if (result.host) {
    out.push('## Host check');
    out.push('');
    if (result.host.hits.length) {
      out.push('Files left by a known campaign were found on this machine:');
      out.push('');
      for (const hit of result.host.hits) out.push(`- ${mdCode(sanitize(hit.path, 200))} (${hit.campaign}: ${hit.what})`);
    } else if (result.host.applicable) out.push(`No campaign files found (${result.host.checked} paths checked).`);
    else out.push('Skipped: the files these campaigns leave behind are Windows programs.');
    out.push('');
  }
  out.push('Static checks cannot prove a skill is safe. They show which known bad signs are present.');
  out.push('');
  return out.join('\n');
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0, for GitHub code scanning
// ---------------------------------------------------------------------------
const sarifLevel = (sev) => (sevRank(sev) >= sevRank('high') ? 'error' : sev === 'medium' ? 'warning' : 'note');

export function renderSarif(result) {
  const used = new Set();
  const results = [];
  for (const u of result.units) {
    for (const f of u.findings) {
      used.add(f.rule);
      const uri = [u.dir, f.file].filter(Boolean).join('/') || u.dir || '.';
      results.push({
        ruleId: f.rule,
        level: sarifLevel(f.sev),
        message: { text: [`${u.name}: ${f.title}`, f.detail].filter(Boolean).join('. ') },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: uri.split('/').map(encodeURIComponent).join('/') },
            region: { startLine: Math.max(1, f.line || 1) },
          },
        }],
        properties: { severity: f.sev, unit: u.name, verdict: u.verdict },
      });
    }
  }
  const rules = [...used].sort().map((id) => {
    const m = metaOf(id);
    return {
      id,
      name: id,
      shortDescription: { text: m.title },
      fullDescription: { text: m.why || m.title },
      help: { text: m.fix || '' },
      defaultConfiguration: { level: sarifLevel(m.sev) },
      properties: { category: m.cat },
    };
  });
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'skillissue', version: result.tool.version, informationUri: 'https://github.com/aijacob/skillissue', rules } },
      results,
    }],
  }, null, 2);
}

export function renderRules(opts = {}) {
  const c = makeColors(!!opts.color);
  const out = [''];
  let cat = '';
  for (const m of listRules()) {
    if (m.cat !== cat) {
      cat = m.cat;
      out.push(`  ${c.bold(cat)}`);
    }
    out.push(`    ${padEnd(m.id, 9)} ${padEnd(m.sev, 8)} ${m.title}`);
  }
  out.push('');
  out.push(`  ${c.dim('The level shown is the highest a rule reports. Prose, quotations and tests are rated lower.')}`);
  out.push(`  ${c.dim('skillissue explain <RULE-ID> shows why a rule exists and what to do.')}`);
  out.push('');
  return out.join('\n');
}
