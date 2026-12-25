// Install gate. Runs as a PreToolUse hook: when the agent is about to run a
// command that installs a skill or plugin, the source is fetched into memory
// and checked first. Dangerous sources are denied, risky ones are put to the
// user, and everything else goes ahead.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { vetTargets } from './engine.mjs';
import { sanitize, sevRank, normalizeRepo } from './util.mjs';

// Cheap test used before any heavy module is loaded.
export const MAYBE_INSTALL = /\b(?:skills|add-skill|openskills|plugin|skill|clone)\b/;

function tokens(str) {
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(str)) !== null) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

const cut = (s) => s.split(/\s*(?:&&|\|\||;|\||>|<|\n)/)[0];
const VALUE_FLAGS = new Set(['-a', '--agent', '-s', '--skill', '--rename', '--exclude', '--scope', '--path', '--branch', '-b', '--depth', '--ref', '--tag']);

function firstArg(list) {
  let skill;
  let source;
  let subpath;
  for (let i = 0; i < list.length; i++) {
    const t = list[i];
    if (t === '--') continue;
    if (t.startsWith('-')) {
      if (t === '-s' || t === '--skill') skill = list[i + 1];
      if (t === '--path') subpath = list[i + 1];
      if (t.startsWith('--skill=')) skill = t.slice(8);
      if (VALUE_FLAGS.has(t)) i++;
      continue;
    }
    if (!source) source = t;
  }
  return { source, skill: skill && !/[*?]/.test(skill) ? skill : undefined, subpath };
}

// Returns [{ via, source, skill?, subpath?, plugin?, marketplace? }].
export function parseInstallCommands(command) {
  const found = [];
  const cmd = String(command);
  let m;

  const skillsCli = /(?:^|[\s;&|(])(?:(?:npx|bunx|pnpx)\s+(?:-y\s+|--yes\s+)?|(?:pnpm|yarn)\s+dlx\s+|bun\s+x\s+)?(skills|openskills)(?:@[\w.-]+)?\s+(?:add|install|i|use)\s+([^\n]+)/g;
  while ((m = skillsCli.exec(cmd)) !== null) {
    const a = firstArg(tokens(cut(m[2])));
    if (a.source) found.push({ via: m[1], ...a });
  }
  const addSkill = /(?:^|[\s;&|(])(?:(?:npx|bunx|pnpx)\s+(?:-y\s+|--yes\s+)?)?add-skill(?:@[\w.-]+)?\s+([^\n]+)/g;
  while ((m = addSkill.exec(cmd)) !== null) {
    const a = firstArg(tokens(cut(m[1])));
    if (a.source) found.push({ via: 'add-skill', ...a });
  }
  const mk = /\bclaude\s+plugin\s+marketplace\s+add\s+([^\n]+)/g;
  while ((m = mk.exec(cmd)) !== null) {
    const a = firstArg(tokens(cut(m[1])));
    if (a.source) found.push({ via: 'marketplace', source: a.source });
  }
  const pi = /\bclaude\s+plugin\s+(?:install|i)\s+([^\n]+)/g;
  while ((m = pi.exec(cmd)) !== null) {
    const a = firstArg(tokens(cut(m[1])));
    const id = /^([^@\s]+)@([^@\s]+)$/.exec(a.source || '');
    if (id) found.push({ via: 'plugin', plugin: id[1], marketplace: id[2] });
  }
  const gh = /\bgh\s+skill\s+install\s+([^\n]+)/g;
  while ((m = gh.exec(cmd)) !== null) {
    const list = tokens(cut(m[1])).filter((t, i, arr) => !t.startsWith('-') && !VALUE_FLAGS.has(arr[i - 1]));
    if (list[0]) found.push({ via: 'gh', source: list[0], skill: list[1] });
  }
  const gem = /\bgemini\s+skills\s+install\s+([^\n]+)/g;
  while ((m = gem.exec(cmd)) !== null) {
    const a = firstArg(tokens(cut(m[1])));
    if (a.source) found.push({ via: 'gemini', source: a.source, subpath: a.subpath });
  }
  const clone = /\bgit\s+clone\s+([^\n]+)/g;
  while ((m = clone.exec(cmd)) !== null) {
    const list = tokens(cut(m[1])).filter((t, i, arr) => !t.startsWith('-') && !VALUE_FLAGS.has(arr[i - 1]));
    const [url, dest] = list;
    const intoSkills = /(?:^|[/\\~])\.?(?:claude|agents|codex|cursor|gemini|opencode|openclaw|continue)[/\\](?:[^\s]*[/\\])?(?:skills|plugins)\b|(?:^|[/\\])skills(?:[/\\]|$)/i;
    if (url && (intoSkills.test(dest || '') || (!dest && intoSkills.test(cmd.slice(0, m.index))))) found.push({ via: 'git clone', source: url });
  }

  const seen = new Set();
  return found.filter((f) => {
    const key = `${f.source || ''}|${f.skill || ''}|${f.plugin || ''}|${f.marketplace || ''}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function marketplaceRepo(name, env, home) {
  const root = env.CLAUDE_CODE_PLUGIN_CACHE_DIR || path.join(env.CLAUDE_CONFIG_DIR || path.join(home, '.claude'), 'plugins');
  for (const file of ['known_marketplaces.json', 'known_marketplaces_claudeai.json']) {
    try {
      const json = JSON.parse(fs.readFileSync(path.join(root, file), 'utf8'));
      const src = json?.[name]?.source;
      const repo = normalizeRepo(src?.repo || src?.url || '');
      if (repo) return repo;
    } catch {
      // not recorded
    }
  }
  return null;
}

function describe(units, sev, max = 4) {
  const lines = [];
  for (const u of units) {
    const top = u.findings.filter((f) => sevRank(f.sev) >= sevRank(sev)).slice(0, 2);
    for (const f of top) {
      const where = f.file ? ` (${f.file}${f.line ? ':' + f.line : ''})` : '';
      lines.push(`${sanitize(u.name, 40)}: ${f.title}${where}`);
      if (lines.length >= max) return lines;
    }
  }
  return lines;
}

const respond = (decision, reason, context) => {
  const out = { hookSpecificOutput: { hookEventName: 'PreToolUse' } };
  if (decision) {
    out.hookSpecificOutput.permissionDecision = decision;
    out.hookSpecificOutput.permissionDecisionReason = reason;
  }
  if (context) out.hookSpecificOutput.additionalContext = context;
  return JSON.stringify(out);
};

// Returns the JSON to print, or '' to stay out of the way.
export async function runHook(inputText, { env = process.env, home = os.homedir(), fetchImpl, deadlineMs = 25000 } = {}) {
  const mode = String(env.SKILLISSUE_HOOK || 'block').toLowerCase();
  if (mode === 'off') return '';
  let data;
  try {
    data = JSON.parse(inputText);
  } catch {
    return '';
  }
  const command = data?.tool_input?.command;
  if (typeof command !== 'string' || command.length > 20000 || !MAYBE_INSTALL.test(command)) return '';
  if (/(?:^|[\s;&|(/\\])skillissue(?:\.mjs)?\s/.test(command)) return '';
  const installs = parseInstallCommands(command);
  if (!installs.length) return '';

  const cwd = typeof data.cwd === 'string' ? data.cwd : process.cwd();
  const jobs = [];
  const unresolved = [];
  for (const it of installs) {
    if (it.via === 'plugin') {
      const repo = marketplaceRepo(it.marketplace, env, home);
      if (!repo) {
        unresolved.push(`${it.plugin}@${it.marketplace}`);
        continue;
      }
      if (/^anthropics\//.test(repo)) continue;
      jobs.push({ label: `${it.plugin}@${it.marketplace}`, target: repo, skill: it.plugin, pluginOnly: true });
      continue;
    }
    let target = it.source;
    if (/^(?:\.{1,2}[/\\]|~[/\\]|[/\\]|[A-Za-z]:[/\\])/.test(target)) {
      target = target.startsWith('~') ? path.join(home, target.slice(1)) : path.resolve(cwd, target);
    }
    if (it.subpath && normalizeRepo(target)) target = `https://github.com/${normalizeRepo(target)}/tree/HEAD/${it.subpath}`;
    jobs.push({ label: it.source, target, skill: it.skill });
  }
  if (!jobs.length) return '';

  const run = async () => {
    const all = [];
    for (const job of jobs) {
      const res = await vetTargets([job.target], { fetchImpl, timeoutMs: 15000, noApi: env.SKILLISSUE_NO_API === '1' });
      let units = res.units;
      if (job.skill) {
        const want = job.skill.toLowerCase();
        const picked = units.filter((u) => [u.name, u.dirName, u.parent].some((n) => (n || '').toLowerCase() === want));
        if (picked.length) units = picked;
      }
      all.push({ job, units, errors: res.errors });
    }
    return all;
  };

  let done;
  try {
    done = await Promise.race([
      run(),
      new Promise((_, reject) => setTimeout(() => reject(new Error('timed out')), deadlineMs).unref?.()),
    ]);
  } catch (err) {
    return respond('ask', `skillissue could not check ${jobs.map((j) => sanitize(j.label, 60)).join(', ')} before install (${sanitize(err.message, 80)}). Review the source yourself before approving.`);
  }

  const units = done.flatMap((d) => d.units);
  const errors = done.flatMap((d) => d.errors);
  const dangerous = units.filter((u) => u.verdict === 'dangerous');
  const risky = units.filter((u) => u.verdict === 'risky');
  const labels = jobs.map((j) => sanitize(j.label, 60)).join(', ');

  if (dangerous.length) {
    const reason = `skillissue blocked this install. ${labels} has ${dangerous.length} dangerous ${dangerous.length === 1 ? 'item' : 'items'}: ${describe(dangerous, 'critical').join('; ')}. Full report: npx skillissue ${sanitize(jobs[0].label, 60)}`;
    return respond(mode === 'ask' ? 'ask' : 'deny', reason);
  }
  if (risky.length) {
    return respond('ask', `skillissue found risky items in ${labels}: ${describe(risky, 'high').join('; ')}. Approve only if you trust the publisher. Full report: npx skillissue ${sanitize(jobs[0].label, 60)}`);
  }
  if (!units.length && errors.length) {
    return respond('ask', `skillissue could not check ${labels} before install (${sanitize(errors[0].message, 120)}). Review the source yourself before approving.`);
  }
  if (!units.length) return '';
  if (!units.some((u) => u.kind === 'skill' || u.kind === 'plugin')) {
    return respond(null, null, `skillissue checked ${labels} before install and found no skill or plugin in it. If one was expected there, check the owner and the name.`);
  }
  const review = units.filter((u) => u.verdict === 'review').length;
  const files = units.reduce((n, u) => n + (u.stats?.files || 0), 0);
  const note = review
    ? `skillissue checked ${labels} before install: nothing dangerous or risky in ${units.length} ${units.length === 1 ? 'item' : 'items'} (${files} files), ${review} with minor notes.`
    : `skillissue checked ${labels} before install: no issues found in ${units.length} ${units.length === 1 ? 'item' : 'items'} (${files} files).`;
  return respond(null, null, note + (unresolved.length ? ` Not checked: ${unresolved.join(', ')}.` : ''));
}
