// Find what is already installed: every skills folder of every agent on this
// machine, Claude plugins, and the agent config of the current project.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { localUnits } from './sources.mjs';
import { normalizeRepo, hostOf } from './util.mjs';

const LABELS = {
  '.claude': 'Claude', '.agents': 'Shared (.agents)', '.codex': 'Codex', '.cursor': 'Cursor', '.gemini': 'Gemini',
  '.copilot': 'GitHub Copilot', '.github': 'GitHub Copilot', '.openclaw': 'OpenClaw', '.clawdbot': 'OpenClaw',
  '.moltbot': 'OpenClaw', '.hermes': 'Hermes', '.continue': 'Continue', '.trae': 'Trae', '.trae-cn': 'Trae CN',
  '.kiro': 'Kiro', '.roo': 'Roo Code', '.cline': 'Cline', '.factory': 'Droid', '.qwen': 'Qwen Code', '.pi': 'Pi',
  '.junie': 'Junie', '.kilocode': 'Kilo Code', '.augment': 'Augment', '.codeium': 'Windsurf', '.windsurf': 'Windsurf',
  '.opencode': 'OpenCode', '.goose': 'Goose', '.aider-desk': 'AiderDesk', '.astrbot': 'AstrBot', '.bob': 'IBM Bob',
  '.codeartsdoer': 'CodeArts Agent', '.codebuddy': 'CodeBuddy', '.codemaker': 'Codemaker', '.snowflake': 'Cortex Code',
  '.inferencesh': 'inference.sh', '.kode': 'Kode', '.lingma': 'Lingma', '.moxby': 'Moxby', '.ona': 'Ona',
  '.terramind': 'Terramind', '.tinycloud': 'Tinycloud', '.neovate': 'Neovate', '.adal': 'AdaL', '.forge': 'ForgeCode',
  '.jazz': 'Jazz', '.amp': 'Amp', '.zed': 'Zed',
};
const CONFIG_LABELS = { agents: 'Shared (.config/agents)', opencode: 'OpenCode', goose: 'Goose', devin: 'Devin', amp: 'Amp', crush: 'Crush', zed: 'Zed' };

// Folders in a home directory that are large and never hold agent skills.
const HEAVY = new Set(`.cache .npm .cargo .rustup .local .nvm .pyenv .gradle .m2 .vscode .vscode-server .docker .Trash
  .git .ssh .gnupg .aws .kube .conda .rbenv .bun .deno .volta .pnpm-store .android .cocoapods .expo .nuget .dotnet
  .ollama .lmstudio .config .oh-my-zsh .terraform.d .minikube .mozilla .thunderbird .steam .wine .var .dropbox
  .zoom .java .ivy2 .sbt .composer .gem .bundle .yarn .node-gyp .electron .cypress .playwright`.split(/\s+/).filter(Boolean));

const isDir = (p) => {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
};
const real = (p) => {
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
};
const subdirs = (p, cap = 200) => {
  try {
    return fs.readdirSync(p, { withFileTypes: true })
      .filter((e) => e.isDirectory() || e.isSymbolicLink())
      .map((e) => e.name)
      .slice(0, cap);
  } catch {
    return [];
  }
};
const has = (dir, rel) => {
  try {
    fs.accessSync(path.join(dir, rel));
    return true;
  } catch {
    return false;
  }
};
const hasSkillMd = (dir) => {
  try {
    return fs.readdirSync(dir).some((n) => n.toLowerCase() === 'skill.md');
  } catch {
    return false;
  }
};
const readJson = (p) => {
  try {
    return JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    return null;
  }
};

export function tilde(p, home) {
  const h = home || os.homedir();
  return p === h ? '~' : p.startsWith(h + path.sep) ? '~' + p.slice(h.length).split(path.sep).join('/') : p;
}

// Walk down from a skills or plugins root and collect unit folders: any
// folder holding a SKILL.md or a plugin manifest. Symlinked folders are
// followed here (the skills CLI links one canonical copy into each agent),
// and de-duplicated by real path.
function findUnitDirs(root, { maxDepth = 5, cap = 2000, isPluginVersionDir } = {}) {
  const found = [];
  const seen = new Set();
  const queue = [{ dir: root, depth: 0 }];
  while (queue.length && found.length < cap) {
    const { dir, depth } = queue.shift();
    const r = real(dir);
    if (!r || seen.has(r)) continue;
    seen.add(r);
    if (depth > 0 && (hasSkillMd(r) || has(r, '.claude-plugin/plugin.json'))) {
      found.push({ dir: r, via: dir, plugin: has(r, '.claude-plugin/plugin.json') });
      continue;
    }
    if (depth > 0 && isPluginVersionDir?.(dir, depth) && (isDir(path.join(r, 'skills')) || has(r, 'hooks/hooks.json') || has(r, '.mcp.json') || isDir(path.join(r, 'commands')))) {
      found.push({ dir: r, via: dir, plugin: true });
      continue;
    }
    if (depth >= maxDepth) continue;
    for (const name of subdirs(r)) {
      if (name === 'node_modules' || name === '.git' || name === '.trash') continue;
      const next = path.join(dir, name);
      if (isDir(next)) queue.push({ dir: next, depth: depth + 1 });
    }
  }
  return found;
}

function lockSource(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const type = String(entry.sourceType || '').toLowerCase();
  const src = String(entry.source || '');
  const url = String(entry.sourceUrl || entry.sourceBaseUrl || '');
  if (type === 'github' || (!type && normalizeRepo(src))) {
    const repo = normalizeRepo(url) || normalizeRepo(src);
    if (repo) return { type: 'github', repo, url: url || `https://github.com/${repo}`, via: 'lock' };
  }
  if (type === 'well-known' || type === 'download') {
    const host = hostOf(url || src);
    if (host) return { type: type === 'download' ? 'url' : 'well-known', host, url: url || src, via: 'lock' };
  }
  if (type === 'git' || type === 'gitlab') {
    const repo = normalizeRepo(url);
    if (repo) return { type: 'github', repo, url, via: 'lock' };
    const host = hostOf(url.replace(/^git@([^:]+):/, 'https://$1/'));
    if (host) return { type: 'git', host, url, via: 'lock' };
  }
  if (type === 'local' || type === 'node_modules') return { type: 'local', via: 'lock' };
  return null;
}

function loadLocks(home, env, cwd) {
  const map = new Map();
  const globalLock = env.XDG_STATE_HOME ? path.join(env.XDG_STATE_HOME, 'skills', '.skill-lock.json') : path.join(home, '.agents', '.skill-lock.json');
  for (const file of [globalLock, cwd && path.join(cwd, 'skills-lock.json')]) {
    if (!file) continue;
    const json = readJson(file);
    if (!json || typeof json.skills !== 'object') continue;
    for (const [name, entry] of Object.entries(json.skills)) {
      const src = lockSource(entry);
      if (src && !map.has(name.toLowerCase())) map.set(name.toLowerCase(), src);
    }
  }
  return map;
}

function pluginSources(pluginsRoot) {
  // marketplace name -> where that marketplace came from
  const out = new Map();
  for (const file of ['known_marketplaces.json', 'known_marketplaces_claudeai.json']) {
    const json = readJson(path.join(pluginsRoot, file));
    if (!json || typeof json !== 'object') continue;
    for (const [name, rec] of Object.entries(json)) {
      const s = rec?.source;
      if (!s || typeof s !== 'object') continue;
      const repo = normalizeRepo(s.repo || s.url || '');
      if (repo) out.set(name, { type: 'github', repo, via: 'marketplace', marketplace: name });
      else if (typeof s.url === 'string') out.set(name, { type: 'git', host: hostOf(s.url), url: s.url, via: 'marketplace', marketplace: name });
    }
  }
  return out;
}

export function discover({ home = os.homedir(), cwd = process.cwd(), env = process.env, platform = process.platform, includeProject = true } = {}) {
  const places = [];
  const byReal = new Map();
  const locks = loadLocks(home, env, includeProject ? cwd : null);

  const roots = new Set();
  const addRoot = (dir, label, scope, kind = 'skills', extra = {}) => {
    if (!isDir(dir)) return;
    const rootReal = real(dir);
    if (!rootReal || roots.has(rootReal)) return;
    roots.add(rootReal);
    const found = findUnitDirs(dir, extra);
    if (!found.length) return;
    places.push({ label, path: dir, scope, kind, count: found.length });
    for (const f of found) {
      const cur = byReal.get(f.dir);
      if (cur) {
        if (!cur.agents.includes(label)) cur.agents.push(label);
        continue;
      }
      byReal.set(f.dir, { dir: f.dir, via: f.via, plugin: f.plugin, agents: [label], scope, kind, extra });
    }
  };

  const claudeDir = env.CLAUDE_CONFIG_DIR || path.join(home, '.claude');
  addRoot(path.join(claudeDir, 'skills'), 'Claude', 'global');

  for (const name of subdirs(home, 400)) {
    if (!name.startsWith('.') || HEAVY.has(name)) continue;
    const d = path.join(home, name);
    const label = LABELS[name] || name.replace(/^\./, '');
    addRoot(path.join(d, 'skills'), label, 'global');
    for (const sub of subdirs(d, 40)) {
      if (sub === 'skills' || sub === 'plugins' || sub === 'node_modules' || sub === 'cache' || sub === 'projects' || sub === 'sessions') continue;
      addRoot(path.join(d, sub, 'skills'), label, 'global');
    }
  }

  const cfg = env.XDG_CONFIG_HOME || path.join(home, '.config');
  for (const name of subdirs(cfg, 300)) addRoot(path.join(cfg, name, 'skills'), CONFIG_LABELS[name] || name, 'global');

  if (platform === 'win32') {
    for (const base of [env.APPDATA, env.LOCALAPPDATA]) {
      if (!base) continue;
      for (const name of subdirs(base, 400)) addRoot(path.join(base, name, 'skills'), name, 'global');
    }
  }
  if (platform === 'darwin') {
    const sup = path.join(home, 'Library', 'Application Support');
    for (const name of subdirs(sup, 400)) addRoot(path.join(sup, name, 'skills'), name, 'global');
  }

  // Claude plugins.
  const pluginsRoot = env.CLAUDE_CODE_PLUGIN_CACHE_DIR || path.join(claudeDir, 'plugins');
  const mkSources = pluginSources(pluginsRoot);
  for (const sub of ['cache', 'synced']) {
    const dir = path.join(sub === 'synced' ? path.join(claudeDir, 'plugins') : pluginsRoot, sub);
    addRoot(dir, 'Claude plugins', 'global', 'plugins', {
      maxDepth: 5,
      isPluginVersionDir: (d, depth) => sub === 'cache' && depth === 3,
    });
  }

  // The current project.
  if (includeProject && cwd && real(cwd) !== real(home)) {
    for (const name of subdirs(cwd, 200)) {
      if (!name.startsWith('.') || name === '.git') continue;
      addRoot(path.join(cwd, name, 'skills'), `${LABELS[name] || name.replace(/^\./, '')} (this project)`, 'project');
    }
  }

  const units = [];
  for (const rec of byReal.values()) {
    let built;
    try {
      built = localUnits(rec.dir, { location: tilde(rec.via, home), forcePluginRoot: rec.plugin });
    } catch {
      continue;
    }
    for (const u of built.units) {
      u.agents = rec.agents;
      u.scope = rec.scope;
      u.installed = true;
      if (rec.kind === 'plugins') {
        const rel = path.relative(path.join(pluginsRoot, 'cache'), rec.via).split(path.sep);
        if (rel.length >= 2 && !rel[0].startsWith('..')) {
          const ms = mkSources.get(rel[0]);
          if (ms && (!u.source || u.source.type === 'local')) u.source = ms;
          u.marketplace = rel[0];
        }
      }
      if (!u.source || u.source.type === 'local') {
        const lock = locks.get(u.name.toLowerCase()) || locks.get((u.dirName || '').toLowerCase());
        if (lock) u.source = lock;
      }
      units.push(u);
    }
  }

  // Claude user-level config: hooks, commands, agents and memory are
  // where something that already ran would leave itself behind.
  const settingsFiles = [];
  for (const rel of ['settings.json', 'settings.local.json', 'CLAUDE.md']) {
    const abs = path.join(claudeDir, rel);
    try {
      const st = fs.statSync(abs);
      if (st.isFile()) settingsFiles.push({ path: rel, size: st.size, type: 'file', read: (max) => fs.readFileSync(abs).subarray(0, max) });
    } catch {
      // absent
    }
  }
  for (const sub of ['commands', 'agents', 'hooks', 'rules']) {
    const dir = path.join(claudeDir, sub);
    if (!isDir(dir)) continue;
    try {
      const { units: us } = localUnits(dir, { location: tilde(dir, home) });
      for (const u of us) for (const f of u.files) settingsFiles.push({ ...f, path: `${sub}/${u.dir ? u.dir + '/' : ''}${f.path}` });
    } catch {
      // unreadable
    }
  }
  if (settingsFiles.length) {
    units.push({ kind: 'settings', name: 'Claude user config', dirName: '.claude', dir: '', location: tilde(claudeDir, home),
      source: { type: 'local' }, agents: ['Claude'], scope: 'global', installed: true, files: settingsFiles.slice(0, 600) });
  }

  // Agent config checked into the current project.
  if (includeProject && cwd && real(cwd) !== real(home)) {
    try {
      const { units: us } = localUnits(cwd, { location: tilde(cwd, home), walk: { maxDepth: 4, maxFiles: 4000 } });
      for (const u of us) {
        if (u.kind !== 'project') continue;
        u.scope = 'project';
        u.installed = true;
        units.push(u);
      }
    } catch {
      // unreadable
    }
  }

  return { units, places, locks: locks.size };
}
