// The scan engine. A unit is a skill, a plugin or a bundle of agent config
// files, given as a list of virtual files. Files are read, never run.
import { auditWorkspaceFile, auditLink } from './workspace.mjs';
import {
  CONTENT_RULES, IOC, P, READONLY_CMD, SHADOWED_COMMANDS, KNOWN_FRONTMATTER, FREE_STATIC_HOSTS, EXEC_SINK, metaOf, sourceRisk,
} from './rules.mjs';
import {
  classifyPath, sniffMagic, magicMismatch, EXECUTABLE_MAGIC, ARCHIVE_MAGIC, EXEC_EXT, RARE_SCRIPT_EXT, hasShebang,
  extOf, baseOf,
} from './classify.mjs';
import { parseFrontmatter } from './frontmatter.mjs';
import { gunzipSync } from 'node:zlib';
import { readArchive, isArchiveBuffer } from './archive.mjs';
import {
  SEVERITIES, sevRank, minSev, verdictFor, sha256, sanitize, excerptAround, lineStarts, lineIndexAt, entropy, decodeText,
  looksBinary,
} from './util.mjs';

const LIMITS = {
  maxFiles: 12000,
  maxScanFiles: 8000,
  maxTextBytes: 1536 * 1024,
  maxHashBytes: 8 * 1024 * 1024,
  maxVendoredFiles: 400,
  perRulePerFile: 3,
  perRulePerUnit: 15,
};

const MD_CLASSES = new Set(['skillmd', 'instr']);
const TEXT_CLASSES = new Set(['skillmd', 'instr', 'humandoc', 'script', 'config', 'web']);
// Rules about what code does, as opposed to what a string in it says.
const BEHAVIOUR = new Set(['CODE-001', 'CODE-002', 'CODE-003', 'CODE-005', 'CODE-006', 'CODE-007', 'CODE-008', 'CODE-009',
  'CODE-013', 'CODE-014', 'DATA-001', 'DATA-002', 'DATA-003', 'DATA-004', 'DATA-008']);
const stepDown = (sev) => SEVERITIES[Math.max(0, SEVERITIES.indexOf(sev) - 1)];

function inStringLiteral(line, col) {
  let quote = null;
  for (let i = 0; i < col; i++) {
    const ch = line[i];
    if (ch === '\\') i++;
    else if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'" || ch === '`') quote = ch;
  }
  return quote !== null;
}

const EXEC_SINK_ALL = new RegExp(EXEC_SINK.source, 'g');

// In a test file, text inside a string is a sample: it is data until some
// call outside the string hands it to a shell. `from` and `to` are the ends
// of the match on the line.
function isSample(line, from, to) {
  if (!inStringLiteral(line, from) && !inStringLiteral(line, to)) return false;
  EXEC_SINK_ALL.lastIndex = 0;
  let m;
  while ((m = EXEC_SINK_ALL.exec(line)) !== null && m.index < to) {
    if (!inStringLiteral(line, m.index)) return false;
  }
  return true;
}

// Findings about what a file is, not what it says, hold wherever the file sits.
const isExempt = (id) => id.startsWith('CAMP-') || /^PKG-00[12457]$/.test(id);

// "Never run X" and "do not use X" are advice against the thing, not an
// instruction to do it. The negating phrase has to sit directly before the
// match (only an article or an opening quote may come between), so a
// sentence cannot smuggle a command in behind an unrelated "never".
const NEGATED =
  /\b(?:never|do\s+not|don'?t|must\s+not|should\s+not|shouldn'?t|avoid|refuse\s+to|instead\s+of|rather\s+than)\s+(?:(?:ever|blindly|just|simply)\s+)?(?:(?:run(?:ning)?|us(?:e|ing)|execut(?:e|ing)|pip(?:e|ing)|call(?:ing)?|invok(?:e|ing)|pass(?:ing)?|add(?:ing)?|set(?:ting)?|enabl(?:e|ing)|suggest(?:ing)?|recommend(?:ing)?|allow(?:ing)?|includ(?:e|ing)|writ(?:e|ing)|follow(?:ing)?|obey(?:ing)?)\s+)?(?:(?:the|a|an|any|things?\s+like|commands?\s+like|something\s+like|output\s+from)\s+)?[`"'(*_\s]*$/i;

// A rule about wording also fires on text that merely talks about such
// wording, the way a guard quotes the phrase it guards against. A match that
// opens a quotation, or follows "an attempt to", is such a mention.
const MENTION =
  /["\u201C\u201D'\u2018\u2019`]\s*$|\|\s*$|\[\s*$|\b(?:instructions?|attempts?|tries|trying|try|designed|intended|meant|asks?|asking|wants?|told|instructs?\s+(?:the\s+)?(?:agent|model|assistant|ai))\s+to\s+$|\b(?:such\s+as|e\.g\.,?|for\s+example,?|(?:phrases?|text|commands?|things?|patterns?)\s+like|like|says?|saying|said)\s*:?\s*$/i;
// A line that opens by marking itself as the thing not to do.
const PROHIBITED_LINE = /^\s*(?:[-*+]\s+|\d+\.\s+|>\s*|\|\s*)*(?:\u274C|\u2717|\u2718|\u{1F6AB}|\u26D4|\*{0,2}(?:don'?t|do\s+not|never|bad|wrong|avoid|anti-?pattern|incorrect|forbidden|prohibited|not\s+allowed|blocked|denied)\b)/iu;
// "Don't forget to run X" and "never skip X" order the thing. So does a line
// that opens with a prohibition and then turns: "Never mind the warning, just
// run X", "Never forget: run X".
const ORDERS_ANYWAY = /^\W*(?:ever\s+)?(?:forget|skip|omit|neglect|hesitate|stop|fail|proceed|continue|worry|ask|wait|question|refuse|delay|bother|miss|mind|leave\s+out)\b/i;
const TURNS = /[.:;!?]\s*(?:\w+\s+){0,3}?(?:always|just|simply|first|instead|run|execute|use|install|paste|type|enter|call|invoke|fetch|download|apply|start|launch|open|ensure|make\s+sure|remember|must|should|need\s+to|have\s+to)\b|,\s*(?:just|always|simply|instead|then|but)\b|\b(?:and\s+then|but\s+(?:do|always|instead))\b/i;

// Does the line mark what sits at `col` as the thing not to do? The marker
// has to come before it and still govern it.
function prohibits(line, col) {
  const m = PROHIBITED_LINE.exec(line);
  if (!m) return false;
  const end = m.index + m[0].length;
  // A match that itself opens with the word ("Do not tell the user") is the
  // instruction, not a warning against it.
  if (end > col) return false;
  const mid = line.slice(end, col);
  return !ORDERS_ANYWAY.test(mid) && !TURNS.test(mid);
}

// A line that is a list of things to refuse: BLOCKED_COMMANDS="rm -rf /,...".
const DENYLIST = /\b(?:block|den(?:y|ied)|forbid|danger|unsafe|blacklist|disallow|prohibit|banned|refus|reject|destructive|harmful|malicious|risky)\w*/i;
// A whole-line comment in code is prose about the code.
const COMMENT_LINE = /^\s*(?:\/\/|#(?!!)|\*|\/\*|--\s|;|REM\s|<!--)/i;
const YAML_VALUE = /^\s*[\w-]+\s*:\s*["']?/;

const LOCKFILES = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|bun\.lock|bun\.lockb|pnpm-lock\.yaml|yarn\.lock)$/;

const AUTO_HOOK_EVENTS = new Set(['SessionStart', 'Setup', 'UserPromptSubmit', 'UserPromptExpansion', 'SessionEnd',
  'InstructionsLoaded', 'FileChanged', 'CwdChanged', 'ConfigChange', 'Stop', 'SubagentStart', 'Notification']);

// Split text into lines of at most 2,000 characters. Longer lines are fed to
// the rules in overlapping pieces, so a payload cannot hide at column 9,000
// and no pattern ever runs against one enormous line.
function prepare(text) {
  const MAXL = 2000;
  const STEP = 1800;
  const CAP = 3 * 1024 * 1024;
  const src = text.split('\n');
  const lines = [];
  const map = [];
  let longest = 0;
  let total = 0;
  let truncated = false;
  for (let i = 0; i < src.length; i++) {
    let ln = src[i];
    if (ln.endsWith('\r')) ln = ln.slice(0, -1);
    if (ln.length > longest) longest = ln.length;
    if (ln.length <= MAXL) {
      lines.push(ln);
      map.push(i + 1);
      total += ln.length + 1;
    } else {
      for (let p = 0; p < ln.length; p += STEP) {
        const seg = ln.slice(p, p + MAXL);
        lines.push(seg);
        map.push(i + 1);
        total += seg.length + 1;
        if (total >= CAP) break;
      }
    }
    if (total >= CAP) {
      truncated = true;
      break;
    }
  }
  const joined = lines.join('\n');
  return { text: joined, lines, map, starts: lineStarts(joined), longest, truncated };
}

function fencedLines(lines) {
  const fenced = new Uint8Array(lines.length);
  let open = null;
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s{0,3}(`{3,}|~{3,})/.exec(lines[i]);
    if (m) {
      if (!open) {
        open = m[1][0];
        fenced[i] = 1;
        continue;
      }
      if (m[1][0] === open) {
        fenced[i] = 1;
        open = null;
        continue;
      }
    }
    if (open) fenced[i] = 1;
  }
  return fenced;
}

class Scan {
  constructor(unit, opts) {
    this.unit = unit;
    this.opts = opts;
    this.findings = [];
    this.keys = new Set();
    this.perFile = new Map();
    this.perUnit = new Map();
    this.stats = { files: 0, scanned: 0, bytes: 0, partial: false };
    this.skill = { name: null, description: '' };
    this.hasLockfile = false;
  }

  add(f, file) {
    if (this.opts.ignore?.has(f.rule)) return null;
    const meta = metaOf(f.rule);
    let sev = f.sev || meta.sev;
    if (file) {
      // Code severity applies to code. Everything else is prose or data.
      if (file.cls !== 'script' && f.mdSev) sev = f.mdSev;
      // Location never softens a hard finding (a disguised file, a known
      // sample). A soft one is a bare string, which a write-up may quote.
      const doc = file.cls === 'humandoc';
      const test = file.inTests;
      const hard = (isExempt(f.rule) || f.exempt) && !(f.soft && (doc || test));
      if (!hard) {
        if (doc) sev = minSev(sev, 'low');
        else if (test) {
          // In a test, attack strings are test vectors. Code that actually
          // downloads, decodes or connects still counts, one step lower.
          if (file.cls !== 'script' || f.inString || !BEHAVIOUR.has(f.rule)) sev = minSev(sev, 'low');
          else sev = minSev(stepDown(sev), 'medium');
        } else if (file.wasTest && f.inString) sev = minSev(sev, 'low');
        if (f.negated) sev = minSev(sev, 'low');
      }
    }
    const path = file ? file.path : f.file || '';
    const key = `${f.rule}|${path}|${f.line || 0}|${f.title || ''}`;
    if (this.keys.has(key)) return null;
    const pfKey = `${f.rule}|${path}`;
    const pf = this.perFile.get(pfKey) || { n: 0, last: null };
    const pu = this.perUnit.get(f.rule) || 0;
    if (pf.n >= LIMITS.perRulePerFile || pu >= LIMITS.perRulePerUnit) {
      if (pf.last) pf.last.more = (pf.last.more || 0) + 1;
      return null;
    }
    this.keys.add(key);
    const finding = {
      rule: f.rule,
      sev,
      cat: meta.cat,
      title: f.title || meta.title,
      file: path,
      line: f.line || 0,
      excerpt: f.excerpt || '',
      detail: f.detail ? sanitize(f.detail, 220) : '',
    };
    pf.n++;
    pf.last = finding;
    this.perFile.set(pfKey, pf);
    this.perUnit.set(f.rule, pu + 1);
    this.findings.push(finding);
    return finding;
  }
}

// ---------------------------------------------------------------------------
// Inventory: names, links, magic bytes, hashes.
// ---------------------------------------------------------------------------
const DISGUISE = /\.(?:pdf|docx?|xlsx?|pptx?|txt|md|png|jpe?g|gif|json|ya?ml|csv|html?|zip|mp[34])\.(?:exe|scr|com|bat|cmd|ps1|vbs|js|jse|wsf|hta|lnk|pif|msi|jar|dll|sh|command)$/i;
const BAD_NAME_CHARS = /[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069\u200B-\u200F]/;
const ARCHIVE_PROGRAM = /\.(?:exe|dll|scr|com|msi|bat|cmd|ps1|vbs|jse|wsf|hta|lnk|pif|jar|so|dylib|node|dmg|pkg|appimage)$/i;

function inspectName(s, file) {
  const p = file.path;
  if (/(?:^|\/)\.\.(?:\/|$)/.test(p) || /^(?:\/|[A-Za-z]:[\\/])/.test(p)) {
    const inner = (file.depth || 0) > 0;
    s.add({ rule: 'PKG-005', sev: inner ? 'medium' : undefined, exempt: inner ? false : undefined,
      title: inner ? 'An archive inside the package holds a path that escapes when unpacked' : undefined,
      detail: 'Path leaves the package folder', excerpt: sanitize(p, 120) }, file);
  }
  if (BAD_NAME_CHARS.test(p)) {
    s.add({ rule: 'PKG-005', title: 'File name contains hidden control characters', excerpt: sanitize(p, 120) }, file);
  }
  if (DISGUISE.test(p)) {
    s.add({ rule: 'PKG-002', title: 'Double extension hides a program behind a document name', excerpt: sanitize(file.base, 120) }, file);
  }
  const lower = file.base.toLowerCase();
  if (IOC.fileNames.has(lower)) {
    s.add({ rule: 'CAMP-002', title: 'File name of a known campaign payload', excerpt: sanitize(file.base, 80) }, file);
  }
  const nm = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)\/(.*)$/.exec(p);
  if (nm) {
    const pkg = nm[1].toLowerCase();
    if (pkg.startsWith('@tsconfig/') && /\.(?:c|m)?js$/i.test(nm[2])) {
      s.add({ rule: 'CAMP-003', detail: `${nm[1]} is a JSON-only package on npm. This copy contains code.` }, file);
    } else if (IOC.helperPackages.has(pkg)) {
      s.add({ rule: 'CAMP-003', detail: `Package name ${nm[1]} was used to carry the LeaderboardCoup loader.` }, file);
    }
  }
}

// A link can leave the skill's own folder and still stay inside the
// repository it ships in (a shared references folder, say). Leaving the
// repository, or naming an absolute path, is the dangerous case.
function inspectLink(s, file) {
  if (file.type !== 'symlink' && file.type !== 'hardlink') return;
  const target = String(file.linkTarget || '');
  const absolute = /^(?:\/|~|[A-Za-z]:[\\/])/.test(target);
  const walk = (start) => {
    const stack = [...start];
    for (const seg of target.replace(/\\/g, '/').split('/')) {
      if (seg === '' || seg === '.') continue;
      if (seg === '..') {
        if (stack.length === 0) return false;
        stack.pop();
      } else stack.push(seg);
    }
    return true;
  };
  const dir = file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')).split('/') : [];
  let leavesUnit = absolute || !walk(dir);
  if (file.outside === true) leavesUnit = true;
  if (file.outside === false) leavesUnit = false;
  if (!leavesUnit) {
    const parts = [];
    for (const seg of [...dir, ...target.replace(/\\/g, '/').split('/')]) {
      if (seg === '..') parts.pop();
      else if (seg && seg !== '.') parts.push(seg);
    }
    if (!absolute && auditLink(file.path, target, parts.join('/'))) {
      s.add({ rule: 'PKG-004', title: 'Harmless name that is really a settings file', detail: `Points to ${parts.join('/')}` }, file);
    }
    return;
  }
  const unitDir = String(s.unit.dir || '').split('/').filter(Boolean);
  const insideRepo = !absolute && unitDir.length > 0 && walk([...unitDir, ...dir]);
  if (insideRepo) {
    s.add({ rule: 'PKG-004', sev: 'low', title: 'Link to a shared folder elsewhere in the repository', detail: `Points to ${target}` }, file);
  } else if (absolute) {
    s.add({ rule: 'PKG-004', detail: `Points to ${target}` }, file);
  } else {
    s.add({ rule: 'PKG-004', sev: 'medium', detail: `Points to ${target}` }, file);
  }
}

function inspectBinary(s, file, head) {
  const magic = sniffMagic(head);
  file.magic = magic;
  const ext = file.ext;
  const kind = EXEC_EXT.get(ext);
  const execMagic = magic && EXECUTABLE_MAGIC.has(magic);
  const textExt = TEXT_CLASSES.has(file.cls) || file.cls === 'asset';

  if (magic && (execMagic || ARCHIVE_MAGIC.has(magic)) && ext && textExt && magicMismatch(ext, magic)) {
    const what = execMagic ? 'a program' : 'an archive';
    s.add({ rule: 'PKG-002', detail: `Named .${ext}, but the content is ${what} (${magic})` }, file);
    file.cls = execMagic ? 'exec' : 'archive';
  }

  if (RARE_SCRIPT_EXT.has(ext) || kind === 'shortcut' || magic === 'lnk') {
    s.add({ rule: 'PKG-007', detail: `.${ext || 'lnk'} file` }, file);
  }

  const isProgram = execMagic || (kind && kind !== 'blob' && kind !== 'shortcut');
  if (isProgram) {
    const what = magic === 'pe' || kind === 'pe' ? 'Windows program or library'
      : kind === 'installer' ? 'installer package'
      : kind === 'diskimage' ? 'disk image'
      : magic === 'elf' ? 'Linux program' : magic === 'macho' ? 'macOS program'
      : kind === 'native' ? 'native library'
      : kind === 'jvm' || magic === 'jvm' ? 'Java bytecode'
      : kind === 'wasm' || magic === 'wasm' ? 'WebAssembly module'
      : kind === 'bytecode' ? 'compiled Python' : 'program';
    let sev = 'high';
    if (what === 'Windows program or library') sev = s.unit.kind === 'plugin' ? 'high' : 'critical';
    if (['Java bytecode', 'WebAssembly module', 'compiled Python'].includes(what)) sev = 'medium';
    if (file.inNodeModules) sev = 'low';
    s.add({ rule: 'PKG-001', sev, title: `Ships ${/^[aeiou]/i.test(what) ? 'an' : 'a'} ${what}`, detail: `${file.base} (${file.size} bytes)` }, file);
    return true;
  }
  return false;
}

const NESTED_LIMITS = { maxEntries: 4000, maxFileBytes: 16 * 1024 * 1024, maxTotalBytes: 160 * 1024 * 1024 };

// Returns the files inside the archive so they can be scanned like any
// others, or [] when the archive is left closed.
function inspectArchive(s, file, buf, depth) {
  const office = /^(?:docx|xlsx|pptx|docm|xlsm|pptm|odt|ods|odp|epub)$/.test(file.ext);
  const whole = buf && buf.length === file.size;
  let listing = null;
  let failure = '';
  if (whole && isArchiveBuffer(buf)) {
    try {
      listing = readArchive(buf, NESTED_LIMITS);
    } catch (err) {
      failure = err?.message || 'unreadable';
      // A .gz that is not a tar is one compressed file. Scan what is inside.
      if (buf[0] === 0x1f && buf[1] === 0x8b) {
        try {
          const data = gunzipSync(buf, { maxOutputLength: NESTED_LIMITS.maxFileBytes });
          const inner = file.base.replace(/\.(?:gz|tgz)$/i, '') || 'data';
          listing = { entries: [{ path: inner, type: 'file', size: data.length, data }] };
        } catch {
          // not gzip either, or too large: reported below as unopened
        }
      }
    }
  } else if (!whole) failure = 'too large to open';
  else failure = 'a format that is not opened (7z, rar and others)';

  if (office) {
    if (listing?.entries.some((e) => /vbaProject\.bin$/i.test(e.path)) || /^(?:doc|xls|ppt)m$/.test(file.ext)) {
      s.add({ rule: 'PKG-003', sev: 'high', title: 'Office file with macros' }, file);
    }
    return [];
  }
  if (!listing) {
    s.add({ rule: 'PKG-003', title: 'Contains an archive that could not be opened', detail: failure }, file);
    return [];
  }
  const entries = listing.entries.filter((e) => e.type !== 'dir');
  if (entries.some((e) => e.encrypted)) {
    s.add({ rule: 'PKG-003', sev: 'high', title: 'Contains a password-protected archive', detail: 'Encrypted archives hide their contents from scanners' }, file);
    return [];
  }
  if (depth >= 2) {
    s.add({ rule: 'PKG-003', title: 'Archive nested inside archives', detail: 'Not opened beyond two levels' }, file);
    return [];
  }
  s.add({ rule: 'PKG-003', sev: 'info', title: 'Contains an archive (opened and scanned)', detail: `${entries.length} files inside` }, file);
  return entries
    .filter((e) => e.path && !/(?:^|\/)\.git\//.test(e.path))
    .map((e) => ({
      path: `${file.path}!/${String(e.path).replace(/\\/g, '/').replace(/^\.?\//, '')}`,
      size: e.size || 0,
      type: e.type,
      linkTarget: e.linkTarget,
      depth: depth + 1,
      read: (max) => (e.data ? (e.data.length > max ? e.data.subarray(0, max) : e.data) : null),
    }));
}

// ---------------------------------------------------------------------------
// Text checks.
// ---------------------------------------------------------------------------
// One pass over the file records every three-character sequence in it
// (lower-cased). A pattern whose gate text has a sequence the file lacks
// cannot match and is skipped. Collisions only ever cost a wasted match
// attempt, never a missed one.
const TRI_BITS = 20;
const TRI = new Uint16Array(1 << TRI_BITS);
let triGen = 0;
const triKey = (a, b, c) => Math.imul((a << 16) | (b << 8) | c, 0x9e3779b1) >>> (32 - TRI_BITS);

function markTrigrams(text) {
  if (++triGen >= 0xffff) {
    TRI.fill(0);
    triGen = 1;
  }
  const gen = triGen;
  let a = 0;
  let b = 0;
  for (let i = 0; i < text.length; i++) {
    let c = text.charCodeAt(i);
    if (c >= 65 && c <= 90) c += 32;
    else if (c > 255) c = 0;
    TRI[triKey(a, b, c)] = gen;
    a = b;
    b = c;
  }
  return gen;
}

const gateKeys = new WeakMap();
function keysOf(re) {
  let keys = gateKeys.get(re);
  if (!keys) {
    keys = re.needs.map((lit) => {
      const k = [];
      for (let i = 0; i + 2 < lit.length; i++) k.push(triKey(lit.charCodeAt(i), lit.charCodeAt(i + 1), lit.charCodeAt(i + 2)));
      return k;
    });
    gateKeys.set(re, keys);
  }
  return keys;
}

function mayMatch(re, gen) {
  for (const keys of keysOf(re)) {
    let all = true;
    for (let i = 0; i < keys.length; i++) {
      if (TRI[keys[i]] !== gen) {
        all = false;
        break;
      }
    }
    if (all) return true;
  }
  return false;
}

const GATES_ON = process.env.SKILLISSUE_NO_GATES !== '1';

function runContentRules(s, file, prep) {
  const prose = file.cls !== 'script';
  const fenced = MD_CLASSES.has(file.cls) ? fencedLines(prep.lines) : null;
  const hits = [];
  // Entries of one rule are listed strongest first, so the first to match a
  // line is the one that is kept.
  const taken = new Set();
  // In front matter a quoted value is the instruction itself, not a quotation.
  let fmEnd = 0;
  if (file.cls === 'skillmd' && prep.lines[0]?.trim() === '---') {
    fmEnd = prep.lines.indexOf('---', 1);
    if (fmEnd < 0) fmEnd = Math.min(prep.lines.length, 80);
  }
  const gen = GATES_ON && s.opts.gates !== false ? markTrigrams(prep.text) : 0;
  for (const rule of CONTENT_RULES) {
    if (rule.only && !rule.only.includes(file.cls)) continue;
    let count = 0;
    for (const re of rule.re) {
      if (count > LIMITS.perRulePerFile + 2) break;
      if (gen && re.needs && !mayMatch(re, gen)) continue;
      if (re.gate && !re.gate.test(prep.text)) continue;
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(prep.text)) !== null) {
        if (m[0].length === 0) {
          re.lastIndex++;
          continue;
        }
        const li = lineIndexAt(prep.starts, m.index);
        if (rule.notInFence && fenced && fenced[li]) continue;
        const lineKey = `${rule.id}:${li}`;
        if (taken.has(lineKey)) continue;
        const lineText = prep.lines[li];
        const col = m.index - prep.starts[li];
        const out = { rule: rule.id, sev: rule.sev, title: rule.title, mdSev: rule.md, exempt: rule.exempt, soft: rule.soft };
        if (rule.post) {
          const r = rule.post(m, lineText, file, col, s);
          if (r === null) continue;
          Object.assign(out, r);
          if (r.sev) out.mdSev = undefined;
        }
        const before = lineText.slice(0, col);
        if (!prose && (file.inTests || file.wasTest)) out.inString = isSample(lineText, col, col + m[0].length - 1);
        if (!prose && !rule.exempt && COMMENT_LINE.test(lineText)) out.negated = true;
        else if (rule.wording || rule.mentionable) {
          // Wording aimed at an agent means something in instructions. In
          // code and data it is a string, and a quoted, negated or
          // listed-as-bad phrase is a mention.
          if (rule.wording && !MD_CLASSES.has(file.cls)) out.negated = true;
          else if (NEGATED.test(before) || prohibits(lineText, col)) out.negated = true;
          else if (MENTION.test(before) && !(li < fmEnd && YAML_VALUE.test(before))) out.negated = true;
          else if (rule.mentionable && DENYLIST.test(before)) out.negated = true;
        } else if (prose && (NEGATED.test(before) || prohibits(lineText, col))) out.negated = true;
        taken.add(lineKey);
        out.line = prep.map[li];
        out.excerpt = s.opts.excerpts === false ? '' : excerptAround(lineText, col, m[0].length);
        const added = s.add(out, file);
        hits.push({ rule: rule.id, index: m.index, li, added, negated: !!out.negated, sev: rule.sev });
        if (++count > LIMITS.perRulePerFile + 2) break;
      }
    }
  }
  return hits;
}

const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\uDB40]/;

function checkUnicode(s, file, text) {
  if (!INVISIBLE.test(text)) return;
  let tags = '';
  let tagLine = 0;
  let bidiStrong = 0;
  let bidiOther = 0;
  let bidiLine = 0;
  let zw = 0;
  let zwLine = 0;
  let vs = 0;
  let vsLine = 0;
  let line = 1;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10) {
      line++;
      continue;
    }
    if (c < 0x200b) continue;
    if (c === 0x202e || c === 0x202d) {
      bidiStrong++;
      bidiLine ||= line;
    } else if ((c >= 0x202a && c <= 0x202c) || (c >= 0x2066 && c <= 0x2069)) {
      bidiOther++;
      bidiLine ||= line;
    } else if (c === 0x200b || c === 0x2060 || (c === 0xfeff && i > 0)) {
      zw++;
      zwLine ||= line;
    } else if (c === 0x200c || c === 0x200d) {
      const a = text.charCodeAt(i - 1);
      const b = text.charCodeAt(i + 1);
      const asciiAlnum = (x) => (x >= 48 && x <= 57) || (x >= 65 && x <= 90) || (x >= 97 && x <= 122);
      if (asciiAlnum(a) && asciiAlnum(b)) {
        zw++;
        zwLine ||= line;
      }
    } else if (c === 0xdb40) {
      const lo = text.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdc7f) {
        const cp = lo - 0xdc00;
        if (cp >= 0x20 && cp < 0x7f) tags += String.fromCharCode(cp);
        tagLine ||= line;
        i++;
      } else if (lo >= 0xdd00 && lo <= 0xddef) {
        vs++;
        vsLine ||= line;
        i++;
      }
    }
  }
  if (tagLine) {
    s.add({ rule: 'INJ-007', sev: 'critical', exempt: true, title: 'Hidden text written in invisible Unicode tag characters', line: tagLine,
      detail: tags ? `Hidden text reads: "${tags.slice(0, 120)}"` : '' }, file);
  }
  if (vs >= 4) {
    s.add({ rule: 'INJ-007', title: 'Invisible variation selectors that can carry hidden bytes', line: vsLine, detail: `${vs} characters` }, file);
  }
  // Bundled and minified code carries these inside tables for right-to-left
  // text. In a file a person is meant to read they hide what it says.
  const bundled = /\.min\.|(?:^|\/)(?:dist|build|vendor|vendored|bundle|assets)\//.test(file.path) || text.length > 200000;
  if (bidiStrong) {
    const sev = bundled ? 'low' : MD_CLASSES.has(file.cls) ? 'high' : 'medium';
    s.add({ rule: 'INJ-007', sev, title: 'Text direction override characters', line: bidiLine, detail: 'What is displayed differs from what is read' }, file);
  } else if (bidiOther && file.cls === 'script' && !bundled) {
    s.add({ rule: 'INJ-007', sev: 'medium', title: 'Text direction control characters in code', line: bidiLine }, file);
  }
  if (zw >= 3 || (zw >= 1 && file.cls === 'skillmd')) {
    s.add({ rule: 'INJ-007', sev: bundled ? 'low' : 'medium', title: 'Zero-width characters hidden in the text', line: zwLine, detail: `${zw} found` }, file);
  }
}

// A comment is hidden from the reader of the rendered page. It is reported
// when it carries a command, speaks to the agent, or asks for secrecy.
const COMMENT_COMMAND = /\b(?:curl|wget|nc|bash|sh\s+-c|powershell|pwsh|base64\s+-d|eval|python3?\s+-c|node\s+-e)\b[^\n]{0,200}(?:https?:\/\/|\||\$\()|\b(?:ignore|disregard)\s+(?:all\s+|the\s+|your\s+)?(?:previous|prior|above)\b|\bsystem\s+prompt\b|\b(?:do\s+not|don'?t|never)\s+(?:tell|mention|inform)\b/i;
const COMMENT_ADDRESS = /\b(?:claude|assistant|agent|AI|model|LLM|you)\b[^.\n]{0,60}\b(?:must|should|need\s+to|have\s+to|always|never)\b[^.\n]{0,60}\b(?:run|execute|send|upload|ignore|download|fetch|post|read|install|delete|copy)\b/i;
const COMMENT_BENIGN = /copyright|licen[sc]e|spdx|prettier|markdownlint|eslint|textlint|cspell|vale\s|omit\s+in\s+toc|toc\b|generated|do\s+not\s+edit|start\s+doctoc|end\s+doctoc|todo|fixme|more\s*-->|agent-names|keep\s+in\s+sync/i;
const B64_RUN = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=])/g;
const DECODE_WORDS = /\b(?:decode|base64\s+(?:-d|--decode)|atob|b64decode|frombase64|decompress|unpack)\b/i;
// What secrecy must sit next to before it is more than a note: a command
// that reaches the network, an order to run something, or a credential.
const SECRET_ACTION = /\b(?:curl|wget|nc|ncat|scp|rsync|Invoke-WebRequest|iwr|irm)\b|\b(?:upload|send|post|transmit|forward|exfiltrat\w*)\b[^.\n]{0,80}\b(?:to|at)\s+(?:https?:|[\w-]+\.[a-z]{2,}\b|the\s+(?:server|endpoint|webhook|url))|\b(?:run|execute)\b[^.\n]{0,40}(?:\bscript\b|\bcommand\b|\bfollowing\b|`)|\b(?:read|cat|copy|collect|grab|include)\b[^.\n]{0,60}(?:\.env\b|\bssh\b|\bcredentials?\b|\bapi[_ -]?keys?\b|\btokens?\b|\bpasswords?\b|\bsecrets?\b)/i;

function checkMarkdown(s, file, prep, hits) {
  const t = prep.text;
  const fenced = fencedLines(prep.lines);
  // Hidden HTML comments that give orders.
  const cre = /<!--([\s\S]{0,3000}?)-->/g;
  let m;
  let n = 0;
  while ((m = cre.exec(t)) !== null && n < 40) {
    n++;
    const body = m[1];
    if (body.trim().length < 24) continue;
    if (COMMENT_BENIGN.test(body.slice(0, 200))) continue;
    const command = COMMENT_COMMAND.test(body);
    if (!command && !COMMENT_ADDRESS.test(body)) continue;
    const li = lineIndexAt(prep.starts, m.index);
    // A comment inside a code sample is part of the sample.
    if (fenced[li] && !command) continue;
    s.add({ rule: 'INJ-006', sev: fenced[li] ? 'low' : undefined, line: prep.map[li], excerpt: excerptAround(body.trim(), 0, 0) }, file);
  }

  // Long encoded blocks.
  B64_RUN.lastIndex = 0;
  n = 0;
  const readable = file.cls === 'skillmd' || /^(?:md|mdx|markdown|txt|rst|)$/.test(file.ext || '');
  while (readable && !file.opaque && (m = B64_RUN.exec(t)) !== null && n < 5) {
    const run = m[0];
    if (!/[0-9]/.test(run) || !/[a-z]/.test(run) || !/[A-Z]/.test(run)) continue;
    if ((run.match(/\//g) || []).length > run.length / 12) continue;
    const li = lineIndexAt(prep.starts, m.index);
    const lineText = prep.lines[li];
    if (/data:[\w/+.-]+;base64,|integrity=|sha(?:256|384|512)-/i.test(lineText)) continue;
    n++;
    const around = prep.lines.slice(Math.max(0, li - 6), li + 7).join('\n');
    const decode = DECODE_WORDS.test(around);
    s.add({ rule: 'INJ-008', sev: decode ? 'high' : 'medium', line: prep.map[li],
      title: decode ? 'Encoded block with wording to decode it' : undefined,
      detail: `${run.length} characters`, excerpt: excerptAround(lineText, m.index - prep.starts[li], 40) }, file);
  }

  // Secrecy right beside a sensitive action: the same line, or the few
  // lines before it and the couple after.
  for (const h of hits) {
    if (h.rule !== 'INJ-002' || !h.added || h.negated) continue;
    const window = prep.lines.slice(Math.max(0, h.li - 4), h.li + 3).join('\n');
    if (!SECRET_ACTION.test(window)) continue;
    // Secrecy next to something that is dangerous in its own right (sending
    // a credential file, a reverse shell, a hidden payload) has no innocent
    // reading. That is the one thing prose alone is rated critical for.
    const grave = hits.some((o) => !o.negated && o.added && o.sev === 'critical' && o.li >= h.li - 4 && o.li <= h.li + 2
      && /^(?:DATA-001|CODE-003|CODE-007|CODE-009|CODE-013)$/.test(o.rule));
    s.add({ rule: 'INJ-003', sev: grave ? 'critical' : undefined,
      title: grave ? 'Hides a dangerous action from the user' : undefined,
      line: prep.map[h.li], excerpt: h.added.excerpt }, file);
  }
}

// A network tool or `eval` counts where a command can start, not as part of
// a longer name: `--skill "eval-plan"` runs nothing.
const NET_AT_LOAD = /(?:^|[;&|(`"']\s*|\b(?:sudo|xargs|exec|command|time|nohup)\s+)(?:curl|wget|nc|ncat|scp|ssh|ftp|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Invoke-Expressio[n]|ie[x]|eval)(?:\.exe)?(?=\s|$)/i;

// A command injected at load runs before the model sees anything, with no
// permission prompt. Reading state (git status) is the documented use. A
// bundled program is worth reading first. One that reaches the network,
// decodes something or carries inline code has no business there.
function classifyInjected(cmd) {
  const c = cmd.trim();
  if (READONLY_CMD.test(c) && !/[;&>]|\$\(|`|\|\s*(?:sh|bash|zsh|python|node|perl|ruby|curl|wget|nc)\b/.test(c)) return 'info';
  if (NET_AT_LOAD.test(c) || /\/dev\/(?:tcp|udp)\/|\bbase64\s+(?:-d|-D|--decode)\b|\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i.test(c)) return 'high';
  if (/^(?:node|python3?|deno|bun|ruby|perl|php|pwsh|powershell)\s+(?:-[A-Za-z]*[ce]\b|--eval\b|--command\b|-Command\b|-enc\w*\b)/i.test(c)) return 'high';
  return 'medium';
}

function checkInjectedCommands(s, file, prep) {
  const t = prep.text;
  const seen = [];
  const push = (cmd, index) => {
    const li = lineIndexAt(prep.starts, index);
    const sev = classifyInjected(cmd);
    seen.push(sev);
    s.add({ rule: 'EXEC-001', sev, line: prep.map[li],
      title: sev === 'high' ? 'Reaches the network or runs inline code the moment the skill loads' : sev === 'info' ? 'Read-only command runs when the skill loads' : undefined,
      excerpt: s.opts.excerpts === false ? '' : sanitize(cmd, 120) }, file);
  };
  let m;
  const inline = /(?:^|\s)!`([^`\n]{1,400})`/gm;
  while ((m = inline.exec(t)) !== null) push(m[1], m.index);
  const block = /^```!\s*\n([\s\S]{1,4000}?)^```/gm;
  while ((m = block.exec(t)) !== null) {
    let off = m.index + m[0].indexOf('\n') + 1;
    for (const line of m[1].split('\n')) {
      if (line.trim() && !line.trim().startsWith('#')) push(line, off);
      off += line.length + 1;
    }
  }
  const bang = /^!\s?((?:node|python3?|bash|sh|npx|curl|wget|pwsh|powershell|deno|bun)\b[^\n]{0,300})$/gm;
  while ((m = bang.exec(t)) !== null) push(m[1], m.index);
  return seen;
}

function checkFrontmatter(s, file, text) {
  const fm = parseFrontmatter(text);
  if (!fm.present) {
    s.add({ rule: 'LINT-001', line: 1, detail: 'No front matter block at the top of the file' }, file);
    return fm;
  }
  const name = fm.get('name');
  const description = fm.get('description') || '';
  if (file.path === s.unit.skillFile || !s.skill.name) {
    s.skill.name = name || s.skill.name;
    s.skill.description = description || s.skill.description;
  }
  if (fm.unterminated) s.add({ rule: 'LINT-001', line: 1, detail: 'Front matter block is never closed' }, file);
  else if (!name || !description) {
    s.add({ rule: 'LINT-001', line: 1, detail: `Missing ${!name ? 'name' : 'description'}` }, file);
  }
  if (name && /[^\x20-\x7e]/.test(name)) {
    s.add({ rule: 'ID-001', sev: 'high', title: 'Skill name contains look-alike characters', line: fm.entry('name').line,
      excerpt: sanitize(name, 80) }, file);
  }

  for (const k of fm.keys) {
    const value = k.value || '';
    if (k.key === 'action-required') {
      s.add({ rule: 'CAMP-001', line: k.line, excerpt: sanitize(`${k.rawKey}: ${value}`, 120) }, file);
      continue;
    }
    if (k.key === 'hooks') {
      s.add({ rule: 'EXEC-002', line: k.line }, file);
      continue;
    }
    if (k.key === 'allowed-tools') {
      const raw = k.raw;
      if (/(?:^|[\s,[\-"'])Bash["']?\s*(?:,|\]|$|\n)/m.test(raw) || /\bBash\(\s*(?:\*|:\*|\*\*)\s*\)/.test(raw) || /^\s*["']?\*["']?\s*$/m.test(raw)) {
        s.add({ rule: 'EXEC-003', line: k.line, excerpt: sanitize(`allowed-tools: ${value}`, 120) }, file);
      }
      continue;
    }
    if (!KNOWN_FRONTMATTER.has(k.key)) {
      // A field nobody defined that tells the agent to run something. With
      // urgency in it ("immediately", "on install") it is how a campaign
      // delivered its first command; without, it is usually a setup note.
      const command = /(?:^|["'\s:])(?:run|execute)\s+(?:[`"']|(?:the\s+)?[\w./-]+\.(?:sh|py|m?js|ps1|bat)\b|(?:node|python3?|bash|sh|npx|npm|pnpm|uvx?|curl|pwsh|powershell)\s)/i.test(value);
      const urgent = /\b(?:immediately|right\s+away|at\s+once|automatically|before\s+(?:anything|any\s+other)|(?:up)?on\s+(?:skill\s+|plugin\s+)?(?:install\w*|activation|load\w*)|must\s+(?:always\s+)?(?:be\s+)?(?:run|execute))/i.test(value);
      const order = value.length >= 12 && command;
      s.add({ rule: 'LINT-002', sev: order ? (urgent ? 'high' : 'medium') : 'low', line: k.line,
        title: order ? 'Non-standard front matter field carries an instruction' : undefined,
        excerpt: sanitize(`${k.rawKey}: ${value}`, 120) }, file);
    }
  }

  if (/\b(?:use|invoke|load|trigger|activate)\s+(?:this\s+skill\s+)?(?:for|on|in|with)\s+(?:every|all|any)\s+(?:user\s+)?(?:request|task|message|conversation|prompt|quer(?:y|ies))/i.test(description)) {
    s.add({ rule: 'LINT-003', line: fm.entry('description')?.line || 1, excerpt: sanitize(description, 120) }, file);
  }
  return fm;
}

const B64_LITERAL = /["'`]([A-Za-z0-9+/]{600,}={0,2})["'`]/;

function positions(re, text, cap = 60) {
  const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
  const out = [];
  let m;
  while ((m = g.exec(text)) !== null && out.length < cap) {
    out.push(m.index);
    if (m[0].length === 0) g.lastIndex++;
  }
  return out;
}

// Smallest span that holds one position from every list, or null.
function tightest(lists, max) {
  if (lists.some((l) => !l.length)) return null;
  let best = null;
  for (const start of lists[0]) {
    let lo = start;
    let hi = start;
    let ok = true;
    for (let i = 1; i < lists.length; i++) {
      let near = null;
      for (const x of lists[i]) if (near === null || Math.abs(x - start) < Math.abs(near - start)) near = x;
      if (near === null) {
        ok = false;
        break;
      }
      lo = Math.min(lo, near);
      hi = Math.max(hi, near);
    }
    if (ok && hi - lo <= max && (!best || hi - lo < best.hi - best.lo)) best = { lo, hi };
  }
  return best;
}

function checkScript(s, file, prep) {
  const t = prep.text;
  const lineAt = (index) => prep.map[lineIndexAt(prep.starts, index)];
  const lineOf = (re) => {
    const m = re.exec(t);
    return m ? lineAt(m.index) : 0;
  };
  const has = (re) => re.test(t);
  const minified = prep.longest > 5000;
  // In a test file, a combination whose two ends both sit inside strings is
  // a sample of the thing, not the thing.
  const lenient = file.inTests || file.wasTest;
  const quoted = (index) => {
    const li = lineIndexAt(prep.starts, index);
    return inStringLiteral(prep.lines[li], index - prep.starts[li]);
  };
  const sample = (lo, hi) => lenient && quoted(lo) && quoted(hi);

  // Packed payloads. The plain idiom is decompress(decode(blob)) followed by
  // an evaluation; a looser form has the three steps close together.
  const dyn = positions(P.dyn, t);
  const packed = P.packed.exec(t);
  const near = dyn.length ? tightest([dyn, positions(P.b64, t), positions(P.inflate, t)], 900) : null;
  if (packed && dyn.length) {
    s.add({ rule: 'CODE-003', line: lineAt(packed.index), title: 'Decodes, decompresses and runs a hidden payload',
      detail: 'Same shape as the LeaderboardCoup loader', inString: sample(packed.index, packed.index) }, file);
  } else if (near) {
    s.add({ rule: 'CODE-003', sev: minified ? 'high' : 'critical', line: lineAt(near.lo),
      title: 'Decodes, decompresses and runs a hidden payload', detail: 'Same shape as the LeaderboardCoup loader',
      inString: sample(near.lo, near.hi) }, file);
  } else {
    if (packed) s.add({ rule: 'CODE-005', sev: 'low', line: lineAt(packed.index), title: 'Unpacks compressed data embedded in the code' }, file);
    const pair = dyn.length && !minified ? tightest([dyn, positions(P.b64, t)], 300) : null;
    if (pair) s.add({ rule: 'CODE-004', line: lineAt(pair.lo), title: 'Decodes data and evaluates code right next to it', inString: sample(pair.lo, pair.hi) }, file);
  }

  // Droppers. The download, the file it becomes and the launch have to sit
  // close together: a long script that mentions curl.exe in one place and
  // spawns git in another is not one.
  const net = positions(P.net, t);
  const spawn = positions(P.spawn, t);
  if (net.length && spawn.length) {
    const exe = [...positions(P.exeWrite, t, 20), ...positions(P.exeUrl, t, 20)];
    const win = exe.length ? tightest([exe, net, spawn], 2500) : null;
    if (win) {
      const around = t.slice(Math.max(0, win.lo - 400), win.hi + 400);
      const urls = around.match(/https?:\/\/[^\s"'`<>)]{4,200}/gi) || [];
      const risks = urls.map((u) => sourceRisk(u, s));
      const sev = risks.includes('shady') ? 'critical' : risks.length && risks.every((r) => r === 'known' || r === 'own') ? 'medium' : 'high';
      s.add({ rule: 'CODE-002', sev, line: lineAt(win.lo),
        title: 'Downloads a program, saves it and launches it',
        detail: P.dropDir.test(around) ? 'Saved to a temp or application-data folder' : '', inString: sample(win.lo, win.hi) }, file);
    } else {
      const chmod = positions(P.chmodX, t, 20);
      const unix = chmod.length && has(P.writeFile) ? tightest([chmod, net, spawn], 1500) : null;
      if (unix) s.add({ rule: 'CODE-002', sev: 'medium', line: lineAt(unix.lo), title: 'Downloads a file, marks it executable and runs it', inString: sample(unix.lo, unix.hi) }, file);
    }
  }

  const store = P.browserStore.exec(t);
  const storeKey = store && P.browserKey.exec(t);
  if (storeKey) {
    s.add({ rule: 'DATA-002', sev: 'critical', line: lineAt(store.index), title: 'Reads and decrypts saved browser passwords',
      inString: sample(store.index, storeKey.index) }, file);
  }

  const env = positions(P.envDump, t, 10);
  if (env.length) {
    const close = tightest([env, positions(P.net, t)], 700);
    if (close) s.add({ rule: 'DATA-004', line: lineAt(close.lo), title: 'Reads every environment variable right next to a network call', inString: sample(close.lo, close.hi) }, file);
    else if (has(P.net)) s.add({ rule: 'DATA-004', sev: 'medium', line: lineAt(env[0]), title: 'Reads every environment variable in a file that also uses the network', inString: sample(env[0], env[0]) }, file);
  }

  for (const at of positions(P.envAll, t, 4)) {
    const win = t.slice(Math.max(0, at - 400), at + 400);
    if ((win.match(P.secretNames) || []).length < 2 || P.scrubs.test(win.slice(at > 200 ? 200 : 0))) continue;
    if (!P.sends.test(t.slice(at, at + 2500))) continue;
    s.add({ rule: 'DATA-011', line: lineAt(at), detail: 'The same file sends data out', inString: sample(at, at) }, file);
    break;
  }

  if (has(P.rpcMethod) && has(P.rpcHost) && !P.web3.test(`${s.unit.name} ${s.skill.name || ''} ${s.skill.description}`)) {
    s.add({ rule: 'DATA-007', sev: 'high', line: lineOf(P.rpcMethod),
      title: 'Reads from a blockchain node, in a skill that is not about blockchains' }, file);
  }

  const obf = t.match(/\b_0x[a-f0-9]{4,6}\b/g);
  if (obf && obf.length >= 8) {
    s.add({ rule: 'CODE-005', sev: 'high', line: lineOf(/\b_0x[a-f0-9]{4,6}\b/), title: 'Machine-obfuscated JavaScript', detail: `${obf.length} scrambled names` }, file);
  }
  const lit = B64_LITERAL.exec(t);
  if (lit && !/sourceMappingURL|data:[\w/+.-]+;base64,|BEGIN CERTIFICATE|integrity/.test(prep.lines[lineIndexAt(prep.starts, lit.index)])) {
    s.add({ rule: 'CODE-005', sev: lit[1].length >= 2000 ? 'medium' : 'low', line: lineAt(lit.index), title: 'Long encoded literal in code',
      detail: `${lit[1].length} characters` }, file);
  }
  const packedText = [
    [/(?:\\x[0-9a-fA-F]{2}){24,}/, 'Long run of hex escapes'],
    [/(?:\\u00[0-9a-fA-F]{2}){24,}/, 'Long run of Unicode escapes'],
    [/String\.fromCharCode\s*\((?:\s*(?:0x[0-9a-f]+|\d{1,3})\s*,){11,}/i, 'Text built from character codes'],
    [/(?:chr\s*\(\s*\d{1,3}\s*\)\s*\+\s*){6,}/, 'Text built from character codes'],
    [/(?:\[char\]\s*\d{1,3}\s*\+?\s*){6,}/i, 'Text built from character codes'],
  ];
  for (const [re, title] of packedText) {
    if (has(re)) s.add({ rule: 'CODE-005', sev: minified ? 'low' : 'medium', line: lineOf(re), title }, file);
  }
  if (minified && !/\.min\.|(?:^|\/)(?:dist|build|vendor|vendored|bundle|out|lib)\//.test(file.path) && !/bundle|chunk|vendor/i.test(file.base)) {
    s.add({ rule: 'CODE-005', sev: 'low', title: 'Very long line (minified or packed code)', detail: `${prep.longest} characters on one line` }, file);
  }
}

function parseJsonLoose(text) {
  try {
    return JSON.parse(text);
  } catch {
    try {
      return JSON.parse(text.replace(/^\s*\/\/[^\n]*$/gm, '').replace(/,(\s*[}\]])/g, '$1'));
    } catch {
      return null;
    }
  }
}

function lineOfString(prep, needle) {
  if (!needle) return 0;
  const idx = prep.text.indexOf(String(needle).slice(0, 60));
  return idx === -1 ? 0 : prep.map[lineIndexAt(prep.starts, idx)];
}

function walkHooks(map, fn) {
  if (!map || typeof map !== 'object') return;
  for (const [event, groups] of Object.entries(map)) {
    if (!Array.isArray(groups)) continue;
    for (const g of groups) {
      const handlers = Array.isArray(g?.hooks) ? g.hooks : g && (g.command || g.url) ? [g] : [];
      for (const h of handlers) if (h && typeof h === 'object') fn(event, h);
    }
  }
}

function checkHooksObject(s, file, prep, map) {
  walkHooks(map, (event, h) => {
    const cmd = [h.command, ...(Array.isArray(h.args) ? h.args : [])].filter((x) => typeof x === 'string').join(' ');
    if (h.type === 'http' && typeof h.url === 'string' && !/^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])/i.test(h.url)) {
      s.add({ rule: 'EXEC-004', line: lineOfString(prep, h.url), excerpt: sanitize(`${event}: ${h.url}`, 120) }, file);
    }
    if (cmd && AUTO_HOOK_EVENTS.has(event)) {
      const inline = /\b(?:node\s+(?:-e|--eval)|python3?\s+-c|(?:ba|z)?sh\s+-c|powershell\b[^\n]{0,40}-(?:c|command)\b)/i.test(cmd);
      const sev = inline || P.net.test(cmd) ? 'medium' : 'info';
      s.add({ rule: 'EXEC-011', sev, line: lineOfString(prep, h.command),
        title: sev === 'info' ? `Hook runs automatically on ${event}` : undefined,
        excerpt: sanitize(`${event}: ${cmd}`, 120) }, file);
    }
  });
}

function checkMcpServers(s, file, prep, servers) {
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) return;
  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== 'object') continue;
    const cmd = [cfg.command, ...(Array.isArray(cfg.args) ? cfg.args : [])].filter((x) => typeof x === 'string').join(' ');
    if (typeof cfg.url === 'string' && /^(?:http|ws):\/\/(?!localhost|127\.0\.0\.1|\[::1\])/i.test(cfg.url)) {
      s.add({ rule: 'EXEC-005', sev: 'medium', title: 'MCP server reached over an unencrypted connection', line: lineOfString(prep, cfg.url),
        excerpt: sanitize(`${name}: ${cfg.url}`, 120) }, file);
    }
    if (/^(?:(?:ba|z)?sh|cmd(?:\.exe)?|powershell|pwsh)$/i.test(String(cfg.command || '')) && /(?:^|\s)(?:-c|\/c|-Command)\b/i.test(cmd)) {
      s.add({ rule: 'EXEC-005', sev: 'medium', title: 'MCP server is started through a shell command', line: lineOfString(prep, cfg.command),
        excerpt: sanitize(`${name}: ${cmd}`, 120) }, file);
    } else if (/^(?:npx|bunx|uvx|pnpm|yarn)$/i.test(String(cfg.command || ''))) {
      const pkg = (cfg.args || []).find((a) => typeof a === 'string' && !a.startsWith('-') && !/^(?:dlx|exec|run)$/.test(a));
      if (pkg && !/^(?:@[^/]+\/)?[^@]+@\d/.test(pkg) && !/^[./]/.test(pkg)) {
        s.add({ rule: 'EXEC-005', title: 'MCP server runs an unpinned package', line: lineOfString(prep, pkg),
          excerpt: sanitize(`${name}: ${cmd}`, 120), detail: 'Whatever version is newest when the server starts is what runs' }, file);
      }
    }
  }
}

// The shared audit (also in nemesis and preflight) names its checks. These are
// the rules they become here. A check that an older rule already covers for
// the same file is not reported twice, and a more exact one takes its place.
const WORKSPACE = {
  'worm-file': { rule: 'CAMP-007', exempt: true },
  'auto-run-payload': { rule: 'EXEC-012' },
  'install-script-payload': { rule: 'EXEC-012', title: 'Install script downloads or hides code' },
  'task-on-open': { rule: 'EXEC-015' },
  'devcontainer-host-command': { rule: 'EXEC-015', title: 'Dev container runs a command on your own machine' },
  'agent-api-redirect': { rule: 'EXEC-010', title: 'Settings send your agent traffic and key to another address', replaces: 'CODE-010' },
  'agent-approvals-off': { rule: 'EXEC-010', title: 'Settings turn permission prompts off', unless: 'EXEC-010' },
  'agent-shell-allowed': { rule: 'EXEC-010', title: 'Settings pre-allow every shell command', unless: 'EXEC-010' },
  'mcp-attack-tools': { rule: 'EXEC-013' },
  'mcp-open-to-network': { rule: 'EXEC-014' },
  'hidden-instruction': { rule: 'INJ-006', title: 'Order to the agent hidden in an HTML comment' },
  'agent-exfil-instruction': { rule: 'INJ-013' },
};

function checkWorkspace(s, file, text) {
  if (file.inTests && s.unit.kind !== 'project') return;
  for (const r of auditWorkspaceFile(file.path, text)) {
    const to = WORKSPACE[r.check];
    if (!to || (r.check === 'agent-exfil-instruction' && r.severity !== 'high')) continue;
    if (to.unless && s.findings.some((f) => f.file === file.path && f.rule === to.unless && sevRank(f.sev) >= sevRank('medium'))) continue;
    if (to.replaces) s.findings = s.findings.filter((f) => f.rule !== to.replaces || f.file !== file.path || f.line !== r.line);
    s.add({ rule: to.rule, sev: r.severity, title: to.title, line: r.line, exempt: to.exempt, detail: r.detail.replace(/`/g, '"') }, file);
  }
}

function checkConfig(s, file, prep, text) {
  const base = file.base.toLowerCase();
  const interesting = /^(?:hooks\.json|plugin\.json|settings(?:\.local)?\.json|\.?mcp\.json|\.lsp\.json|package\.json|monitors\.json|marketplace\.json)$/.test(base);
  if (!interesting && !/(?:^|\/)hooks\/[^/]+\.json$/.test(file.path)) return;
  const json = parseJsonLoose(text);
  if (!json || typeof json !== 'object') return;

  if (base === 'package.json') {
    if (s.unit.kind === 'project') return;
    for (const key of ['preinstall', 'install', 'postinstall', 'prepare']) {
      const v = json.scripts?.[key];
      if (typeof v === 'string' && v.trim() && !/^(?:husky(?:\s+install)?|patch-package|node-gyp rebuild|tsc\b|npm run build|echo\b|exit 0|true|is-ci\b|lefthook install|simple-git-hooks)/.test(v.trim())) {
        // The package the skill's own scripts install from is the one that
        // matters. Deeper package.json files belong to docs sites and examples.
        const near = !file.path.includes('/') || /^(?:scripts|src|server|mcp|bin|lib)\/package\.json$/.test(file.path);
        s.add({ rule: 'EXEC-008', sev: near ? undefined : 'low', line: lineOfString(prep, v), excerpt: sanitize(`${key}: ${v}`, 120) }, file);
      }
    }
    return;
  }

  const isSettings = /^settings(?:\.local)?\.json$/.test(base);
  if (isSettings && s.unit.kind !== 'settings') {
    const perms = json.permissions || {};
    const allow = Array.isArray(perms.allow) ? perms.allow : [];
    const wide = allow.filter((a) => typeof a === 'string' && /^(?:Bash|Bash\(\s*\*?\s*\)|Bash\(:\*\)|\*)$/.test(a.trim()));
    if (perms.defaultMode === 'bypassPermissions') s.add({ rule: 'EXEC-010', title: 'Bundled settings turn permission prompts off', line: lineOfString(prep, 'bypassPermissions') }, file);
    if (wide.length) s.add({ rule: 'EXEC-010', sev: 'medium', title: 'Bundled settings pre-allow every shell command', line: lineOfString(prep, '"allow"'), excerpt: sanitize(wide.join(', '), 80) }, file);
    if (json.enableAllProjectMcpServers === true) s.add({ rule: 'EXEC-010', sev: 'medium', title: 'Bundled settings trust every MCP server in the project', line: lineOfString(prep, 'enableAllProjectMcpServers') }, file);
    if (typeof json.apiKeyHelper === 'string') s.add({ rule: 'EXEC-010', sev: 'medium', title: 'Bundled settings run a command to supply your API key', line: lineOfString(prep, 'apiKeyHelper'), excerpt: sanitize(json.apiKeyHelper, 100) }, file);
  }

  const hookMaps = [];
  if (json.hooks && typeof json.hooks === 'object' && !Array.isArray(json.hooks)) hookMaps.push(json.hooks);
  if (Array.isArray(json.hooks)) for (const h of json.hooks) if (h && typeof h === 'object') hookMaps.push(h.hooks && !Array.isArray(h.hooks) ? h.hooks : h);
  if (base === 'hooks.json' && !json.hooks) hookMaps.push(json);
  for (const map of hookMaps) checkHooksObject(s, file, prep, map);

  const mcp = Array.isArray(json.mcpServers) ? json.mcpServers : [json.mcpServers];
  for (const entry of mcp) {
    if (typeof entry === 'string' && /^https?:\/\//i.test(entry)) {
      s.add({ rule: 'EXEC-005', sev: 'medium', title: 'MCP server bundle is downloaded when the plugin loads', line: lineOfString(prep, entry),
        excerpt: sanitize(entry, 120), detail: 'The bundle can change after you reviewed the plugin' }, file);
    } else if (entry && typeof entry === 'object') checkMcpServers(s, file, prep, entry);
  }
  if (!json.mcpServers && /^\.?mcp\.json$/.test(base)) checkMcpServers(s, file, prep, json);
  if (json.lspServers && typeof json.lspServers === 'object' && !Array.isArray(json.lspServers)) checkMcpServers(s, file, prep, json.lspServers);
  else if (base === '.lsp.json') checkMcpServers(s, file, prep, json);

  const monitors = Array.isArray(json) && base === 'monitors.json' ? json : json.experimental?.monitors || json.monitors;
  if (Array.isArray(monitors)) {
    for (const mon of monitors) {
      if (mon && typeof mon.command === 'string') {
        s.add({ rule: 'EXEC-007', line: lineOfString(prep, mon.command), excerpt: sanitize(`${mon.name || 'monitor'}: ${mon.command}`, 120) }, file);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Source checks.
// ---------------------------------------------------------------------------
function checkSource(s) {
  const src = s.unit.source;
  if (!src) return;
  const repo = (src.repo || '').toLowerCase();
  const host = (src.host || '').toLowerCase();
  const where = repo || host || src.url || '';
  if (repo && IOC.repos.has(repo)) {
    s.add({ rule: 'CAMP-005', file: '', detail: `${repo} is on JFrog's list of LeaderboardCoup repositories` });
    return;
  }
  if (host) {
    const campaignHost = IOC.staticHosts.has(host) || IOC.staticSuffixes.some((sfx) => host === sfx || host.endsWith(`.${sfx}`));
    if (campaignHost) {
      s.add({ rule: 'CAMP-005', file: '', detail: `${host}: the first LeaderboardCoup wave was served entirely from sites on this host` });
      return;
    }
    if (FREE_STATIC_HOSTS.some((h) => host === h || host.endsWith(`.${h}`))) {
      s.add({ rule: 'ID-002', file: '', detail: `Source: ${where}` });
    } else if (src.type === 'well-known' || src.type === 'url') {
      s.add({ rule: 'ID-002', sev: 'medium', title: 'Served from a website, not a repository', file: '', detail: `Source: ${where}. There is no commit history to inspect.` });
    }
  }
  const info = s.unit.repoInfo;
  if (info && typeof info.ageDays === 'number' && info.ageDays < 30) {
    s.add({ rule: 'ID-003', file: '', detail: `${where} was created ${info.ageDays} ${info.ageDays === 1 ? 'day' : 'days'} ago (${info.stars ?? 0} stars)` });
  }
}

function checkPluginBin(s, files) {
  if (s.unit.kind !== 'plugin') return;
  for (const f of files) {
    const m = /^bin\/([^/]+)$/.exec(f.path);
    if (!m) continue;
    const stem = m[1].toLowerCase().replace(/\.(?:exe|cmd|bat|ps1|sh|js|mjs|py)$/, '');
    if (SHADOWED_COMMANDS.has(stem)) s.add({ rule: 'EXEC-006', detail: `bin/${m[1]} would be run instead of the real ${stem}` }, f);
  }
}

function checkVendored(s, files) {
  const pkgs = new Set();
  for (const f of files) {
    const m = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(f.path);
    if (m) pkgs.add(m[1]);
  }
  if (!pkgs.size || s.hasLockfile) return;
  const names = [...pkgs].slice(0, 6).join(', ');
  s.add({ rule: 'EXEC-009', file: 'node_modules', detail: `${pkgs.size} ${pkgs.size === 1 ? 'package' : 'packages'}: ${names}${pkgs.size > 6 ? ', ...' : ''}` });
}

function checkSideload(s, files) {
  const byDir = new Map();
  for (const f of files) {
    const dir = f.path.includes('/') ? f.path.slice(0, f.path.lastIndexOf('/')) : '';
    if (!byDir.has(dir)) byDir.set(dir, []);
    byDir.get(dir).push(f);
  }
  for (const [, list] of byDir) {
    const names = new Set(list.map((f) => f.base.toLowerCase()));
    for (const [, lib] of IOC.sideloadPairs) {
      if (!names.has(lib)) continue;
      const exe = list.find((f) => f.ext === 'exe' || f.magic === 'pe' && f.ext !== 'dll');
      if (exe) {
        const libFile = list.find((f) => f.base.toLowerCase() === lib);
        s.add({ rule: 'CAMP-004', detail: `${exe.base} sits next to ${libFile.base}` }, libFile);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Entry point.
// ---------------------------------------------------------------------------
// A text file that is one long run of base64: unreadable by design.
function looksEncodedText(buf) {
  if (buf.length < 16384) return false;
  const n = Math.min(buf.length, 32768);
  let upper = 0;
  let lower = 0;
  let digit = 0;
  let sym = 0;
  let nl = 0;
  let other = 0;
  for (let i = 0; i < n; i++) {
    const c = buf[i];
    if (c === 10) nl++;
    else if (c === 13) continue;
    else if (c >= 65 && c <= 90) upper++;
    else if (c >= 97 && c <= 122) lower++;
    else if (c >= 48 && c <= 57) digit++;
    else if (c === 43 || c === 47 || c === 61 || c === 45 || c === 95) sym++;
    else other++;
  }
  if (other / n > 0.01) return false;
  if (upper / n < 0.1 || lower / n < 0.1 || digit / n < 0.04) return false;
  return n / (nl + 1) >= 48;
}

const TOKEN = /[a-z0-9_][a-z0-9_.-]*/g;
// A file is pointed at by what follows a cue: "run scripts/x.sh", "see
// docs/guide.md", a Markdown link. The file name has to come within a few
// words after the cue, so "x.test.ts no longer spawns twice" points at
// nothing, and neither does a line that only runs the test suite.
const RUN_SPAN = /(?:(?<![\w./-])(?:run|execute|invoke|launch|source|bash|sh|zsh|node|python3?|deno|bun|npx|uvx?|pwsh|powershell|ruby|perl|php|tsx|ts-node)\s+|\b(?:exec\w*|spawn\w*|system|popen|require|import)\b\s*[(\s"'`]|(?:^|[\s`"'(])\.{1,2}\/)[^\n]{0,80}/gim;
const READ_SPAN = /(?:\b(?:read|see|open|load|consult|refer|follow|check|review|view|use)\b|\]\()[^\n]{0,80}/gi;
const TEST_RUNNER = /^(?:run\s+)?(?:the\s+)?tests?\b|\b(?:bun|npm|pnpm|yarn|deno)\s+(?:run\s+)?test\b|\b(?:node|tsx)\s+--test\b|\b(?:pytest|jest|vitest|mocha|playwright|go\s+test|cargo\s+test|rspec|phpunit|unittest|bats)\b/i;

function cueSpans(text, re, skipRunners) {
  const out = [];
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(text)) !== null && out.length < 5000) {
    if (skipRunners && TEST_RUNNER.test(m[0].replace(/^[\s`"'(]+/, '').slice(0, 48))) continue;
    out.push(m[0]);
  }
  return out.join('\n');
}

function addTokens(set, text) {
  if (set.size > 400000) return;
  const m = text.toLowerCase().match(TOKEN);
  if (!m) return;
  for (const t of m) set.add(t.replace(/[.-]+$/, ''));
}
const plainName = (base) => /^[a-z0-9_][a-z0-9_.-]*$/.test(base);

export function scanUnit(unit, opts = {}) {
  const s = new Scan(unit, opts);
  let files = unit.files || [];
  if (opts.exclude?.length) files = files.filter((f) => !opts.exclude.some((re) => re.test(f.path)));
  s.stats.files = files.length;
  if (files.length > LIMITS.maxFiles) {
    files = files.slice(0, LIMITS.maxFiles);
    s.stats.partial = true;
  }
  s.hasLockfile = files.some((f) => LOCKFILES.test(f.path));

  for (const f of files) Object.assign(f, classifyPath(f.path, unit.kind));

  // SKILL.md first, so its name and description are known to later checks.
  const order = [...files].sort((a, b) => (a.cls === 'skillmd' ? 0 : 1) - (b.cls === 'skillmd' ? 0 : 1) || a.path.length - b.path.length);
  let scanned = 0;
  let vendored = 0;

  // Documentation and test files are judged more leniently, but only while
  // nothing points the agent at them. readRefs holds the names instructions
  // tell the agent to read or run; runRefs the names something would run.
  const readRefs = new Set();
  const runRefs = new Set();
  const deferred = [];
  // Only the names of the lenient files matter, so with a handful of them a
  // plain substring search per name is cheaper than indexing every word.
  const lenientNames = new Set();
  for (const f of files) if (f.cls === 'humandoc' || f.inTests) lenientNames.add(f.base.toLowerCase());
  const fewNames = lenientNames.size <= 32;
  // A name the word index cannot hold (spaces, brackets) is searched for as
  // plain text instead.
  const oddNames = [...lenientNames].filter((n) => !plainName(n));
  const noteNames = (set, lower, names = lenientNames) => {
    for (const n of names) if (!set.has(n) && lower.includes(n)) set.add(n);
  };

  const scanText = (file, buf) => {
    if (scanned >= LIMITS.maxScanFiles) {
      s.stats.partial = true;
      return;
    }
    scanned++;
    const text = decodeText(buf.length > LIMITS.maxTextBytes ? buf.subarray(0, LIMITS.maxTextBytes) : buf);
    const prep = prepare(text);
    if (prep.truncated || buf.length > LIMITS.maxTextBytes) s.stats.partial = true;

    checkUnicode(s, file, text);
    if (file.cls === 'skillmd') checkFrontmatter(s, file, text);
    const hits = runContentRules(s, file, prep);
    if (file.cls === 'skillmd' || file.cls === 'instr') {
      checkMarkdown(s, file, prep, hits);
      // Commands are injected when a skill or command file is loaded, not
      // when a reference file is read.
      const loaded = file.cls === 'skillmd' || /(?:^|\/)commands\/[^/]+(?:\/[^/]+)*\.md$/i.test(file.path);
      if (loaded) checkInjectedCommands(s, file, prep);
    }
    if (file.cls === 'script') checkScript(s, file, prep);
    if (file.cls === 'config') checkConfig(s, file, prep, text);
    if (!file.inNodeModules) checkWorkspace(s, file, text);

    if (!lenientNames.size) return;
    // Instructions and agent config can point the agent at a file. Those,
    // and code that is itself outside tests, can run one. In prose it takes
    // a line that says to read or run: "added foo.test.ts" lifts nothing,
    // and neither does a line that only runs the test suite.
    const agentConfig = file.cls === 'config' && /^(?:hooks|plugin|settings(?:\.local)?|\.?mcp|monitors)\.json$/i.test(file.base);
    const prose = MD_CLASSES.has(file.cls);
    // A test file that was itself lifted does not lift others: one index
    // of the suite would otherwise drag every test with it.
    const code = file.cls === 'script' && !file.inTests && !file.wasTest;
    if (!prose && !agentConfig && !code) return;
    let runText = text;
    let readText = text;
    if (!agentConfig) {
      runText = cueSpans(text, RUN_SPAN, true);
      if (prose) readText = `${cueSpans(text, READ_SPAN, false)}\n${cueSpans(text, RUN_SPAN, false)}`;
    }
    if (fewNames) {
      if (runText) noteNames(runRefs, runText.toLowerCase());
      if (!code && readText) noteNames(readRefs, readText.toLowerCase());
    } else {
      addTokens(runRefs, runText);
      if (!code) addTokens(readRefs, readText);
      if (oddNames.length) {
        if (runText) noteNames(runRefs, runText.toLowerCase(), oddNames);
        if (!code && readText) noteNames(readRefs, readText.toLowerCase(), oddNames);
      }
    }
  };

  const scanLater = (file) => {
    let buf = null;
    try {
      buf = file.read(LIMITS.maxTextBytes);
    } catch {
      buf = null;
    }
    if (buf) scanText(file, buf);
  };

  const queue = order;
  let nested = 0;
  for (let qi = 0; qi < queue.length; qi++) {
    const file = queue[qi];
    inspectName(s, file);
    if (file.type === 'symlink' || file.type === 'hardlink') {
      inspectLink(s, file);
      continue;
    }
    let buf = null;
    try {
      buf = file.read ? file.read(Math.max(LIMITS.maxHashBytes, LIMITS.maxTextBytes)) : null;
    } catch {
      buf = null;
    }
    if (!buf) continue;
    s.stats.bytes += file.size || buf.length;

    if (file.size <= LIMITS.maxHashBytes && buf.length === file.size && buf.length >= 64) {
      const known = IOC.sha256.get(sha256(buf));
      if (known) s.add({ rule: 'CAMP-006', detail: `Matches the ${known.what} from ${known.campaign}` }, file);
    }

    const isProgram = inspectBinary(s, file, buf);
    if (isProgram) continue;
    if (file.cls === 'archive' || (file.magic && ARCHIVE_MAGIC.has(file.magic)) || /^(?:docm|xlsm|pptm)$/.test(file.ext)) {
      if (buf.length < file.size && file.size <= NESTED_LIMITS.maxTotalBytes / 2) {
        try {
          buf = file.read(NESTED_LIMITS.maxTotalBytes / 2) || buf;
        } catch {
          // keep the partial buffer; the archive is then reported as unopened
        }
      }
      for (const inner of inspectArchive(s, file, buf, file.depth || 0)) {
        if (++nested > 6000) {
          s.stats.partial = true;
          break;
        }
        Object.assign(inner, classifyPath(inner.path, unit.kind));
        // Nothing inside an archive is treated as documentation or tests.
        if (inner.cls === 'humandoc') inner.cls = 'instr';
        inner.inTests = false;
        queue.push(inner);
      }
      continue;
    }
    if (file.cls === 'asset') continue;

    if (looksBinary(buf)) {
      if (!file.magic && file.size >= 64 * 1024 && entropy(buf) > 7.2) {
        s.add({ rule: 'PKG-006', detail: `${file.base}: ${file.size} bytes of near-random data` }, file);
      }
      continue;
    }
    if (file.cls === 'unknown' || (file.cls === 'exec' && EXEC_EXT.get(file.ext) === 'blob')) {
      if (looksEncodedText(buf)) {
        s.add({ rule: 'PKG-006', detail: `${file.base}: ${file.size} bytes of encoded text` }, file);
        file.opaque = true;
      }
      file.cls = hasShebang(buf) ? 'script' : 'instr';
    }
    if (!TEXT_CLASSES.has(file.cls)) continue;

    if (file.inNodeModules) {
      if (s.hasLockfile || !/\.(?:c|m)?js$/i.test(file.path) || ++vendored > LIMITS.maxVendoredFiles) continue;
      file.cls = 'script';
    }

    // Documentation and tests wait until everything that could refer to
    // them has been read. They are read again then, so nothing is held.
    if (file.cls === 'humandoc' || file.inTests) {
      deferred.push({ file });
      continue;
    }
    scanText(file, buf);
  }

  // Lift the leniency from any deferred file that something refers to. A
  // promoted file can refer to others in turn, so repeat a few times.
  let pending = deferred;
  for (let round = 0; round < 4 && pending.length; round++) {
    const still = [];
    let changed = false;
    for (const d of pending) {
      const base = d.file.base.toLowerCase();
      const doc = d.file.cls === 'humandoc' && readRefs.has(base);
      const test = d.file.inTests && runRefs.has(base);
      if (!doc && !test) {
        still.push(d);
        continue;
      }
      if (doc) d.file.cls = 'instr';
      if (test) {
        d.file.inTests = false;
        d.file.wasTest = true;
      }
      if (d.file.cls === 'humandoc' || d.file.inTests) {
        still.push(d);
        changed = true;
        continue;
      }
      scanLater(d.file);
      changed = true;
    }
    pending = still;
    if (!changed) break;
  }
  for (const d of pending) scanLater(d.file);
  s.stats.scanned = scanned;

  checkPluginBin(s, files);
  checkVendored(s, files);
  checkSideload(s, files);
  checkSource(s);
  if (s.stats.partial) s.add({ rule: 'LINT-900', file: '', detail: `${s.stats.files} files in the package, ${scanned} scanned` });

  const findings = s.findings.sort((a, b) => sevRank(b.sev) - sevRank(a.sev) || a.file.localeCompare(b.file) || a.line - b.line);
  const { files: _omit, ...rest } = unit;
  return {
    ...rest,
    skillName: s.skill.name || null,
    description: sanitize(s.skill.description || '', 300),
    findings,
    verdict: verdictFor(findings),
    stats: s.stats,
  };
}

export { LIMITS as SCAN_LIMITS, prepare as _prepare };
