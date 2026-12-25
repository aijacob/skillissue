// Shared helpers. No dependencies.
import { createHash } from 'node:crypto';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
export const sevRank = (s) => SEVERITIES.indexOf(s);
export const maxSev = (a, b) => (sevRank(a) >= sevRank(b) ? a : b);
export const minSev = (a, b) => (sevRank(a) <= sevRank(b) ? a : b);

export const VERDICTS = ['clean', 'review', 'risky', 'dangerous'];

export function verdictFor(findings) {
  let top = -1;
  for (const f of findings) top = Math.max(top, sevRank(f.sev));
  if (top >= sevRank('critical')) return 'dangerous';
  if (top >= sevRank('high')) return 'risky';
  if (top >= sevRank('medium')) return 'review';
  return 'clean';
}

export function toPosix(p) {
  return String(p).replace(/\\/g, '/');
}

export function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

// Everything printed from a scanned file goes through sanitize(). Control
// characters, terminal escapes and invisible Unicode are shown as visible
// markers, so a hostile file can neither drive the terminal nor hide text
// inside a report.
const INVISIBLE =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\uFFF9-\uFFFB]|[\u{E0000}-\u{E007F}]|[\u{E0100}-\u{E01EF}]/gu;

export function sanitize(input, max = 160) {
  let s = String(input ?? '');
  s = s.replace(/\r?\n|\t/g, ' ');
  s = s.replace(INVISIBLE, (c) => `<U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>`);
  s = s.replace(/\s{2,}/g, ' ').trim();
  if (max > 0 && s.length > max) s = s.slice(0, Math.max(0, max - 3)) + '...';
  return s;
}

// A short, sanitized window of a line centred on the match.
export function excerptAround(line, col, len, max = 120) {
  const raw = String(line ?? '');
  if (raw.length <= max) return sanitize(raw, max);
  const half = Math.floor((max - Math.min(len, max)) / 2);
  let start = Math.max(0, col - half);
  let end = Math.min(raw.length, start + max);
  start = Math.max(0, end - max);
  let out = raw.slice(start, end);
  if (start > 0) out = '...' + out.slice(3);
  if (end < raw.length) out = out.slice(0, -3) + '...';
  return sanitize(out, max + 40);
}

export function lineStarts(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
}

// 0-based line index for a character offset.
export function lineIndexAt(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

// Bounded Levenshtein distance. Returns cap + 1 as soon as the distance is
// known to exceed cap.
export function levenshtein(a, b, cap = 3) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > cap) return cap + 1;
  let prev = new Array(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a.charCodeAt(i - 1) === b.charCodeAt(j - 1) ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (cur[j] < rowMin) rowMin = cur[j];
    }
    if (rowMin > cap) return cap + 1;
    prev = cur;
  }
  return prev[b.length];
}

// Shannon entropy in bits per byte, over at most the first 64 KiB.
export function entropy(buf) {
  const n = Math.min(buf.length, 65536);
  if (n === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < n; i++) counts[buf[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (!counts[i]) continue;
    const p = counts[i] / n;
    h -= p * Math.log2(p);
  }
  return h;
}

export function humanBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many ?? one + 's'}`;
}

// Decode a file as text. Handles UTF-8 (with or without BOM) and UTF-16,
// which PowerShell scripts often use and which would otherwise look binary.
export function decodeText(buf) {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return buf.subarray(2).toString('utf16le');
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.from(buf.subarray(2));
    if (swapped.length % 2 === 1) return swapped.subarray(0, swapped.length - 1).swap16().toString('utf16le');
    return swapped.swap16().toString('utf16le');
  }
  if (looksUtf16le(buf)) return buf.toString('utf16le');
  let text = buf.toString('utf8');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  return text;
}

function looksUtf16le(buf) {
  const n = Math.min(buf.length, 400);
  if (n < 40) return false;
  let zeros = 0;
  let ascii = 0;
  for (let i = 0; i + 1 < n; i += 2) {
    if (buf[i + 1] === 0) zeros++;
    if (buf[i] >= 0x09 && buf[i] < 0x7f) ascii++;
  }
  const pairs = Math.floor(n / 2);
  return zeros / pairs > 0.9 && ascii / pairs > 0.9;
}

export function looksBinary(buf) {
  if (looksUtf16le(buf)) return false;
  if (buf.length >= 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))) return false;
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

// Tiny glob for --exclude: supports **, * and ?. Matches posix paths.
export function globToRegExp(glob) {
  let re = '';
  const g = toPosix(glob);
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*') {
      if (g[i + 1] === '*') {
        re += '.*';
        i++;
        if (g[i + 1] === '/') i++;
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^(?:${re})(?:/.*)?$`);
}

// Colours. Off when not a TTY, when NO_COLOR is set or with --no-color.
export function makeColors(enabled) {
  const wrap = (open, close) => (s) => (enabled ? `\u001b[${open}m${s}\u001b[${close}m` : String(s));
  return {
    enabled,
    bold: wrap(1, 22),
    dim: wrap(2, 22),
    red: wrap(31, 39),
    green: wrap(32, 39),
    yellow: wrap(33, 39),
    magenta: wrap(35, 39),
    cyan: wrap(36, 39),
    gray: wrap(90, 39),
    bgRed: wrap('41;97;1', '49;39;22'),
    bgYellow: wrap('43;30;1', '49;39;22'),
    bgGreen: wrap('42;30;1', '49;39;22'),
    bgCyan: wrap('46;30;1', '49;39;22'),
  };
}

export function padEnd(s, width) {
  const str = String(s);
  return str.length >= width ? str : str + ' '.repeat(width - str.length);
}

export function unique(arr) {
  return [...new Set(arr)];
}

// Normalise "https://github.com/Owner/Repo.git", "git@github.com:Owner/Repo"
// and "Owner/Repo" to "owner/repo". Returns null when it is not a GitHub repo.
export function normalizeRepo(input) {
  if (!input) return null;
  let s = String(input).trim();
  s = s.replace(/^git\+/, '').replace(/^github:/i, '');
  let m = /^(?:https?:\/\/|ssh:\/\/git@|git@)(?:www\.)?github\.com[/:]([^/\s]+)\/([^/\s#?@]+)/i.exec(s);
  if (!m) m = /^([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9._-]{1,100})(?:[#@].*)?$/.exec(s);
  if (!m) return null;
  const repo = m[2].replace(/\.git$/i, '');
  if (!repo || repo === '.' || repo === '..') return null;
  return `${m[1]}/${repo}`.toLowerCase();
}

export function hostOf(url) {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`).hostname.toLowerCase();
  } catch {
    return null;
  }
}
