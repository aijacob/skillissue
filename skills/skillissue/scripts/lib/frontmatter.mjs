// A small reader for SKILL.md front matter. It is not a YAML parser and does
// not need to be one: the scanner wants the top-level keys, their text, and
// where they are, including keys that no specification knows about.

const unquote = (s) => {
  const t = s.trim();
  if (t.length >= 2 && ((t[0] === '"' && t.at(-1) === '"') || (t[0] === "'" && t.at(-1) === "'"))) {
    return t.slice(1, -1);
  }
  return t;
};

function blockText(inline, block) {
  const head = inline.trim();
  const lines = block.filter((l) => l.trim() !== '');
  if (/^[|>][+-]?\d*$/.test(head)) {
    const indent = Math.min(...lines.map((l) => l.match(/^\s*/)[0].length), 99);
    const body = lines.map((l) => l.slice(indent === 99 ? 0 : indent));
    return body.join(head[0] === '>' ? ' ' : '\n').trim();
  }
  if (head) return [unquote(head), ...lines.map((l) => l.trim())].join(' ').trim();
  return lines.map((l) => l.trim()).join('\n');
}

function listItems(inline, block) {
  const head = inline.trim();
  if (head.startsWith('[') && head.endsWith(']')) {
    return head
      .slice(1, -1)
      .split(',')
      .map((s) => unquote(s))
      .filter(Boolean);
  }
  const items = [];
  for (const l of block) {
    const m = /^\s*-\s+(.*)$/.exec(l);
    if (m) items.push(unquote(m[1]));
  }
  if (items.length) return items;
  if (head && !/^[|>]/.test(head)) {
    return unquote(head)
      .split(/\s*,\s*|\s+(?=[A-Z][A-Za-z]*(?:\(|$|\s))/)
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

export function normalizeKey(k) {
  return String(k).trim().toLowerCase().replace(/[_\s]+/g, '-');
}

export function parseFrontmatter(input) {
  const text = String(input ?? '').replace(/^\uFEFF/, '');
  const empty = {
    present: false,
    keys: [],
    body: text,
    bodyLine: 1,
    endLine: 0,
    get: () => undefined,
    has: () => false,
    entry: () => undefined,
  };
  const open = /^---[ \t]*\r?\n/.exec(text);
  if (!open) return empty;

  const lines = text.slice(open[0].length).split(/\r?\n/);
  let end = -1;
  for (let i = 0; i < lines.length && i < 400; i++) {
    if (/^(?:---|\.\.\.)[ \t]*$/.test(lines[i])) {
      end = i;
      break;
    }
  }
  const unterminated = end === -1;
  const fmLines = unterminated ? lines.slice(0, 400) : lines.slice(0, end);

  const keys = [];
  let cur = null;
  fmLines.forEach((ln, idx) => {
    const top = /^([A-Za-z0-9_][^:#\n]{0,80}?)\s*:(?:\s+(.*)|\s*)$/.exec(ln);
    if (top && !/^\s/.test(ln)) {
      cur = { rawKey: top[1].trim(), key: normalizeKey(top[1]), inline: top[2] ?? '', block: [], line: idx + 2 };
      keys.push(cur);
    } else if (cur) {
      cur.block.push(ln);
    }
  });
  for (const k of keys) {
    k.value = blockText(k.inline, k.block);
    k.list = listItems(k.inline, k.block);
    k.raw = [k.inline, ...k.block].join('\n');
    k.nested = k.inline.trim() === '' && k.block.some((l) => /^\s+[A-Za-z0-9_-]+\s*:/.test(l));
  }

  const byKey = new Map();
  for (const k of keys) if (!byKey.has(k.key)) byKey.set(k.key, k);

  return {
    present: true,
    unterminated,
    keys,
    body: unterminated ? '' : lines.slice(end + 1).join('\n'),
    bodyLine: unterminated ? fmLines.length + 2 : end + 3,
    endLine: unterminated ? fmLines.length + 1 : end + 2,
    get: (k) => byKey.get(normalizeKey(k))?.value,
    has: (k) => byKey.has(normalizeKey(k)),
    entry: (k) => byKey.get(normalizeKey(k)),
  };
}
