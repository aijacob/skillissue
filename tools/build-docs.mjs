#!/usr/bin/env node
// Writes skills/skillissue/references/rules.md from the rule catalogue, so
// the reference the skill reads can never drift from what the scanner does.
//
//   node tools/build-docs.mjs          write the file
//   node tools/build-docs.mjs --check  exit 1 if the file is out of date
import fs from 'node:fs';
import { listRules } from '../skills/skillissue/scripts/lib/rules.mjs';

const OUT = new URL('../skills/skillissue/references/rules.md', import.meta.url);
const rules = listRules();
const cats = [...new Set(rules.map((r) => r.cat))];
const anchor = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

const lines = [
  '# Rules',
  '',
  'Generated from the scanner by `tools/build-docs.mjs`. Do not edit by hand.',
  '',
  `${rules.length} rules in ${cats.length} groups. The level shown is the highest a rule reports. The same match is rated lower when it sits in prose, in a quotation or a prohibition, in documentation or in a test: see [limits.md](limits.md).`,
  '',
  '## Contents',
  '',
  ...cats.map((c) => `- [${c}](#${anchor(c)}) (${rules.filter((r) => r.cat === c).map((r) => r.id).join(', ')})`),
  '',
];
for (const cat of cats) {
  lines.push(`## ${cat}`, '');
  for (const r of rules.filter((x) => x.cat === cat)) {
    lines.push(`### ${r.id} ${r.title}`, '', `Level: up to **${r.sev}**`, '');
    if (r.why) lines.push(r.why, '');
    if (r.fix) lines.push(`**What to do:** ${r.fix}`, '');
  }
}
const body = lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';

if (process.argv.includes('--check')) {
  const current = fs.existsSync(OUT) ? fs.readFileSync(OUT, 'utf8') : '';
  if (current !== body) {
    console.error('references/rules.md is out of date. Run: node tools/build-docs.mjs');
    process.exit(1);
  }
  console.log('references/rules.md is up to date');
} else {
  fs.writeFileSync(OUT, body);
  console.log(`wrote ${rules.length} rules`);
}
