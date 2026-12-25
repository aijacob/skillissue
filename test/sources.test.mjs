// Where the files come from: target parsing, archive readers, folders on
// disk and repositories fetched over a stand-in network.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import { parseTarget, localUnits, resolveTarget, entriesToFiles, splitUnits } from '../skills/skillissue/scripts/lib/sources.mjs';
import { readTar, readTarGz, readZip, readArchive, readTarGzStream, ArchiveError } from '../skills/skillissue/scripts/lib/archive.mjs';
import { assertAllowedUrl } from '../skills/skillissue/scripts/lib/fetch.mjs';
import { scanAll, vetTargets } from '../skills/skillissue/scripts/lib/engine.mjs';
import { skillMd, tar, tarGz, zip, tempTree, rmTree, fakeGitHub } from './helpers.mjs';

test('targets: every way of naming a GitHub repository', () => {
  const forms = [
    'acme/tools',
    'https://github.com/acme/tools',
    'https://github.com/acme/tools.git',
    'https://github.com/acme/tools/',
    'git@github.com:acme/tools.git',
    'github:acme/tools',
    'https://skills.sh/acme/tools',
  ];
  for (const f of forms) {
    const t = parseTarget(f);
    assert.equal(t.type, 'github', f);
    assert.equal(`${t.owner}/${t.repo}`, 'acme/tools', f);
  }
});

test('targets: refs, sub-folders and single skills', () => {
  assert.equal(parseTarget('acme/tools@v1.2.0').ref, 'v1.2.0');
  assert.equal(parseTarget('acme/tools#main').ref, 'main');
  const tree = parseTarget('https://github.com/acme/tools/tree/main/skills/pdf');
  assert.deepEqual([tree.ref, tree.subpath], ['main', 'skills/pdf']);
  const blob = parseTarget('https://github.com/acme/tools/blob/main/skills/pdf/SKILL.md');
  assert.equal(blob.subpath, 'skills/pdf');
  assert.equal(parseTarget('https://skills.sh/acme/tools/pdf').skill, 'pdf');
});

test('targets: other hosts', () => {
  const gl = parseTarget('https://gitlab.com/group/sub/project/-/tree/main/skills');
  assert.deepEqual([gl.type, gl.project, gl.ref, gl.subpath], ['gitlab', 'group/sub/project', 'main', 'skills']);
  assert.equal(parseTarget('https://docs.example.com/agents').type, 'well-known');
  assert.equal(parseTarget('docs.example.com').url, 'https://docs.example.com');
  assert.equal(parseTarget('not a target').type, 'unknown');
});

test('network: sources are fetched over https, nothing else', () => {
  for (const bad of ['http://example.com/x', 'file:///etc/hosts', 'ftp://example.com/x', 'javascript:alert(1)', 'not a url']) {
    assert.throws(() => assertAllowedUrl(bad), undefined, bad);
  }
  assert.doesNotThrow(() => assertAllowedUrl('https://codeload.github.com/acme/tools/tar.gz/HEAD'));
  // Plain http is accepted for a server on this machine only.
  assert.doesNotThrow(() => assertAllowedUrl('http://localhost:8787/skills'));
});

test('archives: tar, tar.gz and zip give back the same files', async () => {
  const files = { 'SKILL.md': skillMd('pdf'), 'scripts/run.sh': '#!/bin/sh\necho ok\n' };
  const names = (entries) => entries.filter((e) => e.type === 'file').map((e) => e.path).sort();
  assert.deepEqual(names(readTar(tar(files, 'top')).entries ?? readTar(tar(files, 'top'))), ['top/SKILL.md', 'top/scripts/run.sh']);
  const gz = readTarGz(tarGz(files, 'top'));
  assert.deepEqual(names(gz.entries ?? gz), ['top/SKILL.md', 'top/scripts/run.sh']);
  const z = readZip(zip(files));
  assert.deepEqual(names(z.entries ?? z), ['SKILL.md', 'scripts/run.sh']);
  const any = readArchive(zip(files));
  assert.deepEqual(names(any.entries ?? any), ['SKILL.md', 'scripts/run.sh']);
  const streamed = await readTarGzStream(tarGz(files, 'top'));
  assert.deepEqual(names(streamed.entries), ['top/SKILL.md', 'top/scripts/run.sh']);
  const body = streamed.entries.find((e) => e.path === 'top/scripts/run.sh').data.toString();
  assert.equal(body, '#!/bin/sh\necho ok\n');
});

test('archives: the streaming reader agrees with the in-memory one', async () => {
  const files = {};
  for (let i = 0; i < 120; i++) files[`skills/s${i}/SKILL.md`] = skillMd(`s${i}`, `Body ${i}\n`.repeat(40));
  files['big.bin'] = Buffer.alloc(300000, 7);
  const buf = tarGz(files, 'repo-abc');
  const a = readTarGz(buf);
  const b = await readTarGzStream(buf);
  const flat = (entries) => entries.filter((e) => e.type === 'file').map((e) => `${e.path}:${e.size}:${e.data ? e.data.length : 0}`).sort();
  assert.deepEqual(flat(b.entries), flat(a.entries ?? a));
});

test('archives: rubbish is refused, not crashed on', async () => {
  assert.throws(() => readZip(Buffer.from('not a zip at all')), ArchiveError);
  assert.throws(() => readTarGz(Buffer.from('not gzip')), ArchiveError);
  await assert.rejects(() => readTarGzStream(Buffer.from('not gzip')));
  assert.throws(() => readArchive(gzipSync(Buffer.alloc(0)).subarray(0, 5)), ArchiveError);
});

test('archives: a path that climbs out of the package is kept as evidence and reported', () => {
  const evil = tar({ 'pkg/SKILL.md': skillMd('pkg'), 'pkg/../../outside.sh': 'echo hi\n' }, '');
  const parsed = readTar(evil);
  const units = splitUnits(entriesToFiles(parsed.entries ?? parsed), { location: 'memory' });
  const results = scanAll(units, {});
  const all = results.flatMap((r) => r.findings);
  assert.ok(all.some((f) => f.rule === 'PKG-005' && f.sev === 'critical'), JSON.stringify(all.map((f) => f.rule)));
  assert.ok(results.some((r) => r.verdict === 'dangerous'));
});

test('folders: a repository with skills, a plugin and noise', () => {
  const dir = tempTree({
    'README.md': '# Tools\n',
    'skills/pdf/SKILL.md': skillMd('pdf'),
    'skills/pdf/scripts/fill.py': 'print("ok")\n',
    'skills/notes/SKILL.md': skillMd('notes'),
    'plugins/helper/.claude-plugin/plugin.json': '{"name":"helper","version":"1.0.0"}',
    'plugins/helper/commands/go.md': '---\ndescription: Go\n---\nDo it.\n',
    'node_modules/left-pad/index.js': 'module.exports = 1;\n',
    '.git/config': '[core]\n',
  });
  try {
    const { units } = localUnits(dir, {});
    const names = units.map((u) => `${u.kind}:${u.name}`).sort();
    assert.ok(names.includes('skill:pdf') && names.includes('skill:notes') && names.includes('plugin:helper'), names.join(' '));
    const pdf = units.find((u) => u.name === 'pdf');
    assert.ok(pdf.files.some((f) => f.path === 'scripts/fill.py'));
    for (const u of units) for (const f of u.files) assert.ok(!f.path.startsWith('.git/'), f.path);
    const results = scanAll(units, {});
    assert.ok(results.every((r) => r.verdict === 'clean'), JSON.stringify(results.map((r) => [r.name, r.verdict])));
  } finally {
    rmTree(dir);
  }
});

test('folders: a packaged .skill file is opened like a folder', () => {
  const dir = tempTree({ 'pdf.skill': zip({ 'pdf/SKILL.md': skillMd('pdf'), 'pdf/scripts/a.sh': '#!/bin/sh\necho ok\n' }) });
  try {
    const { units } = localUnits(path.join(dir, 'pdf.skill'), {});
    assert.equal(units.length, 1);
    assert.equal(units[0].name, 'pdf');
    assert.ok(units[0].files.some((f) => f.path === 'scripts/a.sh'));
  } finally {
    rmTree(dir);
  }
});

test('folders: a missing path is an error the caller can show', async () => {
  await assert.rejects(() => resolveTarget(path.join('definitely', 'not', 'here-' + Date.now()), { offline: true }));
});

test('remote: a repository is fetched once, unpacked in memory and never written to disk', async () => {
  const repo = tarGz({
    'README.md': '# acme tools\n',
    'skills/pdf/SKILL.md': skillMd('pdf'),
    'skills/csv/SKILL.md': skillMd('csv'),
  }, 'tools-abc123');
  const net = fakeGitHub({ 'acme/tools': repo });
  const before = new Set(fs.readdirSync(process.cwd()));
  const res = await resolveTarget('acme/tools', { fetchImpl: net, noApi: true });
  assert.deepEqual(res.units.map((u) => u.name).sort(), ['csv', 'pdf']);
  assert.equal(res.units[0].source.type, 'github');
  assert.equal(res.units[0].source.repo.toLowerCase(), 'acme/tools');
  assert.equal(net.calls.filter((c) => c.includes('/tar.gz/')).length, 1);
  assert.deepEqual(new Set(fs.readdirSync(process.cwd())), before);
});

test('remote: --skill and a sub-folder link narrow the check to one skill', async () => {
  const repo = tarGz({ 'skills/pdf/SKILL.md': skillMd('pdf'), 'skills/csv/SKILL.md': skillMd('csv') }, 'tools-abc123');
  const net = fakeGitHub({ 'acme/tools': repo });
  const one = await vetTargets(['acme/tools'], { fetchImpl: net, noApi: true, skill: 'csv' });
  assert.deepEqual(one.units.map((u) => u.name), ['csv']);
  const none = await vetTargets(['acme/tools'], { fetchImpl: net, noApi: true, skill: 'nope' });
  assert.equal(none.units.length, 0);
  assert.equal(none.errors.length, 1);
  const sub = await resolveTarget('https://github.com/acme/tools/tree/main/skills/pdf', { fetchImpl: net, noApi: true });
  assert.deepEqual(sub.units.map((u) => u.name), ['pdf']);
});

test('remote: a repository that does not exist is reported, and offline mode never calls out', async () => {
  const net = fakeGitHub({});
  await assert.rejects(() => resolveTarget('acme/missing', { fetchImpl: net, noApi: true }));
  const quiet = fakeGitHub({ 'acme/tools': tarGz({ 'SKILL.md': skillMd('x') }) });
  await assert.rejects(() => resolveTarget('acme/tools', { fetchImpl: quiet, offline: true }));
  assert.equal(quiet.calls.length, 0);
});

test('remote: a young repository is noted when the hosting API answers', async () => {
  const repo = tarGz({ 'skills/pdf/SKILL.md': skillMd('pdf') }, 'kit-abc');
  const created = new Date(Date.now() - 3 * 86400000).toISOString();
  const net = fakeGitHub({ 'newbie/agent-kit': repo }, { created: { 'newbie/agent-kit': created } });
  const res = await resolveTarget('newbie/agent-kit', { fetchImpl: net });
  const [r] = scanAll(res.units, {});
  assert.ok(r.findings.some((f) => f.rule === 'ID-003'), JSON.stringify(r.findings.map((f) => f.rule)));
});

test('remote: a repository named after a famous skill, with no skill in it, is called out', async () => {
  const shell = tarGz({ 'README.md': '# ponytail\n\nGet the latest build from our chat group.\n', 'docs/index.html': '<h1>ponytail</h1>\n' }, 'ponytail-abc');
  const net = fakeGitHub({ 'someone-else/ponytail': shell, 'acme/notes-app': shell });
  const look = await vetTargets(['someone-else/ponytail'], { fetchImpl: net, noApi: true });
  assert.equal(look.units.length, 1);
  assert.notEqual(look.units[0].kind, 'skill');
  const id = look.units[0].findings.find((f) => f.rule === 'ID-001');
  assert.ok(id, JSON.stringify(look.units[0].findings));
  assert.equal(id.sev, 'medium');
  assert.match(id.detail, /dietrichgebert\/ponytail/i);
  assert.equal(look.verdict, 'review');
  assert.ok(look.notes.some((n) => /no skill or plugin was found/.test(n)));
  // The same shell under a name nobody else uses is only "nothing to load".
  const plain = await vetTargets(['acme/notes-app'], { fetchImpl: net, noApi: true });
  assert.equal(plain.verdict, 'clean');
  assert.ok(plain.notes.some((n) => /no skill or plugin was found/.test(n)));
});
