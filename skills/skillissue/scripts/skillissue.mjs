#!/usr/bin/env node
// skillissue: find out if that agent skill has issues before your agent does.
// Zero dependencies. Reads files, never runs them.
//
// Heavy modules are loaded on demand so that hook mode, which runs before
// every shell command, costs almost nothing when the command is unrelated.

const major = Number(process.versions.node.split('.')[0]);
if (major < 18) {
  process.stderr.write(`skillissue needs Node.js 18 or newer (this is ${process.versions.node}).\n`);
  process.exit(2);
}

const argv = process.argv.slice(2);

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

async function hookMain() {
  // A hook must never break the session: any failure here means "no opinion".
  try {
    if (String(process.env.SKILLISSUE_HOOK || '').toLowerCase() === 'off') return;
    const input = await readStdin();
    if (!/\b(?:skills|add-skill|openskills|plugin|skill|clone)\b/.test(input)) return;
    const { runHook } = await import('./lib/hook.mjs');
    const out = await runHook(input);
    if (out) process.stdout.write(out + '\n');
  } catch {
    // stay silent, let the normal permission flow decide
  }
}

async function main() {
  if (argv[0] === 'hook') {
    await hookMain();
    return 0;
  }
  const { run } = await import('./lib/cli.mjs');
  return run(argv);
}

main().then(
  (code) => {
    process.exitCode = code || 0;
  },
  (err) => {
    process.stderr.write(`skillissue: ${err?.message || err}\n`);
    if (process.env.SKILLISSUE_DEBUG) process.stderr.write(String(err?.stack || '') + '\n');
    process.exitCode = 2;
  },
);
