// Command line front end.
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import { audit, vetTargets } from './engine.mjs';
import { renderTerminal, renderJson, renderMarkdown, renderSarif, renderRules } from './report.mjs';
import { RULE_META, IOC, listRules } from './rules.mjs';
import { loadRegistry } from './identity.mjs';
import { VERDICTS, globToRegExp, makeColors, sanitize } from './util.mjs';
import { VERSION } from './version.mjs';

const HELP = `
  skillissue ${VERSION}
  Find out if that agent skill has issues before your agent does.

  Usage
    skillissue                       audit every skill and plugin installed on this machine
    skillissue <target> [...]        check something before you install it
    skillissue add <source> [...]    check, then install with the skills CLI if nothing is wrong
    skillissue rules                 list every rule
    skillissue explain <RULE-ID>     why a rule exists and what to do about it
    skillissue explain incident      what to do if something dangerous was installed

  Targets
    owner/repo             a GitHub repository, for example obra/superpowers
    owner/repo@ref         a tag, branch or commit
    https://...            a GitHub, GitLab or skills.sh page, or any site that hosts skills
    ./folder               a skill, a plugin or a whole repository on disk
    file.skill             a packaged skill (also .zip and .tar.gz)

  Options
    -s, --skill <name>     check one skill from a source that has many
    --json, --md           JSON or Markdown instead of the terminal report
    --sarif <file>         also write SARIF, for GitHub code scanning
    --fail-on <level>      exit 1 at this level or worse: medium, high (default), critical, never
    --all                  list clean items and minor notes too
    --ignore <ids>         skip rules, comma separated (for example LINT-002,DATA-009)
    --exclude <glob>       skip matching paths, repeatable
    --no-host-check        do not look for campaign files on this machine
    --no-project           audit only what is installed for the user, not the current folder
    --offline              never touch the network
    --no-excerpts          do not quote flagged lines
    --no-color, --ascii    plain output
    -h, --help   -v, --version

  Exit codes
    0  nothing at or above the --fail-on level
    1  something was found
    2  could not run, or a target could not be checked
`;

const VALUE_OPTS = new Set(['--skill', '-s', '--sarif', '--fail-on', '--ignore', '--exclude', '--home', '--cwd', '--mount-root', '--width']);
const COMMANDS = new Set(['audit', 'scan', 'check', 'vet', 'add', 'rules', 'explain', 'help', 'version']);

function parseArgs(argv) {
  const o = { _: [], exclude: [], passthrough: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      o.passthrough = argv.slice(i + 1);
      break;
    }
    if (!a.startsWith('-') || a === '-') {
      o._.push(a);
      continue;
    }
    let key = a;
    let val;
    const eq = a.indexOf('=');
    if (a.startsWith('--') && eq > 2) {
      key = a.slice(0, eq);
      val = a.slice(eq + 1);
    }
    if (VALUE_OPTS.has(key) && val === undefined) {
      val = argv[++i];
      if (val === undefined) throw new UsageError(`${key} needs a value`);
    }
    switch (key) {
      case '-h': case '--help': o.help = true; break;
      case '-v': case '--version': o.version = true; break;
      case '--json': o.format = 'json'; break;
      case '--md': case '--markdown': o.format = 'md'; break;
      case '--sarif': o.sarif = val; break;
      case '--fail-on': o.failOn = val; break;
      case '--all': o.all = true; break;
      case '-q': case '--quiet': o.quiet = true; break;
      case '--no-color': o.color = false; break;
      case '--color': o.color = true; break;
      case '--ascii': o.ascii = true; break;
      case '--no-excerpts': o.excerpts = false; break;
      case '-s': case '--skill': o.skill = val; break;
      case '--offline': o.offline = true; break;
      case '--no-host-check': o.hostCheck = false; break;
      case '--no-project': o.project = false; break;
      case '--home': o.home = val; break;
      case '--cwd': o.cwd = val; break;
      case '--mount-root': o.mountRoot = val; break;
      case '--width': o.width = parseInt(val, 10) || undefined; break;
      case '--ignore': o.ignore = new Set(String(val).split(',').map((x) => x.trim().toUpperCase()).filter(Boolean)); break;
      case '--exclude': o.exclude.push(globToRegExp(val)); break;
      case '-y': case '--yes': o.yes = true; break;
      case '--force': o.force = true; break;
      default:
        throw new UsageError(`Unknown option ${a}. Run skillissue --help.`);
    }
  }
  return o;
}

class UsageError extends Error {}

function useColor(o, stream) {
  if (o.color === false) return false;
  if (o.color === true || process.env.FORCE_COLOR) return true;
  if (process.env.NO_COLOR || process.env.TERM === 'dumb') return false;
  return !!stream.isTTY;
}

function useAscii(o) {
  if (o.ascii) return true;
  if (process.platform !== 'win32') return false;
  return !(process.env.WT_SESSION || process.env.TERM_PROGRAM || process.env.TERM || process.env.ConEmuANSI);
}

function incidentText(color) {
  const c = makeColors(color);
  const lc = IOC.campaigns.find((x) => x.id === 'leaderboardcoup');
  const drops = (lc?.host?.windowsLocalAppData || []).join(' or ');
  const back = (lc?.host?.windowsProgramData || []).map((p) => 'C:\\ProgramData\\' + p.replace(/\//g, '\\')).join(' or ');
  return `
  ${c.bold('If a dangerous skill was installed, or the host check found campaign files')}

  1. Take the machine off the network. Do not sign in to anything from it.
  2. Remove the skill folder everywhere it lives: each agent's skills folder,
     project folders, dotfile repositories, dev container images and CI runners.
     A registry delisting a skill does not uninstall it from your machine.
  3. On Windows or WSL, look in %LOCALAPPDATA% and its subfolders for
     ${drops}, and for ${back}.
     If either exists, the payload ran. Plan to wipe and reinstall Windows.
  4. From a different, clean device: change saved passwords, sign out of all
     sessions, and rotate every API key, token and SSH key that machine could
     reach. Session cookies are stolen as well, so a new password alone does
     not lock the thief out.
  5. Move funds out of any browser wallet that was on the machine.
  6. Check macOS and Linux machines that used the same skill. Later variants
     reported system details from those too.
  7. Tell your team or security contact, and report the skill to the registry
     it came from.

  ${c.dim('Based on the published guidance for LeaderboardCoup (JFrog Security Research,')}
  ${c.dim('December 2026) and for the TrojanPony skill copies (AIR Security).')}
`;
}

function explain(id, color) {
  const c = makeColors(color);
  if (!id) throw new UsageError('Which rule? For example: skillissue explain CAMP-001');
  if (/^incident/i.test(id)) return incidentText(color);
  const key = id.toUpperCase();
  const m = RULE_META[key];
  if (!m) throw new UsageError(`No rule called ${sanitize(id, 40)}. Run skillissue rules for the list.`);
  return `
  ${c.bold(key)}  ${m.title}
  ${c.dim(`${m.cat}  |  default severity: ${m.sev}`)}

  Why it matters
    ${m.why}

  What to do
    ${m.fix}
`;
}

function exitCodeFor(result, failOn) {
  const level = String(failOn || 'high').toLowerCase();
  if (level === 'never' || level === 'none') return result.errors.length && !result.units.length ? 2 : 0;
  const map = { medium: 'review', high: 'risky', critical: 'dangerous', review: 'review', risky: 'risky', dangerous: 'dangerous' };
  const threshold = map[level];
  if (!threshold) throw new UsageError(`--fail-on takes medium, high, critical or never, not ${sanitize(level, 20)}`);
  if (VERDICTS.indexOf(result.verdict) >= VERDICTS.indexOf(threshold)) return 1;
  return result.errors.length ? 2 : 0;
}

function emit(result, o, io) {
  const opts = { color: useColor(o, io.stdout), ascii: useAscii(o), all: o.all, excerpts: o.excerpts, width: o.width || io.stdout.columns || 100 };
  if (o.sarif) fs.writeFileSync(o.sarif, renderSarif(result));
  if (o.quiet) return;
  if (o.format === 'json') io.stdout.write(renderJson(result) + '\n');
  else if (o.format === 'md') io.stdout.write(renderMarkdown(result, opts) + '\n');
  else io.stdout.write(renderTerminal(result, opts) + '\n');
}

function confirm(question) {
  return new Promise((resolve) => {
    process.stdout.write(question);
    process.stdin.setEncoding('utf8');
    process.stdin.once('data', (d) => {
      process.stdin.pause();
      resolve(/^y(?:es)?$/i.test(String(d).trim()));
    });
  });
}

async function addCommand(o, scanOpts, io) {
  const [source, ...rest] = o._;
  if (!source) throw new UsageError('Usage: skillissue add <source> [options for the skills CLI]');
  const result = await vetTargets([source], scanOpts);
  emit(result, o, io);
  if (result.errors.length && !result.units.length) return 2;
  if (result.verdict === 'dangerous') {
    io.stderr.write('  Not installed. skillissue will not install something it rates dangerous.\n\n');
    return 1;
  }
  if (result.verdict === 'risky' && !o.force) {
    const interactive = process.stdin.isTTY && process.stdout.isTTY;
    if (!interactive || !(await confirm('  Install anyway? [y/N] '))) {
      io.stderr.write('  Not installed. Use --force to install something rated risky.\n\n');
      return 1;
    }
  }
  const args = ['--yes', 'skills', 'add', source];
  if (o.skill) args.push('--skill', o.skill);
  if (o.yes) args.push('-y');
  args.push(...rest.slice(0), ...o.passthrough);
  const win = process.platform === 'win32';
  if (win && args.some((a) => !/^[\w@./:=,+~#*-]+$/.test(a))) {
    io.stderr.write(`  Checked and fine. Run the install yourself: npx skills add ${source}\n\n`);
    return 0;
  }
  io.stdout.write(`  Installing with: npx ${args.slice(1).join(' ')}\n\n`);
  return new Promise((resolve) => {
    const child = spawn(win ? 'npx.cmd' : 'npx', args, { stdio: 'inherit', shell: win });
    child.on('error', () => {
      io.stderr.write('  Could not start npx. Run the install yourself: npx skills add ' + source + '\n');
      resolve(2);
    });
    child.on('exit', (code) => resolve(code ?? 1));
  });
}

// Returns the exit code.
export async function run(argv, io = { stdout: process.stdout, stderr: process.stderr }) {
  let o;
  try {
    o = parseArgs(argv);
    if (o.version) {
      io.stdout.write(VERSION + '\n');
      return 0;
    }
    let command = COMMANDS.has(o._[0]) ? o._.shift() : o._.length ? 'scan' : 'audit';
    if (o.help || command === 'help') {
      io.stdout.write(HELP + '\n');
      return 0;
    }
    if (command === 'version') {
      io.stdout.write(VERSION + '\n');
      return 0;
    }
    if (command === 'rules') {
      if (o.format === 'json') io.stdout.write(JSON.stringify(listRules(), null, 2) + '\n');
      else io.stdout.write(renderRules({ color: useColor(o, io.stdout) }) + '\n');
      return 0;
    }
    if (command === 'explain') {
      io.stdout.write(explain(o._[0], useColor(o, io.stdout)) + '\n');
      return 0;
    }

    const scanOpts = {
      ignore: o.ignore,
      exclude: o.exclude,
      excerpts: o.excerpts,
      offline: o.offline,
      skill: command === 'add' ? undefined : o.skill,
      home: o.home,
      cwd: o.cwd,
      project: o.project,
      hostCheck: o.hostCheck,
      mountRoot: o.mountRoot,
    };
    if (command === 'add') {
      if (o.skill) scanOpts.skill = o.skill;
      return await addCommand(o, scanOpts, io);
    }
    if ((command === 'scan' || command === 'check' || command === 'vet') && !o._.length) command = 'audit';

    loadRegistry();
    const result = command === 'audit' ? audit(scanOpts) : await vetTargets(o._, scanOpts);
    emit(result, o, io);
    return exitCodeFor(result, o.failOn);
  } catch (err) {
    if (err instanceof UsageError) {
      io.stderr.write(`skillissue: ${err.message}\n`);
      return 2;
    }
    throw err;
  }
}
