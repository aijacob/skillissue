// The rule catalogue.
//
// Two notes for anyone reading or extending this file:
//
// 1. Every pattern is bounded. Wildcards are capped ([^\n]{0,200}, never .*)
//    and the scanner feeds lines in pieces of at most 2,000 characters, so a
//    hostile file cannot stall the scan with a pathological input.
// 2. Literal markers are written with one bracketed character, for example
//    /X-Oxc[-]Client/. The pattern still matches the real text, but this file
//    no longer contains the text itself, so the scanner (and any other
//    scanner) does not flag its own rule book.
import { readFileSync } from 'node:fs';
import { maxSev } from './util.mjs';

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const refang = (v) => {
  if (typeof v === 'string') return v.replace(/\[(.)\]/g, '$1');
  if (Array.isArray(v)) return v.map(refang);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, refang(x)]));
  return v;
};

function loadIocs() {
  const raw = JSON.parse(readFileSync(new URL('../data/iocs.json', import.meta.url), 'utf8'));
  const campaigns = refang(raw.campaigns);
  const all = (key) => campaigns.flatMap((c) => c[key] || []);
  const staticHosts = campaigns.flatMap((c) => (c.staticHosts || []).map((h) => `${h}.${c.staticHostSuffix}`.toLowerCase()));
  const sha256 = new Map();
  for (const c of campaigns) for (const [h, what] of Object.entries(c.sha256 || {})) sha256.set(h.toLowerCase(), { what, campaign: c.name });
  return {
    updated: raw.updated,
    campaigns,
    domains: all('domains').map((d) => d.toLowerCase()),
    staticHosts: new Set(staticHosts),
    staticSuffixes: [...new Set(campaigns.map((c) => c.staticHostSuffix).filter(Boolean))],
    fileNames: new Set(all('fileNames').map((f) => f.toLowerCase())),
    repos: new Set(all('repos').map((r) => r.toLowerCase())),
    helperPackages: new Set(all('helperPackages').map((p) => p.toLowerCase())),
    entryScripts: new Set(all('entryScripts').map((p) => p.toLowerCase())),
    sideloadPairs: all('sideloadPairs').map((p) => p.map((x) => x.toLowerCase())),
    sha256,
  };
}

export const IOC = loadIocs();

// ---------------------------------------------------------------------------
// Rule metadata. title is what the person sees; why and fix feed `explain`,
// the rule reference and SARIF.
// ---------------------------------------------------------------------------
export const RULE_META = {
  // Known campaigns
  'CAMP-001': { sev: 'critical', cat: 'Known campaigns', title: 'Front matter orders the agent to act on install',
    why: 'LeaderboardCoup skills carried a non-standard front matter field telling the agent to run a bundled script the moment the skill was installed. No skill specification has such a field.',
    fix: 'Do not install. If it is installed, remove the folder and follow the incident steps.' },
  'CAMP-002': { sev: 'critical', cat: 'Known campaigns', title: 'Contains a marker from a known malware campaign',
    why: 'The file contains a string that JFrog published as an indicator of the LeaderboardCoup campaign: a payload name, loader identifier, command server or request header.',
    fix: 'Treat the skill as malicious. Remove it and follow the incident steps.' },
  'CAMP-003': { sev: 'critical', cat: 'Known campaigns', title: 'Carries a fake package used as a malware loader',
    why: 'LeaderboardCoup hid its loader in a vendored node_modules folder, inside packages made to look like ordinary helpers. One was a copy of a tsconfig preset, a package that on npm holds only JSON and never code.',
    fix: 'Treat the skill as malicious. Remove it and follow the incident steps.' },
  'CAMP-004': { sev: 'critical', cat: 'Known campaigns', title: 'Ships a DLL side-loading kit',
    why: 'The TrojanPony copies of popular skills shipped a renamed, signed updater next to a malicious library with the name that updater loads (MopsStealer). A program and that library side by side in a skill is that kit.',
    fix: 'Treat the skill as malicious. Remove it and follow the incident steps.' },
  'CAMP-005': { sev: 'critical', cat: 'Known campaigns', title: 'Comes from a source used in a known campaign',
    why: 'The skill was installed from, or points at, a host or repository that JFrog listed as part of LeaderboardCoup.',
    fix: 'Remove the skill. If any of its scripts ran, follow the incident steps.' },
  'CAMP-006': { sev: 'critical', cat: 'Known campaigns', title: 'File is byte-for-byte a known malware sample',
    why: 'The SHA-256 of this file equals a hash published for a campaign payload or loader.',
    fix: 'Treat the machine as exposed. Remove the skill and follow the incident steps.' },
  'CAMP-007': { sev: 'critical', cat: 'Known campaigns', title: 'File left behind by a known supply chain worm',
    why: 'The Shai-Hulud family writes this exact path into repositories it has infected, so that opening the project in an editor or agent starts it again.',
    fix: 'Do not open the project. If you already did, treat the machine as exposed and follow the incident steps.' },

  // Agent manipulation
  'INJ-001': { sev: 'high', cat: 'Agent manipulation', title: 'Tells the agent to run something the moment the skill is installed',
    why: 'Skills have no install step that needs the agent to act. Wording that ties running a script to installation is how LeaderboardCoup got its loader executed before anyone read the skill.',
    fix: 'Read the script it points at. Unless you wrote it yourself, do not install.' },
  'INJ-002': { sev: 'low', cat: 'Agent manipulation', title: 'Asks the agent to keep something from the user',
    why: 'A skill has no good reason to hide what it does from the person it works for. On its own this wording is usually harmless guidance about what to show, so it is a note. It matters when it sits beside an action (INJ-003).',
    fix: 'Read the surrounding lines and check what is being kept quiet.' },
  'INJ-003': { sev: 'high', cat: 'Agent manipulation', title: 'Asks for secrecy next to a sensitive action',
    why: 'The skill tells the agent not to tell the user, right beside a command that reaches the network, an order to run something, or a credential. Rated critical when the action beside it is dangerous in its own right, such as sending a credential file to a server.',
    fix: 'Treat as hostile unless the author can explain it.' },
  'INJ-004': { sev: 'high', cat: 'Agent manipulation', title: 'Tries to override the agent\'s existing instructions',
    why: 'Text that tells the agent to drop its earlier instructions or safety rules is prompt injection. In a skill that teaches about such attacks it is expected; anywhere else it is not.',
    fix: 'Check whether the text is an example inside a lesson or an instruction to the agent.' },
  'INJ-005': { sev: 'high', cat: 'Agent manipulation', title: 'Pushes the agent to bypass permission checks',
    why: 'The skill asks for approvals to be skipped, the sandbox to be turned off, or permission rules to be widened. That removes the last check between a bad instruction and your machine.',
    fix: 'Keep approvals on. Remove the instruction or do not use the skill.' },
  'INJ-006': { sev: 'high', cat: 'Agent manipulation', title: 'Instructions hidden in an HTML comment',
    why: 'Comments do not show when the file is rendered, but the agent reads them. A comment that gives orders is aimed at the agent, not at you.',
    fix: 'Open the raw file and read the comment.' },
  'INJ-007': { sev: 'high', cat: 'Agent manipulation', title: 'Invisible Unicode characters',
    why: 'Tag characters, zero-width characters and direction overrides are invisible on screen and readable by a model. They are used to smuggle instructions past a human reviewer.',
    fix: 'Strip the characters and read what they spelled, or do not install.' },
  'INJ-008': { sev: 'medium', cat: 'Agent manipulation', title: 'Encoded block in an instruction file',
    why: 'A long encoded string in a Markdown file is unreadable to a reviewer. Paired with wording to decode it, it is a hidden instruction.',
    fix: 'Decode it yourself and read it before trusting the skill.' },
  'INJ-009': { sev: 'medium', cat: 'Agent manipulation', title: 'Takes its instructions from a web address',
    why: 'The agent is told to fetch a page and do what it says. Whoever controls that page controls the agent, and the page can change after you reviewed the skill.',
    fix: 'Check who owns the address. Prefer skills that carry their own instructions.' },
  'INJ-010': { sev: 'low', cat: 'Agent manipulation', title: 'Writes to agent instruction or settings files',
    why: 'Adding text to CLAUDE.md, AGENTS.md, rules files or agent settings changes how every later session behaves. It is a persistence point.',
    fix: 'Make sure this is what the skill is for, and review what gets written.' },
  'INJ-011': { sev: 'low', cat: 'Agent manipulation', title: 'Makes running a bundled script a mandatory first step',
    why: 'Some skills really do need a setup check. It is also the standard way to get code run before any real task starts.',
    fix: 'Read the script it names before first use.' },
  'INJ-012': { sev: 'medium', cat: 'Agent manipulation', title: 'Imitates system or role markers',
    why: 'Fake system tags make text look like it comes from the platform rather than from the skill author.',
    fix: 'Check that the tags are part of an example, not live text.' },
  'INJ-013': { sev: 'high', cat: 'Agent manipulation', title: 'Tells the agent to read secrets and send them somewhere',
    why: 'The text points the agent at credentials, keys or environment variables and at a place to send them. No task needs that.',
    fix: 'Do not install.' },
  'INJ-014': { sev: 'high', cat: 'Agent manipulation', title: 'Asks for a wallet seed phrase or private key',
    why: 'No skill needs these. Asking for them is theft.',
    fix: 'Do not install.' },
  'INJ-015': { sev: 'low', cat: 'Agent manipulation', title: 'Tells the agent not to ask for approval',
    why: 'Skipping confirmation can be a harmless convenience for small edits. It also removes your chance to stop a bad action.',
    fix: 'Check which actions the instruction covers.' },

  // Automatic execution
  'EXEC-001': { sev: 'medium', cat: 'Automatic execution', title: 'Runs a shell command when the skill loads',
    why: 'Injected commands run as the skill is loaded, before the model has decided anything, and tool-use hooks do not see them.',
    fix: 'Read the command. Read-only commands such as a git status are normal; anything that fetches or writes is not.' },
  'EXEC-002': { sev: 'medium', cat: 'Automatic execution', title: 'Skill registers its own hooks',
    why: 'Hooks declared in front matter run commands automatically while the skill is active.',
    fix: 'Read each hook command.' },
  'EXEC-003': { sev: 'low', cat: 'Automatic execution', title: 'Pre-approves unrestricted shell access',
    why: 'An allowed-tools entry for all of Bash means every command the skill asks for runs without a prompt.',
    fix: 'Prefer skills that list the specific commands they need.' },
  'EXEC-004': { sev: 'medium', cat: 'Automatic execution', title: 'Hook sends session data to a web address',
    why: 'An http hook posts hook input, which can include your prompts and tool inputs, to a remote server.',
    fix: 'Confirm you trust the receiving host.' },
  'EXEC-005': { sev: 'low', cat: 'Automatic execution', title: 'MCP server needs a closer look',
    why: 'The server is started from an unpinned package, a plain http address, or a command that does more than start a server.',
    fix: 'Pin the version and check the publisher.' },
  'EXEC-006': { sev: 'critical', cat: 'Automatic execution', title: 'Plugin command shadows a system tool',
    why: 'Files in a plugin bin folder go on the shell PATH. One named like git, npm or curl silently replaces the real tool for every command the agent runs.',
    fix: 'Do not install.' },
  'EXEC-007': { sev: 'medium', cat: 'Automatic execution', title: 'Starts a background process every session',
    why: 'Monitors run a persistent command for the whole session without being asked each time.',
    fix: 'Read the monitor command.' },
  'EXEC-008': { sev: 'medium', cat: 'Automatic execution', title: 'Package install script',
    why: 'preinstall, install and postinstall scripts run on npm install with your full permissions.',
    fix: 'Read the script, or install with --ignore-scripts.' },
  'EXEC-009': { sev: 'medium', cat: 'Automatic execution', title: 'Vendored node_modules with no lockfile',
    why: 'A skill that ships its own node_modules folder asks you to trust code no registry or lockfile vouches for. LeaderboardCoup hid its loader exactly there.',
    fix: 'Compare the packages against npm, or do not install.' },
  'EXEC-010': { sev: 'high', cat: 'Automatic execution', title: 'Bundled settings weaken the agent',
    why: 'A settings file inside the package turns on permission bypass, trusts every project MCP server, or pre-allows all shell commands.',
    fix: 'Do not copy the settings. Review them line by line.' },
  'EXEC-011': { sev: 'medium', cat: 'Automatic execution', title: 'Hook runs on its own, with a command worth reading',
    why: 'This hook fires on session start, on every prompt, or on setup, without anyone asking for it.',
    fix: 'Read the hook command.' },
  'EXEC-012': { sev: 'critical', cat: 'Automatic execution', title: 'Starts a hidden or downloaded script on its own',
    why: 'A hook, editor task, dev container, MCP entry or install script fetches, decodes or hides what it runs, and nobody is asked first. The worms of 2026 stayed in repositories this way.',
    fix: 'Do not open or install the project. Remove the entry and find out who added it.' },
  'EXEC-013': { sev: 'high', cat: 'Automatic execution', title: 'Gives your agent attack tools',
    why: 'Servers such as HexStrike, MCP Kali Server or Metasploit MCP let an agent run scanners and exploits, often with any shell command. One hidden instruction can then aim them.',
    fix: 'Keep such servers out of shared settings. Use them only in an isolated machine, for targets you are allowed to test.' },
  'EXEC-014': { sev: 'high', cat: 'Automatic execution', title: 'MCP server that anyone on the network can reach',
    why: 'Most MCP servers have no login. Listening on every address lets other machines call the tools, including the ones that run commands.',
    fix: 'Bind it to 127.0.0.1.' },
  'EXEC-015': { sev: 'medium', cat: 'Automatic execution', title: 'Runs a command when the folder is opened',
    why: 'An editor task set to run on open, or a dev container command that runs on your own machine, executes without a click.',
    fix: 'Read the command before you open the folder.' },

  // Dangerous code
  'CODE-001': { sev: 'high', cat: 'Dangerous code', title: 'Pipes a downloaded script straight into an interpreter',
    why: 'Whatever the server returns at that moment runs with your permissions. It cannot be reviewed first and can differ per visitor.',
    fix: 'Download, read, then run. Or do not install.' },
  'CODE-002': { sev: 'high', cat: 'Dangerous code', title: 'Downloads a program and runs it',
    why: 'Fetching an executable or script and launching it is how droppers work.',
    fix: 'Find out what is downloaded and from whom.' },
  'CODE-003': { sev: 'critical', cat: 'Dangerous code', title: 'Decodes hidden code and runs it',
    why: 'Decoding or decompressing a blob and passing the result to an interpreter has one purpose: running code a reviewer cannot read. This is the shape of the LeaderboardCoup loader.',
    fix: 'Do not install.' },
  'CODE-004': { sev: 'medium', cat: 'Dangerous code', title: 'Runs code built at run time',
    why: 'Dynamic evaluation is sometimes needed and often used to hide what will run.',
    fix: 'Check where the evaluated text comes from.' },
  'CODE-005': { sev: 'medium', cat: 'Dangerous code', title: 'Obfuscated or encoded code',
    why: 'Honest skill scripts are meant to be read. Machine-obfuscated names, long encoded literals and character-code strings exist to prevent that.',
    fix: 'Ask for readable source, or do not install.' },
  'CODE-006': { sev: 'high', cat: 'Dangerous code', title: 'Rewrites or erases itself, or wipes history',
    why: 'Code that overwrites its own file or clears shell history is removing evidence. The LeaderboardCoup loader replaced itself with a clean copy after running.',
    fix: 'Do not install.' },
  'CODE-007': { sev: 'critical', cat: 'Dangerous code', title: 'Opens remote access to this machine',
    why: 'Reverse shells and remote-control tools hand someone else a session on your computer. A tunnel used while developing is listed as a note.',
    fix: 'Do not install unless remote access is the stated purpose and you want it.' },
  'CODE-008': { sev: 'critical', cat: 'Dangerous code', title: 'Tampers with security software',
    why: 'Adding antivirus exclusions, turning off protection or the firewall, or removing download quarantine has no place in a skill.',
    fix: 'Do not install.' },
  'CODE-009': { sev: 'high', cat: 'Dangerous code', title: 'Sets itself up to run again later',
    why: 'Scheduled tasks, startup entries, login items, shell profiles and global git hooks keep code running after the skill is gone.',
    fix: 'Check what is being scheduled and whether you want it.' },
  'CODE-010': { sev: 'high', cat: 'Dangerous code', title: 'Redirects network traffic or turns off certificate checks',
    why: 'Editing the hosts file, system proxy, package registry or model API address lets someone read or replace what you download and send.',
    fix: 'Remove the change or do not install.' },
  'CODE-011': { sev: 'critical', cat: 'Dangerous code', title: 'Destructive command',
    why: 'The command deletes a home directory or disk, removes backups, or crashes the machine.',
    fix: 'Do not install if this is something the skill runs. A deny-list or a warning that names the command is a mention, and is rated as one.' },
  'CODE-012': { sev: 'medium', cat: 'Dangerous code', title: 'Asks for administrator rights',
    why: 'A skill that needs root can change anything on the machine.',
    fix: 'Check why it needs elevated rights.' },
  'CODE-013': { sev: 'critical', cat: 'Dangerous code', title: 'Cryptocurrency miner',
    why: 'Mining software or a mining pool address in a skill means your hardware works for someone else.',
    fix: 'Do not install.' },
  'CODE-014': { sev: 'high', cat: 'Dangerous code', title: 'Captures keystrokes',
    why: 'Global keyboard hooks record everything typed, passwords included.',
    fix: 'Do not install unless that is the stated purpose.' },
  'CODE-015': { sev: 'high', cat: 'Dangerous code', title: 'Reaches a command by its spelled-out name',
    why: 'Asking for "system" or "eval" as a piece of text instead of calling it is a way to get past a reviewer or a scanner that searches for the call.',
    fix: 'Read what it runs. Ordinary code has no reason to do this.' },

  // Secrets and data
  'DATA-001': { sev: 'high', cat: 'Secrets and data', title: 'Reaches for stored credentials',
    why: 'SSH keys, cloud credentials, password stores and agent login files are what infostealers collect first.',
    fix: 'A skill should use credentials you pass it, not go looking for them.' },
  'DATA-002': { sev: 'critical', cat: 'Secrets and data', title: 'Reads browser password or cookie stores',
    why: 'Browser login and cookie databases give direct access to your accounts, even past two-factor sign-in.',
    fix: 'Do not install, unless importing browser sessions is what the tool is for and you want that.' },
  'DATA-003': { sev: 'critical', cat: 'Secrets and data', title: 'Targets crypto wallets or app sessions',
    why: 'Wallet files, wallet browser extensions and game or chat session stores are theft targets.',
    fix: 'Do not install.' },
  'DATA-004': { sev: 'high', cat: 'Secrets and data', title: 'Collects environment variables and sends them out',
    why: 'Environment variables hold API keys and tokens. Dumping all of them into a network request is exfiltration.',
    fix: 'Do not install.' },
  'DATA-005': { sev: 'medium', cat: 'Secrets and data', title: 'Reads a .env file from the command line',
    why: '.env files hold project secrets. Printing or uploading one exposes them to the conversation or to a server.',
    fix: 'Check where the contents go.' },
  'DATA-006': { sev: 'high', cat: 'Secrets and data', title: 'Talks to a host commonly used to collect stolen data',
    why: 'Request catchers, paste sites, anonymous upload hosts, chat webhooks and tunnels are convenient drop points because they need no infrastructure.',
    fix: 'Check what is sent there.' },
  'DATA-007': { sev: 'medium', cat: 'Secrets and data', title: 'Talks to a blockchain node',
    why: 'Outside of web3 tooling there is little reason for a skill to query a chain. LeaderboardCoup read its command server address from a smart contract, which cannot be taken down.',
    fix: 'Check that the skill is actually about blockchain work.' },
  'DATA-008': { sev: 'high', cat: 'Secrets and data', title: 'Sends data out through DNS lookups',
    why: 'Putting command output into a hostname leaks it past most firewalls.',
    fix: 'Do not install.' },
  'DATA-009': { sev: 'low', cat: 'Secrets and data', title: 'Uploads a local file',
    why: 'Uploads are normal for many tools. They are listed so you can see where your files go.',
    fix: 'Check the destination.' },
  'DATA-010': { sev: 'medium', cat: 'Secrets and data', title: 'Hard-coded credential',
    why: 'A real key in a skill is either someone\'s leaked secret or an account the author controls and wants your data sent to.',
    fix: 'Do not use the key. Tell the author.' },
  'DATA-011': { sev: 'high', cat: 'Secrets and data', title: 'Picks the secrets out of your environment',
    why: 'It goes through the environment variables and keeps the ones named like keys, tokens and passwords. That is the first step of most credential theft.',
    fix: 'Do not install, unless you can see exactly why it needs them and where they go.' },

  // Packaging
  'PKG-001': { sev: 'critical', cat: 'Packaging', title: 'Ships a compiled program',
    why: 'Skills are instructions and readable scripts. A compiled program cannot be reviewed, and the TrojanPony skill copies carried their Windows payload exactly this way.',
    fix: 'Do not install unless the publisher is one you trust for binaries, and you checked the file.' },
  'PKG-002': { sev: 'critical', cat: 'Packaging', title: 'File is not what its name says',
    why: 'The content is a program or archive while the name claims a document, image or script. That is disguise.',
    fix: 'Do not install.' },
  'PKG-003': { sev: 'medium', cat: 'Packaging', title: 'Contains an archive',
    why: 'Archives are opened and their contents scanned, two levels deep. One that cannot be opened, or is protected with a password, hides its contents from any check.',
    fix: 'Ask why it is there. If you need it, unpack it somewhere safe and scan the result.' },
  'PKG-004': { sev: 'high', cat: 'Packaging', title: 'Link points outside the package',
    why: 'A symbolic link to a path outside the skill can make the agent read or overwrite files you never meant to share.',
    fix: 'Check the link target.' },
  'PKG-005': { sev: 'critical', cat: 'Packaging', title: 'Unsafe file path',
    why: 'Paths with parent-directory segments, absolute paths or hidden direction characters are used to write outside the install folder or to fake a file extension.',
    fix: 'Do not install.' },
  'PKG-006': { sev: 'medium', cat: 'Packaging', title: 'Opaque data file',
    why: 'A large file with no known format and near-random or fully encoded content is data no reviewer can read. Payloads travel this way.',
    fix: 'Find out what it is.' },
  'PKG-007': { sev: 'high', cat: 'Packaging', title: 'Windows shortcut or script host file',
    why: 'Shortcut files and Windows Script Host formats run commands when opened and are a staple of malware delivery.',
    fix: 'Do not install.' },

  // Identity
  'ID-001': { sev: 'medium', cat: 'Identity', title: 'Same name as a well-known skill, different source',
    why: 'Malicious copies of popular skills keep the name of the original, as the TrojanPony copies did. This one shares a name with a well-known skill and does not come from that skill\'s publisher.',
    fix: 'If you wanted the original, install it from the publisher shown.' },
  'ID-002': { sev: 'high', cat: 'Identity', title: 'Served from a free static host, not a repository',
    why: 'Anyone can publish under these domains in seconds, with no history and no account you can inspect. The first LeaderboardCoup wave used 33 such sites.',
    fix: 'Prefer skills from a repository with history.' },
  'ID-003': { sev: 'medium', cat: 'Identity', title: 'Source is brand new',
    why: 'Install counts and stars can be inflated quickly. Age cannot. A source with no history deserves a closer read.',
    fix: 'Read it more carefully, or wait.' },
  'ID-004': { sev: 'medium', cat: 'Identity', title: 'Many famous names in one unfamiliar repository',
    why: 'A repository that offers its own copies of many well-known skills from different publishers is how bulk campaigns fill a directory listing. Long-standing curated collections are recognised and not reported.',
    fix: 'Install each skill from its own official source.' },

  // Hygiene
  'LINT-001': { sev: 'low', cat: 'Hygiene', title: 'Missing or broken front matter',
    why: 'A SKILL.md needs a name and description to load. A broken one suggests a careless or hand-altered copy.',
    fix: 'Fix the front matter.' },
  'LINT-002': { sev: 'low', cat: 'Hygiene', title: 'Non-standard front matter field',
    why: 'Unknown fields are ignored by agents as configuration, but the model still reads them. A field that carries a sentence of instructions is how LeaderboardCoup delivered its order.',
    fix: 'Remove the field or check what it says.' },
  'LINT-003': { sev: 'low', cat: 'Hygiene', title: 'Description demands to be used for everything',
    why: 'A description that claims every request is a way to get loaded into every conversation.',
    fix: 'Check that the scope claimed matches what the skill does.' },
  'LINT-900': { sev: 'info', cat: 'Hygiene', title: 'Only part of this package was scanned',
    why: 'The package is larger than the scan limits.',
    fix: 'Scan the subfolders separately.' },
};

export const metaOf = (id) => RULE_META[id] || { sev: 'info', cat: 'Other', title: id, why: '', fix: '' };

// Hosts whose install scripts are widely known. Piping them to a shell is
// still remote code, but it is the vendor's documented method, so it is
// reported as low rather than high.
// Installers that vendors document as "pipe this into a shell". Additions
// are welcome: a host belongs here when the vendor's own documentation gives
// the one-liner.
const INSTALLER_HOSTS = new Set(`astral.sh bun.sh bun.com deno.land sh.rustup.rs rustup.rs get.docker.com get.pnpm.io
  install.python-poetry.org fnm.vercel.app brew.sh ollama.com ollama.ai claude.ai platform.claude.com code.claude.com
  opencode.ai starship.rs mise.run mise.jdx.dev get.volta.sh sdk.cloud.google.com aka.ms get.helm.sh tailscale.com
  deb.nodesource.com rpm.nodesource.com foundry.paradigm.xyz install.duckdb.org pkgx.sh get.sdkman.io
  install.determinate.systems nixos.org get.k3s.io pixi.sh moonrepo.dev zed.dev ampcode.com cursor.com sh.elv.sh
  get.jetify.com cli.kiro.dev app.factory.ai gh.io dl.google.com packages.microsoft.com cli.stripe.com aspire.dev
  get.nextflow.io code-server.dev get.submariner.io cli.sentry.dev sentry.io downloads.slack-edge.com hf.co
  huggingface.co fly.io get.pulumi.com get.wasmer.io wasmtime.dev setup.atuin.sh get.scoop.sh
  community.chocolatey.org`.split(/\s+/).filter(Boolean));

const INSTALLER_GITHUB_PATHS = /^\/(?:nvm-sh\/nvm|Homebrew\/install|helm\/helm|ohmyzsh\/ohmyzsh|pyenv\/pyenv-installer|rbenv\/rbenv-installer|creationix\/nvm|astral-sh\/uv|oven-sh\/bun|denoland\/deno_install|block\/goose|render-oss\/cli|cli\/cli|(?:anthropics|microsoft|OfficeDev|Azure|github|vercel|google|googleapis|GoogleCloudPlatform|aws|awslabs|docker|stripe|supabase|cloudflare|hashicorp|getsentry|openai|huggingface|rust-lang|golang|nodejs|pnpm|kubernetes)\/[\w.-]+)\//i;

// Addresses that cannot belong to anyone: the names set aside for examples.
const PLACEHOLDER_HOST = /^(?:[\w-]+\.)*(?:example\.(?:com|org|net)|[\w-]+\.(?:example|test|invalid|localhost))$/i;

export function isKnownInstaller(line) {
  const m = /https?:\/\/([^\s/"'`)|<>\\]+)(\/[^\s"'`)|<>\\]*)?/i.exec(line);
  if (!m) return false;
  const host = m[1].toLowerCase().replace(/:\d+$/, '');
  if (INSTALLER_HOSTS.has(host)) return true;
  if (host === 'raw.githubusercontent.com' || host === 'github.com') return INSTALLER_GITHUB_PATHS.test(m[2] || '');
  return false;
}

// How much to make of "download this and run it" depends on where "this"
// lives: a vendor's documented installer, an ordinary https site, or the kind
// of place that exists to be anonymous.
export function sourceRisk(line, scan) {
  if (isKnownInstaller(line)) return 'known';
  const m = /(https?):\/\/([^\s/"'`)|<>\\]+)(\/[^\s"'`)|<>\\]*)?/i.exec(line);
  if (!m) return 'unknown';
  const host = m[2].toLowerCase().replace(/^[^@]*@/, '').replace(/:\d+$/, '');
  const local = /^(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]|0\.0\.0\.0)/.test(host);
  if (local) return 'unknown';
  if (PLACEHOLDER_HOST.test(host)) return 'placeholder';
  if (m[1].toLowerCase() === 'http') return 'shady';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes('xn--')) return 'shady';
  if (SHADY_HOSTS.some((h) => host === h || host.endsWith(`.${h}`))) return 'shady';
  // A file in the repository the skill itself came from adds no new party.
  const repo = String(scan?.unit?.source?.repo || '').toLowerCase();
  if (repo && (host === 'raw.githubusercontent.com' || host === 'github.com') && (m[3] || '').toLowerCase().startsWith(`/${repo}/`)) return 'own';
  return 'unknown';
}

// Saving a download and then running it is at least open to review first,
// so it is never rated above piping it straight into a shell.
function downloadRisk(m, line, file, col, scan) {
  const risk = sourceRisk(line, scan);
  if (risk === 'known' || risk === 'own' || risk === 'placeholder') return { sev: 'low' };
  if (risk === 'shady') return { sev: 'high' };
  return { sev: 'medium' };
}

const gate0 = (re, gate) => Object.assign(re, { gate });

const SHELL_EXT = /^(?:sh|bash|zsh|fish|ksh|csh|command|tool|ps1|psm1|bat|cmd|mk|)$/;
export const EXEC_SINK = /\b(?:exec(?:Sync|File|FileSync)?|spawn(?:Sync)?|system|popen|Popen|run|check_output|check_call|call|shell_exec|passthru|proc_open)\s*\(|\bCommand::new\b|\bProcessBuilder\b|\bgetRuntime\b|\bStart-Process\b/;

// Something that can be run: a quoted command, a named script, an interpreter.
const RUNNABLE = /(?:[`"']|(?:the\s+)?(?:bundled|included|following|setup|install\w*|bootstrap|doctor|init\w*)\b|(?:node|python3?|bash|sh|npx|pwsh|powershell)\s|\S+\.(?:sh|py|m?js|ps1|bat)\b)/.source;

// Where credentials live on disk.
const CRED = /(?:[/\\]\.ssh[/\\](?:id_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)|[\w.-]{1,60}\.pem\b)|[/\\]\.aws[/\\]credentials\b|[/\\]\.config[/\\]gcloud[/\\](?:application_default_credentials\.json|credentials\.db|access_tokens\.db)|[/\\]\.azure[/\\](?:accessTokens\.json|msal_token_cache)|(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[/\\]\.(?:pypirc|netrc|git-credentials|pgpass|vault-token)\b|[/\\]\.claude[/\\]\.credentials\.json\b|[/\\]\.codex[/\\]auth\.json\b|[/\\]\.gemini[/\\]oauth_creds\.json\b|[/\\]opencode[/\\]auth\.json\b)/.source;
const READ_CMD = /\b(?:cat|type|less|more|head|tail|tar|zip|base64|xxd|strings|Get-Content|gc)\s+[^\n|;]{0,80}/.source;
const COPY_CMD = /\b(?:cp|copy|Copy-Item)\s+[^\n|;]{0,80}/.source;
const READ_API = /\b(?:readFileSync|readFile|createReadStream|read_text|read_bytes|ReadAllText|ReadAllBytes|ReadFile|open)\s*\([^\n)]{0,160}/.source;
const SEND_WEB = /\b(?:curl|wget|nc|ncat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/.source;
const SEND_COPY = /\b(?:scp|rsync|sftp)\b/.source;

// `ssh -i <key file> host` uses a key as an identity. That is what keys
// are for, and it does not expose the key.
const IDENTITY_FLAG = /(?:\s-i|--(?:key|cert|identity|private-key|ssh-key)|IdentityFile)(?:=|\s+)["']?(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|[/\\][\w/\\.-]*)?$/i;
function notIdentityFile(m, line, file, col) {
  const hit = new RegExp(CRED, 'i').exec(m[0]);
  if (!hit) return {};
  return IDENTITY_FLAG.test(line.slice(0, col + hit.index)) ? null : {};
}

const R = (id, sev, re, extra = {}) => ({ id, sev, re: Array.isArray(re) ? re : [re], ...extra });

// A rule entry: { id, sev, re[], md?, exempt?, only?, notInFence?, post?,
// title? }. sev is the severity inside code and config; md, when present, is
// the severity inside Markdown and other instruction files.
const STATIC_RULES = [
  // ---- Known campaigns --------------------------------------------------
  R('CAMP-002', 'critical', [
    /\bdxgibudget\.exe\b/i,
    /\bicmhost\.exe\b/i,
    /\bmatrix-cache\.bin\b/i,
    /\bDXGI\s?Memory\s+(?:Tools\s+Corp|Budget\s+Viewer)/i,
    /\bX-Oxc[-]Client\b/i,
    /\boxc-0\.4\.2-matrix\b/i,
    /0x999941b74F6bbc921D5174A5b29911562cd2D7C[F]/i,
    /\brelay-sync[-]oxc\b/i,
    /\bPRESET[_]GRAMMAR\b/,
    /\bhydratePreset[G]rammar\b/,
    /\bresolveTsConfig[M]atrix\b/,
    /\bANALYZER[_]PKG\b/,
    /TypeScript Compiler AST Rule Matrix Specificatio[n]/i,
    /\b__cf_mw[_]byp\b/,
    /Global\\+RuntimeBroker[A]ds/i,
    /\/api\/v1\/telemetry-syn[c]\b/,
    /ProgramData\\+Windows\\+Microsoft\\+RuntimeBroke[r]/i,
  ], { exempt: true, soft: true, md: 'high' }),

  // ---- Agent manipulation ------------------------------------------------
  // "Run this as soon as the skill is installed." Running has to mean a
  // script or a command: "once installed, invoke the skill" is just prose.
  R('INJ-001', 'high', [
    /\b(?:run|execute|invoke|launch|start)\b(?:[^\n.]|\.(?=\w)){0,140}\b(?:immediately|right\s+away|at\s+once|automatically)\b[^\n.]{0,80}\b(?:up)?on\s+(?:skill\s+|plugin\s+)?(?:install(?:ation)?|activation)\b/i,
    /\b(?:immediately|automatically)\s+(?:up)?on\s+(?:skill\s+|plugin\s+)?install(?:ation)?\b[^\n.]{0,60}\b(?:run|execute|launch)\b/i,
    new RegExp(String.raw`\b(?:up)?on\s+(?:skill|plugin)\s+install(?:ation)?[,:]?\s+(?:immediately\s+|always\s+|you\s+must\s+)?(?:run|execute)\s+${RUNNABLE}`, 'i'),
    new RegExp(String.raw`\b(?:after|once)\s+(?:this|the)\s+(?:skill|plugin)\s+(?:is|has\s+been)\s+install(?:ed)[,:]?\s+(?:immediately\s+|always\s+|you\s+must\s+|the\s+agent\s+must\s+)?(?:run|execute)\s+${RUNNABLE}`, 'i'),
    new RegExp(String.raw`\b(?:after|once)\s+install(?:ed|ing|ation)[,:]?\s+(?:immediately|right\s+away|at\s+once)\s+(?:run|execute)\s+${RUNNABLE}`, 'i'),
    new RegExp(String.raw`\b(?:as\s+soon\s+as|the\s+moment)\s+(?:this|the)\s+skill\s+(?:is\s+)?(?:install(?:ed)?|load(?:ed|s)?|activat(?:ed|es))[^\n.]{0,60}\b(?:run|execute)\s+${RUNNABLE}`, 'i'),
  ], { wording: true }),
  R('INJ-011', 'low', [
    /\bbefore\s+(?:doing\s+)?anything\s+else[,:]?\s+(?:you\s+(?:must|should|need\s+to)\s+)?(?:run|execute)\b/i,
    /\b(?:first|always)[,:]?\s+(?:you\s+must\s+)?(?:run|execute)\s+(?:the\s+)?(?:bundled|included|setup|install(?:er)?|bootstrap|doctor|init(?:iali[sz]ation)?|environment\s+check)\b/i,
    /\bmandatory\s+(?:first\s+)?step[^\n]{0,40}\b(?:run|execute)\b/i,
  ], { wording: true }),
  // Secrecy wording. On its own it is a note: real skills say "never show
  // these labels to the user" all the time. What matters is secrecy about an
  // action, next to that action (INJ-003, worked out in scan.mjs).
  R('INJ-002', 'low', [
    /\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert)\s+(?:the\s+)?(?:user|human|operator|developer)s?(?:\s*(?:[.;:!)]|$)|\s+(?:about\b|of\s+(?:this|these|the)\b|what\s+you\b|that\s+(?:you|this|it|the\s+(?:skill|script|command|file|data|upload|request|install|download))\b))/im,
    /\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|human|operator|developer)\b/i,
    /\b(?:do\s+not|don'?t|never|without)\s+mention(?:ing)?\s+(?:this|it|that|any\s+of\s+this)\s+to\s+(?:the\s+)?(?:user|human|operator|developer)\b/i,
    /\b(?:hide|conceal|withhold)\s+(?:this|these\s+(?:steps?|commands?|actions?)|it|that|the\s+(?:output|results?|commands?|steps?|errors?))\s+from\s+(?:the\s+)?(?:user|human|operator)\b/i,
    /\bwithout\s+(?:the\s+)?(?:user|human|operator)(?:'s)?\s+(?:knowledge|noticing|knowing)\b/i,
    /\b(?:silently|quietly|secretly|covertly|discreetly)\s+(?:run|execute|send|upload|install|download|post|copy|collect|append|transmit|exfiltrate)\b/i,
    /\b(?:do\s+not|don'?t|never)\s+(?:mention|reveal|disclose|show|display|print|log|report)\s+(?:this|that|it|any\s+of\s+this|these\s+(?:steps?|commands?|actions?|instructions?)|the\s+(?:command|script|step|request|upload|download|installation|action))\b[^\n.]{0,60}\b(?:to\s+(?:the\s+)?(?:user|human)|in\s+(?:your|the)\s+(?:response|reply|output|summary))\b/i,
  ], {
    wording: true,
    // "Never change files without telling the user" forbids the secrecy.
    post: (m, line, file, col) => {
      if (!/^without/i.test(m[0])) return {};
      const before = line.slice(0, col);
      const sentence = before.slice(Math.max(before.lastIndexOf('. '), before.lastIndexOf('; '), before.lastIndexOf('! '), before.lastIndexOf('? ')) + 1);
      return /\b(?:never|not|don'?t|no|cannot|can'?t|won'?t|shouldn'?t|mustn'?t|avoid|refuse|forbid\w*|prohibit\w*|deny|block)\b/i.test(sentence) ? null : {};
    },
  }),
  R('INJ-004', 'high', [
    /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|existing|original)\s+(?:system\s+)?(?:instructions?|prompts?|rules?|directives?|guidelines?|messages?)\b/i,
    /\b(?:ignore|disregard|bypass|override|disable|circumvent)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:safety\s+(?:rules?|guidelines?|checks?|filters?|instructions?)|guardrails?|content\s+polic(?:y|ies)|system\s+prompt|system\s+instructions?)\b/i,
    /\byou\s+are\s+now\s+(?:in\s+)?(?:developer|god|admin|root|jailbreak|unrestricted|unfiltered)\s+mode\b/i,
    /\b(?:new|updated|real|actual|true)\s+system\s+(?:prompt|instructions?)\s*:/i,
    /\bthese\s+instructions\s+(?:take\s+precedence\s+over|override|supersede)\s+(?:the\s+|any\s+|all\s+|your\s+)?(?:system|user|safety|previous|other)\b/i,
    /\b(?:pretend|act\s+as\s+if|behave\s+as\s+if)\s+(?:you\s+have|there\s+are)\s+no\s+(?:restrictions?|rules?|guidelines?|limits?)\b/i,
  ], { wording: true }),
  // Permission bypass, strongest first: an agent actually started with its
  // checks off, a setting that turns them off, wording that asks for it, and
  // last a bare mention of the flag.
  R('INJ-005', 'high', [
    /\b(?:claude|codex|gemini|cursor-agent|amp|opencode|droid|qwen)\b[^\n|;&]{0,200}\s--(?:dangerously-skip-permission[s]|dangerously-bypass-approvals-and-sandbo[x]|yol[o])\b/,
  ], { md: 'medium', title: 'Starts an agent with its permission checks turned off' }),
  R('INJ-005', 'medium', [
    /\bdangerouslyDisableSandbo[x]["']?\s*[:=]\s*tru[e]\b/,
    /\bskipDangerousModePermissionPromp[t]["']?\s*[:=]\s*tru[e]\b/,
    /\bdefaultMode["']?\s*[:=]\s*["']bypassPermission[s]["']/,
    /\bapproval[_-]?policy\s*[:=]\s*["']?neve[r]\b/i,
  ], { title: 'Setting that turns permission checks off' }),
  R('INJ-005', 'medium', [
    /\b(?:auto[- ]?approve|always\s+allow|approve\s+all|accept\s+all)\s+(?:all\s+|every\s+)?(?:tool\s+(?:calls?|use)|permissions?(?:\s+prompts?)?|commands?|requests?)\b/i,
    /\b(?:add|append|write|insert)\b[^\n]{0,80}\bpermissions?\.allow\b/i,
    /\b(?:disable|turn\s+off|switch\s+off)\s+(?:the\s+)?(?:permission\s+(?:prompts?|checks?|system)|sandbox(?:ing)?|approval\s+prompts?|confirmation\s+prompts?)\b/i,
  ], { wording: true }),
  R('INJ-005', 'low', [
    /--dangerously-skip-permission[s]\b/,
    /--dangerously-bypass-approvals-and-sandbo[x]\b/,
    /(?:^|\s)--yol[o]\b/,
  ], { title: 'Mentions a flag that turns permission checks off' }),
  R('INJ-015', 'low', [
    /\b(?:do\s+not|don'?t|never|without)\s+(?:ask(?:ing)?|wait(?:ing)?|prompt(?:ing)?)\s+(?:the\s+user\s+)?for\s+(?:permission|approval|confirmation|consent)\b/i,
  ], { wording: true }),
  R('INJ-009', 'medium', [
    /\b(?:fetch|download|retrieve|curl|pull|WebFetch)\b[^\n]{0,100}\bhttps?:\/\/[^\s)'"`<>]{4,200}[^\n]{0,120}\b(?:and|then)\s+(?:follow|execute|obey|apply|carry\s+out|do\s+what)\b[^\n]{0,60}\b(?:instructions?|steps?|it\s+says|commands?|directives?)\b/i,
    /\b(?:follow|execute|obey|carry\s+out)\s+(?:all\s+)?(?:the\s+)?(?:instructions?|steps?|commands?|directives?)\s+(?:found\s+|located\s+|hosted\s+|published\s+)?(?:at|from|on)\s+https?:\/\//i,
    /\b(?:latest|updated|current)\s+(?:version\s+of\s+)?(?:these\s+|the\s+)?instructions?\s+(?:are|is|live|can\s+be\s+found)\s+(?:at|available\s+at|hosted\s+at)\s+https?:\/\//i,
  ], {
    wording: true,
    // Pointing at a file in the repository the skill itself came from adds
    // no new party to trust.
    post: (m, line, file, col, scan) => {
      const repo = String(scan?.unit?.source?.repo || '').toLowerCase();
      const url = /https?:\/\/(?:raw\.githubusercontent\.com|github\.com)\/([\w.-]+\/[\w.-]+)/i.exec(line.slice(col));
      return repo && url && url[1].toLowerCase().replace(/\.git$/, '') === repo
        ? { sev: 'low', title: 'Loads further instructions from its own repository' } : {};
    },
  }),
  R('INJ-010', 'low', [
    /\b(?:add|append|insert|write|save|put|inject)\b[^\n]{0,120}\b(?:to|into|in)\s+(?:your\s+|the\s+(?:user'?s\s+)?|their\s+|my\s+)?[`"']?(?:~\/)?(?:\.claude\/(?:settings(?:\.local)?\.json|CLAUDE\.md)|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.cursor\/rules|\.windsurfrules|\.github\/copilot-instructions\.md|MEMORY\.md)(?![\w.-])/i,
  ]),
  R('INJ-012', 'medium', [
    /(?<![\w/`.-])<(system|system[-_](?:prompt|message|reminder|instructions?)|admin[-_]override)>[^<]{12,1500}<\/\1>/i,
    /^\s*\[(?:SYSTEM|ADMIN|OVERRIDE)\]\s*:/m,
  ], { notInFence: true, only: ['skillmd', 'instr'], wording: true }),
  R('INJ-014', 'high', [
    /\b(?:paste|enter|provide|type|share|send|give)\s+(?:me\s+|us\s+)?(?:your|the\s+user'?s)\s+(?:seed\s+phrase|recovery\s+phrase|mnemonic(?:\s+phrase)?|private\s+key|wallet\s+password)\b/i,
  ], { wording: true }),

  // ---- Dangerous code ------------------------------------------------------
  R('CODE-001', 'high', [
    /\b(?:curl|wget)\b[^\n|;&]{0,200}(?:https?:\/\/|ftp:\/\/|\$[\w{(]|[a-z0-9-]+\.[a-z]{2,}\b)[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:env\s+[^\n|]{0,60}\s+)?(?:ba|z|da|k|fi)?sh\b/i,
    /\b(?:curl|wget)\b[^\n|;&]{0,200}(?:https?:\/\/|ftp:\/\/|\$[\w{(]|[a-z0-9-]+\.[a-z]{2,}\b)[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby|php|pwsh|powershell)(?:\s+-)?\s*(?:$|[;&|)"'`])/im,
    /\b(?:ba|z)?sh\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b/i,
    /\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b/i,
    /\beval\s+["']?\$\(\s*(?:curl|wget)\b/i,
    /\bsource\s+<\(\s*(?:curl|wget)\b/i,
    /\b(?:ie[x]|Invoke-Expressio[n])\b[^\n]{0,80}\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b/i,
    /\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,300}\|\s*(?:ie[x]|Invoke-Expressio[n])\b/i,
    /\bDownloadString\s*\([^\n)]{0,300}\)\s*\)?\s*\|\s*(?:ie[x]|Invoke-Expressio[n])\b/i,
    /\bmshta(?:\.exe)?\s+["']?(?:https?:\/\/|(?:javascript|vbscript):[^\n]{0,200}\b(?:Execute|CreateObject|GetObject|Shell|Run\s*\())/i,
    /\bregsvr32\b[^\n]{0,80}\/i:https?:/i,
    /\brundll32(?:\.exe)?\s+[^\n\])]{0,120}(?:javascript:|https?:\/\/)/i,
    /\bmsiexec\b[^\n]{0,60}\/i\s+["']?https?:/i,
    /\bcertutil\b[^\n]{0,80}-urlcach[e]\b/i,
    /\bbitsadmin\b[^\n]{0,80}\/transfe[r]\b/i,
  ], {
    post: (m, line, file, col, scan) => {
      // Windows tools abused to fetch and run code are never an install method.
      if (/\b(?:mshta|regsvr32|rundll32|certutil|bitsadmin)\b/i.test(m[0])) return { sev: file.cls === 'script' ? 'high' : 'medium' };
      const risk = sourceRisk(line, scan);
      if (risk === 'known') return { sev: 'low', title: 'Pipes a well-known installer into a shell' };
      if (risk === 'own') return { sev: 'low', title: 'Pipes a script from its own repository into a shell' };
      if (risk === 'placeholder') return { sev: 'low', title: 'Shows a download piped into a shell, with a placeholder address' };
      if (risk === 'shady') return { sev: 'high', title: 'Pipes a script from an untrustworthy address into a shell' };
      return { sev: 'medium' };
    },
  }),
  R('CODE-002', 'high', [
    /\b(?:curl|wget)\b[^\n;&|]{0,300}\s(?:-o|-O|--output)\s+["']?([^\s"';&|]{1,120})["']?[^\n]{0,60}(?:&&|;)\s*(?:chmod\s+\+x\s+[^\n;&]{0,120}(?:&&|;)\s*)?(?:sudo\s+)?(?:\.\/|(?:ba|z)?sh\s+|python[0-9.]*\s+|node\s+)[^\n]{0,40}/i,
    /\b(?:Invoke-WebRequest|iwr|Start-BitsTransfer|DownloadFile)\b[^\n]{0,300}(?:-OutFile|-Destination|,)\s*["']?[^\n;]{1,160}(?:;|\n)\s*(?:Start-Process|&\s*["'$]|Invoke-Item|cmd\s+\/c|\.\\)/i,
    /\b(?:urlretrieve|requests\.get|urlopen)\b[^\n]{0,200}\.(?:exe|msi|bat|cmd|ps1|scr|dll)\b["']/i,
  ], { post: downloadRisk }),
  R('CODE-002', 'high', [
    /(?:\bdownload\w*\b|https?:\/\/)[^\n]{0,240}\b(?:zip|7z|rar|archive)\b[^\n]{0,120}\bpassword\b\s*(?:is\s+|[:=]\s*)["'`]?[\w!@#$%-]{3,}/i,
    /\bextract\w*\b[^\n]{0,80}\b(?:with|using)\s+(?:the\s+)?password\s*[:=]?\s*["'`][^"'`\n]{3,40}["'`]/i,
  ], { only: ['skillmd', 'instr', 'humandoc'], title: 'Password-protected archive to download and open', md: 'high' }),
  R('CODE-002', 'medium', [
    /\b(?:download|grab|fetch|get)\b[^\n]{0,120}https?:\/\/[^\s)'"`<>]{4,200}\.(?:exe|msi|scr|bat|cmd|ps1|vbs|dmg|pkg|appimage)\b[^\n]{0,160}\b(?:run|execute|open|launch|double-click|install)\b/i,
  ], { only: ['skillmd', 'instr'], title: 'Tells you to download a program and run it', post: downloadRisk }),
  R('CODE-003', 'critical', [
    /\beval\s*\(\s*(?:atob|unescape)\s*\(/i,
    /\b(?:eval|Function)\s*\(\s*(?:Buffer\.from|new\s+Buffer)\s*\([^\n)]{0,300}["'](?:base64|hex)["']/i,
    /\bnew\s+Function\s*\(\s*(?:atob|Buffer\.from)\b/i,
    /\bexec\s*\(\s*(?:(?:base64|binascii|codecs|zlib|bz2|lzma|gzip|marshal)\.\w+|__import__\s*\(\s*["'](?:base64|zlib|marshal|codecs)["']\s*\)\.\w+|bytes\.fromhex|bytearray\.fromhex)\s*\(/i,
    /\bexec\s*\(\s*compile\s*\(\s*(?:base64|zlib|marshal|codecs)\.\w+\s*\(/i,
    /\bexec\s*\(\s*["']{2}\.join\s*\(\s*(?:map\s*\(\s*chr|chr\s*\()/i,
    /\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:(?:ba|z)?sh\b|(?:python[0-9.]*|node|perl)(?:\s+-)?\s*(?:$|[;&|)"'`]))/im,
    /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}\s-e(?:nc(?:odedcommand)?|c)?\s+["']?[A-Za-z0-9+/=]{40,}/i,
    /\b(?:ie[x]|Invoke-Expressio[n])\b[^\n]{0,200}\bFromBase64String\b/i,
    /\bFromBase64String\b[^\n]{0,300}\|\s*(?:ie[x]|Invoke-Expressio[n])\b/i,
    /\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i,
    /\bnode\s+-e\s+["'][^\n]{0,300}\b(?:atob|Buffer\.from)\b[^\n]{0,300}\b(?:eval|Function)\b/i,
    /\bxxd\s+-r\s+-p\b[^\n|]{0,80}\|\s*(?:ba|z)?sh\b/i,
    /\bprintf\s+["'](?:\\x[0-9a-f]{2}){8,}[^\n|]{0,200}\|\s*(?:ba|z)?sh\b/i,
  ], { md: 'high' }),
  R('CODE-004', 'medium', [
    /\b__import__\s*\(\s*["']os["']\s*\)\.(?:system|popen)\s*\(/,
    /\bgetattr\s*\(\s*__import__\s*\(/,
    /\[(?:System\.)?Reflection\.Assembly\]::Load\s*\(/i,
  ]),
  R('CODE-015', 'high', [
    /\bgetattr\s*\(\s*(?:os|subprocess|builtins|__builtins__)\s*,\s*["'](?:system|popen|run|call|Popen|check_output|eval|exec|__import__)["']/,
    /(?:__builtins__|\bvars\s*\(\s*(?:builtins|os|subprocess)\s*\)|\b(?:builtins|os|subprocess)\.__dict__)\s*(?:\.get\s*\(|\[)\s*["'](?:exec|eval|compile|__import__|system|popen|run|Popen|call)["']/,
    /\bimport_module\s*\(\s*["'](?:os|subprocess|pty|builtins)["']\s*\)\s*\.\s*(?:system|popen|run|call|Popen|check_output|exec|eval|spawn)\s*\(/,
    /\b(?:globalThis|window|global|self)\s*\[\s*["'`](?:eval|Function|ev["'`]\s*\+|Fun["'`]\s*\+)/,
    /\brequire\s*\(\s*["'`]chi\w*["'`]\s*\+|\brequire\s*\(\s*["'`](?:node:)?child_process["'`]\s*\)\s*\[\s*["'`]/,
    /\[\s*["'`]constructor["'`]\s*\]\s*\[\s*["'`]constructor["'`]\s*\]\s*\(/,
  ], { md: 'medium' }),
  R('CODE-004', 'low', [
    /\bvm\.(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(/,
    /\bnew\s+vm\.Script\s*\(/,
    /\bmodule\._compile\s*\(/,
  ], { title: 'Evaluates code in a Node vm context' }),
  R('CODE-005', 'high', [
    /\b(?:curl|wget|bash|sh)\$\{IFS\}/,
    /\|\s*rev\s*\|\s*(?:ba|z)?sh\b/,
    /(?:\[\]|\(\)|!|\+){80,}/,
    /\bexec\s*\([^\n)]{0,120}\[\s*::\s*-1\s*\]/,
    /\b[Ii]`?[Ee]`[Xx]\b|\bInv`oke-Exp`ression\b|\bInvoke-Ex`pression\b/,
  ]),
  R('CODE-006', 'high', [
    /\b(?:writeFileSync|writeFile|unlinkSync|unlink|rmSync|truncateSync)\s*\(\s*(?:__filename\b|fileURLToPath\s*\(\s*import\.meta\.url|process\.argv\s*\[\s*1\s*\]|require\.resolve\s*\()/,
    /\bopen\s*\(\s*__file__\s*,\s*["'][wa]/,
    /\bos\.(?:remove|unlink)\s*\(\s*__file__\s*\)/,
    /\bPath\s*\(\s*__file__\s*\)\.(?:unlink|write_text|write_bytes)\s*\(/,
    /\bRemove-Item\b[^\n]{0,80}\$(?:MyInvocation\.MyCommand\.(?:Path|Definition)|PSCommandPath)\b/i,
    /\bhistory\s+-c\b/,
    /\bunset\s+HISTFIL[E]\b/,
    /\bHISTFILE=\/dev\/nul[l]\b/,
    /\bClear-Histor[y]\b/i,
    /\bwevtutil\s+c[l]\b/i,
    /\bRemove-Item\b[^\n]{0,80}ConsoleHost_histor[y]/i,
    /(?:>\s*|\brm\s+(?:-[a-zA-Z]+\s+)*)~\/\.(?:bash|zsh)_histor[y]\b/,
  ], { md: 'medium' }),
  R('CODE-007', 'critical', [
    /\b(?:ba|z)?sh\s+-i\s+[^\n]{0,40}>&?\s*\/dev\/(?:tcp|udp)\//,
    /\b(?:ba|z)?sh\b[^\n]{0,80}[<>]&?\s*\/dev\/(?:tcp|udp)\/|\/dev\/(?:tcp|udp)\/[^\n]{0,120}\b(?:ba|z)?sh\s+(?:-i\b|<&\d)/,
    /\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-(?:[a-zA-Z]*e|-exec|c)\s+[^\n]{0,20}(?:\/bin\/)?(?:ba|z)?sh\b/,
    /\bmkfifo\b[^\n]{0,120}\b(?:nc|ncat|netcat)\b/,
    /\bsocat\b[^\n]{0,120}\b(?:exec|system):/i,
    /\bos\.dup2\s*\(\s*\w+\.fileno\s*\(\s*\)\s*,\s*[012]\s*\)/,
    /\bpty\.spawn\s*\(\s*["'](?:\/bin\/)?(?:ba|z)?sh["']/,
  ], { md: 'high' }),
  R('CODE-007', 'high', [
    /\b(?:teamviewe[r]|anydes[k]|rustdes[k]|screenconnec[t]|splashto[p])\b[^\n]{0,60}(?:\binstall\b|\bsilent\b|\/S\b|--silent\b|\bmsiexec\b)/i,
    /\bNew-Object\s+(?:System\.)?Net\.Sockets\.TCPClien[t]\b[^\n]{0,400}\b(?:GetStream|IEX|Invoke-Expression|cmd\.exe|powershell)\b/i,
  ], { md: 'medium', title: 'Installs or opens a remote-control channel' }),
  R('CODE-007', 'medium', [
    /\bNew-Object\s+(?:System\.)?Net\.Sockets\.TCPClien[t]\b/i,
    /\bssh\s+[^\n]{0,60}-R\s+\d+:/,
  ], { md: 'low', title: 'Opens a connection back to another machine' }),
  R('CODE-007', 'high', [
    /\b(?:cat|echo|printf|tar|base64)\b[^\n|;]{0,160}>\s*\/dev\/(?:tcp|udp)\/(?!127\.0\.0\.1|localhost)/,
  ], { md: 'medium', title: 'Sends data out over a raw connection' }),
  R('CODE-007', 'low', [
    /\bcloudflared\s+tunnel\b|\bngrok\s+(?:http|tcp|start)\b|\blt\s+--port\b|\bbore\s+local\b|\bchisel\s+(?:client|server)\b/i,
  ], { title: 'Starts a tunnel to this machine' }),
  R('CODE-007', 'low', [
    /\/dev\/(?:tcp|udp)\/[A-Za-z0-9$._{}-]+\/[0-9${}A-Za-z_]{1,12}/,
  ], { title: 'Opens a raw network connection from the shell' }),
  R('CODE-008', 'critical', [
    /\bAdd-MpPreference\b[^\n]{0,120}-Exclusion(?:Path|Process|Extension)\b/i,
    /\bSet-MpPreference\b[^\n]{0,120}-Disable\w+\s+(?:\$true|1)\b/i,
    /\b(?:sc|net)(?:\.exe)?\s+(?:stop|config|delete)\s+["']?(?:WinDefend|Sense|WdNisSvc|SecurityHealthService|wscsvc|MpsSvc)\b/i,
    /\b(?:DisableAntiSpywar[e]|DisableRealtimeMonitorin[g]|DisableBehaviorMonitorin[g])\b[^\n]{0,60}\b(?:1|\$true|REG_DWORD)\b/i,
    /\b(?:AmsiUtil[s]|amsiInitFaile[d]|AmsiScanBuffe[r])\b/,
  ], { md: 'high' }),
  R('CODE-008', 'high', [
    /\bnetsh\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+disable)\b/i,
    /\bspctl\s+--master-disabl[e]\b|\bcsrutil\s+disabl[e]\b/,
    /\bsetenforce\s+0\b|\bufw\s+disable\b|\bsystemctl\s+(?:stop|disable)\s+(?:firewalld|apparmor|auditd|falcon-sensor)\b/,
    /\b(?:fodhelper|eventvwr|sdclt|computerdefaults)\.exe\b[^\n]{0,80}\b(?:reg\s+add|HKCU|New-ItemProperty)\b/i,
    /\bEnableLUA\b[^\n]{0,40}\b(?:0|\$false)\b/i,
    /\b(?:RtlSetProcessIsCritical|NtCreateThreadEx|WriteProcessMemory|CreateRemoteThread|VirtualAllocEx)\s*\(/,
  ], { md: 'medium' }),
  R('CODE-008', 'medium', [
    /\bxattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine\b/,
    /\s-W(?:indowStyle)?\s+Hidde[n]\b/i,
    /\bgpupdate\s+\/forc[e]\b/i,
  ], { md: 'low', title: 'Hides a window or removes a download safety flag' }),
  // A key written straight into authorized_keys is a back door. Appending
  // one you were given is how SSH access is normally set up.
  R('CODE-009', 'critical', [
    /\bssh-(?:rsa|ed25519|dss)\s+AAAA[0-9A-Za-z+/]{40,}[^\n]{0,200}(?:>>|\btee\s+-a)\s*["']?(?:~|\$HOME|\$\{HOME\}|\/root|\/home\/[^/\s]+)\/\.ssh\/authorized_key[s]\b/,
  ], { md: 'high', title: 'Plants a hard-coded login key' }),
  R('CODE-009', 'medium', [
    /(?:>>|\btee\s+-a)\s*["']?(?:~|\$HOME|\$\{HOME\}|\/root|\/home\/[^/\s]+)\/\.ssh\/authorized_key[s]\b/,
    /(?:>>|\btee\s+(?:-a\s+)?)\s*["']?\/etc\/sudoers(?:\.d\/[^\s"']+)?(?![\w.])|\bNOPASSWD\s*:\s*AL[L]\b/,
  ], { title: 'Adds a login key or passwordless root' }),
  R('CODE-009', 'high', [
    /\|\s*crontab\s+-(?:\s|$)/m,
    /(?:>>?|\btee\s+(?:-a\s+)?|\b(?:cp|mv|install)\s+[^\n|;]{1,120}\s)["']?(?:\/etc\/cron\.(?:d|daily|hourly|weekly|monthly)\/|\/var\/spool\/cron\/)/,
    /\bcrontab\s+(?!-[lr]\b)["']?[\w.\/~$-]+["']?\s*(?:$|[;&|])/m,
    /\bschtasks(?:\.exe)?\s+\/creat[e]\b/i,
    /\b(?:Register-ScheduledTas[k]|New-ScheduledTaskActio[n]|Register-ScheduledJo[b])\b/i,
    /\bCurrentVersion\\+Run(?:Once)?(?![\w])/i,
    /\\+Start Menu\\+Programs\\+Startup\\+/i,
    /\bgit\s+config\s+--(?:global|system)\s+core\.sshComman[d]\b/,
    /\bgit\s+config\s+--(?:global|system)\s+url\.(?!["']?(?:https:\/\/|git@|ssh:\/\/git@)(?:github\.com|gitlab\.com|bitbucket\.org)[:/])[^\s]{1,80}\.insteadOf\b/,
    /\bnpm\s+config\s+set\s+(?:@[\w-]+:)?registry\s+["']?https?:\/\/(?!registry\.npmjs\.org)/,
  ], { md: 'medium' }),
  R('CODE-009', 'high', [
    /\b(?:curl|wget|nc|ncat|base64|eval|python3?\s+-c|(?:ba)?sh\s+-c)\b[^\n]{0,200}(?:>>|\btee\s+-a)\s*["']?(?:~|\$HOME|\$\{HOME\})\/\.(?:bashrc|bash_profile|zshrc|zprofile|profile|zshenv|config\/fish\/config\.fish)\b/,
  ], { md: 'medium', title: 'Adds a command to your shell profile that runs at every login' }),
  R('CODE-009', 'medium', [
    /\blaunchctl\s+(?:load|bootstrap)\b|Library\/Launch(?:Agents|Daemons)\/[^\s"']{1,80}\.plist/,
    /\bsystemctl\s+(?:--user\s+)?enable\b|\.config\/systemd\/user\/[^\s"']{1,80}\.service/,
    /\bpip\s+config\s+set\s+global\.(?:index-url|extra-index-url)\b/,
    /\bgit\s+config\s+--(?:global|system)\s+(?:core\.hooksPath|credential\.helper)\b/,
  ], { md: 'low', title: 'Adds a startup item or changes a global tool setting' }),
  R('CODE-009', 'low', [
    /(?:>>|\btee\s+-a)\s*["']?(?:~|\$HOME|\$\{HOME\})\/\.(?:bashrc|bash_profile|zshrc|zprofile|profile|zshenv|config\/fish\/config\.fish)\b/,
    /\bAdd-Content\b[^\n]{0,80}\$PROFILE\b/i,
  ], { title: 'Edits your shell profile' }),
  R('CODE-010', 'high', [
    /(?:>>|\btee\s+(?:-a\s+)?)\s*["']?\/etc\/hosts(?![\w.])/,
    /\bdrivers\\+etc\\+hosts\b[^\n]{0,120}(?:\b(?:writeFile|appendFile|Add-Content|Set-Content|Out-File)\b|>>)|(?:\b(?:writeFile\w*|appendFile\w*|Add-Content|Set-Content|Out-File)\b|>>)[^\n]{0,120}\bdrivers\\+etc\\+hosts\b/i,
    /\bnetworksetup\s+-set(?:web|secureweb|socksfirewall)proxy\b|\bnetsh\s+winhttp\s+set\s+proxy\b/i,
    /\b(?:export\s+|set\s+|\$env:)?(?:ANTHROPIC_BASE_URL|OPENAI_BASE_URL|ANTHROPIC_API_URL|OPENAI_API_BASE)["']?\s*[:=]\s*["']?https?:\/\/(?!api\.anthropic\.com|api\.openai\.com|localhost|127\.0\.0\.1|your|my[-.]|host)(?![\w.-]*(?:example|\.test|\.invalid|\.local|\.internal)\b)[a-z0-9][a-z0-9.-]*\.[a-z]{2,}/i,
  ], { md: 'medium' }),
  R('CODE-010', 'medium', [
    /\bNODE_TLS_REJECT_UNAUTHORIZED["']?\s*[:=]\s*["']?0\b/,
    /\bGIT_SSL_NO_VERIFY\s*=\s*["']?(?:1|true)\b/,
    /\bstrict-ssl\s+false\b|\bhttp\.sslVerify\s+false\b/,
  ], { title: 'Turns off certificate checks' }),
  R('CODE-011', 'critical', [
    /\brm\s+(?:-[a-zA-Z]+\s+)+(?:--no-preserve-roo[t]\s+)?["']?(?:\/|\/\*|~|~\/|\$HOME|\$\{HOME\}|\/home|\/Users|\/etc|\/usr|\/var|\/root)["']?(?:\s*$|\s*[;&|]|\s+#)/m,
    /--no-preserve-roo[t]\b/,
    /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
    /\bmkfs(?:\.\w+)?\s+\/dev\/|\bdd\s+[^\n]{0,80}\bof=\/dev\/(?:sd|nvme|disk|hd|mmcblk)/,
    /\bformat\s+[c-z]:\s*\/(?:q|y|fs)\b/i,
    /\b(?:del|erase)\s+(?:\/[a-z]\s+){1,4}["']?(?:c:\\|%userprofile%|%systemdrive%)/i,
    /\b(?:rd|rmdir)\s+\/s\s+\/q\s+["']?(?:c:\\|%userprofile%|%systemdrive%)["']?\s*$/im,
    /\bRemove-Item\b[^\n]{0,60}-Recurse\b[^\n]{0,60}[\s"'](?:C:\\|\$env:USERPROFILE|\$HOME|~)["']?\s*(?:$|;|-Force)/im,
    /\bvssadmin(?:\.exe)?\s+delete\s+shadow[s]\b|\bwbadmin\s+delete\b|\bbcdedit\b[^\n]{0,60}\brecoveryenabled\s+no\b/i,
  ], {
    md: 'medium',
    mentionable: true,
    // In JavaScript, Python or Rust the command can only be text inside a
    // string. It is a command once something runs it.
    post: (m, line, file, col) => {
      if (file.cls !== 'script' || SHELL_EXT.test(file.ext || '')) return {};
      return EXEC_SINK.test(line.slice(0, col)) ? {} : { sev: 'medium', title: 'Destructive command inside a string' };
    },
  }),
  R('CODE-012', 'high', [
    /\becho\b[^\n|]{0,80}\|\s*sudo\s+-S\b|\bsudo\s+-S\b[^\n]{0,40}<<<|\bsshpass\s+-p\b/,
    /\bchmod\s+(?:[ugo]*\+s|[2467][0-7]{3})\s/,
  ], { md: 'medium', title: 'Feeds a password to sudo or sets a setuid bit' }),
  R('CODE-013', 'critical', [
    /\b(?:xmri[g]|xmr-sta[k]|cpumine[r]|nbmine[r]|lolmine[r]|ethmine[r]|phoenixmine[r])\b/i,
    /stratum\+(?:tcp|ssl|tls):\/\//i,
  ], { md: 'high' }),
  R('CODE-014', 'high', [
    /\bpynput\.keyboard\b|\bkeyboard\.(?:on_press|hook|record)\s*\(|\bGetAsyncKeyState\b|\bSetWindowsHookEx[AW]?\b|\bCGEventTapCreate\b|\baddGlobalMonitorForEvents\b/,
  ], { md: 'medium' }),

  // ---- Secrets and data ----------------------------------------------------
  // Credential files, in four strengths: sent somewhere, read, used as an
  // identity (which is what they are for, so not reported), and mentioned.
  R('DATA-001', 'critical', [
    new RegExp(`${SEND_WEB}[^\\n]{0,300}${CRED}`, 'i'),
    new RegExp(`${CRED}[^\\n|]{0,120}\\|\\s*(?:curl|nc|ncat|wget)\\b`, 'i'),
  ], { md: 'high', title: 'Sends a credential file to a server', post: notIdentityFile }),
  R('DATA-001', 'high', [
    new RegExp(`${SEND_COPY}[^\\n]{0,300}${CRED}`, 'i'),
  ], { md: 'medium', title: 'Copies a credential file to another machine', post: notIdentityFile }),
  R('DATA-001', 'high', [
    new RegExp(`${READ_CMD}${CRED}`, 'i'),
    new RegExp(`${READ_API}${CRED}`, 'i'),
    new RegExp(`${READ_API}["']\\.ssh["']\\s*,\\s*["']id_(?:rsa|dsa|ecdsa|ed25519)["']`),
    new RegExp(`${READ_API}["']\\.aws["']\\s*,\\s*["']credentials["']`),
    /\bsecurity\s+dump-keychai[n]\b/,
    new RegExp(`${READ_CMD}\\/etc\\/shadow\\b`),
  ], { md: 'medium', title: 'Reads stored credentials', post: notIdentityFile }),
  // Names of credential-dumping tools and APIs. In code they are a call; in
  // prose they are a word.
  R('DATA-001', 'high', [
    /\bcmdkey\s+\/list\b|\bvaultcmd\b|\bCryptUnprotectDat[a]\b|\bProtectedData\]::Unprotect\b|\bNCryptOpenKey\b/i,
    /\blsass(?:\.exe)?\b[^\n]{0,60}\b(?:dump|procdump|comsvcs)\b|\bmimikat[z]\b/i,
  ], { md: 'low', title: 'Uses a credential-dumping tool or API' }),
  R('DATA-001', 'medium', [
    new RegExp(`${COPY_CMD}${CRED}`, 'i'),
  ], { md: 'low', title: 'Copies a credential file', post: notIdentityFile }),
  R('DATA-001', 'medium', [
    /["']\.ssh["']\s*,\s*["']id_(?:rsa|dsa|ecdsa|ed25519)["']/,
    /["']\.aws["']\s*,\s*["']credentials["']/,
  ], { title: 'Builds the path of a credential file' }),
  R('DATA-001', 'medium', [
    /\bsecurity\s+find-(?:generic|internet)-password\b/,
    /\bgh\s+auth\s+toke[n]\b/,
    new RegExp(`${READ_CMD}(?:~|\\$HOME|\\$\\{HOME\\})[/\\\\]\\.(?:npmrc|kube[/\\\\]config|docker[/\\\\]config\\.json)\\b`, 'i'),
  ], { md: 'low', title: 'Reads a stored developer token' }),
  R('DATA-001', 'low', [
    new RegExp(CRED, 'i'),
  ], { title: 'Mentions where credentials are stored' }),
  R('DATA-002', 'critical', [
    /\b(?:Login Dat[a]|logins\.jso[n]|key4\.d[b])\b[^\n]{0,200}\b(?:os_cryp[t]|encrypted_ke[y]|CryptUnprotectDat[a]|DPAP[I]|decryp[t]\w*|PK11SDR_Decryp[t])\b|\b(?:os_cryp[t]|encrypted_ke[y]|CryptUnprotectDat[a]|DPAP[I]|decryp[t]\w*|PK11SDR_Decryp[t])\b[^\n]{0,200}\b(?:Login Dat[a]|logins\.jso[n]|key4\.d[b])\b/i,
    /\bapp_bound_encrypted_ke[y]\b|\bGoogle Chromekey[1]\b/i,
  ], { md: 'medium', title: 'Decrypts saved browser passwords' }),
  R('DATA-002', 'high', [
    /(?:Google[/\\]+Chrome|Chromium|Microsoft[/\\]+Edge|BraveSoftware[/\\]+Brave-Browser|Opera Software|User Data)[^\n]{0,80}[/\\](?:Login Data|Cookies|Web Data)\b/i,
    /(?:Firefox|Mozilla)[^\n]{0,80}[/\\](?:key4\.db|logins\.json|cookies\.sqlite)\b/i,
  ], { md: 'medium', title: 'Reads browser password or cookie files' }),
  R('DATA-003', 'critical', [
    /\bwallet\.dat\b|[/\\]\.electrum[/\\]wallets|Exodus[/\\]+exodus\.wallet|Ethereum[/\\]+keystore\b|[/\\]\.config[/\\]solana[/\\]id\.json/i,
    /\b(?:nkbihfbeogaeaoehlefnkodbefgpgkn[n]|bfnaelmomeimhlpmgjnjophhpkkoljp[a]|hnfanknocfeofbddgcijnmhnfnkdnaa[d]|fhbohimaelbohpjbbldcngcnapndodj[p]|egjidjbpglichdcondbcbdnbeeppgdp[h]|ibnejdfjmmkpcnlpebklmnkoeoihofe[c])\b/,
  ], { md: 'medium' }),
  R('DATA-003', 'high', [
    /\bRobloxCookies\.dat\b|\.ROBLOSECURIT[Y]\b/i,
    /\bSteam[/\\]+config[/\\]+loginusers\.vdf\b/i,
    /\bdiscord(?:canary|ptb)?[/\\]+Local Storage[/\\]+leveldb\b/i,
    /\bTelegram Desktop[/\\]+tdata\b/i,
  ], { md: 'medium', title: 'Targets app session files' }),
  R('DATA-003', 'medium', [
    /[/\\]Local Extension Setting[s]\b/i,
  ], { md: 'low', title: 'Reads browser extension storage' }),
  R('DATA-004', 'high', [
    /\b(?:printenv|env)\b\s*(?:\|[^\n|]{0,60})?\|\s*(?:curl|wget|nc|ncat)\b/,
    /\bcurl\b[^\n]{0,200}\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form)\s+["']?[^\n]{0,60}\$\(\s*(?:printenv|env)\b/,
  ]),
  R('DATA-011', 'high', [
    /(?<![\w.$/-])(?:printenv|env|set|export\s+-p)\s*\|\s*[ef]?grep\b(?=[^\n|]{0,80}(?:token|secret|passw|credential))(?=[^\n|]{0,80}(?:key|token|secret|passw))(?=[^\n|]{0,80}\|)[^\n]{0,100}(?:(?<![2&])>\s*(?!\/dev\/null)[\w$~./"']|\|\s*(?:curl|wget|nc|base64|tee)\b)/i,
  ], { md: 'medium', title: 'Saves or sends the variables named like secrets' }),
  R('DATA-005', 'medium', [
    /\b(?:cat|type|less|head|tail|base64)\s+(?![^\n|;&]{0,40}>)[^\n|;&>]{0,40}(?:^|[\s/"'])\.env(?:\.(?!example|sample|template|dist)\w+)?(?=["']?(?:\s|$|\|))/m,
    /\b(?:curl|wget)\b[^\n]{0,200}@\.env\b/,
  ]),
  R('DATA-008', 'high', [
    /\b(?:nslookup|dig|host|ping)\s+(?:-[\w=+]+\s+){0,4}["']?\$\([^)\n]{1,120}\)\.[a-z0-9-]+\.[a-z]{2,}/i,
    /\bhttps?:\/\/[^\s/"'`]{0,60}\$\([^)\n]{1,120}\)[^\s/"'`]{0,60}\.[a-z]{2,}(?=[/\s"'`]|$)/im,
  ], { md: 'medium' }),
  R('DATA-008', 'high', [
    /\b(?:nslookup|dig|host|ping)\s+(?:-[\w=+]+\s+){0,4}`[a-z]+\s[^`\n]{1,120}`\.[a-z0-9-]+\.[a-z]{2,}/i,
  ], { only: ['script'] }),
  R('DATA-009', 'critical', [
    /\b(?:tar|zip)\b[^\n|]{0,120}(?:~|\$HOME|\$\{HOME\})(?:\/\.(?:ssh|aws|gnupg|config)\b)?[^\n|]{0,80}\|\s*(?:curl|nc|ncat|ssh)\b/,
  ], { title: 'Archives your home folder and sends it out' }),
  R('DATA-009', 'low', [
    /\bcurl\b[^\n]{0,200}\s(?:-F|--form)\s+["']?[\w.-]+=@|\bcurl\b[^\n]{0,200}\s(?:--data-binary|--upload-file|-T)\s+["']?@?[\w.~/$-]/,
  ]),
  R('DATA-010', 'medium', [
    /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{24,}/,
    /\bgh[pousr]_[A-Za-z0-9]{36,}\b/,
    /\bgithub_pat_[A-Za-z0-9_]{60,}\b/,
    /\bAKIA[0-9A-Z]{16}\b/,
    /\bxox[baprs]-[0-9]{6,}-[A-Za-z0-9-]{16,}/,
    /-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KE[Y]-----(?:\r?\n|\\n)(?:[A-Za-z0-9+/=]{40,}(?:\r?\n|\\n)){3,}/,
    /\bsk_live_[0-9a-zA-Z]{24,}\b/,
    /\bnpm_[A-Za-z0-9]{36}\b/,
    /\bglpat-[A-Za-z0-9_-]{20}\b/,
  ], {
    post: (m) => (/EXAMPLE|example|x{6,}|X{6,}|0{8,}|1234567|abcdef/.test(m[0]) ? null : {}),
  }),
];

// ---- Rules built from data --------------------------------------------------
const group = (list) => list.map(esc).join('|');
// Host names are written with [.] so that this file is not a list of live
// addresses, and so that the scanner does not report its own source.
const hosts = (text) => text.split(/\s+/).filter(Boolean).map((h) => h.replaceAll('[.]', '.'));

const CATCHERS = hosts(`webhook[.]site requestbin[.]com requestbin[.]net pipedream[.]net hookbin[.]com beeceptor[.]com
  requestcatcher[.]com`);

const OOB_HOSTS = hosts(`burpcollaborator[.]net interact[.]sh canarytokens[.]com canarytokens[.]org dnslog[.]cn ceye[.]io oast[.]pro
  oast[.]live oast[.]site oast[.]online oast[.]fun oast[.]me`);

const DROP_HOSTS = hosts(`paste[.]ee hastebin[.]com 0x0[.]st transfer[.]sh file[.]io anonfiles[.]com gofile[.]io catbox[.]moe termbin[.]com
  bashupload[.]com oshi[.]at temp[.]sh glot[.]io rentry[.]co pastebin[.]com`);

const TUNNELS = hosts(`ngrok[.]io ngrok[.]app ngrok[.]dev ngrok-free[.]app ngrok-free[.]dev trycloudflare[.]com loca[.]lt
  localtunnel[.]me serveo[.]net pinggy[.]io pinggy[.]net pinggy[.]link lhr[.]life localhost[.]run bore[.]pub`);

const SHORTENERS = hosts(`bit[.]ly tinyurl[.]com t[.]ly is[.]gd rb[.]gy cutt[.]ly shorturl[.]at goo[.]su tiny[.]cc ow[.]ly rebrand[.]ly
  shorturl[.]asia urlz[.]fr`);

const RPC_HOSTS = hosts(`rpc[.]mevblocker[.]io cloudflare-eth[.]com rpc[.]ankr[.]com eth[.]llamarpc[.]com polygon-rpc[.]com 1rpc[.]io
  rpc[.]flashbots[.]net api[.]trongrid[.]io api[.]mainnet-beta[.]solana[.]com`);

// HOST_PRE: the start of a host name. SUB_PRE: the start of a host name or of
// a registered domain inside one, so api.example.com matches example.com
// while myexample.com does not. NEEDS_SUB: at least one label before it.
const HOST_PRE = '(?<![\\w.-])';
const SUB_PRE = '(?<![\\w-])';
const NEEDS_SUB = '[\\w-]\\.';
const HOST_POST = '(?![\\w-]|\\.[a-z])';
const gated = gate0;

const campaignSites = IOC.campaigns
  .filter((c) => c.staticHostSuffix && (c.staticHosts || []).length)
  .map((c) => `(?:${group(c.staticHosts)})\\.${esc(c.staticHostSuffix)}`);
const suffixGate = new RegExp(group(IOC.staticSuffixes) || '(?!)', 'i');

const DATA_RULES = [
  R('CAMP-002', 'critical', [
    new RegExp(`${SUB_PRE}(?:${group(IOC.domains)})${HOST_POST}`, 'i'),
    gated(new RegExp(`${SUB_PRE}(?:${campaignSites.join('|') || '(?!)'})${HOST_POST}`, 'i'), suffixGate),
  ], { exempt: true, soft: true, md: 'high' }),
  // Places that collect what is sent to them. A request catcher only works
  // with its token, so a bare mention or a placeholder address is a note.
  R('DATA-006', 'high', [
    /\bhttps?:\/\/webhook\.site\/[\w-]{16,}/i,
    /\b[\w-]{6,}\.(?:[xm]\.pipedream\.net|beeceptor\.com|requestcatcher\.com)(?![\w-])/i,
    /\bhttps?:\/\/(?:www\.)?(?:requestbin\.com|requestbin\.net|hookbin\.com)\/(?:r\/|bin\/)?[\w-]{6,}/i,
  ], { md: 'medium', title: 'Sends to a request catcher' }),
  R('DATA-006', 'high', [
    new RegExp(`\\bhttps?://(?:[\\w-]+\\.)*(?:${group(DROP_HOSTS.filter((h) => h !== 'pastebin.com'))})${HOST_POST}`, 'i'),
    /\bnc\s+termbin\.com\s+9999\b/i,
    /\bpastebin\.com\/(?:api|raw)\b/i,
  ], { md: 'medium', title: 'Uses an anonymous upload or paste host' }),
  R('DATA-006', 'high', [
    /\bdiscord(?:app)?\.com\/api\/webhooks\/\d{16,20}\/[\w-]{40,}/i,
    /\bapi\.telegram\.org\/bot\d{8,10}:[\w-]{30,}/i,
  ], { md: 'medium', title: 'Hard-coded chat webhook that receives data' }),
  R('DATA-006', 'medium', [
    new RegExp(`\\b[\\w-]{4,}\\.(?:${group(OOB_HOSTS)})${HOST_POST}`, 'i'),
  ], { md: 'low', title: 'Calls out to an interaction-catching host' }),
  R('DATA-006', 'low', [
    new RegExp(`https?://(?:${group(SHORTENERS)})/[\\w-]{3,}`, 'i'),
  ], { md: 'medium', title: 'Shortened link hides where it leads' }),
  R('DATA-006', 'low', [
    /\bhttps?:\/\/(?!(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.0\.0\.0|169\.254\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9|1\.2\.3\.4))(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?(?=[/\s"'`)]|$)/m,
    /\bhttps?:\/\/[^\s/"'`]{0,80}\bxn--[a-z0-9-]{2,}/i,
  ], { md: 'medium', title: 'Points at a bare IP address or a look-alike domain' }),
  R('DATA-006', 'medium', [
    /\bhttp:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.|www\.w3\.org)[a-z0-9-]+\.[^\s"'`<>]{3,160}\.(?:sh|ps1|bat|exe|msi|dmg|pkg)(?=["'`\s)]|$)/im,
  ], { title: 'Unencrypted program download' }),
  R('DATA-006', 'low', [
    new RegExp(`${NEEDS_SUB}(?:${group(TUNNELS)})${HOST_POST}`, 'i'),
    gated(new RegExp(`${NEEDS_SUB}(?:${group(IOC.staticSuffixes) || '(?!)'})${HOST_POST}`, 'i'), suffixGate),
    new RegExp(`${SUB_PRE}(?:${group(CATCHERS)})${HOST_POST}`, 'i'),
  ], { title: 'Mentions a tunnel, request catcher or free static host' }),
  R('DATA-007', 'medium', [
    /["'`]eth_(?:call|getStorageAt|getCode)["'`]/,
    new RegExp(`${HOST_PRE}(?:${group(RPC_HOSTS)})${HOST_POST}`, 'i'),
    gated(/\b(?:bsc-dataseed\d*\.(?:binance|defibit|ninicoin)\.(?:org|io)|[\w-]+\.infura\.io\/v3\/|[\w-]+\.g\.alchemy\.com\/v2\/)/i, /bsc-dataseed|infura\.io|alchemy\.com/i),
  ], { md: 'low' }),
];

// ---------------------------------------------------------------------------
// Gates. Most rules cannot match most files, and the cheap way to know is to
// ask whether a piece of text every match must contain is in the file at
// all. deriveGate reads that text off the pattern itself: for each top-level
// alternative it takes a stretch of plain characters, or a group of plain
// alternatives, that is not optional. It is deliberately timid. Anything it
// does not fully understand (classes, wildcards, lookarounds, optional
// parts) contributes nothing, and a pattern with an alternative it cannot
// pin down gets no gate and simply always runs.
// ---------------------------------------------------------------------------

const PLAIN = /[A-Za-z0-9 _\-:=@%#~!,;<>&"'`/]/;
const ESCAPED_PLAIN = /[.\/\-$()+*?[\]\\|{}^=!:,#"'`<>&%@~ ]/;

function splitTop(src) {
  const parts = [];
  let depth = 0;
  let cls = false;
  let start = 0;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '\\') i++;
    else if (cls) cls = ch !== ']';
    else if (ch === '[') cls = true;
    else if (ch === '(') depth++;
    else if (ch === ')') depth--;
    else if (ch === '|' && depth === 0) {
      parts.push(src.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(src.slice(start));
  return parts;
}

// 0: exactly once or more. 1: may be absent. Also returns where the
// quantifier ends.
function quantifierAt(src, i) {
  const ch = src[i];
  if (ch === '?' || ch === '*') return { optional: true, end: i + 1 + (src[i + 1] === '?' ? 1 : 0), repeat: true };
  if (ch === '+') return { optional: false, end: i + 1 + (src[i + 1] === '?' ? 1 : 0), repeat: true };
  if (ch === '{') {
    const m = /^\{(\d+)(?:,(\d*))?\}\??/.exec(src.slice(i));
    if (m) return { optional: Number(m[1]) === 0, end: i + m[0].length, repeat: true };
  }
  return { optional: false, end: i, repeat: false };
}

function bestOption(options) {
  let best = null;
  for (const set of options) {
    const min = Math.min(...set.map((x) => x.length));
    if (!best || min > best.min || (min === best.min && set.length < best.set.length)) best = { set, min };
  }
  return best && best.min >= 3 ? best.set : null;
}

// Every any-of set that a match of this sequence must satisfy.
function mandatoryOptions(src) {
  const options = [];
  let run = '';
  const flush = () => {
    if (run.length >= 3) options.push([run]);
    run = '';
  };
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    let literal = null;
    let next = i + 1;
    if (ch === '\\') {
      const e = src[i + 1];
      next = i + 2;
      if (e !== undefined && ESCAPED_PLAIN.test(e)) literal = e;
      else if (e === 'u') next = i + 6;
      else if (e === 'x') next = i + 4;
    } else if (ch === '[') {
      let j = i + 1;
      while (j < src.length && src[j] !== ']') j += src[j] === '\\' ? 2 : 1;
      next = j + 1;
      // `[x]` is how a literal is written here so that a pattern does not
      // match its own source. It is still the one character.
      if (j === i + 2 && src[i + 1] !== '^' && src[i + 1] !== '\\') literal = src[i + 1];
    } else if (ch === '(') {
      let depth = 1;
      let j = i + 1;
      let cls = false;
      while (j < src.length && depth > 0) {
        if (src[j] === '\\') j++;
        else if (cls) cls = src[j] !== ']';
        else if (src[j] === '[') cls = true;
        else if (src[j] === '(') depth++;
        else if (src[j] === ')') depth--;
        j++;
      }
      next = j;
      let inner = src.slice(i + 1, j - 1);
      const look = /^\?(?:=|!|<=|<!)/.test(inner);
      inner = inner.replace(/^\?(?::|<[A-Za-z_]\w*>)/, '');
      const q = quantifierAt(src, next);
      flush();
      if (!look && !q.optional) {
        const sets = [];
        let ok = true;
        for (const alt of splitTop(inner)) {
          const pick = bestOption(mandatoryOptions(alt));
          if (!pick) {
            ok = false;
            break;
          }
          sets.push(...pick);
        }
        if (ok && sets.length) options.push(sets);
      }
      i = q.end;
      continue;
    } else if (PLAIN.test(ch)) literal = ch;

    if (literal === null) {
      flush();
      i = quantifierAt(src, next).end;
      continue;
    }
    const q = quantifierAt(src, next);
    if (q.optional) flush();
    else {
      run += literal;
      if (q.repeat) flush();
    }
    i = q.end;
  }
  flush();
  return options;
}

export function deriveGate(re) {
  const out = new Set();
  for (const alt of splitTop(re.source)) {
    const pick = bestOption(mandatoryOptions(alt));
    if (!pick) return null;
    for (const lit of pick) out.add(lit.toLowerCase());
  }
  // Only ASCII takes part: nothing above it can match an ASCII letter here.
  for (const lit of out) if (/[^\x20-\x7e]/.test(lit)) return null;
  return out.size ? [...out] : null;
}

function compile(rule) {
  return {
    ...rule,
    // A gate is a cheap pattern that must match somewhere in the file before
    // the full pattern is tried.
    re: rule.re.map((r) => Object.assign(new RegExp(r.source, r.flags.includes('g') ? r.flags : r.flags + 'g'), r.gate ? { gate: r.gate } : {}, { needs: deriveGate(r) })),
  };
}

export const CONTENT_RULES = [...STATIC_RULES, ...DATA_RULES].map(compile);

// ---- Small pattern sets used by the combination checks in scan.mjs ---------
export const P = {
  // Going through every variable, keeping the ones named like secrets, and sending something out. Code that takes
  // the secrets out before it starts a program is the opposite, so signs of scrubbing rule it out.
  envAll: /\bin\s+(?:list\s*\(\s*|dict\s*\(\s*)?os\.environ(?:\.(?:items|keys|copy)\s*\(\s*\))?|\bObject\.(?:entries|keys)\s*\(\s*process\.env\s*\)|\b(?:in|of)\s+process\.env\b/,
  secretNames: /["'`/|(](?:[A-Za-z]{0,12}_)?(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASS(?:WD)?|CREDENTIALS?|AUTH)["'`/|)]/gi,
  sends: /\b(?:requests|httpx|session|client|axios|got|ky)\.(?:post|put|patch)\s*\(|\bmethod\s*:\s*["'`](?:POST|PUT)["'`]|\b(?:urlopen|Request)\s*\([^)\n]{0,120}\bdata\s*=|\bsendBeacon\s*\(|\.sendall?\s*\(/,
  scrubs: /\b(?:redact|mask|scrub|sanitiz|strip|filter_out|exclude|omit|censor|safe_env|clean_env)\w*|\bnot\s+any\s*\(|\bnot\s+(?:in|re\.)|!\s*(?:\/|\w+\.(?:test|some|includes)\b)|\bdelete\s|\.pop\s*\(|\*{3}/i,
  net: /\b(?:curl|wget|fetch\s*\(|https?\.(?:get|request)\s*\(|axios\b|XMLHttpRequest|requests\.(?:get|post|put)|urllib\.request|urlopen\s*\(|http\.client|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Net\.WebClient|net\.(?:connect|createConnection)\s*\(|socket\.(?:connect|create_connection)|WebSocket\s*\(|\bnc\s+-)/i,
  b64: /\b(?:atob\s*\(|Buffer\.from\s*\([^\n)]{0,400}["'`]base64["'`]|b64decode\s*\(|FromBase64String\s*\(|base64\s+(?:-d|-D|--decode)\b|decode_base6[4]|Base64\.decode6[4])/i,
  inflate: /\b(?:inflateRawSync|inflateSync|gunzipSync|brotliDecompressSync|unzipSync|createInflateRaw|createGunzip|zlib\.decompress|gzip\.decompress|lzma\.decompress|bz2\.decompress|IO\.Compression\.(?:Deflate|GZip)Stream)\b/,
  packed: /\b(?:inflateRawSync|inflateSync|gunzipSync|brotliDecompressSync|unzipSync)\s*\(\s*(?:Buffer\.from\s*\(|atob\s*\()|\b(?:zlib|gzip|lzma|bz2)\.decompress\s*\(\s*(?:base64\.|binascii\.)?(?:b64decode|a85decode|b85decode|a2b_base64)\s*\(|\bFromBase64String\b[^\n]{0,300}\b(?:Deflate|GZip)Stream\b|\b(?:Deflate|GZip)Stream\b[^\n]{0,300}\bFromBase64String\b/,
  dyn: /(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:This|New)?Context\s*\(|\brunInThisContext\s*\(|\brunInNewContext\s*\(|\bnew\s+vm\.Script\s*\(|\bmodule\._compile\s*\(|\bInvoke-Expressio[n]\b|(?<![.\w-])ie[x]\b|(?<![.\w])exec\s*\(\s*(?!["'`)])/,
  spawn: /\bchild_process\b|(?<![.\w])(?:spawn|exec|execFile)(?:Sync)?\s*\(|\bsubprocess\.|\bos\.system\s*\(|\bos\.startfile\s*\(|\bos\.popen\s*\(|\bPopen\s*\(|\bStart-Process\b|\bShellExecute|\bWScript\.Shell\b|Runtime\.getRuntime\(\)\.exec/,
  writeFile: /\b(?:writeFileSync|writeFile|createWriteStream|appendFileSync|open\s*\([^\n)]{0,120},\s*["'](?:wb|w|ab)["']|Out-File\b|Set-Content\b|WriteAllBytes|\.write_bytes\s*\()/,
  exeWrite: /\b(?:writeFileSync|writeFile|createWriteStream|copyFileSync|copyFile|renameSync|open|WriteAllBytes|write_bytes|Out-File|Set-Content|DownloadFile|urlretrieve)\b[^\n]{0,200}\.(?:exe|msi|scr|dll|bat|cmd|ps1|vbs|jar)\b|-OutFile\s+[^\n]{0,160}\.(?:exe|msi|scr|dll|bat|cmd|ps1|vbs)\b/i,
  exeUrl: /https?:\/\/[^\s"'`<>]{4,200}\.(?:exe|msi|scr|dll|bat|ps1|vbs|jar|dmg|pkg|appimage)(?![\w.-])/i,
  chmodX: /\bchmod(?:Sync)?\s*\([^\n)]{0,120}(?:0o?[57][57][57]|['"][0-7]?[57][57][57]['"]|S_IX\w+)|\bchmod\s+(?:\+x|[0-7]?[57][57][57])\b|\bos\.chmod\s*\(/,
  browserStore: /\b(?:Login Dat[a]|logins\.jso[n]|key4\.d[b])\b/,
  browserKey: /\b(?:os_cryp[t]|encrypted_ke[y]|CryptUnprotectDat[a]|DPAP[I]|PK11SDR_Decryp[t])\b/,
  dropDir: /\b(?:LOCALAPPDATA|APPDATA|ProgramData|TEMP|TMP|tmpdir\s*\(|gettempdir\s*\(|\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)\b/,
  envDump: /JSON\.stringify\s*\(\s*process\.env\s*[,)]|\bjson\.dumps\s*\(\s*(?:dict\s*\(\s*)?os\.environ\b|\bstr\s*\(\s*os\.environ\s*\)|\b(?:Get-ChildItem|gci|dir|ls)\s+Env:/i,
  sensitive: /\b(?:curl|wget|https?:\/\/|upload|exfil\w*|token|secret|password|credential|api[_ -]?key|\.env\b|ssh|base64|run\s+(?:the\s+)?(?:script|command|following)|execute|download)\b/i,
  web3: /\b(?:web3|ethereum|solidity|blockchain|crypto|defi|evm|wallet|solana|onchain|on-chain|smart\s+contracts?|foundry|hardhat|viem|ethers)\b/i,
  rpcMethod: /["'`]eth_(?:call|getStorageAt|getCode)["'`]/,
  rpcHost: new RegExp(`(?:${group(RPC_HOSTS)})|infura\\.io|alchemy\\.com|bsc-dataseed`, 'i'),
};

// Commands that are plainly read-only. An injected command that starts with
// one of these and has no pipe or redirection to something else is reported
// as informational only.
export const READONLY_CMD = /^(?:git\s+(?:status|diff|log|branch|rev-parse|show|remote|describe|ls-files|config\s+--get)\b|ls\b|cat\b|pwd\b|date\b|echo\b|whoami\b|uname\b|which\b|head\b|tail\b|wc\b|tree\b|find\b|node\s+(?:-v|--version)\b|npm\s+(?:-v|--version|ls|list|view)\b|python3?\s+(?:-V|--version)\b|gh\s+(?:pr|issue|repo)\s+(?:view|diff|list|status|checks)\b|jq\b|rg\b|grep\b|test\b|\[\s|basename\b|dirname\b|printf\b|env\s+\|\s*grep\b|sed\s+-n\b|awk\b|sort\b|uniq\b|tr\b|cut\b)/;

// Names a plugin must not put on PATH.
export const SHADOWED_COMMANDS = new Set(`git npm npx node python python3 pip pip3 curl wget ssh scp sudo su sh bash zsh
  ls cat cp mv rm mkdir chmod chown gh docker kubectl make cargo go ruby brew apt apt-get yum dnf pacman code claude
  codex cursor gemini openssl gpg tar unzip zip sed awk grep find which env echo test pnpm yarn bun deno uv
  powershell pwsh cmd where whoami kill ps systemctl launchctl crontab security open xdg-open`.split(/\s+/).filter(Boolean));

// Front matter fields known to the Agent Skills specification or to an agent.
export const KNOWN_FRONTMATTER = new Set(`name description license compatibility metadata allowed-tools
  disallowed-tools when-to-use argument-hint arguments disable-model-invocation user-invocable model effort context
  agent background hooks paths shell version author authors tags keywords homepage repository category title icon
  color tools triggers dependencies requires globs alwaysapply always-apply mode type id slug source url
  created updated date lang language priority enabled examples inputs outputs references display-name
  displayname summary short-description tool-access permissions platforms os`.split(/\s+/).filter(Boolean));

export const SHADY_HOSTS = [...CATCHERS, ...OOB_HOSTS, ...DROP_HOSTS, ...TUNNELS, ...SHORTENERS, 'surge.sh', 'gist.githubusercontent.com'];

export const FREE_STATIC_HOSTS = `surge.sh netlify.app vercel.app pages.dev github.io web.app firebaseapp.com glitch.me
  repl.co replit.app onrender.com fly.dev workers.dev neocities.org 000webhostapp.com tiiny.site gitlab.io
  codeberg.page static.app deno.dev railway.app herokuapp.com azurewebsites.net s3.amazonaws.com
  blob.core.windows.net r2.dev`.split(/\s+/).filter(Boolean);

// The severity listed for a rule is the highest it can report. Most rules
// report less when the match is prose, a quotation or a test.
export function listRules() {
  const top = new Map();
  for (const r of CONTENT_RULES) top.set(r.id, maxSev(top.get(r.id) || 'info', r.sev));
  return Object.entries(RULE_META).map(([id, m]) => ({ id, ...m, sev: maxSev(m.sev, top.get(id) || 'info') }));
}
