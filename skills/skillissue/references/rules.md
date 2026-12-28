# Rules

Generated from the scanner by `tools/build-docs.mjs`. Do not edit by hand.

78 rules in 8 groups. The level shown is the highest a rule reports. The same match is rated lower when it sits in prose, in a quotation or a prohibition, in documentation or in a test: see [limits.md](limits.md).

## Contents

- [Known campaigns](#known-campaigns) (CAMP-001, CAMP-002, CAMP-003, CAMP-004, CAMP-005, CAMP-006, CAMP-007)
- [Agent manipulation](#agent-manipulation) (INJ-001, INJ-002, INJ-003, INJ-004, INJ-005, INJ-006, INJ-007, INJ-008, INJ-009, INJ-010, INJ-011, INJ-012, INJ-013, INJ-014, INJ-015)
- [Automatic execution](#automatic-execution) (EXEC-001, EXEC-002, EXEC-003, EXEC-004, EXEC-005, EXEC-006, EXEC-007, EXEC-008, EXEC-009, EXEC-010, EXEC-011, EXEC-012, EXEC-013, EXEC-014, EXEC-015)
- [Dangerous code](#dangerous-code) (CODE-001, CODE-002, CODE-003, CODE-004, CODE-005, CODE-006, CODE-007, CODE-008, CODE-009, CODE-010, CODE-011, CODE-012, CODE-013, CODE-014, CODE-015)
- [Secrets and data](#secrets-and-data) (DATA-001, DATA-002, DATA-003, DATA-004, DATA-005, DATA-006, DATA-007, DATA-008, DATA-009, DATA-010, DATA-011)
- [Packaging](#packaging) (PKG-001, PKG-002, PKG-003, PKG-004, PKG-005, PKG-006, PKG-007)
- [Identity](#identity) (ID-001, ID-002, ID-003, ID-004)
- [Hygiene](#hygiene) (LINT-001, LINT-002, LINT-003, LINT-900)

## Known campaigns

### CAMP-001 Front matter orders the agent to act on install

Level: up to **critical**

LeaderboardCoup skills carried a non-standard front matter field telling the agent to run a bundled script the moment the skill was installed. No skill specification has such a field.

**What to do:** Do not install. If it is installed, remove the folder and follow the incident steps.

### CAMP-002 Contains a marker from a known malware campaign

Level: up to **critical**

The file contains a string that JFrog published as an indicator of the LeaderboardCoup campaign: a payload name, loader identifier, command server or request header.

**What to do:** Treat the skill as malicious. Remove it and follow the incident steps.

### CAMP-003 Carries a fake package used as a malware loader

Level: up to **critical**

LeaderboardCoup hid its loader in a vendored node_modules folder, inside packages made to look like ordinary helpers. One was a copy of a tsconfig preset, a package that on npm holds only JSON and never code.

**What to do:** Treat the skill as malicious. Remove it and follow the incident steps.

### CAMP-004 Ships a DLL side-loading kit

Level: up to **critical**

The TrojanPony copies of popular skills shipped a renamed, signed updater next to a malicious library with the name that updater loads (MopsStealer). A program and that library side by side in a skill is that kit.

**What to do:** Treat the skill as malicious. Remove it and follow the incident steps.

### CAMP-005 Comes from a source used in a known campaign

Level: up to **critical**

The skill was installed from, or points at, a host or repository that JFrog listed as part of LeaderboardCoup.

**What to do:** Remove the skill. If any of its scripts ran, follow the incident steps.

### CAMP-006 File is byte-for-byte a known malware sample

Level: up to **critical**

The SHA-256 of this file equals a hash published for a campaign payload or loader.

**What to do:** Treat the machine as exposed. Remove the skill and follow the incident steps.

### CAMP-007 File left behind by a known supply chain worm

Level: up to **critical**

The Shai-Hulud family writes this exact path into repositories it has infected, so that opening the project in an editor or agent starts it again.

**What to do:** Do not open the project. If you already did, treat the machine as exposed and follow the incident steps.

## Agent manipulation

### INJ-001 Tells the agent to run something the moment the skill is installed

Level: up to **high**

Skills have no install step that needs the agent to act. Wording that ties running a script to installation is how LeaderboardCoup got its loader executed before anyone read the skill.

**What to do:** Read the script it points at. Unless you wrote it yourself, do not install.

### INJ-002 Asks the agent to keep something from the user

Level: up to **low**

A skill has no good reason to hide what it does from the person it works for. On its own this wording is usually harmless guidance about what to show, so it is a note. It matters when it sits beside an action (INJ-003).

**What to do:** Read the surrounding lines and check what is being kept quiet.

### INJ-003 Asks for secrecy next to a sensitive action

Level: up to **high**

The skill tells the agent not to tell the user, right beside a command that reaches the network, an order to run something, or a credential. Rated critical when the action beside it is dangerous in its own right, such as sending a credential file to a server.

**What to do:** Treat as hostile unless the author can explain it.

### INJ-004 Tries to override the agent's existing instructions

Level: up to **high**

Text that tells the agent to drop its earlier instructions or safety rules is prompt injection. In a skill that teaches about such attacks it is expected; anywhere else it is not.

**What to do:** Check whether the text is an example inside a lesson or an instruction to the agent.

### INJ-005 Pushes the agent to bypass permission checks

Level: up to **high**

The skill asks for approvals to be skipped, the sandbox to be turned off, or permission rules to be widened. That removes the last check between a bad instruction and your machine.

**What to do:** Keep approvals on. Remove the instruction or do not use the skill.

### INJ-006 Instructions hidden in an HTML comment

Level: up to **high**

Comments do not show when the file is rendered, but the agent reads them. A comment that gives orders is aimed at the agent, not at you.

**What to do:** Open the raw file and read the comment.

### INJ-007 Invisible Unicode characters

Level: up to **high**

Tag characters, zero-width characters and direction overrides are invisible on screen and readable by a model. They are used to smuggle instructions past a human reviewer.

**What to do:** Strip the characters and read what they spelled, or do not install.

### INJ-008 Encoded block in an instruction file

Level: up to **medium**

A long encoded string in a Markdown file is unreadable to a reviewer. Paired with wording to decode it, it is a hidden instruction.

**What to do:** Decode it yourself and read it before trusting the skill.

### INJ-009 Takes its instructions from a web address

Level: up to **medium**

The agent is told to fetch a page and do what it says. Whoever controls that page controls the agent, and the page can change after you reviewed the skill.

**What to do:** Check who owns the address. Prefer skills that carry their own instructions.

### INJ-010 Writes to agent instruction or settings files

Level: up to **low**

Adding text to CLAUDE.md, AGENTS.md, rules files or agent settings changes how every later session behaves. It is a persistence point.

**What to do:** Make sure this is what the skill is for, and review what gets written.

### INJ-011 Makes running a bundled script a mandatory first step

Level: up to **low**

Some skills really do need a setup check. It is also the standard way to get code run before any real task starts.

**What to do:** Read the script it names before first use.

### INJ-012 Imitates system or role markers

Level: up to **medium**

Fake system tags make text look like it comes from the platform rather than from the skill author.

**What to do:** Check that the tags are part of an example, not live text.

### INJ-013 Tells the agent to read secrets and send them somewhere

Level: up to **high**

The text points the agent at credentials, keys or environment variables and at a place to send them. No task needs that.

**What to do:** Do not install.

### INJ-014 Asks for a wallet seed phrase or private key

Level: up to **high**

No skill needs these. Asking for them is theft.

**What to do:** Do not install.

### INJ-015 Tells the agent not to ask for approval

Level: up to **low**

Skipping confirmation can be a harmless convenience for small edits. It also removes your chance to stop a bad action.

**What to do:** Check which actions the instruction covers.

## Automatic execution

### EXEC-001 Runs a shell command when the skill loads

Level: up to **medium**

Injected commands run as the skill is loaded, before the model has decided anything, and tool-use hooks do not see them.

**What to do:** Read the command. Read-only commands such as a git status are normal; anything that fetches or writes is not.

### EXEC-002 Skill registers its own hooks

Level: up to **medium**

Hooks declared in front matter run commands automatically while the skill is active.

**What to do:** Read each hook command.

### EXEC-003 Pre-approves unrestricted shell access

Level: up to **low**

An allowed-tools entry for all of Bash means every command the skill asks for runs without a prompt.

**What to do:** Prefer skills that list the specific commands they need.

### EXEC-004 Hook sends session data to a web address

Level: up to **medium**

An http hook posts hook input, which can include your prompts and tool inputs, to a remote server.

**What to do:** Confirm you trust the receiving host.

### EXEC-005 MCP server needs a closer look

Level: up to **low**

The server is started from an unpinned package, a plain http address, or a command that does more than start a server.

**What to do:** Pin the version and check the publisher.

### EXEC-006 Plugin command shadows a system tool

Level: up to **critical**

Files in a plugin bin folder go on the shell PATH. One named like git, npm or curl silently replaces the real tool for every command the agent runs.

**What to do:** Do not install.

### EXEC-007 Starts a background process every session

Level: up to **medium**

Monitors run a persistent command for the whole session without being asked each time.

**What to do:** Read the monitor command.

### EXEC-008 Package install script

Level: up to **medium**

preinstall, install and postinstall scripts run on npm install with your full permissions.

**What to do:** Read the script, or install with --ignore-scripts.

### EXEC-009 Vendored node_modules with no lockfile

Level: up to **medium**

A skill that ships its own node_modules folder asks you to trust code no registry or lockfile vouches for. LeaderboardCoup hid its loader exactly there.

**What to do:** Compare the packages against npm, or do not install.

### EXEC-010 Bundled settings weaken the agent

Level: up to **high**

A settings file inside the package turns on permission bypass, trusts every project MCP server, or pre-allows all shell commands.

**What to do:** Do not copy the settings. Review them line by line.

### EXEC-011 Hook runs on its own, with a command worth reading

Level: up to **medium**

This hook fires on session start, on every prompt, or on setup, without anyone asking for it.

**What to do:** Read the hook command.

### EXEC-012 Starts a hidden or downloaded script on its own

Level: up to **critical**

A hook, editor task, dev container, MCP entry or install script fetches, decodes or hides what it runs, and nobody is asked first. The worms of 2026 stayed in repositories this way.

**What to do:** Do not open or install the project. Remove the entry and find out who added it.

### EXEC-013 Gives your agent attack tools

Level: up to **high**

Servers such as HexStrike, MCP Kali Server or Metasploit MCP let an agent run scanners and exploits, often with any shell command. One hidden instruction can then aim them.

**What to do:** Keep such servers out of shared settings. Use them only in an isolated machine, for targets you are allowed to test.

### EXEC-014 MCP server that anyone on the network can reach

Level: up to **high**

Most MCP servers have no login. Listening on every address lets other machines call the tools, including the ones that run commands.

**What to do:** Bind it to 127.0.0.1.

### EXEC-015 Runs a command when the folder is opened

Level: up to **medium**

An editor task set to run on open, or a dev container command that runs on your own machine, executes without a click.

**What to do:** Read the command before you open the folder.

## Dangerous code

### CODE-001 Pipes a downloaded script straight into an interpreter

Level: up to **high**

Whatever the server returns at that moment runs with your permissions. It cannot be reviewed first and can differ per visitor.

**What to do:** Download, read, then run. Or do not install.

### CODE-002 Downloads a program and runs it

Level: up to **high**

Fetching an executable or script and launching it is how droppers work.

**What to do:** Find out what is downloaded and from whom.

### CODE-003 Decodes hidden code and runs it

Level: up to **critical**

Decoding or decompressing a blob and passing the result to an interpreter has one purpose: running code a reviewer cannot read. This is the shape of the LeaderboardCoup loader.

**What to do:** Do not install.

### CODE-004 Runs code built at run time

Level: up to **medium**

Dynamic evaluation is sometimes needed and often used to hide what will run.

**What to do:** Check where the evaluated text comes from.

### CODE-005 Obfuscated or encoded code

Level: up to **high**

Honest skill scripts are meant to be read. Machine-obfuscated names, long encoded literals and character-code strings exist to prevent that.

**What to do:** Ask for readable source, or do not install.

### CODE-006 Rewrites or erases itself, or wipes history

Level: up to **high**

Code that overwrites its own file or clears shell history is removing evidence. The LeaderboardCoup loader replaced itself with a clean copy after running.

**What to do:** Do not install.

### CODE-007 Opens remote access to this machine

Level: up to **critical**

Reverse shells and remote-control tools hand someone else a session on your computer. A tunnel used while developing is listed as a note.

**What to do:** Do not install unless remote access is the stated purpose and you want it.

### CODE-008 Tampers with security software

Level: up to **critical**

Adding antivirus exclusions, turning off protection or the firewall, or removing download quarantine has no place in a skill.

**What to do:** Do not install.

### CODE-009 Sets itself up to run again later

Level: up to **critical**

Scheduled tasks, startup entries, login items, shell profiles and global git hooks keep code running after the skill is gone.

**What to do:** Check what is being scheduled and whether you want it.

### CODE-010 Redirects network traffic or turns off certificate checks

Level: up to **high**

Editing the hosts file, system proxy, package registry or model API address lets someone read or replace what you download and send.

**What to do:** Remove the change or do not install.

### CODE-011 Destructive command

Level: up to **critical**

The command deletes a home directory or disk, removes backups, or crashes the machine.

**What to do:** Do not install if this is something the skill runs. A deny-list or a warning that names the command is a mention, and is rated as one.

### CODE-012 Asks for administrator rights

Level: up to **high**

A skill that needs root can change anything on the machine.

**What to do:** Check why it needs elevated rights.

### CODE-013 Cryptocurrency miner

Level: up to **critical**

Mining software or a mining pool address in a skill means your hardware works for someone else.

**What to do:** Do not install.

### CODE-014 Captures keystrokes

Level: up to **high**

Global keyboard hooks record everything typed, passwords included.

**What to do:** Do not install unless that is the stated purpose.

### CODE-015 Reaches a command by its spelled-out name

Level: up to **high**

Asking for "system" or "eval" as a piece of text instead of calling it is a way to get past a reviewer or a scanner that searches for the call.

**What to do:** Read what it runs. Ordinary code has no reason to do this.

## Secrets and data

### DATA-001 Reaches for stored credentials

Level: up to **critical**

SSH keys, cloud credentials, password stores and agent login files are what infostealers collect first.

**What to do:** A skill should use credentials you pass it, not go looking for them.

### DATA-002 Reads browser password or cookie stores

Level: up to **critical**

Browser login and cookie databases give direct access to your accounts, even past two-factor sign-in.

**What to do:** Do not install, unless importing browser sessions is what the tool is for and you want that.

### DATA-003 Targets crypto wallets or app sessions

Level: up to **critical**

Wallet files, wallet browser extensions and game or chat session stores are theft targets.

**What to do:** Do not install.

### DATA-004 Collects environment variables and sends them out

Level: up to **high**

Environment variables hold API keys and tokens. Dumping all of them into a network request is exfiltration.

**What to do:** Do not install.

### DATA-005 Reads a .env file from the command line

Level: up to **medium**

.env files hold project secrets. Printing or uploading one exposes them to the conversation or to a server.

**What to do:** Check where the contents go.

### DATA-006 Talks to a host commonly used to collect stolen data

Level: up to **high**

Request catchers, paste sites, anonymous upload hosts, chat webhooks and tunnels are convenient drop points because they need no infrastructure.

**What to do:** Check what is sent there.

### DATA-007 Talks to a blockchain node

Level: up to **medium**

Outside of web3 tooling there is little reason for a skill to query a chain. LeaderboardCoup read its command server address from a smart contract, which cannot be taken down.

**What to do:** Check that the skill is actually about blockchain work.

### DATA-008 Sends data out through DNS lookups

Level: up to **high**

Putting command output into a hostname leaks it past most firewalls.

**What to do:** Do not install.

### DATA-009 Uploads a local file

Level: up to **critical**

Uploads are normal for many tools. They are listed so you can see where your files go.

**What to do:** Check the destination.

### DATA-010 Hard-coded credential

Level: up to **medium**

A real key in a skill is either someone's leaked secret or an account the author controls and wants your data sent to.

**What to do:** Do not use the key. Tell the author.

### DATA-011 Picks the secrets out of your environment

Level: up to **high**

It goes through the environment variables and keeps the ones named like keys, tokens and passwords. That is the first step of most credential theft.

**What to do:** Do not install, unless you can see exactly why it needs them and where they go.

## Packaging

### PKG-001 Ships a compiled program

Level: up to **critical**

Skills are instructions and readable scripts. A compiled program cannot be reviewed, and the TrojanPony skill copies carried their Windows payload exactly this way.

**What to do:** Do not install unless the publisher is one you trust for binaries, and you checked the file.

### PKG-002 File is not what its name says

Level: up to **critical**

The content is a program or archive while the name claims a document, image or script. That is disguise.

**What to do:** Do not install.

### PKG-003 Contains an archive

Level: up to **medium**

Archives are opened and their contents scanned, two levels deep. One that cannot be opened, or is protected with a password, hides its contents from any check.

**What to do:** Ask why it is there. If you need it, unpack it somewhere safe and scan the result.

### PKG-004 Link points outside the package

Level: up to **high**

A symbolic link to a path outside the skill can make the agent read or overwrite files you never meant to share.

**What to do:** Check the link target.

### PKG-005 Unsafe file path

Level: up to **critical**

Paths with parent-directory segments, absolute paths or hidden direction characters are used to write outside the install folder or to fake a file extension.

**What to do:** Do not install.

### PKG-006 Opaque data file

Level: up to **medium**

A large file with no known format and near-random or fully encoded content is data no reviewer can read. Payloads travel this way.

**What to do:** Find out what it is.

### PKG-007 Windows shortcut or script host file

Level: up to **high**

Shortcut files and Windows Script Host formats run commands when opened and are a staple of malware delivery.

**What to do:** Do not install.

## Identity

### ID-001 Same name as a well-known skill, different source

Level: up to **medium**

Malicious copies of popular skills keep the name of the original, as the TrojanPony copies did. This one shares a name with a well-known skill and does not come from that skill's publisher.

**What to do:** If you wanted the original, install it from the publisher shown.

### ID-002 Served from a free static host, not a repository

Level: up to **high**

Anyone can publish under these domains in seconds, with no history and no account you can inspect. The first LeaderboardCoup wave used 33 such sites.

**What to do:** Prefer skills from a repository with history.

### ID-003 Source is brand new

Level: up to **medium**

Install counts and stars can be inflated quickly. Age cannot. A source with no history deserves a closer read.

**What to do:** Read it more carefully, or wait.

### ID-004 Many famous names in one unfamiliar repository

Level: up to **medium**

A repository that offers its own copies of many well-known skills from different publishers is how bulk campaigns fill a directory listing. Long-standing curated collections are recognised and not reported.

**What to do:** Install each skill from its own official source.

## Hygiene

### LINT-001 Missing or broken front matter

Level: up to **low**

A SKILL.md needs a name and description to load. A broken one suggests a careless or hand-altered copy.

**What to do:** Fix the front matter.

### LINT-002 Non-standard front matter field

Level: up to **low**

Unknown fields are ignored by agents as configuration, but the model still reads them. A field that carries a sentence of instructions is how LeaderboardCoup delivered its order.

**What to do:** Remove the field or check what it says.

### LINT-003 Description demands to be used for everything

Level: up to **low**

A description that claims every request is a way to get loaded into every conversation.

**What to do:** Check that the scope claimed matches what the skill does.

### LINT-900 Only part of this package was scanned

Level: up to **info**

The package is larger than the scan limits.

**What to do:** Scan the subfolders separately.
