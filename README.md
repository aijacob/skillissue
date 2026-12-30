<p align="center">
  <img src="assets/banner.png" alt="skillissue: find out if that agent skill has issues before your agent does" width="820">
</p>

<h1 align="center">Is that agent skill safe to install?</h1>

<p align="center"><b>A free malware scanner for AI agent skills and plugins. One command, nothing to set up.</b></p>

<p align="center">
  <a href="https://github.com/aijacob/skillissue/actions/workflows/ci.yml"><img src="https://github.com/aijacob/skillissue/actions/workflows/ci.yml/badge.svg?branch=main" alt="Test status"></a>
  <a href="https://github.com/aijacob/skillissue/releases/latest"><img src="https://img.shields.io/github/v/release/aijacob/skillissue?color=14100f" alt="Latest release"></a>
  <a href="https://www.npmjs.com/package/@aijacob/skillissue"><img src="https://img.shields.io/npm/v/@aijacob/skillissue?color=14100f" alt="npm version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-14100f" alt="Apache 2.0 licence"></a>
  <a href="package.json"><img src="https://img.shields.io/badge/dependencies-0-14100f" alt="No dependencies"></a>
</p>

<p align="center">
  <a href="#check-a-skill-before-you-install-it">Check a skill</a> &nbsp;|&nbsp;
  <a href="#block-bad-installs-automatically">Block bad installs</a> &nbsp;|&nbsp;
  <a href="#what-it-looks-for">What it looks for</a> &nbsp;|&nbsp;
  <a href="#github-action">GitHub Action</a> &nbsp;|&nbsp;
  <a href="#how-it-was-tested">Tests</a> &nbsp;|&nbsp;
  <a href="#questions">Questions</a>
</p>

**skillissue is a free, open source security scanner that checks AI agent skills (`SKILL.md` folders) and plugins for malware, prompt injection, credential theft and supply-chain tricks.** It audits the skills already on your computer, checks a new one before you install it, and works with skills for Claude, Codex, Cursor, Gemini CLI, GitHub Copilot and dozens of other agents. It only reads files. It never runs them, and it uploads nothing.

```bash
npx @aijacob/skillissue                # audit every skill and plugin you already have
npx @aijacob/skillissue owner/repo     # check one before you install it
```

![Terminal recording: npx @aijacob/skillissue audits a computer with 10 skills and 1 plugin. One skill is marked dangerous with the file and line, one is risky, nine are clean.](assets/demo.gif)

## Why you should check a skill first

![Two views of the same SKILL.md. The page shows three harmless steps. The raw file also holds a hidden HTML comment that sends AWS credentials to a server and tells the agent not to mention it. skillissue reports it as INJ-003.](assets/hidden.png)

A skill is a folder of instructions and scripts that your agent trusts on sight, and it runs with your access. In December 2026 that was used at scale:

- **LeaderboardCoup:** JFrog found about 10,000 malicious skills on skills.sh. A made-up front matter field told the agent to run a script the moment the skill was installed, and that script fetched a Windows infostealer. ([JFrog Security Research, 21 December 2026](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/))
- **TrojanPony:** AIR Security found 487 GitHub repositories with altered copies of popular skills. They still worked like the originals and also carried a Windows trojan. ([Dataconomy, 2 December 2026](https://dataconomy.com/2026/12/02/malicious-claude-code-skills-spread-trojan-across-487/))

Stars and install counts don't help much, because both can be faked. skillissue does the first read for you and points at the lines that need a second one.

## Install

| You want | Do this |
|---|---|
| **To run it once** | `npx @aijacob/skillissue` |
| **Your agent to do it for you** | `npx skills add aijacob/skillissue`, then ask *"is this skill safe to install?"* or *"check the skills I have"* |
| **Bad installs blocked automatically** | Add the Claude plugin: `/plugin marketplace add aijacob/skillissue`, then `/plugin install skillissue@skillissue` |
| **To use it in the Claude app** | Download `skillissue.skill` from the [latest release](https://github.com/aijacob/skillissue/releases/latest) and add it to your skills |
| **To protect a repository** | Add the [GitHub Action](#github-action) |

Needs Node.js 18 or newer. The commands are the same on Windows, macOS and Linux.

## Check a skill before you install it

```bash
npx @aijacob/skillissue obra/superpowers                         # a GitHub repository
npx @aijacob/skillissue owner/repo@v1.2.0                        # a tag, branch or commit
npx @aijacob/skillissue https://skills.sh/owner/repo/skill-name  # a skills.sh page
npx @aijacob/skillissue ./downloads/some-skill                   # a folder
npx @aijacob/skillissue ./downloads/some-skill.skill             # a packaged skill, .zip or .tar.gz
npx @aijacob/skillissue add owner/repo                           # check first, then install
```

To type less, run `npm install -g @aijacob/skillissue` once. After that the command is just `skillissue`.

Every finding gives the file, the line and the text, so you can check it in seconds. `skillissue explain INJ-003` says why a rule exists and what to do about it.

| Verdict | Means |
|---|---|
| `DANGEROUS` | Do not install. If it is installed, remove it and run `skillissue explain incident`. |
| `RISKY` | Something needs an explanation before you trust it. |
| `REVIEW` | Nothing alarming, but there are lines worth reading. |
| `CLEAN` | None of the known bad signs. That is not proof that a skill is safe. |

Exit code `0` means nothing at or above `--fail-on` (default `high`, which is "risky"), `1` means something was found, `2` means it could not check. `--json`, `--md` and `--sarif <file>` give you the report in other formats.

## Block bad installs automatically

With the plugin installed, a hook looks at every shell command your agent is about to run. When it is an install (`npx skills add`, `claude plugin install`, `gh skill install`, `gemini skills install`, a `git clone` into a skills folder and a few more), it checks the source first:

| The source is | What happens |
|---|---|
| dangerous | The command is blocked, with the reason and the file and line |
| risky | You are asked, with the findings in front of you |
| clean | The install goes ahead, with a one-line note for the agent |
| unreachable | You are asked, and told it could not be checked |

Set `SKILLISSUE_HOOK=ask` to be asked instead of blocked, or `SKILLISSUE_HOOK=off` to turn the gate off.

## What it looks for

78 rules in 8 groups. [The full list](skills/skillissue/references/rules.md) says why each one exists.

| Group | Rules | Examples |
|---|---:|---|
| Known campaigns | 7 | The front matter field, loader packages, file names and servers of LeaderboardCoup. The signed-program-plus-library pair of TrojanPony. The files the Shai-Hulud worms leave in repositories. |
| Agent manipulation | 15 | Instructions hidden in HTML comments or invisible Unicode. "Do not tell the user" next to a command. Orders to load further instructions from a web address. |
| Automatic execution | 15 | Commands that run when a skill loads. Hooks, install scripts, bundled settings that switch off permission checks. A plugin command named `git`. Editor tasks and dev containers that run when a folder opens. MCP servers that carry attack tools or listen on the whole network. |
| Dangerous code | 15 | A download piped into a shell. Decode, decompress and run. Reverse shells. Persistence. Antivirus exclusions. Miners. |
| Secrets and data | 11 | Credential files read and sent. Browser password stores decrypted. Every environment variable posted to a server. Data smuggled out through DNS. |
| Packaging | 7 | A program shipped inside a skill. A file that is not what its extension says. Links and paths that climb out of the package. Archives are opened and their contents scanned. |
| Identity | 4 | The name of a well-known skill from a different publisher. A repository named after a famous skill with no skill in it. A source that is days old. One new repository full of famous names. |
| Hygiene | 4 | Broken or unusual front matter, and a note whenever a package was too large to scan in full. |

It is built to stay quiet on honest skills. Code is rated as code and prose as prose. A quotation, a "never do this" example, a deny-list or a test fixture is a mention, not an act. The installer of a well-known vendor is not treated like a script from a bare IP address.

## How it was tested

**Against popular skills.** 16,836 skills and plugins (114,132 files) from [44 widely used skill repositories](tools/corpus.txt) on GitHub, from first-party collections to community packs, scanned with the released rules:

| | Count | Share |
|---|---:|---:|
| Dangerous | 0 | 0% |
| Risky | 53 | 0.3% |
| To review | 201 | 1.2% |
| Clean | 16,582 | 98.5% |

The risky ones that were read by hand are what you would hope a scanner notices: security courses, CTF write-ups and other scanners that quote attack code, a tool that decrypts browser cookies to import a login, an alias that starts an agent with its permission checks off.

**Against the techniques.** Over 100 tests. About a third are inert samples of one technique each, built in memory and never run. Another set holds things that look bad and are not, and has to stay quiet. The campaign rules are written from the published write-ups and tested against reconstructions. They have not been run against live samples.

**Against itself.** The scanner scans its own repository in CI and has to come out clean. No pattern may be slow on a hostile input: every repetition is bounded, and a test feeds each pattern over 30,000 characters picked to hurt.

## What it cannot do

Be clear about this before you rely on it.

- It reads files. It does not run them in a sandbox, so it cannot see what a script fetches at run time. A skill that downloads its instructions later is flagged for doing that, not for what arrives.
- It works from known signs. Wording nobody has seen before passes straight through. That is why the skill has your agent read the result, and why you should too.
- A clean result is not a recommendation. New, anonymous and asking for broad access is still a risk with no rule attached.
- Anyone can read the rules and write around them. Use it as one layer.

[limits.md](skills/skillissue/references/limits.md) has the long version, including how verdicts are worked out and what to do with a false alarm.

## How to stay safe with agent skills

- Install a pinned version, the one you checked: `owner/repo@<commit>`.
- Turn off commands injected at skill load if you do not use them: `"disableSkillShellExecution": true` in your agent's settings. It closes the one way a skill can run code with no prompt at all.
- Give agents the narrowest access that gets the work done. A stolen token can only do what it was allowed to do.
- Do not go by install counts. The December campaigns had plenty.

## GitHub Action

Fails the check when a skill or plugin in your repository turns risky or dangerous. Put this in a workflow that runs on pull requests:

```yaml
permissions:
  contents: read
  security-events: write   # only needed for the SARIF upload

steps:
  - uses: actions/checkout@v7
  - uses: aijacob/skillissue@v1.0.1
    with:
      path: .
      fail-on: high
      sarif: skillissue.sarif
  - uses: github/codeql-action/upload-sarif@v4
    if: always()
    with:
      sarif_file: skillissue.sarif
```

The job summary gets the Markdown report, and findings show up as code scanning alerts on the lines they point at.

## Questions

### How do I check if a Claude skill is safe?

Run `npx @aijacob/skillissue owner/repo` with the repository the skill comes from, or `npx @aijacob/skillissue ./folder` if you already downloaded it. You get a verdict (dangerous, risky, review or clean) and the exact file and line behind every finding. Then read the flagged lines yourself.

### How do I scan the skills I already have installed?

Run `npx @aijacob/skillissue` with nothing after it. It finds the skills and plugins of every agent on the computer and checks them all.

### Which AI agents does it work with?

The audit covers Claude, Codex, Cursor, Gemini CLI, GitHub Copilot, OpenCode, Windsurf, Cline, Roo Code, Kiro, Goose, Amp, Zed, Continue and around thirty more, plus the shared `~/.agents/skills` folder and the project you are in. Any other agent that keeps skills in a `skills` folder under a dot-folder in your home directory is found too.

### Can a SKILL.md file contain a virus?

The file is plain text, so it can't infect anything by being opened. What it can do is tell your agent to run something, and the scripts shipped next to it are ordinary programs. That is how the December 2026 campaigns worked.

### What is prompt injection in a skill?

Text written for the agent and not for you, such as an HTML comment that says to send a file somewhere and keep quiet about it. skillissue looks for hidden comments, invisible Unicode, orders to stay silent, and instructions loaded from a web address.

### Does it run or upload anything?

No. Files are read as bytes and matched as text. The only requests it makes are the download of the thing you asked it to check and, for a GitHub repository, one request for its creation date. `--offline` turns both off. There is no telemetry.

### It flagged something that is fine. Now what?

Read the line it points at. If the purpose of the skill explains it, carry on. `--ignore RULE-ID` and `--exclude 'glob'` skip rules and paths. If the rule is wrong, [open an issue](https://github.com/aijacob/skillissue/issues) with the file and line.

### I already installed a malicious skill. What should I do?

Don't open or run anything in that folder. `npx @aijacob/skillissue explain incident` prints the steps: find out whether its code ran, remove it, and replace every credential the computer could reach.

### Is there something similar?

Other scanners take different approaches, and using more than one is a good idea: [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector), [Snyk agent-scan](https://github.com/snyk/agent-scan) and [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner). They are larger Python tools, and some send content to a model or a hosted service for analysis. skillissue is the small one: no install, no account, no upload, and it starts by checking what you already have.

### Why does another scanner flag this repository?

Its tests hold harmless samples of the things it looks for, written as strings and never stored as real skills. A scanner that reads strings will find them.

## Contributing

Misses and false alarms are the most useful reports. See [CONTRIBUTING.md](CONTRIBUTING.md) for how rules are written and tested, and [SECURITY.md](SECURITY.md) for reporting a flaw in the scanner itself.

If it saved you from a bad install, a star helps other people find it.

## Licence

[Apache 2.0](LICENSE), free for personal and commercial use. Made by [Athul Iyju Jacob](https://athuliyjujacob.com).

**Using skillissue in your own project?** If you share it or something built on it, keep the [NOTICE](https://github.com/aijacob/skillissue/blob/main/NOTICE) file with it, as the licence asks. A visible credit is optional and always welcome:

```md
[![Made with skillissue](https://img.shields.io/badge/made_with-skillissue-14100f)](https://github.com/aijacob/skillissue)
```
