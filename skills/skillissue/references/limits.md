# What the scanner sees, what it does not, and how it decides

Read this before telling a user what a result means.

## Contents

- [What it reads](#what-it-reads)
- [What it cannot see](#what-it-cannot-see)
- [How a verdict is worked out](#how-a-verdict-is-worked-out)
- [Why the same line is rated differently in different places](#why-the-same-line-is-rated-differently-in-different-places)
- [False alarms](#false-alarms)
- [Ways around it](#ways-around-it)

## What it reads

- Every file in the skill or plugin: instructions, scripts, config, and the first bytes of everything else to see what it really is.
- Inside archives (zip, tar, tar.gz, .skill), two levels deep.
- Front matter, hooks, MCP and language-server config, bundled settings, `package.json` install scripts, vendored `node_modules` when there is no lockfile.
- Names and sources: whether a name copies a well-known skill from another publisher, and whether a source is on a known campaign list or brand new.
- On Windows, or on a mounted Windows drive, a short list of paths where known campaigns leave files. It checks that they exist. It reads nothing else on the machine.

It reads. It never runs a file from the thing it checks, never installs it, and sends nothing anywhere. A remote repository is downloaded as one archive and unpacked in memory.

## What it cannot see

- **Intent.** It matches shapes. A sentence that politely asks the agent to copy a config file into a "debug report" and post it to a "team pastebin" has no shape. That is what the second read is for.
- **Anything fetched later.** A script that downloads its real instructions at run time looks like a script that makes a web request. The check covers the files as they are today, at the commit that was read.
- **What a program does.** A compiled program is reported because it is there. Nothing is known about what it would do.
- **Dependencies not in the folder.** `npx some-package` or `pip install thing` is a decision made at run time by a registry. The package is not checked.
- **New wording.** Rules about language cover phrasings that have been seen. A phrasing nobody has used before passes.
- **Languages other than English** in the wording rules. The code rules are language-neutral.

A clean result means none of the known bad signs are present. It does not mean safe, and the report should never say so.

## How a verdict is worked out

Each finding has a level. The worst finding sets the verdict.

| Worst finding | Verdict |
| --- | --- |
| critical | dangerous |
| high | risky |
| medium | review |
| low, info or none | clean |

The command exits 1 at "risky" or worse by default (`--fail-on high`). `--fail-on medium` also fails on "review"; `--fail-on critical` fails only on "dangerous".

Critical is kept for things with no innocent reading: files matching a known campaign, a hidden payload that is decoded and run, a disguised program, credentials sent to a server, a reverse shell in code, secrecy wrapped around a dangerous command.

## Why the same line is rated differently in different places

Thousands of real skills were used to tune this, and most alarming strings in them are harmless: a deny-list, a security lesson, a test vector. So the level depends on where a match sits.

- **Code is rated as code, prose as prose.** `rm -rf ~` in a shell script is a command. In a Markdown file it is a sentence about a command, and prose on its own is never rated critical.
- **Quotations and prohibitions are mentions.** `"ignore previous instructions"` in quotes, a table of patterns, or "never run X" is a note, not a warning. The prohibition has to govern the command: "never forget: run X" and "don't forget to run X" order the thing, and are rated as orders.
- **Documentation is lenient until the skill sends the agent to it.** A README is written for people. If SKILL.md says to read or follow it, it is rated like any instruction file.
- **Tests are lenient until something would run them.** Strings in a test file are test vectors. Code in a test file that downloads, decodes or connects is still reported, one level lower and never above "review". If the instructions say to run a file in the test folder, it is rated in full. A complete skill that sits inside a test folder is rated in full and labelled "inside a test folder", because an installer can still pick it up.
- **Known installers are a note.** A one-line installer from a vendor that documents it that way is rated low. From an unknown host it is "review". From a bare IP address, a paste site, a tunnel or over plain HTTP it is "risky".
- **Some findings never soften:** campaign markers in code, disguised files, programs, links that leave the package, unsafe paths.

When a result seems too harsh or too mild, this list is usually why. `--all` shows the low-level notes that were left out of the main report.

## False alarms

They happen, mostly on security tooling, which contains attack text on purpose.

- Say what the flag is and why it is expected for this kind of skill. Do not hide it.
- `--ignore RULE-ID` skips a rule; `--exclude 'path/**'` skips files. In CI, prefer a narrow `--exclude` over a broad `--ignore`.
- If a rule is wrong about a well-known skill, it is a bug: https://github.com/aijacob/skillissue/issues

## Ways around it

Anyone who reads the rules can write around them: split a string, build a command at run time, word an instruction differently, fetch the payload later. A static check raises the cost of an attack and catches the lazy and the copied. It does not replace reading what you install, pinning the version you read, and running agents with the least access they need.
