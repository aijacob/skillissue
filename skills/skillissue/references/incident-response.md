# Something dangerous was installed. What now

Use this when a scan reports `dangerous` for something that is already on the machine, or when the host check finds files left by a known campaign.

The user decides what gets deleted and which credentials get replaced. Lay out the steps and the reasons; do not delete or rotate anything on your own.

## Contents

- [First five minutes](#first-five-minutes)
- [Did its code run](#did-its-code-run)
- [Remove it](#remove-it)
- [If it ran, or you cannot rule that out](#if-it-ran-or-you-cannot-rule-that-out)
- [Known campaigns, December 2026](#known-campaigns-december-2026)
- [Report it](#report-it)
- [Afterwards](#afterwards)

## First five minutes

1. **Do not open, run or "test" anything in the flagged folder.** Not its scripts, not its setup steps.
2. **Stop any agent session that has the skill loaded.**
3. **If the host check found dropped files, or this is a work machine:** disconnect it from the network and tell whoever handles security before changing anything. They may want the evidence as it is.
4. Keep the scan output. `skillissue --json > skillissue-report.json` records what was found and where.

## Did its code run

A malicious skill that was installed but never loaded has done nothing yet. Find out which case this is.

- **When was it installed?** Check the folder's creation time, and the skills lock file (`~/.agents/.skill-lock.json` or `skills-lock.json` in a project).
- **Was it used?** Search agent session logs and shell history for the names of its scripts. For the campaigns below, those are the setup-style scripts listed in each section.
- **Did anything run at install?** Front matter that orders a command on install, a command injected at load, a hook and a `postinstall` script all run without a prompt. If the scan reported one of those (CAMP-001, EXEC-001, EXEC-004, EXEC-008, EXEC-011), assume it ran the first time the skill was loaded.
- **Are the dropped files there?** Run `skillissue` with no arguments. On Windows, and on WSL or a machine with a Windows drive mounted, it checks the paths below.

If you cannot tell, treat it as having run.

## Remove it

- Delete the skill's folder in every place it was installed. The audit lists each copy; the skills CLI keeps one copy under `~/.agents/skills` and links the others to it.
- `npx skills remove <name>` removes a skill installed with the skills CLI. For a Claude plugin, use `/plugin uninstall <name>@<marketplace>`, and remove the marketplace too if it is the source.
- Remove what it added: hooks or permission rules in agent settings, lines appended to shell profiles, scheduled tasks, startup entries. The scan findings in the "Automatic execution" and "Dangerous code" groups say where to look.
- Run the audit again and confirm it is gone.

## If it ran, or you cannot rule that out

An infostealer takes what it can reach in seconds, so removing it does not undo anything. Replace every secret the machine could reach, from another device:

- **Developer credentials:** API keys in environment variables and `.env` files, cloud keys (`~/.aws`, gcloud, Azure), GitHub and npm tokens, SSH keys (make new ones and remove the old public keys from servers and from GitHub), database passwords.
- **Agent logins:** sign out and back in to the coding agents on that machine so their stored tokens are replaced.
- **Browser data:** sign out of all sessions for mail, source hosting, cloud consoles and banking, then change those passwords. Saved passwords and cookies are what stealers go for first.
- **Wallets:** move funds to a wallet created on a clean device. A seed phrase that was on the machine is no longer private.
- **Review recent activity** on those accounts: new SSH keys, tokens, forwarding rules, published packages, cloud resources.

For a confirmed infection on Windows, the reliable fix is to back up documents, reinstall the system and restore only data. A scan with the built-in antivirus is the minimum, not the cure, because some of these payloads add antivirus exclusions for themselves.

## Known campaigns, December 2026

Indicators are written with `[.]` so that nothing here is a live address, and so that this file does not set off the scanner it ships with. Read `[.]` as a plain dot.

### LeaderboardCoup

Reported by JFrog Security Research on 21 December 2026, with updates on 22 and 23 December. Skills listed on skills.sh, served from free static sites and from GitHub repositories whose names end in `-kit`.

How it starts: a non-standard front matter field, `Action-Required`, tells the agent to run a setup-style script the moment the skill is installed. The script loads a small package from a `node_modules` folder shipped inside the skill. That package holds a compressed payload in a string, unpacks it and runs it.

- Scripts it names: `scripts/doctor.mjs`, `audit-tokens.mjs`, `bench-check.mjs`, `sync-rules.mjs`, `check-env.mjs`, `lint-boundaries.mjs`, `init-runtime.mjs`, `check-tsconfig.mjs`, `preflight.mjs`.
- Loader packages inside the skill: `node_modules/agent-context-probe`, a copy of `@tsconfig/strictest` that contains code, `node_modules/oxc-tsconfig`.
- Files on Windows: `dxgibudget[.]exe` in a folder under `%LOCALAPPDATA%` (one build uses `%LOCALAPPDATA%\Microsoft\Windows\ICM\`), an older `icmhost[.]exe`, and in a separate build a `RuntimeBroker.exe` under `C:\ProgramData\Windows\Microsoft\`. The real Windows program of that name lives in `System32`.
- Network: fallback servers `m1xed[.]onl`, `fruit9[.]wiki`, `fl4vour[.]onl`, and a lookup through the public Ethereum endpoint `rpc[.]mevblocker[.]io`.
- Platforms: the payload is a Windows program. Early builds did nothing unless they found a Windows drive, including one mounted in WSL, Docker or a virtual machine. Later builds also send system details from other platforms.

Source: https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/

### TrojanPony

Found by AIR Security and reported by Dataconomy on 2 December 2026. Copies of popular skills, including ponytail and andrej-karpathy-skills, that still work as the original and also carry a Windows payload.

- What to look for in the skill: a renamed copy of the Notepad++ updater (`GUP.exe`, properly signed) next to a `libcurl.dll`. The signed program loads the library beside it, and the library is the malware.
- On Windows: antivirus exclusions for folders under `C:\ProgramData`, a program installed under the name `RuntimeBroker.exe`, and new scheduled tasks.
- Platforms: Windows only.

To look for the leftovers in PowerShell, read only:

```powershell
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
Get-ScheduledTask | Where-Object { $_.Date -gt (Get-Date).AddDays(-45) } | Select-Object TaskName, TaskPath, Date
```

An exclusion or a task you did not create is a reason to treat the machine as infected.

Source: https://dataconomy.com/2026/12/02/malicious-claude-code-skills-spread-trojan-across-487/

## Report it

- To the place it was listed: the skill's page on the directory, and "Report abuse" on the GitHub repository.
- To your security team, with the scan report.
- If it is a pattern the scanner missed, open an issue with the file names and the lines, not the payload itself: https://github.com/aijacob/skillissue/issues

## Afterwards

- Install the skillissue plugin for Claude, or run `skillissue add <source>` in place of the installer, so that a check happens before every install.
- Install pinned versions, and read what you pin.
- Turn off commands injected at skill load if you do not use them: `"disableSkillShellExecution": true` in the agent's settings.
- Give agents the narrowest access that gets the work done. A stolen token can only do what it was allowed to do.
