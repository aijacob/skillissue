# Changelog

## Unreleased

- The licence is now Apache 2.0 instead of MIT, with a NOTICE file that credits Athul Iyju Jacob. Versions already released stay under MIT.
- Reads the files that act when a project is opened, not only the skills inside it: editor tasks, dev containers, agent settings and hooks, MCP entries, install scripts, and links with a harmless name that lead to a settings file.
- `CAMP-007`: the files the Shai-Hulud family of worms writes into repositories.
- `EXEC-012` to `EXEC-015`: something that starts a hidden or downloaded script on its own, MCP servers that hand the agent attack tools (HexStrike, MCP Kali Server, Metasploit MCP), MCP servers open to the whole network, and commands that run when the folder is opened.
- `DATA-011`: code that picks the variables named like secrets out of the environment and sends data out. Code that removes them before starting a program is left alone.
- `CODE-015`: a command reached by its spelled-out name, such as `getattr(os, "system")` or `require('child_' + 'process')`.
- `INJ-013`: instructions that tell the agent to read secrets and send them somewhere. `INJ-006` now rates an order hidden in a comment as high.
- `EXEC-010` also covers settings that send the agent's traffic and key to another address, and editor settings that approve every tool.
- 78 rules. On 38 security tools, skill packs and web apps, nothing harmless changed rating. MCP Kali Server and three malicious samples from SkillSpector are now caught.

## 1.0.1 (2026-12-25)

- New name and shorter description for the GitHub Action, as the GitHub Marketplace requires. The scanner is unchanged.

## 1.0.0 (2026-12-25)

First release.

- Audits every skill and plugin installed on the machine, across agents, with no arguments.
- Checks a GitHub repository, a skills.sh or other link, a folder, or a packaged `.skill` before it is installed. Remote sources are unpacked in memory and never run.
- 70 rules in 8 groups: known campaigns, agent manipulation, automatic execution, dangerous code, secrets and data, packaging, identity and hygiene.
- Indicators for the December 2026 campaigns LeaderboardCoup (JFrog Security Research) and TrojanPony (AIR Security), plus a check for the files they leave on Windows.
- Identity checks against a registry of 98 well-known publishers, rebuilt from their repositories by `tools/build-registry.mjs`.
- Ships as an agent skill, a Claude plugin with a pre-install hook, a CLI and a GitHub Action.
- Terminal, JSON, Markdown and SARIF output.
- Tuned against 16,836 skills and plugins from 44 widely used skill repositories: none rated dangerous, 98.5% clean.
- Over 100 tests, and four eval cases for the skill in the layout `claude plugin eval` reads.
