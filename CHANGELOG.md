# Changelog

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
