# Contributing

Thanks for helping. The scanner is only as good as the cases people send it.

## Ground rules

- **No dependencies.** The scanner must run with nothing but Node 18 or newer. That is a security property, not a style choice.
- **Nothing from a scanned folder is ever run.** Not to test it, not to "see what it does".
- **No live malware in this repository.** Tests build inert samples in memory. Indicators are stored defanged (`example[.]com`).
- **Plain language.** A finding should make sense to someone who has never seen the code.

## Reporting a miss or a false alarm

Open an issue with the repository, the file and the line. For a false alarm, say what the skill really does with that line. For a miss, describe the behaviour and give the few lines that show it. Do not attach payloads.

## Changing a rule

1. Rules live in `skills/skillissue/scripts/lib/rules.mjs`. Each has an id, a level, a plain title, a reason and an action. Checks that need more than a pattern live in `lib/scan.mjs`.
2. Add a case to `test/detect.test.mjs` (must be caught) or `test/quiet.test.mjs` (must stay quiet). A rule change without a test will be asked for one.
3. Write patterns so they do not match their own source: `/keychai[n]/` instead of `/keychain/`. The scanner checks its own repository in CI and has to come out clean.
4. Bound every repetition (`{0,200}`, never `*` over arbitrary text), so that no file can make a pattern slow.
5. Run `npm test`, then `npm run docs` to regenerate the rule reference.

Before raising a level, run the rule over a few popular skill repositories. If it fires on well-known skills, it needs to be narrower or lower. Critical is for things with no innocent reading.

## Evals

`evals/` holds four cases that check how an agent behaves with the skill, in the layout `claude plugin eval` reads. The sample skills they use are written into a scratch folder by `evals/plant-sample.mjs` when a case starts. Keep it that way: a planted skill stored here as a real `SKILL.md` could be picked up by an installer.

## Adding a well-known publisher

`tools/registry-sources.txt` lists the repositories whose skill names are protected by the identity check. Add a line and open a pull request. `tools/build-registry.mjs` checks every entry again on each run and drops any that is younger than 120 days or below the star floor.

## Adding an installer host

`INSTALLER_HOSTS` in `rules.mjs` lists vendors that document a one-line "pipe into a shell" installer. A host belongs there when the vendor's own documentation gives the one-liner. Link to it in the pull request.

## Adding campaign indicators

`skills/skillissue/scripts/data/iocs.json` holds them. Every entry needs a public source. Write domains and file names defanged.

## Commit and pull request style

Small, focused changes. Say what changed and why in the description. Changes go through a pull request, with CI green on Linux and Windows.
