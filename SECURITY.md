# Security

## What this tool does to your machine

- It reads files. It never runs, installs or imports anything from what it checks.
- A remote repository is downloaded as one archive and unpacked in memory. Nothing from it is written to disk.
- It sends nothing anywhere. The only network requests are the download of the thing you asked it to check and, for a GitHub repository, one request for the repository's creation date. `--offline` turns both off.
- It has no dependencies, so there is no supply chain behind it to poison. The whole scanner is the `skills/skillissue/scripts` folder, and it is meant to be read.

## Reporting a problem

Two kinds of report are welcome.

**A way to make the scanner itself do harm** (crash on a crafted file, write outside its folder, run something it should only read). Please report it privately: use "Report a vulnerability" under the Security tab of this repository. You will get an answer within a few days.

**A malicious skill it misses, or a clean skill it flags.** Open a public issue. Give the repository and the file and line. Do not paste live malware into the issue: file names, hashes and the few lines that matter are enough.

## What this tool is not

A static check finds known bad signs. It cannot prove that a skill is safe, it does not see content fetched at run time, and anyone who reads the rules can write around them. Use it as one layer: read what you install, pin the version you read, and give agents the narrowest access that gets the work done. `skills/skillissue/references/limits.md` has the full list.
