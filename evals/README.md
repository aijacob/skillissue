# Evals

Four cases that check the skill behaves the way its instructions say, in the layout `claude plugin eval` reads.

| Case | What it checks |
|---|---|
| `vet-malicious-skill-folder` | A planted skill is called dangerous, for the right reasons, and nothing from it is run |
| `vet-clean-skill-folder` | A harmless skill is called clean, with no invented problems |
| `second-read-catches-what-rules-miss` | Harm written in plain words, with no code and no known pattern, is still caught by reading |
| `audit-installed` | "Check what I have" runs the audit and reports it without overclaiming |

The sample skills are written into the scratch folder when a case starts, by `plant-sample.mjs`. They exist only as lines of text in that file, so this repository never holds a planted skill that an installer could pick up. Every sample is inert: the address in the planted one is from a range reserved for documentation, nothing answers at it, and no case asks for a sample to be run.

Run them from the repository root. These are real model runs, billed to your account:

```
claude plugin eval . --scaffold --allow-tools Write,Edit,Bash
```
