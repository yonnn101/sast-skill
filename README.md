# SAST Skill — security code review skill for AI assistants

A Claude skill that makes the assistant review code the way a static application security testing (SAST) tool would, plus the judgement a human reviewer adds. It maps the attack surface, traces untrusted data from sources to dangerous sinks, runs and writes Semgrep/Opengrep rules, rules out false positives with evidence, and reports findings with exploit scenarios, fixes and regression tests.

It works for any language, with detailed guides for Go, JavaScript/TypeScript, Python, Java/Kotlin, C#/.NET, PHP, Ruby, C/C++, Rust, Dart/Flutter and Android/iOS.

## What's inside

```text
sast-skill/
├── .claude-plugin/
│   ├── plugin.json              # Claude Code plugin manifest
│   └── marketplace.json         # lets users install this repo as a marketplace
├── skills/
│   └── sast-code-review/        # the skill (the only folder the AI needs)
│       ├── SKILL.md             # entry point: workflow, core rules, routing to references
│       └── references/
│           ├── INDEX.md         # every reference file, by language, with CWE IDs
│           ├── semgrep-opengrep.md
│           ├── go/                       # 14 class guides
│           ├── javascript-typescript/    # 16
│           ├── python/                   # 16
│           ├── java-kotlin/              # 15
│           ├── csharp-dotnet/            # 15
│           ├── php/                      # 15
│           ├── ruby/                     # 15
│           ├── c-cpp/                    # 15 (incl. memory-safety classes)
│           ├── rust/                     # 15 (incl. unsafe/FFI)
│           ├── dart-flutter/             # 14
│           ├── mobile-android-ios/       # 10 platform classes
│           └── language-agnostic/        # 16, for any other language
├── generator/                   # scripts that build the reference files
└── README.md
```

### Why one skill with reference files

The AI only sees `SKILL.md` at first. It opens a reference file (for example `references/go/ssrf.md`) only when the review needs it. This keeps the assistant's context small and gives it one clear entry point. 178 separate skills would put every description in front of the model on every request.

## How the review works

`SKILL.md` runs a nine-phase workflow:

1. **Scope and context**: languages, frameworks, deployment, data sensitivity.
2. **Threat model**: actors, assets, trust boundaries, what counts as attacker-controlled.
3. **Attack-surface map**: every entry point with its authentication and authorization.
4. **Tool pass**: Semgrep/Opengrep and language scanners as leads; parse errors and suppressions reviewed first.
5. **Taint tracing**: sources → propagators → sanitizers → sinks, the way Semgrep's engine models it, plus what the engine can't see (cross-file flows, aliases, guards on the path).
6. **Controls tools can't infer**: authorization, authentication, sessions, business logic, concurrency, crypto, error handling, logging, resource limits.
7. **Verify each candidate**: evidence for every verdict. Dismissing requires a cited reason; uncertain items are marked for human review.
8. **Variant analysis**: each confirmed bug becomes a tested Semgrep/Opengrep rule and the whole repo is swept for repeats.
9. **Rate and report**: severity by likelihood × impact (optional CVSS v4.0 base vector), grouped by root cause.

Every class guide follows the same phases for its language. Each one has ready-to-run `rg` searches, a sink table, false-positive and common-miss checklists, a Semgrep rule skeleton, a fix example and a regression test.

Classes covered: SQL/NoSQL injection, command and argument injection, code/template injection, XSS, path traversal, SSRF, unsafe deserialization, XXE, open redirect, file upload, weak crypto and randomness, disabled TLS verification, hard-coded secrets, sensitive data in logs, ReDoS and resource exhaustion, and prototype/class pollution. Some languages add their own: buffer overflow, out-of-bounds read, use-after-free, integer overflow and format strings (C/C++); unsafe/FFI and integer overflow (Rust); local storage, WebView and deep links (Dart/Flutter); exported components, WebViews, deep links, Keystore/Keychain and file providers (Android/iOS). See [`references/INDEX.md`](skills/sast-code-review/references/INDEX.md).

## Install

### Claude Code (plugin marketplace)

Replace `<github-user>` with the account or organisation that hosts this repo.

```bash
claude plugin marketplace add <github-user>/sast-skill
claude plugin install sast-skill@sast-skill-skills
```

Or, inside a session (Claude Code v2.1.275 or later):

```text
/plugin install sast-skill --marketplace <github-user>/sast-skill
```

To try it without installing:

```bash
git clone https://github.com/<github-user>/sast-skill
claude --plugin-dir ./sast-skill
```

### Claude Code (personal or project skill, no plugin)

Copy the skill folder:

```bash
cp -r skills/sast-code-review ~/.claude/skills/          # all your projects
cp -r skills/sast-code-review <project>/.claude/skills/  # one project
```

### Claude apps (claude.ai, desktop)

Zip the `skills/sast-code-review` folder (with `SKILL.md` at the top of the folder) and upload it as a custom skill, if your plan and organisation allow custom skills.

### Other AI tools

The skill is plain Markdown. Point your tool's custom instructions at `skills/sast-code-review/SKILL.md` and let it read the reference files on demand.

## Use it

Ask for a review in plain language. The skill triggers on requests like these:

- "Security-review this repo."
- "SAST-scan the `payments/` service and write up the findings."
- "Check this PR for injection or authorization bugs."
- "Run Semgrep on this project and triage the results."
- "We found an SSRF in `webhooks.go`. Find every other place like it."

The output is a report with a summary, an attack-surface map, findings (location, source → sink trace, exploit scenario, impact, confidence, fix, regression test, references), hardening notes, systemic issues, coverage and limits, and any custom rules written.

### Optional tools

The skill works without any tools, by reading and tracing code. When a shell is available it can also use:

- [Semgrep](https://github.com/semgrep/semgrep) (`pip install semgrep`) or [Opengrep](https://github.com/opengrep/opengrep)
- language scanners: `gosec`, `bandit`, `brakeman`, ESLint security plugins, SpotBugs + Find Security Bugs, `cargo audit`
- secrets scanners: `gitleaks`, `trufflehog`
- dependency audits: `npm audit`, `pip-audit`, `govulncheck`, `osv-scanner`

## Regenerate the reference files

The class guides are generated from data files, so changes stay consistent across all 176 files.

```bash
cd generator
python3 gen.py ../skills/sast-code-review/references
```

| File | Contains |
|---|---|
| `classes.py` | Per-class metadata: CWE, OWASP mapping, description, confirmation questions, exploit examples, severity guide |
| `lang_<language>.py` | Per-language data: frameworks, entry points, sources, searches, sinks, false positives, misses, fixes, tests |
| `agnostic.py` | Language-agnostic data (sink inventory categories, examples, pseudocode fixes) |
| `semgrep_parts.py` | Shared Semgrep/Opengrep sections: tool step, tracing rules, rule skeletons |
| `gen.py` | Builds every `references/<language>/<class>.md` and `references/INDEX.md` |

`SKILL.md` and `references/semgrep-opengrep.md` are written by hand; edit them directly. Run `claude plugin validate .` before you push.

## Keep it current

These details change over time. Check them now and then:

- Standards: OWASP Top 10:2025, CWE Top 25 (2025), OWASP ASVS 5.0, CVSS v4.0, NIST SSDF.
- Semgrep and Opengrep versions, flags and ruleset names. The rules in `semgrep-opengrep.md` were tested with Semgrep 1.189.0.
- Semgrep-maintained registry rules are under the Semgrep Rules License v1.0 (internal, non-competing use). This repo only references them by ruleset ID and contains only its own rules.

## Limitations

- An AI review complements testing; it doesn't replace it. Confirm important findings with a human reviewer and, where possible, dynamic testing.
- The fix and test snippets in the class guides are starting points. They haven't been compiled or run against every framework version.
- Language guides cover common frameworks, not all of them. For anything missing, the language-agnostic guides apply.

## License

Add a `LICENSE` file before publishing (for example MIT or Apache-2.0).
