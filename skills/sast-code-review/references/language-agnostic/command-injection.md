# OS command and argument injection review — language-agnostic (CWE-78, CWE-88)

OWASP Top 10:2025 — A05 Injection. Reference for the `sast-code-review` skill. If a language-specific reference exists (for example `references/go/command-injection.md`), prefer it.

User data reaches a shell, so metacharacters (`;`, `|`, `&&`, `$()`, backticks, newlines) run extra commands (CWE-78). Without a shell, user data can still become an option to the program when it starts with `-` (argument injection, CWE-88).

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on OS command and argument injection; report other issues separately or open the matching reference.
- Never assume an API is safe or unsafe from its name; read the language documentation or source for its actual behaviour.

## Phase 0 — Build the sink inventory for this language

Before searching, work out what the dangerous APIs are called in the target language and framework:

1. Identify the language, runtime version, web/app framework and key libraries from the build and dependency files.
2. For each API category below, find the concrete functions, methods or constructs in this language and its libraries. Use the standard library docs, the framework's security docs and the libraries actually installed.
3. For each one, record its *safe* alternative (the parameterised, escaped, allow-listed or validated form).
4. Write the inventory down (a short table: category, unsafe API, safe API); it drives Phase 2.

API categories to map:

- APIs that run a command through a shell (`system`, `exec(string)`, `popen`, shell flags such as `shell=True`).
- APIs that run a program with an argument array and no shell.
- How the language passes environment variables to child processes.
- Libraries that wrap tools often given user input (git, image converters, archivers).

How the same class looks in languages with dedicated references (use as analogies):

- Python: `subprocess.run(x, shell=True)` vs `subprocess.run(["cmd", "--", v])`.
- Node: `child_process.exec(x)` vs `execFile("cmd", ["--", v])`.
- Go: `exec.Command("sh", "-c", x)` vs `exec.Command("cmd", "--", v)`.
- Ruby: `system("cmd #{v}")` vs `system("cmd", "--", v)`.

## Phase 1 — Scope

1. Identify the frameworks, libraries and their versions in use.
2. List the entry points that receive external input: HTTP handlers and routes, RPC methods, message consumers, scheduled jobs, CLI arguments, file and archive parsers, webhooks, deep links and IPC.
3. Decide what counts as attacker-controlled in this application, including data that users wrote earlier and the app reads back.

## Phase 2 — Find candidate sinks

1. Search the codebase for every unsafe API in your Phase 0 inventory (use `rg -n` or the editor's search; exclude vendored, generated and build output).
2. Also search for these language-neutral keywords, which often sit near this class: `exec`, `spawn`, `system`, `popen`, `shell`, `sh -c`, `cmd /c`, `powershell`, `Process`.
3. Check whether Semgrep/Opengrep supports the language (supported-languages page; `semgrep --dump-ast -l <language> file` parses a sample). If it does, run `semgrep scan --metrics off --config p/default --config p/secrets --dataflow-traces --json -o semgrep.json .` (or `opengrep scan ... --taint-intrafile`), read the `errors` section first, and treat results as leads. If it doesn't, `generic` mode and `pattern-regex` rules still give syntactic sweeps. Other multi-language scanners (CodeQL, commercial SAST) can help too.
4. List project wrappers around the sinks and treat their callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Decide for each call whether a shell parses the command.
2. List which arguments are user-controlled and whether any can begin with `-`.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow values across functions and files; note parsing, casting, encoding, validation and storage at each hop.
9. Trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Fixed program, argument array, no shell, user values validated by an allow-list and placed after `--`.
- Constant commands.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

- Argument injection without a shell.
- Windows batch files and `cmd.exe` parsing rules.
- Environment variable injection.
- CI/CD scripts interpolating untrusted metadata.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

1. Does a shell interpret the command (`sh -c`, `cmd /c`, a shell flag, a string-form API)?
2. If no shell: can a user-controlled argument start with `-`, and does the program parse options in that position?
3. Is the binary path itself user-controlled?
4. Is validation an allow-list applied before use, and is its result enforced?
5. What user does the process run as, and what can it reach?

Exploit illustration:

- Shell: `file.txt; id`, `$(id)`, `` `id` ``, or a newline followed by a command.
- Argument: a filename `--checkpoint=1 --checkpoint-action=exec=sh x.sh` passed to `tar`; a ref `--upload-pack=touch /tmp/pwn` passed to `git`.

Severity guide:

| Severity | When |
|---|---|
| Critical | Reachable without authentication, giving remote code execution. |
| High | Authenticated remote code execution, or argument injection that writes files or runs code. |
| Medium | Argument injection limited to information disclosure or denial of service. |

Group findings by root cause, and record confirmed safe idioms in the repo's review memory.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l <language> .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-command-injection-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l <language> <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-command-injection-variant
  languages: [LANGUAGE]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # request, file or message input
  pattern-sanitizers:
    - pattern: SANITIZER       # the project's allow-list check
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the process/shell call, with the command or argument bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-78"]
    owasp: ["A05:2025 - Injection"]
    subcategory: [vuln]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit. Replace `LANGUAGE` with the Semgrep language ID, or use `generic` with `pattern-regex` when the language isn't supported.

## Phase 8 — Fix and verify

Fix pattern (pseudocode; translate into the target language using the safe APIs from your Phase 0 inventory):

```text
if not matches(name, "^[A-Za-z0-9._-]{1,64}$"): reject()
run_program("/usr/bin/convert", ["--", input_dir + "/" + name, output_path], env={"PATH": "/usr/bin"})
```

- Prefer a library over shelling out.
- Run child processes with least privilege and timeouts.

Verify the fix:

1. Add a regression test in the project's test framework that sends the exploit input and asserts it is rejected or treated as data.
2. Re-run the Phase 2 searches, any scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink.

## Finding template

```markdown
### [SEVERITY] Title — CWE-78, CWE-88

- **Location:** path/to/file:LINE (function)
- **Source → Sink:** `source` (file:line) → hop (file:line) → `sink` (file:line), with quoted snippets
- **Preconditions / exposure:** authentication needed? internet-facing? role?
- **Exploit scenario:** concrete input and outcome
- **Impact:** what an attacker gains; optional CVSS-B v4.0 vector
- **Confidence:** High / Medium / Low, and why
- **Fix:** minimal secure diff
- **Verification:** regression test and re-scan
- **References:** CWE entry, OWASP Cheat Sheet, OWASP ASVS 5.0 requirement
```
