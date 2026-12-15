# OS command and argument injection review for C#/.NET (CWE-78, CWE-88)

OWASP Top 10:2025 — A05 Injection. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/command-injection.md`.

User data reaches a shell, so metacharacters (`;`, `|`, `&&`, `$()`, backticks, newlines) run extra commands (CWE-78). Without a shell, user data can still become an option to the program when it starts with `-` (argument injection, CWE-88).

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on OS command and argument injection; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the C#/.NET frameworks and libraries in use: read `*.csproj`, `Directory.Packages.props`, `packages.lock.json` and `global.json`.
2. Note which class-relevant libraries are present: `System.Diagnostics.Process`, `ProcessStartInfo`, CliWrap, PowerShell SDK (`System.Management.Automation`).
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: MVC/API controllers and actions, minimal API `MapGet/MapPost` handlers, Razor Pages handlers, Blazor components, SignalR hubs, gRPC services, Azure Functions, hosted/background services consuming queues, WCF services.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{cs,cshtml,razor,config,json}' -g '!*Tests*/**' -g '!bin/**' -g '!obj/**' \
  -e 'Process\.Start\(' \
  -e 'new ProcessStartInfo\(' \
  -e 'FileName\s*=\s*"(cmd(\.exe)?|powershell(\.exe)?|pwsh|/bin/(ba)?sh)"' \
  -e 'Arguments\s*=\s*(\$"|.*\+)' \
  -e 'PowerShell\.Create\(\)|AddScript\('
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `Process.Start("cmd.exe", "/c " + x)`, `FileName = "/bin/sh", Arguments = "-c " + x` | Shell parsing |
| `ProcessStartInfo.Arguments = $"... {x}"` | A single string is split by Windows rules; quotes and spaces in `x` inject arguments |
| `PowerShell.Create().AddScript(user)` | Script execution |
| `Process.Start(userPath)` with `UseShellExecute = true` | Opens arbitrary files/URLs with their handlers |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/csharp --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/csharp --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: CodeQL for C#, Roslyn security analyzers (`Microsoft.CodeAnalysis.NetAnalyzers` CA2100/CA3075/CA5350 etc., Security Code Scan), `dotnet list package --vulnerable`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `[FromQuery]`, `[FromRoute]`, `[FromBody]`, `[FromForm]`, `[FromHeader]`, `HttpContext.Request.Query/Form/Headers/Cookies/Body`, model-bound parameters, `IFormFile`, SignalR hub method arguments, queue messages.
2. Check `UseShellExecute` and whether `Arguments` (string) or `ArgumentList` (collection) is used.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `ProcessStartInfo.ArgumentList.Add(x)` with a fixed `FileName`, `UseShellExecute = false`, and validated values; CliWrap with argument arrays.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `.bat`/`.cmd` targets (always parsed by `cmd.exe`).
- PowerShell `AddCommand` with user-controlled parameter *names*.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Does a shell interpret the command (`sh -c`, `cmd /c`, a shell flag, a string-form API)?
2. If no shell: can a user-controlled argument start with `-`, and does the program parse options in that position?
3. Is the binary path itself user-controlled?
4. Is validation an allow-list applied before use, and is its result enforced?
5. What user does the process run as, and what can it reach?

Exploit illustration for the finding's scenario:

- Shell: `file.txt; id`, `$(id)`, `` `id` ``, or a newline followed by a command.
- Argument: a filename `--checkpoint=1 --checkpoint-action=exec=sh x.sh` passed to `tar`; a ref `--upload-pack=touch /tmp/pwn` passed to `git`.

Severity guide:

| Severity | When |
|---|---|
| Critical | Reachable without authentication, giving remote code execution. |
| High | Authenticated remote code execution, or argument injection that writes files or runs code. |
| Medium | Argument injection limited to information disclosure or denial of service. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l csharp .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-command-injection-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l csharp <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-command-injection-variant
  languages: [csharp]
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

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```csharp
if (!Regex.IsMatch(name, @"^[\w.-]{1,64}$")) throw new ArgumentException("bad name");
var psi = new ProcessStartInfo("convert") { UseShellExecute = false, RedirectStandardOutput = true };
psi.ArgumentList.Add("--");
psi.ArgumentList.Add(Path.Combine("/srv/in", name));
psi.ArgumentList.Add("/srv/out/x.png");
using var p = Process.Start(psi)!;
await p.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token);
```

Verify the fix:

1. Add a regression test (xUnit or NUnit with `WebApplicationFactory<Program>`) that sends the exploit input and asserts it is rejected or treated as data:

```csharp
[Theory]
[InlineData("a.png & whoami")]
[InlineData("--help")]
public void Convert_Rejects(string name) => Assert.Throws<ArgumentException>(() => _svc.Convert(name));
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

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
