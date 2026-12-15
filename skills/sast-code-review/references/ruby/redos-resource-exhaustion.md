# ReDoS and resource exhaustion review for Ruby (CWE-1333, CWE-400, CWE-770, CWE-409)

OWASP Top 10:2025 — nearest categories A06 Insecure Design and A10 Mishandling of Exceptional Conditions. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/redos-resource-exhaustion.md`.

Attacker input drives catastrophic regex backtracking, unbounded reads, decompression, allocation, recursion, concurrency or expensive operations, exhausting CPU, memory, connections or money (SMS, paid APIs).

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on reDoS and resource exhaustion; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Ruby frameworks and libraries in use: read `Gemfile`, `Gemfile.lock` and `.ruby-version`.
2. Note which class-relevant libraries are present: Ruby `Regexp` (memoisation in 3.2+, `Regexp.timeout`), `rack-attack`, Rack body limits, `Zlib`, MiniMagick, GraphQL-Ruby complexity.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Rails controllers and actions (`config/routes.rb`), Grape/Sinatra endpoints, GraphQL-Ruby resolvers, ActionCable channels, Sidekiq/ActiveJob jobs, Rake tasks, mailers receiving input.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{rb,erb,haml,slim,rake}' -g '!spec/**' -g '!test/**' -g '!vendor/**' \
  -e 'Regexp\.new\(|%r\{|=~|\.match\?\(' \
  -e 'Regexp\.new\(\s*params' \
  -e 'Regexp\.timeout|timeout:' \
  -e 'Zlib::(GzipReader|Inflate)' \
  -e '\.limit\(\s*params|per_page|\.page\(' \
  -e 'Rack::Attack|max_complexity|max_depth'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `Regexp.new(params[:q])` | User-controlled pattern |
| Backtracking patterns on user input (Ruby < 3.2, or patterns memoisation can't help) | ReDoS |
| `Zlib::GzipReader` reads without caps | Decompression bomb |
| `.limit(params[:per_page])` uncapped | Expensive queries |
| Login/OTP without `rack-attack` throttles | Brute force, cost |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/ruby --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/ruby --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `brakeman`, CodeQL for Ruby, `bundler-audit` / `bundle audit`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `params` (including nested hashes), `request.headers`, `cookies`, `request.body`, `request.env`, uploaded files (`ActionDispatch::Http::UploadedFile`), job arguments, ActionCable data.
2. Check Ruby version and caps before regex/decompression.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `Regexp.timeout = 1.0` (Ruby 3.2+); `Regexp.escape` for user substrings; capped pagination; `rack-attack` throttles; GraphQL `max_complexity`.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `\A`/`\z` vs `^`/`$` (multiline anchors also cause validation bypasses).
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. What limits the input size or count before the expensive operation?
2. What is the complexity (linear, polynomial, exponential), and can one request tie up a worker?
3. Is the endpoint unauthenticated, and is it rate limited?
4. Are server, client and database timeouts set?

Exploit illustration for the finding's scenario:

- A regex like `^(\w+\s?)*$` against `"a"*30 + "!"` backtracks exponentially.
- `?limit=100000000`, or a gzip body that expands 1000x.
- Thousands of OTP requests to one phone number (cost and lockout).

Severity guide:

| Severity | When |
|---|---|
| High | One unauthenticated request can exhaust a critical service, or cost amplification with direct financial loss. |
| Medium | Authenticated DoS, or DoS needing sustained traffic without rate limits. |
| Low | Theoretical regex issues on length-capped input or non-critical services. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l ruby .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-redos-resource-exhaustion-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l ruby <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-redos-resource-exhaustion-variant
  languages: [ruby]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # a regex built from input, an unbounded read, or an uncapped limit (use `metavariable-analysis: analyzer: redos` for literal patterns)
    - pattern-not-inside: SAFE # calls preceded by a length/size cap
  metadata:
    category: security
    cwe: ["CWE-1333"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```ruby
Regexp.timeout = 1.0
EMAIL = /\A[^@\s]{1,64}@[^@\s]{1,255}\z/
raise ArgumentError if email.length > 320 || !EMAIL.match?(email)
per = params.fetch(:per_page, 20).to_i.clamp(1, 100)
Rack::Attack.throttle("logins/ip", limit: 10, period: 60) { |req| req.ip if req.path == "/login" && req.post? }
```

Verify the fix:

1. Add a regression test (RSpec request specs or Minitest integration tests) that sends the exploit input and asserts it is rejected or treated as data:

```ruby
it "validates hostile email quickly" do
  t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  expect { EmailValidator.call("a" * 50_000 + "!") }.to raise_error(ArgumentError)
  expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - t).to be < 0.05
end
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-1333, CWE-400, CWE-770, CWE-409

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
