# Hard-coded credentials and secrets review for Rust (CWE-798, CWE-259, CWE-321)

OWASP Top 10:2025 — A07 Authentication Failures. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/hardcoded-credentials.md`.

Passwords, API keys, tokens, private keys or encryption keys are embedded in source, config, client binaries or git history, or the application ships default or backdoor credentials.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on hard-coded credentials and secrets; report other issues separately or open the matching reference.
- Never print a full secret in the report: show a prefix and mask the rest (e.g. `sk_live_51H…`).
- Never use a discovered credential to test access. Recommend that the owner verify and rotate it.
- Anything shipped to a client (mobile app, browser bundle, desktop app) is public, however it is obfuscated.

## Phase 1 — Scope

1. Identify the Rust frameworks and libraries in use: read `Cargo.toml` and `Cargo.lock` (and workspace members).
2. Note which class-relevant libraries are present: `dotenvy`, `config`, `figment`, `secrecy`, cloud SDKs, `include_str!`/`include_bytes!`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Axum/Actix/Rocket/Warp handlers and extractors, Tonic gRPC services, message consumers, CLI args (`clap`), `extern "C"` functions exported over FFI, `build.rs` scripts, parsers of files and network protocols.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.rs' -g '!tests/**' -g '!benches/**' -g '!target/**' \
  -e '(?i)(password|secret|api_?key|token)\s*(:\s*&str)?\s*=\s*"[^"]{6,}"' \
  -e '(?i)const\s+[A-Z_]*(SECRET|KEY|TOKEN|PASSWORD)[A-Z_]*\s*:\s*&(str|\[u8)' \
  -e 'include_(str|bytes)!\(\s*"[^"]*(key|pem|secret)' \
  -e '-----BEGIN (RSA |EC )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|sk_live_'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `const API_KEY: &str = "..."` | Key in source and binary |
| `include_bytes!("key.pem")` | Private key compiled into the binary |
| Committed `.env` or `config/*.toml` with secrets | Repo exposure |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/rust --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/rust --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `cargo clippy -- -W clippy::pedantic` (plus `clippy::undocumented_unsafe_blocks`, `clippy::indexing_slicing`, `clippy::arithmetic_side_effects` where useful), `cargo audit` / `cargo deny`, `cargo geiger` (unsafe usage), Miri (`cargo miri test`), CodeQL for Rust, `cargo fuzz`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
   For this class also run: `gitleaks detect`, `trufflehog git file://.`.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: extractors (`Query`, `Path`, `Json`, `Form`, `TypedHeader`, `HeaderMap`, `Multipart`, `Bytes`), Actix `web::Query/Path/Json/Form`, Rocket request guards and forms, gRPC requests, `std::env::args`, environment variables, files, sockets, pointers and lengths received over FFI.
2. Check scope and whether values compile into release binaries.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `std::env::var` at startup with fail-fast; `secrecy::SecretString` to avoid accidental logging.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Secrets baked into Docker images via `ENV` or build args.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Is it a real secret (format, entropy, context) or a placeholder?
2. Which system does it unlock, with what scope, and is it production?
3. Is it in the current tree, only in history, or in a shipped client?
4. Are there default or backdoor accounts created by code or seed scripts?

Exploit illustration for the finding's scenario:

- Extract the key from the repository, app binary or JS bundle and call the provider's API with the owner's privileges.

Severity guide:

| Severity | When |
|---|---|
| Critical | Live production secret with broad access (cloud admin, database, payment provider, signing key) in a shared repo or shipped app. |
| High | Live production secret with narrower scope, or any secret in a shipped client. |
| Medium | Staging or test secrets that could pivot to production; default credentials behind other controls. |
| Low | Revoked or expired secrets remaining in history. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l rust .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-hardcoded-credentials-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l rust <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-hardcoded-credentials-variant
  languages: [rust]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # an assignment of a literal to a secret-named variable, with `metavariable-analysis: analyzer: entropy` on the value
    - pattern-not-inside: SAFE # placeholder values via `metavariable-regex`
  metadata:
    category: security
    cwe: ["CWE-798"]
    owasp: ["A07:2025 - Authentication Failures"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```rust
let api_key = secrecy::SecretString::from(std::env::var("API_KEY").expect("API_KEY missing"));
```

Verify the fix:

1. Add a regression test (`cargo test` with `axum::body` / `tower::ServiceExt::oneshot`, or `actix_web::test`) that sends the exploit input and asserts it is rejected or treated as data:

```rust
#[test]
fn config_requires_api_key() {
    std::env::remove_var("API_KEY");
    assert!(Config::from_env().is_err());
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-798, CWE-259, CWE-321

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
