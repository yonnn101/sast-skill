# Integer overflow, underflow and truncation review for Rust (CWE-190, CWE-191, CWE-681, CWE-197)

Not a distinct OWASP Top 10 category (often a root cause of memory corruption or logic flaws such as negative amounts). Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/integer-overflow.md`.

Arithmetic wraps, changes sign or loses bits when converted, so size checks pass incorrectly, buffers are under-allocated, or business values (amounts, quantities, balances) become wrong.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on integer overflow, underflow and truncation; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Rust frameworks and libraries in use: read `Cargo.toml` and `Cargo.lock` (and workspace members).
2. Note which class-relevant libraries are present: integer arithmetic (`+`, `-`, `*`, `as` casts), `usize` index math, money/quantity types, `checked_*`/`saturating_*`/`wrapping_*` methods.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Axum/Actix/Rocket/Warp handlers and extractors, Tonic gRPC services, message consumers, CLI args (`clap`), `extern "C"` functions exported over FFI, `build.rs` scripts, parsers of files and network protocols.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.rs' -g '!tests/**' -g '!benches/**' -g '!target/**' \
  -e '\bas\s+(u8|u16|u32|i8|i16|i32|usize|isize)\b' \
  -e '(len|size|count|amount|qty|quantity|offset)\s*[-+*]\s*' \
  -e 'wrapping_(add|sub|mul)|overflowing_' \
  -e 'overflow-checks\s*=\s*false' \
  -e 'with_capacity\(|vec!\[[^;]+;\s*[a-z_]+\]'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `a + b`, `a * b` on input-derived values in release builds | Wraps silently (overflow checks are off in release by default) |
| `x as u32` / `as usize` from wider or signed types | Silent truncation or sign change |
| `len - header` where `header > len` | Underflow wraps to a huge value in release |
| `Vec::with_capacity(n)` / `vec![0; n]` with `n` from input | Allocation from input (and from wrapped values) |
| Money arithmetic in `i64`/`f64` | Wrap, or rounding errors with floats |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/rust --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/rust --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `cargo clippy -- -W clippy::pedantic` (plus `clippy::undocumented_unsafe_blocks`, `clippy::indexing_slicing`, `clippy::arithmetic_side_effects` where useful), `cargo audit` / `cargo deny`, `cargo geiger` (unsafe usage), Miri (`cargo miri test`), CodeQL for Rust, `cargo fuzz`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: extractors (`Query`, `Path`, `Json`, `Form`, `TypedHeader`, `HeaderMap`, `Multipart`, `Bytes`), Actix `web::Query/Path/Json/Form`, Rocket request guards and forms, gRPC requests, `std::env::args`, environment variables, files, sockets, pointers and lengths received over FFI.
2. Check `[profile.release] overflow-checks` in `Cargo.toml`.
3. Follow input-derived integers into indexing, allocation, slicing and business calculations.
4. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
5. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
6. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
7. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
8. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
9. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
10. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `checked_add`/`checked_mul`/`checked_sub` with errors handled; `try_from`/`try_into` for conversions; `overflow-checks = true` in release (turns wraps into panics); decimal types (`rust_decimal`) for money.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `as` casts from `f64` to integers (saturate, NaN becomes 0).
- Slicing `&buf[a..b]` after unchecked arithmetic (panics → DoS).
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Which operands are attacker-influenced, and what are their types and ranges?
2. Does the wrapped value feed an allocation, an index, a loop bound, or a money or quantity calculation?
3. Are conversions between signed and unsigned, or wide and narrow types, checked?

Exploit illustration for the finding's scenario:

- `count * sizeof(item)` wraps to a small number, `malloc` succeeds, and the copy loop overflows the heap.
- A quantity of `-5` or an amount near the type's maximum produces a negative total or credit.

Severity guide:

| Severity | When |
|---|---|
| Critical | Leads to remotely controlled memory corruption, or to money movement. |
| High | Leads to incorrect authorization or financial values, or a local memory bug. |
| Medium | Causes wrong results or crashes with limited impact. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l rust .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-integer-overflow-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l rust <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-integer-overflow-variant
  languages: [rust]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # allocation or index arithmetic on input-derived values (`malloc($A * $B)`)
    - pattern-not-inside: SAFE # code using overflow-checked helpers
  metadata:
    category: security
    cwe: ["CWE-190"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```rust
let total = price.checked_mul(qty).ok_or(Error::Overflow)?;
let body_len = len.checked_sub(HEADER).ok_or(Error::Truncated)?;
let n: u16 = u16::try_from(count).map_err(|_| Error::TooLarge)?;
// Cargo.toml: turn silent wraps into panics in release builds
// [profile.release]
// overflow-checks = true
```

Verify the fix:

1. Add a regression test (`cargo test` with `axum::body` / `tower::ServiceExt::oneshot`, or `actix_web::test`) that sends the exploit input and asserts it is rejected or treated as data:

```rust
#[test]
fn rejects_overflowing_total() {
    assert!(order_total(u64::MAX, 2).is_err());
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-190, CWE-191, CWE-681, CWE-197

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
