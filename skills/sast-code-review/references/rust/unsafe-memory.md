# Unsafe code, FFI and memory safety review for Rust (CWE-119, CWE-787, CWE-416, CWE-824)

Not a distinct OWASP Top 10 category. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/unsafe-memory.md`.

Code inside `unsafe` blocks or across an FFI boundary breaks the invariants the safe language relies on, reintroducing out-of-bounds access, use-after-free, data races and undefined behaviour.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on unsafe code, FFI and memory safety; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Rust frameworks and libraries in use: read `Cargo.toml` and `Cargo.lock` (and workspace members).
2. Note which class-relevant libraries are present: `unsafe` blocks and functions, `std::ptr`, `std::mem::transmute`, `MaybeUninit`, `from_raw_parts`, `get_unchecked`, `bindgen`/`cxx` FFI, `libc`, `Send`/`Sync` impls.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Axum/Actix/Rocket/Warp handlers and extractors, Tonic gRPC services, message consumers, CLI args (`clap`), `extern "C"` functions exported over FFI, `build.rs` scripts, parsers of files and network protocols.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.rs' -g '!tests/**' -g '!benches/**' -g '!target/**' \
  -e '\bunsafe\s*(\{|fn|impl)' \
  -e 'get_unchecked(_mut)?\(|from_raw_parts(_mut)?\(|from_utf8_unchecked' \
  -e 'transmute|MaybeUninit|assume_init|set_len\(' \
  -e 'unsafe impl (Send|Sync)' \
  -e 'extern\s+"C"|#\[no_mangle\]|CStr::from_ptr|CString::from_raw|Box::from_raw' \
  -e '\*mut |\*const |\.offset\(|\.add\('
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `slice.get_unchecked(i)`, `from_raw_parts(ptr, len)` with input-derived `i`/`len` | Out-of-bounds read/write |
| `Vec::set_len`, `MaybeUninit::assume_init` without full initialisation | Reading uninitialised memory |
| `transmute` between types with different validity rules | Invalid values (`bool`, enums, references) |
| `unsafe impl Send/Sync` for types with interior raw pointers or non-thread-safe state | Data races |
| `CStr::from_ptr`, `Box::from_raw`, `CString::from_raw` at FFI boundaries | Null, dangling or double-freed pointers |
| Raw pointer arithmetic (`.add`, `.offset`) | Out-of-bounds |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/rust --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/rust --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `cargo clippy -- -W clippy::pedantic` (plus `clippy::undocumented_unsafe_blocks`, `clippy::indexing_slicing`, `clippy::arithmetic_side_effects` where useful), `cargo audit` / `cargo deny`, `cargo geiger` (unsafe usage), Miri (`cargo miri test`), CodeQL for Rust, `cargo fuzz`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
   For this class also run: `cargo geiger`, `cargo miri test`, `cargo clippy -- -W clippy::undocumented_unsafe_blocks`, `cargo fuzz` with sanitizers, `cargo audit` (RustSec advisories for unsound crates).
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: extractors (`Query`, `Path`, `Json`, `Form`, `TypedHeader`, `HeaderMap`, `Multipart`, `Bytes`), Actix `web::Query/Path/Json/Form`, Rocket request guards and forms, gRPC requests, `std::env::args`, environment variables, files, sockets, pointers and lengths received over FFI.
2. For each `unsafe` block, write down the invariant it relies on (bounds, initialisation, aliasing, lifetime, thread safety) and find where it is established.
3. Check whether a *safe* public function can be called with inputs that break the invariant (that is an unsoundness bug even if current callers are fine).
4. At FFI boundaries, check null handling, length/ownership agreements and who frees memory.
5. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
6. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
7. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
8. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
9. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
10. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
11. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- A `// SAFETY:` comment whose claim you verified against the code, with bounds or initialisation checked just before the unsafe operation.
- Safe abstractions from well-reviewed crates instead of hand-written unsafe.
- Miri and fuzzing passing on the relevant code paths (supporting evidence, not proof).
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Panics inside unsafe code leaving data half-initialised (unwind safety).
- Dependencies with RustSec unsoundness advisories (`cargo audit`).
- `#[repr(Rust)]` structs passed across FFI (layout not guaranteed).
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Which invariant does each `unsafe` block rely on, and is it documented (a `// SAFETY:` comment) and actually upheld?
2. Can safe callers violate the invariant through the public API (unsoundness)?
3. Do FFI calls respect ownership, lifetimes, lengths and nullability on both sides?

Exploit illustration for the finding's scenario:

- A safe public function wraps `get_unchecked(i)` without checking `i`, so any caller can read or write out of bounds.

Severity guide:

| Severity | When |
|---|---|
| Critical | Unsound safe API reachable from untrusted input with memory corruption. |
| High | Memory-safety bug reachable from input. |
| Medium | Unsound API not reachable from untrusted input today. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l rust .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-unsafe-memory-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l rust <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-unsafe-memory-variant
  languages: [rust]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # `unsafe { ... }` blocks containing unchecked access (`get_unchecked`, `from_raw_parts`)
    - pattern-not-inside: SAFE # blocks preceded by a bounds check or carrying a verified SAFETY comment
  metadata:
    category: security
    cwe: ["CWE-119"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```rust
// Before: pub fn byte_at(buf: &[u8], i: usize) -> u8 { unsafe { *buf.get_unchecked(i) } }
pub fn byte_at(buf: &[u8], i: usize) -> Option<u8> {
    buf.get(i).copied()
}

// FFI: validate before trusting
#[no_mangle]
pub extern "C" fn parse(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len > MAX_INPUT { return -1; }
    // SAFETY: ptr is non-null and the caller guarantees `len` readable bytes (documented contract).
    let data = unsafe { std::slice::from_raw_parts(ptr, len) };
    match parse_safe(data) { Ok(_) => 0, Err(_) => -1 }
}
```

Verify the fix:

1. Add a regression test (`cargo test` with `axum::body` / `tower::ServiceExt::oneshot`, or `actix_web::test`) that sends the exploit input and asserts it is rejected or treated as data:

```rust
#[test]
fn byte_at_out_of_range_is_none() {
    assert_eq!(byte_at(&[1, 2, 3], 10), None);
}
// Run `cargo +nightly miri test` to detect undefined behaviour in unsafe paths
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-119, CWE-787, CWE-416, CWE-824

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
