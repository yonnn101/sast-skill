# Use-after-free, double free and dangling references review for C/C++ (CWE-416, CWE-415, CWE-825)

Not a distinct OWASP Top 10 category; CWE-416 is in the 2025 CWE Top 25. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/use-after-free.md`.

Memory is used after it was freed, or freed twice, so attacker-controlled data can occupy the reused memory and hijack control flow.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on use-after-free, double free and dangling references; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the C/C++ frameworks and libraries in use: read build files (`CMakeLists.txt`, `Makefile`, `meson.build`, `*.vcxproj`), package manifests (`conanfile.*`, `vcpkg.json`) and vendored third-party directories.
2. Note which class-relevant libraries are present: `malloc`/`free`, `new`/`delete`, reference counting, callbacks and event loops, containers holding raw pointers or iterators, C++ smart pointers.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: `main` and `argv`/`envp`, socket `recv`/`read` loops, file and network protocol parsers, IPC (pipes, shared memory, D-Bus), CGI handlers, plugin/FFI boundaries called from other languages, setuid/privileged binaries, kernel/driver ioctl handlers.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{c,h,cc,cpp,cxx,hpp,hh}' -g '!third_party/**' -g '!external/**' \
  -e '\bfree\s*\(|\bdelete\b|\bdelete\[\]' \
  -e 'realloc\s*\(' \
  -e '->release\(\)|Release\(\)|unref\(|_put\(' \
  -e '\.erase\(|\.clear\(\)|push_back\(|emplace_back\(' \
  -e 'std::move\(|\.get\(\)'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| Pointer used after `free`/`delete` on error or cleanup paths | Use-after-free |
| `free` reached twice through different paths | Double free |
| `realloc` leaving old pointers in use | Dangling pointers |
| Iterators/references into a `std::vector` used after `push_back`/`erase` | Invalidated references |
| Callbacks or timers holding pointers to objects freed elsewhere | Use-after-free |
| `unique_ptr::get()` stored after ownership moves | Dangling pointer |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/c --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/c --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: compiler warnings (`-Wall -Wextra -Wformat=2 -Wconversion`), `clang --analyze` / `scan-build`, `clang-tidy` (`bugprone-*`, `cert-*`), `cppcheck`, CodeQL for C/C++, `flawfinder`; dynamic: ASan/UBSan/MSan builds and fuzzing (libFuzzer, AFL++). Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `argv`, `getenv`, `read`/`recv`/`recvfrom`/`fread`/`fgets`/`getline`, `scanf` family, `mmap`ed files, network packets, file headers and length fields, IPC messages, data from FFI callers.
2. For each free/delete, list every other pointer to the same object and the paths that use it later.
3. Pay special attention to error paths (`goto cleanup`) and asynchronous callbacks.
4. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
5. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
6. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
7. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
8. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
9. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
10. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Pointer set to `NULL` after `free` and checked before use; single clear owner (RAII, `unique_ptr`); `shared_ptr`/`weak_ptr` for shared lifetimes.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `std::string_view`/`std::span` referring to temporaries.
- Lambdas capturing `this` or references and run after the object dies.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. What owns the object, and which code path frees it?
2. Can any pointer, reference, iterator or callback still reach it after the free?
3. Can the attacker control the order of operations (requests, events, threads)?

Exploit illustration for the finding's scenario:

- Free an object on an error path, then trigger a later callback that still holds its pointer, after spraying the heap with attacker data of the same size.

Severity guide:

| Severity | When |
|---|---|
| Critical | Remotely triggerable with attacker-controlled reallocation. |
| High | Triggerable from local or file input. |
| Medium | Hard-to-reach race or a crash-only outcome. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l c .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-use-after-free-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l c <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-use-after-free-variant
  languages: [c, cpp]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # `free($P); ... <... $P ...>;` (use after free in the same function)
    - pattern-not-inside: SAFE # `free($P); ... $P = NULL;`
  metadata:
    category: security
    cwe: ["CWE-416"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```c
/* C: single owner, clear on free */
free(sess->buf);
sess->buf = NULL;

// C++: express ownership
auto conn = std::make_shared<Connection>(fd);
timer.on_expire([weak = std::weak_ptr<Connection>(conn)] {
    if (auto c = weak.lock()) c->close();
});
```

Verify the fix:

1. Add a regression test (a unit test (GoogleTest, Unity, cmocka) or a fuzz target run under AddressSanitizer) that sends the exploit input and asserts it is rejected or treated as data:

```c
/* Run the error-path test under ASan: -fsanitize=address */
TEST(Session, ErrorPathDoesNotReuseBuffer) {
    Session *s = session_new();
    ASSERT_NE(session_feed(s, bad_input, sizeof bad_input), 0);
    session_free(s);   /* ASan reports heap-use-after-free or double-free if present */
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-416, CWE-415, CWE-825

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
