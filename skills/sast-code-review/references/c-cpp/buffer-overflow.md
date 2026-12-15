# Buffer overflow and out-of-bounds write review for C/C++ (CWE-787, CWE-120, CWE-121, CWE-122)

Not a distinct OWASP Top 10 category; CWE-787 is in the 2025 CWE Top 25 and CWE-120/121/122 entered the list in 2025. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/buffer-overflow.md`.

Code writes past the end (or before the start) of a stack or heap buffer, corrupting memory. Attackers use this for code execution, privilege escalation or crashes.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on buffer overflow and out-of-bounds write; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the C/C++ frameworks and libraries in use: read build files (`CMakeLists.txt`, `Makefile`, `meson.build`, `*.vcxproj`), package manifests (`conanfile.*`, `vcpkg.json`) and vendored third-party directories.
2. Note which class-relevant libraries are present: libc string/memory functions, custom buffer helpers, `std::vector`/`std::string`/`std::array`, `std::span` (C++20), parsers (protocol, image, compression).
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: `main` and `argv`/`envp`, socket `recv`/`read` loops, file and network protocol parsers, IPC (pipes, shared memory, D-Bus), CGI handlers, plugin/FFI boundaries called from other languages, setuid/privileged binaries, kernel/driver ioctl handlers.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{c,h,cc,cpp,cxx,hpp,hh}' -g '!third_party/**' -g '!external/**' \
  -e '\b(strcpy|strcat|sprintf|vsprintf|gets|stpcpy|wcscpy|wcscat)\s*\(' \
  -e '\b(memcpy|memmove|memset|strncpy|strncat|snprintf|wmemcpy)\s*\(' \
  -e '\[\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\]\s*=' \
  -e '\b(alloca|_alloca)\s*\(|char\s+[a-zA-Z_]+\[[A-Z_0-9]+\];' \
  -e '\b(scanf|sscanf|fscanf)\s*\([^)]*%s' \
  -e '\.data\(\)|operator\[\]|reinterpret_cast<'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `strcpy`, `strcat`, `sprintf`, `gets`, `stpcpy` | No bounds at all |
| `memcpy(dst, src, len)` with `len` from input | Length not checked against `sizeof dst` |
| `strncpy`/`strncat` misuse | `strncpy` may not NUL-terminate; `strncat`'s size is remaining space, not total |
| `snprintf` return value used as an offset | Returns the would-be length; later writes overflow |
| `scanf("%s")` without width | Unbounded |
| Array writes `buf[i] = x` with `i` from input | Out-of-bounds write |
| VLAs/`alloca` with input sizes | Stack exhaustion or overflow |
| C++ `vec[i]`, `std::copy` into fixed buffers, `reinterpret_cast` on packet data | Unchecked indexing |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/c --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/c --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: compiler warnings (`-Wall -Wextra -Wformat=2 -Wconversion`), `clang --analyze` / `scan-build`, `clang-tidy` (`bugprone-*`, `cert-*`), `cppcheck`, CodeQL for C/C++, `flawfinder`; dynamic: ASan/UBSan/MSan builds and fuzzing (libFuzzer, AFL++). Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `argv`, `getenv`, `read`/`recv`/`recvfrom`/`fread`/`fgets`/`getline`, `scanf` family, `mmap`ed files, network packets, file headers and length fields, IPC messages, data from FFI callers.
2. For each write, find the destination size and what bounds the length or index.
3. Follow length fields from packet/file headers through arithmetic (watch for integer overflow) to the copy.
4. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
5. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
6. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
7. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
8. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
9. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
10. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Length checked against the destination capacity before the copy, using the same units (bytes vs elements) and accounting for the terminator.
- `snprintf`/`strlcpy` with `sizeof dst` and truncation handled.
- C++ `std::string`, `std::vector::at()`, `std::span` with bounds-checked access, or hardened standard library modes (`_GLIBCXX_ASSERTIONS`, libc++ hardening).
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Off-by-one with the NUL terminator (`buf[len] = 0` when `len == sizeof buf`).
- `sizeof(ptr)` instead of buffer size.
- Signed lengths that pass `len < max` when negative, then convert to huge `size_t`.
- Loops copying until a delimiter without checking the destination end.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. What is the destination buffer's size, and what bounds the number of bytes written?
2. Can an attacker control the length, the offset or the data?
3. Are length calculations immune to integer overflow and off-by-one errors (null terminator)?
4. Which mitigations apply (stack canaries, FORTIFY_SOURCE, ASLR, CFI), noting they reduce but do not remove risk?

Exploit illustration for the finding's scenario:

- A 300-byte field copied with `strcpy` into a 256-byte stack buffer overwrites the return address.
- A length field of `0xFFFFFFFF` makes `len + 1` wrap to 0, so `malloc(0)` is followed by a large copy.

Severity guide:

| Severity | When |
|---|---|
| Critical | Attacker-controlled overflow in network-facing or privileged code. |
| High | Overflow reachable from local or file input, or partially controlled. |
| Medium | Overflow with tightly bounded size or only reachable by trusted input. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l c .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-buffer-overflow-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l c <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-buffer-overflow-variant
  languages: [c, cpp]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # the unbounded copy (`strcpy($D, $S)`, `memcpy($D, $S, $N)`)
    - pattern-not-inside: SAFE # calls preceded by a bounds check on `$N`, via `pattern-not-inside`
  metadata:
    category: security
    cwe: ["CWE-787"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```c
/* Before: strcpy(name, input); */
size_t n = strnlen(input, sizeof name);
if (n == sizeof name) return -1;           /* too long: reject */
memcpy(name, input, n + 1);

/* Length from a packet header */
if (hdr_len > sizeof buf || hdr_len > remaining) return -1;
memcpy(buf, payload, hdr_len);
```

Verify the fix:

1. Add a regression test (a unit test (GoogleTest, Unity, cmocka) or a fuzz target run under AddressSanitizer) that sends the exploit input and asserts it is rejected or treated as data:

```c
/* Fuzz target: build with -fsanitize=address,fuzzer */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_packet(data, size);   /* ASan aborts on any overflow */
    return 0;
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-787, CWE-120, CWE-121, CWE-122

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
