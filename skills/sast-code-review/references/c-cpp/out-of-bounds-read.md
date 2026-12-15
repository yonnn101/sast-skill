# Out-of-bounds read review for C/C++ (CWE-125, CWE-126, CWE-127)

Not a distinct OWASP Top 10 category; CWE-125 is in the 2025 CWE Top 25. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/out-of-bounds-read.md`.

Code reads before or past a buffer, leaking memory contents (keys, pointers that defeat ASLR) or crashing. Heartbleed is the classic case.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on out-of-bounds read; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the C/C++ frameworks and libraries in use: read build files (`CMakeLists.txt`, `Makefile`, `meson.build`, `*.vcxproj`), package manifests (`conanfile.*`, `vcpkg.json`) and vendored third-party directories.
2. Note which class-relevant libraries are present: parsers, `memcpy`/`memcmp` with input lengths, string functions on non-terminated buffers, lookup tables indexed by input.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: `main` and `argv`/`envp`, socket `recv`/`read` loops, file and network protocol parsers, IPC (pipes, shared memory, D-Bus), CGI handlers, plugin/FFI boundaries called from other languages, setuid/privileged binaries, kernel/driver ioctl handlers.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{c,h,cc,cpp,cxx,hpp,hh}' -g '!third_party/**' -g '!external/**' \
  -e '\b(memcpy|memcmp|memchr|strlen|strcmp|strchr)\s*\(' \
  -e '\[\s*[a-zA-Z_]+\s*\]' \
  -e '\+\s*(offset|off|idx|index|len)\b' \
  -e 'ntohs|ntohl|be16toh|be32toh|le16toh|le32toh' \
  -e 'table\[|lookup\['
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `memcpy(out, pkt + off, len)` with `off`/`len` from input | Reads past the packet |
| `strlen`/`strcmp` on buffers that may not be NUL-terminated | Reads past the end |
| `table[input]` without range checks | Out-of-bounds read |
| Echoing `len` bytes back to the client | Heartbleed-style disclosure |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/c --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/c --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: compiler warnings (`-Wall -Wextra -Wformat=2 -Wconversion`), `clang --analyze` / `scan-build`, `clang-tidy` (`bugprone-*`, `cert-*`), `cppcheck`, CodeQL for C/C++, `flawfinder`; dynamic: ASan/UBSan/MSan builds and fuzzing (libFuzzer, AFL++). Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `argv`, `getenv`, `read`/`recv`/`recvfrom`/`fread`/`fgets`/`getline`, `scanf` family, `mmap`ed files, network packets, file headers and length fields, IPC messages, data from FFI callers.
2. Check every read against the *actual* received length, not a length claimed inside the data.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `if (off > total || len > total - off) return -1;` before access (written to avoid overflow); `strnlen` with a bound; `std::span::subspan` with checks.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Checks written as `off + len > total` (can overflow).
- Signed index checked only against the upper bound.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. What bounds the read offset and length, and does it come from the input?
2. Is the length checked against the actual buffer size, not a length claimed by the input?
3. Is the data read sent back to the attacker (information disclosure) or only used internally (crash)?

Exploit illustration for the finding's scenario:

- A heartbeat-style message claims a 64 KB payload but sends 1 byte; the server echoes 64 KB of heap memory.

Severity guide:

| Severity | When |
|---|---|
| High | Remote read of sensitive memory returned to the attacker. |
| Medium | Remote crash, or a local read of limited data. |
| Low | Read limited to non-sensitive adjacent data. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l c .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-out-of-bounds-read-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l c <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-out-of-bounds-read-variant
  languages: [c, cpp]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # the read at an offset/length from input
    - pattern-not-inside: SAFE # reads preceded by a bounds check
  metadata:
    category: security
    cwe: ["CWE-125"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```c
if (off > total || len > total - off) return -1;   /* overflow-safe bounds check */
memcpy(out, pkt + off, len);
```

Verify the fix:

1. Add a regression test (a unit test (GoogleTest, Unity, cmocka) or a fuzz target run under AddressSanitizer) that sends the exploit input and asserts it is rejected or treated as data:

```c
TEST(Parser, RejectsLengthBeyondPacket) {
    uint8_t pkt[4] = {0x00, 0xFF, 'a', 'b'};          /* claims 255 bytes, has 2 */
    EXPECT_EQ(parse_record(pkt, sizeof pkt), -1);
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-125, CWE-126, CWE-127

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
