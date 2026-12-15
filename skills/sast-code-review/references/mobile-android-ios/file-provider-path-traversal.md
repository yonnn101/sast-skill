# File provider and content URI path traversal review for Mobile (Android/iOS native) (CWE-22, CWE-23, CWE-73, CWE-98)

OWASP Top 10:2025 — A01 Broken Access Control. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/path-traversal.md`.

User input (a filename, path segment, archive entry name or URL path) escapes the intended directory with `../`, an absolute path, a drive letter or a symlink, letting attackers read, overwrite or include arbitrary files.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on path traversal, zip-slip and file inclusion; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Mobile (Android/iOS native) frameworks and libraries in use: read `AndroidManifest.xml`, `build.gradle(.kts)`, `res/xml/*` (network security, backup rules, file provider paths), `Info.plist`, `*.entitlements`, `Podfile.lock`/`Package.resolved`.
2. Note which class-relevant libraries are present: `FileProvider`, custom `ContentProvider.openFile`, `ContentResolver.openInputStream` on shared URIs, `DocumentFile`, `Intent.ACTION_SEND` handlers, iOS document pickers and share extensions.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: exported activities, services, broadcast receivers and content providers, intent filters and App Links, iOS URL schemes, Universal Links, app extensions, push notification handlers, WebView bridges, pasteboard and file-sharing handlers.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{kt,java,swift,m,mm,xml,plist,entitlements}' -g '!**/test/**' -g '!**/androidTest/**' -g '!Pods/**' -g '!build/**' \
  -e 'openFile\(|openAssetFile\(' \
  -e '<root-path|<external-path|<files-path[^>]*path="\."' \
  -e 'getLastPathSegment\(|uri\.path|OpenableColumns\.DISPLAY_NAME' \
  -e 'ACTION_SEND|EXTRA_STREAM' \
  -e 'File\(\s*(filesDir|cacheDir|context\.filesDir)\s*,\s*[a-z]'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| Custom `ContentProvider.openFile` building paths from `uri.lastPathSegment` | Other apps read app-private files via `..%2F` |
| `FileProvider` paths with `<root-path>` or `path="."` | Exposes too much |
| Copying shared files using `DISPLAY_NAME` as the filename | Malicious apps overwrite private files (`../shared_prefs/x.xml`) |
| `ACTION_SEND` handlers trusting `EXTRA_STREAM` URIs pointing at the app's own private files | Confused-deputy file theft |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/kotlin --config p/java --config p/swift --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/kotlin --config p/java --config p/swift --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Support is mixed: GA for the code languages, Experimental for XML/plist configuration. Verify configuration findings by hand. Ruleset names change, so check them on the Semgrep registry. Other useful tools: MobSF (static analysis of APK/IPA), CodeQL for Java/Kotlin and Swift, Android Lint security checks, `apkleaks`/`jadx` for reviewing built APKs, OWASP MASVS/MASTG test cases. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `intent.data`, `intent.extras`, `getIntent()`, deep-link URIs, content provider queries (`uri`, `selection`, `projection`), broadcast extras, `UIApplication open url`, `NSUserActivity` for Universal Links, pasteboard, push payloads, files shared into the app, WebView `postMessage`/JavaScript interface calls.
2. Trace URI path segments and display names into `File` constructors.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `FileProvider` with narrow paths; canonicalising and checking against the base directory; generated filenames for incoming files; rejecting `file://` URIs and URIs for the app's own authority.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- URL-decoded segments (`%2F..%2F`) bypassing checks.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Which part of the path is user-controlled, and can it be absolute or contain `..`?
2. Is the *resolved* path checked to be inside the base directory, with a trailing separator, before use?
3. Is the check done after all decoding and normalisation?
4. Can symlinks inside the base point outside it?
5. Is the operation a read, a write, a delete or an include?

Exploit illustration for the finding's scenario:

- Read: `?file=../../../../etc/passwd`, `?file=/etc/passwd`, `?file=..%2f..%2f.env`.
- Write: an upload named `../../app/static/x.js`; an archive entry `../../../../home/app/.ssh/authorized_keys`.

Severity guide:

| Severity | When |
|---|---|
| Critical | Arbitrary file write leading to code execution, or unauthenticated read of secrets. |
| High | Authenticated arbitrary file read, or file inclusion. |
| Medium | Traversal limited to non-sensitive directories. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l kotlin .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-path-traversal-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l kotlin <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-path-traversal-variant
  languages: [kotlin, java, swift]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  mode: taint
  options:
    taint_assume_safe_numbers: true
    taint_assume_safe_booleans: true
  pattern-sources:
    - pattern: SOURCE          # request input, upload filename or archive entry name
  pattern-sanitizers:
    - pattern: SANITIZER       # the containment check helper
  pattern-sinks:
    - patterns:
        - pattern: SINK        # the file-system call, with the path bound to $ARG
        - focus-metavariable: $ARG
  metadata:
    category: security
    cwe: ["CWE-22"]
    owasp: ["A01:2025 - Broken Access Control"]
    subcategory: [vuln]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```kotlin
val name = UUID.randomUUID().toString()             // never DISPLAY_NAME from another app
val dest = File(context.cacheDir, "incoming/$name")
val base = File(context.cacheDir, "incoming").canonicalFile
require(dest.canonicalFile.toPath().startsWith(base.toPath()))
context.contentResolver.openInputStream(uri)?.use { input -> dest.outputStream().use { input.copyTo(it) } }
```

Verify the fix:

1. Add a regression test (Android instrumented tests (Espresso, `adb shell am start` checks) or XCTest/XCUITest) that sends the exploit input and asserts it is rejected or treated as data:

```kotlin
@Test
fun providerRejectsTraversal() {
    val uri = Uri.parse("content://${BuildConfig.APPLICATION_ID}.files/..%2Fshared_prefs%2Fapp.xml")
    assertThrows(SecurityException::class.java) { context.contentResolver.openInputStream(uri) }
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-22, CWE-23, CWE-73, CWE-98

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
