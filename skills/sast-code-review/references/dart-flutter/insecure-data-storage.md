# Insecure local data storage review for Dart/Flutter (CWE-922, CWE-312, CWE-313)

OWASP Mobile Top 10 (2024) — M9 Insecure Data Storage. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/insecure-data-storage.md`.

Tokens, credentials, keys or personal data are stored on the device in plaintext or in locations other apps, backups or someone with the device can read.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on insecure local data storage; report other issues separately or open the matching reference.

## Phase 1 — Scope

1. Identify the Dart/Flutter frameworks and libraries in use: read `pubspec.yaml`, `pubspec.lock`, and the platform folders (`android/`, `ios/`, `web/`) for native configuration.
2. Note which class-relevant libraries are present: `shared_preferences`, `flutter_secure_storage`, `hive`/`isar`/`sqflite`/`drift`, `path_provider`, `get_storage`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Flutter screens receiving route arguments, deep-link handlers (`go_router`/`auto_route` routes, `app_links`/`uni_links` streams), push notification handlers, WebView JavaScript channels, platform channels (`MethodChannel`), background isolates, and on the server: shelf/dart_frog/serverpod route handlers.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.dart' -g '!test/**' -g '!*.g.dart' -g '!*.freezed.dart' -g '!build/**' \
  -e 'SharedPreferences|prefs\.set(String|Bool|Int)\(' \
  -e 'FlutterSecureStorage|AndroidOptions|IOSOptions|KeychainAccessibility' \
  -e 'Hive\.(openBox|box)|HiveAesCipher|Isar\.open' \
  -e 'getExternalStorageDirectory|getApplicationDocumentsDirectory|getTemporaryDirectory' \
  -e '(token|refresh|password|pin|secret|jwt)'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `prefs.setString('token', jwt)` | SharedPreferences/NSUserDefaults are plaintext and included in backups |
| Hive/Isar/sqflite databases without encryption holding tokens or PII | Plaintext files in the app sandbox |
| Files under `getExternalStorageDirectory()` | Readable by other apps on older Android |
| `flutter_secure_storage` with weak options (e.g. iOS `KeychainAccessibility.always`) | Weaker protection than needed |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep support for this language is *Experimental*: treat it as a syntactic grep, check the parse error rate first, and make manual tracing the primary method. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `dart analyze` with lints (`package:lints`, `flutter_lints`), MobSF on built APK/IPA (scans native config and binaries, not Dart source), `dart pub outdated` / OSV for dependencies. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: deep-link URIs and query parameters, route arguments, push payloads, WebView JavaScript channel messages, platform channel arguments, clipboard, files picked by the user, QR codes, API responses from servers the app doesn't fully trust, and on the server: `request.url.queryParameters`, `request.readAsString()`, headers, multipart bodies.
2. List everything the app persists, and classify it (tokens, PINs, keys, PII, cache).
3. Check logout code removes stored tokens and caches.
4. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
5. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
6. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
7. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
8. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
9. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
10. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `flutter_secure_storage` for tokens and keys (Keychain / Android Keystore-backed), with `first_unlock` or stricter accessibility on iOS.
- Encrypted Hive boxes or SQLCipher with keys kept in secure storage.
- Non-sensitive preferences in SharedPreferences.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Android `allowBackup="true"` (default) copying app data into backups.
- Tokens cached in memory dumps or in `print` output (see the logs reference).
- Screenshots of sensitive screens in the app switcher.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. What is stored, and how sensitive is it (refresh tokens, PINs, keys, PII)?
2. Which store is used, and is it hardware-backed or encrypted (Keychain, Keystore, encrypted storage)?
3. Is the data included in backups, shared storage, logs or caches?
4. Is it removed on logout?

Exploit illustration for the finding's scenario:

- Extract the refresh token from a device backup or a rooted device's shared preferences and use it from another device.

Severity guide:

| Severity | When |
|---|---|
| High | Long-lived credentials or keys in plaintext, or in world-readable or backed-up storage. |
| Medium | Personal data in plaintext app storage. |
| Low | Non-sensitive cache data. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l dart .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-insecure-data-storage-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l dart <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-insecure-data-storage-variant
  languages: [dart]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # the insecure store call (preferences/defaults/plain files) with a sensitive key name
    - pattern-not-inside: SAFE # secure-storage APIs
  metadata:
    category: security
    cwe: ["CWE-922"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```dart
const storage = FlutterSecureStorage(
  aOptions: AndroidOptions(encryptedSharedPreferences: true),
  iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device),
);
await storage.write(key: 'refresh_token', value: token);
// On logout
await storage.deleteAll();
```

Verify the fix:

1. Add a regression test (`flutter test` / `dart test` (widget tests, unit tests, `package:shelf` handler tests)) that sends the exploit input and asserts it is rejected or treated as data:

```dart
test('token is not stored in shared preferences', () async {
  SharedPreferences.setMockInitialValues({});
  await authRepo.saveSession(fakeSession);
  final prefs = await SharedPreferences.getInstance();
  expect(prefs.getKeys().any((k) => k.contains('token')), isFalse);
});
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-922, CWE-312, CWE-313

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
