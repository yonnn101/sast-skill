# Insecure local data storage review for Mobile (Android/iOS native) (CWE-922, CWE-312, CWE-313)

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

1. Identify the Mobile (Android/iOS native) frameworks and libraries in use: read `AndroidManifest.xml`, `build.gradle(.kts)`, `res/xml/*` (network security, backup rules, file provider paths), `Info.plist`, `*.entitlements`, `Podfile.lock`/`Package.resolved`.
2. Note which class-relevant libraries are present: Android `SharedPreferences`, `EncryptedSharedPreferences`/Jetpack Security (deprecated in 2025; check status), DataStore, Room/SQLite, SQLCipher, external storage, `allowBackup`/`dataExtractionRules`; iOS `UserDefaults`, Keychain, Core Data, file protection classes, `NSURLCache`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: exported activities, services, broadcast receivers and content providers, intent filters and App Links, iOS URL schemes, Universal Links, app extensions, push notification handlers, WebView bridges, pasteboard and file-sharing handlers.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{kt,java,swift,m,mm,xml,plist,entitlements}' -g '!**/test/**' -g '!**/androidTest/**' -g '!Pods/**' -g '!build/**' \
  -e 'getSharedPreferences\(|PreferenceManager|edit\(\)\.put(String|Boolean|Int)' \
  -e 'EncryptedSharedPreferences|MasterKey|DataStore' \
  -e 'getExternalStorage|Environment\.getExternalStorageDirectory|MODE_WORLD_(READABLE|WRITEABLE)' \
  -e 'android:allowBackup="true"|dataExtractionRules|fullBackupContent' \
  -e 'UserDefaults\.standard\.set\(|NSUserDefaults' \
  -e 'kSecAttrAccessible(Always|AfterFirstUnlock\b)|NSFileProtectionNone|\.noFileProtection'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `SharedPreferences`/`UserDefaults` storing tokens, PINs, keys or PII | Plaintext and included in backups |
| External/shared storage, `MODE_WORLD_READABLE` | Readable by other apps |
| `android:allowBackup="true"` without exclusion rules | App data copied to cloud/ADB backups |
| Room/Core Data/SQLite databases with sensitive rows, unencrypted | Plaintext on disk |
| Keychain items with `kSecAttrAccessibleAlways` or without `ThisDeviceOnly` | Weak protection, migrates to other devices |
| Files with `NSFileProtectionNone` | Readable while the device is locked |
| HTTP caches (`NSURLCache`, OkHttp cache) of sensitive responses | Plaintext responses on disk |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/kotlin --config p/java --config p/swift --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/kotlin --config p/java --config p/swift --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Support is mixed: GA for the code languages, Experimental for XML/plist configuration. Verify configuration findings by hand. Ruleset names change, so check them on the Semgrep registry. Other useful tools: MobSF (static analysis of APK/IPA), CodeQL for Java/Kotlin and Swift, Android Lint security checks, `apkleaks`/`jadx` for reviewing built APKs, OWASP MASVS/MASTG test cases. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `intent.data`, `intent.extras`, `getIntent()`, deep-link URIs, content provider queries (`uri`, `selection`, `projection`), broadcast extras, `UIApplication open url`, `NSUserActivity` for Universal Links, pasteboard, push payloads, files shared into the app, WebView `postMessage`/JavaScript interface calls.
2. List everything the app writes to disk and classify it.
3. Check logout and account-switch flows clear tokens, caches and databases.
4. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
5. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
6. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
7. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
8. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
9. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
10. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Android Keystore-backed encryption (Tink, or key in Keystore + AES-GCM) for secrets; iOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or `AfterFirstUnlockThisDeviceOnly` for background use); `allowBackup="false"` or explicit exclusion rules; `Cache-Control: no-store` for sensitive responses.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- WebView storage (cookies, localStorage) holding session tokens.
- Keyboard caches and autofill on sensitive fields (`inputType=textNoSuggestions`, `autocorrectionType = .no`, `isSecureTextEntry`).
- Screenshots in the app switcher (`FLAG_SECURE`, blur on `applicationWillResignActive`).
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

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l kotlin .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-insecure-data-storage-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l kotlin <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-insecure-data-storage-variant
  languages: [kotlin, java, swift]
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

```kotlin
// Android: key in Keystore, data encrypted with AES-GCM (Tink shown)
AeadConfig.register()
val handle = AndroidKeysetManager.Builder()
    .withSharedPref(context, "keyset", "keyset_prefs")
    .withKeyTemplate(KeyTemplates.get("AES256_GCM"))
    .withMasterKeyUri("android-keystore://app_master_key")
    .build().keysetHandle
val aead = handle.getPrimitive(Aead::class.java)
val ct = aead.encrypt(token.toByteArray(), "refresh_token".toByteArray())

// iOS (Swift)
// let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
//     kSecAttrAccount as String: "refresh_token",
//     kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
//     kSecValueData as String: Data(token.utf8)]
// SecItemAdd(q as CFDictionary, nil)
```

Verify the fix:

1. Add a regression test (Android instrumented tests (Espresso, `adb shell am start` checks) or XCTest/XCUITest) that sends the exploit input and asserts it is rejected or treated as data:

```kotlin
@Test
fun tokenIsNotStoredInPlainPrefs() {
    authRepo.saveSession(fakeSession)
    val prefs = context.getSharedPreferences("app", Context.MODE_PRIVATE)
    assertFalse(prefs.all.values.any { it.toString().contains(fakeSession.refreshToken) })
}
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
