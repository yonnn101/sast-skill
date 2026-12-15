# Mobile cryptography, Keystore/Keychain and local authentication review for Mobile (Android/iOS native) (CWE-321, CWE-522, CWE-287, CWE-327)

OWASP Mobile Top 10 (2024) — M10 Insufficient Cryptography and M3 Insecure Authentication/Authorization. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/crypto-keystore-keychain.md`.

Keys are hard-coded or stored outside hardware-backed stores, weak crypto is used on-device, or biometric and PIN checks are bypassable because they only gate the UI rather than unlocking a key.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on mobile cryptography, Keystore/Keychain and local authentication; report other issues separately or open the matching reference.
- Do not dismiss findings in this class quickly; crypto and trust-boundary findings are where AI triage most often wrongly dismisses real bugs.

## Phase 1 — Scope

1. Identify the Mobile (Android/iOS native) frameworks and libraries in use: read `AndroidManifest.xml`, `build.gradle(.kts)`, `res/xml/*` (network security, backup rules, file provider paths), `Info.plist`, `*.entitlements`, `Podfile.lock`/`Package.resolved`.
2. Note which class-relevant libraries are present: Android Keystore (`KeyGenParameterSpec`), `BiometricPrompt` with `CryptoObject`, Tink; iOS Keychain, Secure Enclave (`SecKeyCreateRandomKey`), `LocalAuthentication` (`LAContext`), `SecAccessControl`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: exported activities, services, broadcast receivers and content providers, intent filters and App Links, iOS URL schemes, Universal Links, app extensions, push notification handlers, WebView bridges, pasteboard and file-sharing handlers.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{kt,java,swift,m,mm,xml,plist,entitlements}' -g '!**/test/**' -g '!**/androidTest/**' -g '!Pods/**' -g '!build/**' \
  -e 'KeyGenParameterSpec|KeyStore\.getInstance\("AndroidKeyStore"\)' \
  -e 'BiometricPrompt|authenticate\(\s*promptInfo\s*\)|CryptoObject' \
  -e 'setUserAuthenticationRequired|setInvalidatedByBiometricEnrollment' \
  -e 'LAContext|evaluatePolicy\(' \
  -e 'SecAccessControlCreateWithFlags|kSecAttrTokenIDSecureEnclave' \
  -e 'SecretKeySpec\(\s*"|\.toByteArray\(\)\s*,\s*"AES"'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `BiometricPrompt.authenticate(promptInfo)` without a `CryptoObject` | Success is just a callback; hookable on rooted devices |
| iOS `LAContext.evaluatePolicy` result used as the only gate | Same |
| `SecretKeySpec("hardcoded".toByteArray(), "AES")` | Key in the binary |
| Keys generated outside Keystore/Keychain and stored in files/prefs | Extractable |
| `KeyGenParameterSpec` without `setUserAuthenticationRequired` for keys meant to be biometric-bound | Not actually bound |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/kotlin --config p/java --config p/swift --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/kotlin --config p/java --config p/swift --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Support is mixed: GA for the code languages, Experimental for XML/plist configuration. Verify configuration findings by hand. Ruleset names change, so check them on the Semgrep registry. Other useful tools: MobSF (static analysis of APK/IPA), CodeQL for Java/Kotlin and Swift, Android Lint security checks, `apkleaks`/`jadx` for reviewing built APKs, OWASP MASVS/MASTG test cases. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `intent.data`, `intent.extras`, `getIntent()`, deep-link URIs, content provider queries (`uri`, `selection`, `projection`), broadcast extras, `UIApplication open url`, `NSUserActivity` for Universal Links, pasteboard, push payloads, files shared into the app, WebView `postMessage`/JavaScript interface calls.
2. For each local-auth prompt, find what is unlocked: a key operation, or just a boolean.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- Biometric prompt with a `CryptoObject` whose key requires user authentication; iOS Keychain items with `SecAccessControl` (`.biometryCurrentSet`) so the OS releases the secret only after authentication; keys generated in Keystore/Secure Enclave.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Fallback paths ("use PIN") that skip the cryptographic binding.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. Where are keys generated and stored (Android Keystore, iOS Keychain/Secure Enclave, or app files)?
2. Does biometric authentication unlock a cryptographic key (CryptoObject / access control), or just return a boolean?
3. Are algorithms, modes and key sizes sound?

Exploit illustration for the finding's scenario:

- Hook the biometric callback on a rooted device so it returns success; because no key is bound, the app unlocks.

Severity guide:

| Severity | When |
|---|---|
| High | Hard-coded keys protecting user data, or biometric gate with no key binding on sensitive actions. |
| Medium | Keys in app storage without hardware backing; weak modes. |
| Low | Hardening gaps with low-sensitivity data. |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l kotlin .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-crypto-keystore-keychain-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l kotlin <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-crypto-keystore-keychain-variant
  languages: [kotlin, java, swift]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # the biometric prompt without a crypto object, or a hard-coded key spec
    - pattern-not-inside: SAFE # prompts bound to a key
  metadata:
    category: security
    cwe: ["CWE-321"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```kotlin
val spec = KeyGenParameterSpec.Builder("vault_key", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setUserAuthenticationRequired(true)
    .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    .setInvalidatedByBiometricEnrollment(true)
    .build()
KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, loadKey("vault_key")) }
biometricPrompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher)) // use result.cryptoObject.cipher
```

Verify the fix:

1. Add a regression test (Android instrumented tests (Espresso, `adb shell am start` checks) or XCTest/XCUITest) that sends the exploit input and asserts it is rejected or treated as data:

```kotlin
@Test
fun vaultKeyRequiresUserAuth() {
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val key = ks.getKey("vault_key", null) as SecretKey
    val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java) as KeyInfo
    assertTrue(info.isUserAuthenticationRequired)
}
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

## Finding template

```markdown
### [SEVERITY] Title — CWE-321, CWE-522, CWE-287, CWE-327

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
