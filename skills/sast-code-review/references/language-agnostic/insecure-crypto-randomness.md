# Insecure cryptography and randomness review — language-agnostic (CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208)

OWASP Top 10:2025 — A04 Cryptographic Failures. Reference for the `sast-code-review` skill. If a language-specific reference exists (for example `references/go/insecure-crypto-randomness.md`), prefer it.

Weak algorithms or modes, fast password hashes, predictable randomness, reused nonces, unpinned JWT algorithms, hard-coded keys or non-constant-time comparisons undermine confidentiality, integrity or authentication.

## Ground rules

- Report only with an evidence path: source → hops → sink, each with `file:line` and quoted code. Without the full path, label it a *candidate* or *needs more info*.
- Open any helper named `safe*`, `escape*`, `sanitize*` or `validate*` before trusting it; names prove nothing.
- Read the installed library version in the lockfile before relying on a default; defaults change between versions.
- Open callers, middleware and configuration before ruling; don't judge a file in isolation.
- State confidence (High / Medium / Low) and what would change it.
- Treat scanner output as leads and scanner silence as no evidence: free-engine taint is per-function, and unparsed or unmodelled code is invisible to it.
- Keep this review on insecure cryptography and randomness; report other issues separately or open the matching reference.
- Do not dismiss findings in this class quickly. AI-assisted triage most often wrongly marks crypto, hashing and randomness findings as false positives. Dismiss only with a cited reason, such as "MD5 used as a cache key at `cache.go:42`, never security-relevant".
- Never assume an API is safe or unsafe from its name; read the language documentation or source for its actual behaviour.

## Phase 0 — Build the sink inventory for this language

Before searching, work out what the dangerous APIs are called in the target language and framework:

1. Identify the language, runtime version, web/app framework and key libraries from the build and dependency files.
2. For each API category below, find the concrete functions, methods or constructs in this language and its libraries. Use the standard library docs, the framework's security docs and the libraries actually installed.
3. For each one, record its *safe* alternative (the parameterised, escaped, allow-listed or validated form).
4. Write the inventory down (a short table: category, unsafe API, safe API); it drives Phase 2.

API categories to map:

- The CSPRNG API and the non-cryptographic RNG(s) to flag.
- Password hashing libraries (argon2id, bcrypt, scrypt, PBKDF2).
- AEAD encryption APIs (AES-GCM, ChaCha20-Poly1305) and how nonces are supplied.
- Constant-time comparison function.
- JWT/JOSE libraries and how algorithms, audience and issuer are enforced.

How the same class looks in languages with dedicated references (use as analogies):

- Go `crypto/rand` vs `math/rand`; JS `crypto.randomBytes` vs `Math.random`; Python `secrets` vs `random`; Java `SecureRandom` vs `Random`; PHP `random_bytes` vs `mt_rand`.

## Phase 1 — Scope

1. Identify the frameworks, libraries and their versions in use.
2. List the entry points that receive external input: HTTP handlers and routes, RPC methods, message consumers, scheduled jobs, CLI arguments, file and archive parsers, webhooks, deep links and IPC.
3. Decide what counts as attacker-controlled in this application, including data that users wrote earlier and the app reads back.

## Phase 2 — Find candidate sinks

1. Search the codebase for every unsafe API in your Phase 0 inventory (use `rg -n` or the editor's search; exclude vendored, generated and build output).
2. Also search for these language-neutral keywords, which often sit near this class: `random`, `rand`, `md5`, `sha1`, `sha256`, `des`, `rc4`, `ecb`, `cbc`, `iv`, `nonce`, `jwt`, `verify`, `decode`, `compare`, `==`.
3. Check whether Semgrep/Opengrep supports the language (supported-languages page; `semgrep --dump-ast -l <language> file` parses a sample). If it does, run `semgrep scan --metrics off --config p/default --config p/secrets --dataflow-traces --json -o semgrep.json .` (or `opengrep scan ... --taint-intrafile`), read the `errors` section first, and treat results as leads. If it doesn't, `generic` mode and `pattern-regex` rules still give syntactic sweeps. Other multi-language scanners (CodeQL, commercial SAST) can help too.
4. List project wrappers around the sinks and treat their callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Determine the purpose of every random value, hash, cipher and JWT check.
2. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
3. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
4. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
5. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
6. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
7. Follow values across functions and files; note parsing, casting, encoding, validation and storage at each hop.
8. Trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- CSPRNG for secrets; slow password hashes; AEAD with unique nonces; pinned JWT algorithms with claims validated; constant-time comparisons.
- Weak hashes used for clearly non-security purposes (cite the evidence).
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

- Predictable tokens from time or IDs.
- Unauthenticated encryption.
- Keys in code or client apps.
- Short OTPs without attempt limits.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

1. What is the output used for: password storage, tokens, integrity, confidentiality, or a non-security purpose?
2. Are the parameters sound (mode, key size, nonce uniqueness, iteration count, algorithm pinning)?
3. Where does the key come from, and who can read it?
4. Is a secret compared in constant time?

Exploit illustration:

- Predict a password-reset token generated from a non-cryptographic RNG.
- Forge a JWT with `alg: none`, or sign with the public key as an HMAC secret (algorithm confusion).
- Crack fast unsalted hashes offline after a database leak.

Severity guide:

| Severity | When |
|---|---|
| High | Predictable session or reset tokens, `alg: none` or algorithm confusion accepted, fast or unsalted password hashes, nonce reuse in GCM. |
| Medium | Weak cipher or mode on moderately sensitive data, or non-constant-time comparison on a network-reachable check. |
| Low | Weak algorithm with no shown security impact (hardening, with reasoning). |

Group findings by root cause, and record confirmed safe idioms in the repo's review memory.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l <language> .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-insecure-crypto-randomness-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l <language> <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-insecure-crypto-randomness-variant
  languages: [LANGUAGE]
  severity: ERROR
  message: Describe what flows where and how to fix it.
  patterns:
    - pattern: PATTERN         # the weak RNG, hash, cipher mode or JWT verify call
    - pattern-not-inside: SAFE # uses in clearly non-security code (cache keys, ETags), via `pattern-not-inside`
  metadata:
    category: security
    cwe: ["CWE-327"]
    owasp: ["A04:2025 - Cryptographic Failures"]
    subcategory: [audit]
    confidence: MEDIUM
    likelihood: MEDIUM
    impact: HIGH
```

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit. Replace `LANGUAGE` with the Semgrep language ID, or use `generic` with `pattern-regex` when the language isn't supported.

## Phase 8 — Fix and verify

Fix pattern (pseudocode; translate into the target language using the safe APIs from your Phase 0 inventory):

```text
token = csprng_bytes(32)
hash  = argon2id(password)
box   = aead_encrypt(key_from_kms, plaintext, nonce=csprng_bytes(12))
claims = jwt_verify(token, public_key, algorithms=["RS256"], audience="api", issuer=ISSUER)
ok    = constant_time_equal(expected_mac, given_mac)
```

- Prefer high-level libraries (libsodium, Tink) over raw primitives.

Verify the fix:

1. Add a regression test in the project's test framework that sends the exploit input and asserts it is rejected or treated as data.
2. Re-run the Phase 2 searches, any scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink.

## Finding template

```markdown
### [SEVERITY] Title — CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208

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
