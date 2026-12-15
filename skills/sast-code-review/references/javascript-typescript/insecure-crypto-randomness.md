# Insecure cryptography and randomness review for JavaScript/TypeScript (CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208)

OWASP Top 10:2025 — A04 Cryptographic Failures. Reference for the `sast-code-review` skill. Language-agnostic version: `references/language-agnostic/insecure-crypto-randomness.md`.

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

## Phase 1 — Scope

1. Identify the JavaScript/TypeScript frameworks and libraries in use: read `package.json` and the lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`).
2. Note which class-relevant libraries are present: `node:crypto`, Web Crypto, `bcrypt`/`bcryptjs`, `argon2`, `jsonwebtoken`, `jose`, `uuid`, `crypto-js`.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Express/Fastify/Koa routes, NestJS controllers and resolvers, Next.js route handlers (`app/**/route.ts`), server actions (`'use server'`), API routes (`pages/api`), middleware, GraphQL resolvers, WebSocket handlers, queue workers, CLI scripts, and in the browser: URL, `postMessage`, storage and API responses.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.{js,jsx,ts,tsx,mjs,cjs}' -g '!*.test.*' -g '!*.spec.*' -g '!dist' -g '!.next' \
  -e 'Math\.random\(' \
  -e 'createHash\(\s*.(md5|sha1).' \
  -e 'createCipher\(|aes-\d+-ecb|des-|rc4' \
  -e 'jwt\.(verify|decode)\(' \
  -e '===?\s*(token|signature|hmac|digest)|(token|signature|hmac|digest)\s*===?' \
  -e 'crypto-js'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `Math.random()` for tokens, OTPs, IDs | Predictable |
| `createHash('md5'\|'sha1'\|'sha256').update(password)` | Fast password hash |
| `crypto.createCipher` (removed in Node 22), ECB modes, static IVs | Weak encryption |
| `jwt.verify(t, key)` without `algorithms`; `jwt.decode` used for auth | Algorithm confusion / no verification |
| `===` on HMACs or tokens | Timing leak |
| crypto-js AES with a passphrase string | Weak KDF (MD5-based EVP_BytesToKey) |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/javascript --config p/typescript --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/javascript --config p/typescript --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: CodeQL for JavaScript/TypeScript, `eslint-plugin-security`, `njsscan`, `npm audit` / `osv-scanner`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: `req.query`, `req.params`, `req.body`, `req.headers`, `req.cookies`, Next.js `searchParams`/`params`/`request.json()`/`formData()`/server action arguments, GraphQL `args`, WebSocket messages, and in the browser `location.*`, `document.referrer`, `postMessage` data, `localStorage`, API responses.
2. Find what each random value or hash is used for.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `crypto.randomBytes`, `crypto.randomUUID`, `crypto.getRandomValues`.
- `argon2.hash` or `bcrypt.hash(pw, 12)`.
- AES-256-GCM via `createCipheriv` with a 12-byte random IV and auth tag checked.
- `jwt.verify(t, key, { algorithms: ['RS256'], audience, issuer })` or `jose.jwtVerify` with `algorithms`.
- `crypto.timingSafeEqual` on equal-length buffers.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- `uuid` v1 used as a secret; short numeric OTPs without attempt limits.
- Browser code generating secrets with `Math.random`.
- Flows the scanner can't see: across functions or files (the free Semgrep engine is per-function), through framework injection, decorators, ORM escape hatches or template filters that rules don't model.
- Other paths to the same sink: Semgrep reports one trace per finding, so fixing the shown path may leave another.
- Files the scanner skipped (parse errors, timeouts, size limit) and suppressions in the repo (`nosemgrep`, `.semgrepignore`, excluded paths); review what they hide.

## Phase 6 — Confirm and rate

Answer each question for every remaining candidate and record the evidence:

1. What is the output used for: password storage, tokens, integrity, confidentiality, or a non-security purpose?
2. Are the parameters sound (mode, key size, nonce uniqueness, iteration count, algorithm pinning)?
3. Where does the key come from, and who can read it?
4. Is a secret compared in constant time?

Exploit illustration for the finding's scenario:

- Predict a password-reset token generated from a non-cryptographic RNG.
- Forge a JWT with `alg: none`, or sign with the public key as an HMAC secret (algorithm confusion).
- Crack fast unsalted hashes offline after a database leak.

Severity guide:

| Severity | When |
|---|---|
| High | Predictable session or reset tokens, `alg: none` or algorithm confusion accepted, fast or unsalted password hashes, nonce reuse in GCM. |
| Medium | Weak cipher or mode on moderately sensitive data, or non-constant-time comparison on a network-reachable check. |
| Low | Weak algorithm with no shown security impact (hardening, with reasoning). |

Outcome per candidate: **confirmed**, **likely (needs more info)**, **hardening**, **provisionally ignored (needs human review)**, or **discarded** with a cited reason. Record confirmed safe idioms in the repo's review memory so later dismissals can cite them.

Group findings by root cause: one unsafe helper with many call sites is one finding that lists the call sites.

## Phase 7 — Variant analysis

For each confirmed finding, sweep the codebase for the same bug:

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l javascript .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-insecure-crypto-randomness-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l javascript <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-insecure-crypto-randomness-variant
  languages: [javascript, typescript]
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

Without a shell, grep for the sink pattern from Phase 2 and repeat Phases 3–6 on every hit.

## Phase 8 — Fix and verify

Recommended fix:

```ts
const token = crypto.randomBytes(32).toString('base64url');
const hash = await argon2.hash(password, { type: argon2.argon2id });
const claims = jwt.verify(raw, publicKey, { algorithms: ['RS256'], audience: 'api', issuer: 'https://auth.example.com' });
const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
```

Verify the fix:

1. Add a regression test (Jest or Vitest with `supertest` for HTTP handlers) that sends the exploit input and asserts it is rejected or treated as data:

```ts
test('rejects alg none', () => {
  const forged = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.';
  expect(() => verifyToken(forged)).toThrow();
});
```

2. Re-run the Phase 2 searches, the scanner and your Phase 7 variant rule; confirm the finding and its variants are gone.
3. Check the fix didn't just move the sink, or silence a scanner (for example with `nosemgrep`) without changing the data flow.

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
