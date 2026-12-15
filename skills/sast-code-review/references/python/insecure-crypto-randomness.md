# Insecure cryptography and randomness review for Python (CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208)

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

1. Identify the Python frameworks and libraries in use: read `pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock` or `Pipfile.lock`.
2. Note which class-relevant libraries are present: `secrets`, `hashlib`, `hmac`, `cryptography`, `argon2-cffi`, `bcrypt`, `passlib`, PyJWT, `python-jose`, `random`, PyCryptodome.
3. Record their exact versions from the lockfile; several behaviours below depend on the version.
4. List the entry points that receive external input: Django views and DRF viewsets/serializers, Flask routes and blueprints, FastAPI path operations and dependencies, GraphQL resolvers (Graphene, Strawberry), Celery/RQ tasks, management commands, CLI (`argparse`, `click`, `typer`), file and archive processors.

## Phase 2 — Find candidate sinks

1. Search for sinks (adjust paths; exclude vendored, generated and build output):

```bash
rg -n -g '!vendor' -g '!node_modules' -g '*.py' -g '!test_*.py' -g '!*_test.py' -g '!tests/**' -g '!migrations/**' \
  -e '\brandom\.(random|randint|choice|choices|randrange|getrandbits)\(' \
  -e 'hashlib\.(md5|sha1|sha256)\(' \
  -e 'MODE_ECB|DES\.|ARC4|from Crypto\.' \
  -e 'jwt\.decode\(' \
  -e 'verify_signature.\s*:\s*False|algorithms\s*=\s*None' \
  -e '==\s*(token|signature|digest|mac)\b'
```

2. Review each hit against this table:

| Sink / pattern | Why it matters |
|---|---|
| `random.*` for tokens, OTPs, passwords | Not a CSPRNG |
| `hashlib.md5/sha1/sha256(password)` | Fast password hash |
| `AES.MODE_ECB`, DES, ARC4; PyCrypto (unmaintained) | Weak encryption |
| `jwt.decode(t, options={"verify_signature": False})` or without `algorithms` | No verification / confusion |
| `==` on HMACs or tokens | Timing leak |

3. If a shell is available, run Semgrep or Opengrep (see `references/semgrep-opengrep.md`), then read the `errors` section before the findings:

```bash
semgrep scan --metrics off --config p/default --config p/python --config p/secrets --dataflow-traces --json -o semgrep.json .
opengrep scan --config p/default --config p/python --config p/secrets --taint-intrafile --json -o opengrep.json .
```

   Semgrep supports this language at GA level, so the tool pass is a strong first pass; focus manual effort on cross-function and cross-file flows, framework sources and authorization. Ruleset names change, so check them on the Semgrep registry. Other useful tools: `bandit -r .`, CodeQL for Python, `pip-audit`. Treat every result as a lead: `audit` or LOW-confidence rules start as leads, `vuln` HIGH-confidence rules as probable, and both still go through Phases 3–6.
4. List project wrappers around these sinks (helpers, repositories, utility modules) and treat each wrapper's callers as sinks too.

## Phase 3 — Trace sources to sinks

1. Start from the sources this codebase exposes: Django `request.GET/POST/body/FILES/headers/COOKIES`, DRF `request.data`/`query_params`, Flask `request.args/form/json/files/headers/cookies/values`, FastAPI path/query/body parameters and `Request`, Celery task arguments, environment variables an attacker can influence, files and archives.
2. Find each random value's or hash's purpose.
3. Normalise before judging: resolve import aliases, re-exports, destructuring and wrapper helpers back to the canonical API, and treat a call chain split across temporaries as the same chain.
4. Record the trace in taint terms: source → propagators → sanitizer (present or absent) → sink, with `file:line` per hop. Only the dangerous *argument* of the sink matters.
5. Look for side effects: in-place sanitisers (a validator that throws or mutates) and calls that taint a container or buffer (`append`, `push`, copy into a destination).
6. For multi-step flows, track the *kind* of taint (user input, fetched remote data, secret), not one bit; a sanitizer for one kind doesn't clean another.
7. Follow aliases, containers, callbacks and object identity, which Semgrep's per-variable taint doesn't track.
8. Follow the value across functions and files; at each hop note any parsing, casting, encoding, validation or storage.
9. Also trace backwards from each sink to its callers until you reach a source or a constant.

## Phase 4 — Rule out false positives

Mark a hit as not vulnerable only when one of these holds, and cite the line that proves it:

- `secrets.token_urlsafe`, `argon2.PasswordHasher`, `bcrypt.hashpw`, Django's default password hashers, `cryptography` `AESGCM`, `jwt.decode(t, key, algorithms=["RS256"], audience=..., issuer=...)`, `hmac.compare_digest`.
- Constant propagation: every path assigns a literal, or a private field assigned once, to the sink argument (quote the assignment; public or mutable fields don't count).
- A guard on the path that you read and verified (allow-list, type check, early return). Tools aren't path-sensitive, so this is your job; a broken guard (unanchored regex, `startsWith` check) means the finding stands.
- An entry in the repo's review memory (a safe idiom you already verified, such as a project-wide query helper), cited by file and line.

Dismissing is harder than confirming: LLM triage agrees with researchers far less often on false positives (~41%) than on true positives (~96%). If you can't cite one of the reasons above, mark the hit *provisionally ignored, needs human review* instead of dropping it.

## Phase 5 — Check for common misses

Before closing the review, look specifically for these:

- Django `PASSWORD_HASHERS` reordered to put MD5/unsalted hashers first.
- `random.seed` with time for reset codes.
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

1. Reduce the bug to its source, sink and missing check, and try a one-line search first (`semgrep -e '<pattern>' -l python .`).
2. Write a test file first: the real vulnerable snippet under a `ruleid: review-insecure-crypto-randomness-variant` comment, and the fixed version and a constant-input case under `ok:` comments.
3. Fill in the rule skeleton below with the source, sink and sanitizer you found. Use `semgrep --dump-ast -l python <file>` if a pattern won't match.
4. Run `semgrep --validate` and `semgrep --test` (or `opengrep test`) until there are no false negatives or false positives, then sweep the repo with `--taint-intrafile` (Opengrep) or `--pro-intrafile`/`--pro` (Semgrep Pro).
5. Verify every new hit with Phases 3–6 and group it under the original root cause.
6. Attach the rule and its test file to the report so the team can add it to CI. Write your own rules; don't copy registry rule YAML (Semgrep Rules License).

Rule skeleton (replace the capitalised placeholders):

```yaml
rules:
- id: review-insecure-crypto-randomness-variant
  languages: [python]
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

```python
token = secrets.token_urlsafe(32)
ph = argon2.PasswordHasher(); hashed = ph.hash(password)
claims = jwt.decode(raw, public_key, algorithms=["RS256"], audience="api", issuer="https://auth.example.com")
if not hmac.compare_digest(sig, expected):
    raise PermissionError
```

Verify the fix:

1. Add a regression test (pytest with Django's test client, Flask's `test_client()` or FastAPI's `TestClient`) that sends the exploit input and asserts it is rejected or treated as data:

```python
def test_jwt_rejects_none():
    forged = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9."
    with pytest.raises(Exception):
        verify_token(forged)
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
