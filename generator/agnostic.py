ITEMS = {
    "sqli": dict(
        inventory=["Functions that execute SQL text (driver `query`/`execute`/`exec`, raw-query escape hatches in ORMs).",
                   "The parameter binding API (placeholders such as `?`, `$1`, `:name`, `@p`) and how values are passed.",
                   "ORM/query-builder methods that accept raw fragments (`raw`, `literal`, `whereRaw`, `orderBy(string)`).",
                   "NoSQL filter constructors and operators that can be injected (`$where`, `$regex`, `$ne`) and how request data becomes filter objects.",
                   "String building constructs in the language (interpolation, concatenation, format functions)."],
        examples=["Go: `db.Query(fmt.Sprintf(...))` vs `db.Query(\"... $1\", v)`.",
                  "Python: `cursor.execute(f\"...\")` vs `cursor.execute(\"... %s\", (v,))`.",
                  "Java: `Statement.execute(\"...\" + v)` vs `PreparedStatement` with `?`.",
                  "JS: `pool.query(\\`...${v}\\`)` vs `pool.query(\"... $1\", [v])`; Mongo `find(req.body)`."],
        keywords="`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `WHERE`, `ORDER BY`, `raw`, `execute`, `query`, `$where`, `$regex`",
        trace=["For each query call, decide whether the query text is constant.",
               "For each non-constant part, trace it to its source, including values read back from storage (second-order).",
               "For NoSQL, check whether input can become an object or array rather than a scalar."],
        safe=["Values passed through the binding API with placeholders in constant query text.",
              "ORM methods that take values separately from the query structure.",
              "Identifiers (columns, tables, sort direction) chosen from a fixed allow-list.",
              "Values converted to a strict type (integer, UUID) with errors handled before use."],
        misses=["Identifier positions (`ORDER BY`, column lists, table names) that can't be parameterised.",
                "Escaping functions used instead of binding.",
                "Second-order injection.",
                "NoSQL operator objects arriving through JSON bodies or nested query-string parsers."],
        fix='''
query  = "SELECT id FROM users WHERE email = <placeholder>"   # constant text
result = db.execute(query, [email])                           # value bound separately

allowed = {"name": "name", "created": "created_at"}
column  = allowed.get(sort_param, "created_at")              # identifiers from an allow-list
''',
        fix_notes=["Use least-privilege database accounts.", "Validate request bodies with a schema so filter values are scalars."],
    ),
    "cmdi": dict(
        inventory=["APIs that run a command through a shell (`system`, `exec(string)`, `popen`, shell flags such as `shell=True`).",
                   "APIs that run a program with an argument array and no shell.",
                   "How the language passes environment variables to child processes.",
                   "Libraries that wrap tools often given user input (git, image converters, archivers)."],
        examples=["Python: `subprocess.run(x, shell=True)` vs `subprocess.run([\"cmd\", \"--\", v])`.",
                  "Node: `child_process.exec(x)` vs `execFile(\"cmd\", [\"--\", v])`.",
                  "Go: `exec.Command(\"sh\", \"-c\", x)` vs `exec.Command(\"cmd\", \"--\", v)`.",
                  "Ruby: `system(\"cmd #{v}\")` vs `system(\"cmd\", \"--\", v)`."],
        keywords="`exec`, `spawn`, `system`, `popen`, `shell`, `sh -c`, `cmd /c`, `powershell`, `Process`",
        trace=["Decide for each call whether a shell parses the command.",
               "List which arguments are user-controlled and whether any can begin with `-`."],
        safe=["Fixed program, argument array, no shell, user values validated by an allow-list and placed after `--`.",
              "Constant commands."],
        misses=["Argument injection without a shell.",
                "Windows batch files and `cmd.exe` parsing rules.",
                "Environment variable injection.",
                "CI/CD scripts interpolating untrusted metadata."],
        fix='''
if not matches(name, "^[A-Za-z0-9._-]{1,64}$"): reject()
run_program("/usr/bin/convert", ["--", input_dir + "/" + name, output_path], env={"PATH": "/usr/bin"})
''',
        fix_notes=["Prefer a library over shelling out.", "Run child processes with least privilege and timeouts."],
    ),
    "codei": dict(
        inventory=["Functions that evaluate code from strings (`eval`, `exec`, dynamic compilation, embedded interpreters).",
                   "Template engines and their \"compile/render from string\" APIs.",
                   "Expression languages and rule engines used by the framework.",
                   "Reflection or dynamic dispatch by name (method, class, module).",
                   "Dynamic loading of modules or plugins by path."],
        examples=["JS: `eval`, `new Function`, `vm`; Python: `eval`, `render_template_string`; Java: SpEL `parseExpression`; Ruby: `send`, `constantize`, `ERB.new`; PHP: `eval`, `include $x`."],
        keywords="`eval`, `exec`, `compile`, `render_string`, `template`, `expression`, `parse`, `invoke`, `reflect`, `load`",
        trace=["Determine whether the evaluated *text* (not just the data passed in) can contain user input, including stored templates."],
        safe=["Templates and expressions loaded from trusted files, with user data passed as data.",
              "Dispatch through an explicit allow-list map.",
              "Data parsers (JSON, literal parsers) instead of evaluators."],
        misses=["User input concatenated into template text before rendering.",
                "Templates editable by lower-privileged users.",
                "Sandboxes treated as security boundaries.",
                "Spreadsheet formula injection in exports."],
        fix='''
template = load_template_file("welcome")          # trusted source
html     = template.render({"name": name})        # user data as data

operations = {"add": add, "multiply": multiply}
op = operations.get(requested_op) or reject()
''',
        fix_notes=["If users must author templates, use a logic-less engine with no method access, isolate rendering and limit who can edit."],
    ),
    "xss": dict(
        inventory=["The template engine(s) and whether they auto-escape by default.",
                   "Every escape hatch that disables escaping (raw/safe/unescaped output helpers).",
                   "Raw response writers that emit HTML.",
                   "Client-side DOM sinks (if the language runs in or generates browser code).",
                   "Context-specific encoders (HTML, attribute, JavaScript, URL) and HTML sanitizer libraries available."],
        examples=["React `dangerouslySetInnerHTML`; Django `mark_safe`; Jinja2 `|safe`; Razor `Html.Raw`; Go `template.HTML`; Rails `html_safe`; PHP `echo` without `htmlspecialchars`."],
        keywords="`innerHTML`, `raw`, `safe`, `unescaped`, `html`, `text/html`, `href`, `src`, `javascript:`",
        trace=["Trace each value to the escape hatch or raw writer and identify its exact output context."],
        safe=["Auto-escaping templates in body or quoted-attribute context, no bypass.",
              "Maintained HTML sanitizer applied right before output.",
              "URL attributes validated with a scheme allow-list."],
        misses=["Right encoding, wrong context (script blocks, event handlers, URLs).",
                "Sanitize-then-modify.",
                "Stored content shown to admins.",
                "User uploads served inline from the app origin."],
        fix='''
render_template("comment", {"body": body})                 # auto-escaped
safe_html = sanitizer.clean(user_html)                      # then mark as safe
href = url if scheme_of(url) in {"http", "https"} else "#"
''',
        fix_notes=["Add a strict Content Security Policy and HttpOnly session cookies as defence in depth."],
    ),
    "path": dict(
        inventory=["File open/read/write/delete APIs.",
                   "Path join, normalise and canonicalise (resolve symlinks) functions and their behaviour with absolute second arguments.",
                   "Framework helpers that serve files safely from a directory.",
                   "Archive extraction APIs and whether they validate entry names and symlinks.",
                   "File inclusion mechanisms (dynamic import/include of files)."],
        examples=["Python `os.path.join` discards the base for absolute input; Node `path.resolve` likewise; C# `Path.Combine` likewise; Go 1.24 `os.Root` confines access; Flask `send_from_directory` is safe."],
        keywords="`open`, `read`, `write`, `delete`, `join`, `resolve`, `path`, `file`, `download`, `extract`, `zip`, `tar`, `include`",
        trace=["Trace every path component (including upload names and archive entries) to its source."],
        safe=["Resolved canonical path checked to be inside the base directory with a trailing separator.",
              "Opaque IDs mapped to server-side paths.",
              "Framework helpers that enforce containment."],
        misses=["Prefix checks without a separator.",
                "Checks before decoding.",
                "Symlinks.",
                "Absolute paths, drive letters, UNC paths."],
        fix='''
base   = canonicalize("/srv/data")
target = canonicalize(join(base, name))
if not target.starts_with(base + SEPARATOR): reject()
''',
        fix_notes=["For archives, validate each entry, reject symlinks and absolute paths, and cap sizes and counts."],
    ),
    "ssrf": dict(
        inventory=["HTTP client libraries and their redirect and scheme behaviour.",
                   "Raw socket/connection APIs.",
                   "Libraries that fetch URLs implicitly (image loaders, PDF/HTML renderers, XML parsers, headless browsers).",
                   "Hooks for custom DNS resolution or connect-time checks in the HTTP client."],
        examples=["Go `net.Dialer.Control`; Node undici `connect.lookup`; Python requests + custom adapter; Ruby `ssrf_filter`; libcurl `CURLOPT_OPENSOCKETFUNCTION`."],
        keywords="`http`, `fetch`, `request`, `url`, `uri`, `connect`, `socket`, `webhook`, `callback`, `proxy`, `download`, `preview`",
        trace=["Trace URL, host and port to the source, including stored webhook and integration settings.",
               "Check redirect following and supported schemes."],
        safe=["Fixed host; user data only in escaped path segments.",
              "Exact host allow-list on the parsed URL, redirects disabled or re-validated.",
              "Connect-time IP validation rejecting private, loopback, link-local and metadata ranges."],
        misses=["DNS rebinding.", "Redirects to internal hosts.", "Parser differentials.", "IPv6 and alternate IP encodings."],
        fix='''
url = parse(user_url)
if url.scheme != "https" or url.host not in ALLOWED_HOSTS: reject()
client = http_client(follow_redirects=False, timeout=5s,
                     on_connect=lambda ip: reject() if is_private_or_reserved(ip) else None)
''',
        fix_notes=["Enforce IMDSv2 and egress firewalls; run fetchers in an isolated network segment."],
    ),
    "deser": dict(
        inventory=["Native object serializers (binary or XML) that can instantiate arbitrary types.",
                   "Polymorphic JSON/YAML features (type discriminators chosen by input).",
                   "Safe loaders and type allow-list mechanisms the language provides.",
                   "Framework features that deserialize implicitly (sessions, caches, message queues, RPC)."],
        examples=["Java `ObjectInputStream`; .NET `BinaryFormatter`, Json.NET `TypeNameHandling`; Python `pickle`, `yaml.load`; PHP `unserialize`; Ruby `Marshal.load`."],
        keywords="`deserialize`, `unserialize`, `load`, `decode`, `unmarshal`, `readObject`, `pickle`, `marshal`, `$type`, `@class`",
        trace=["Trace serialized bytes to their real origin (cookies, caches, queues, uploads, model files)."],
        safe=["Data-only formats mapped to concrete types with schema validation.",
              "Explicit type allow-lists.",
              "Safe loaders."],
        misses=["Signed data with leaked keys.", "Caches or queues writable by other services.", "ML model files.", "Deny-list type filters."],
        fix='''
data = json_parse(raw)
validate(data, SCHEMA)
order = OrderRequest(**data)        # concrete type chosen by code, not by input
''',
        fix_notes=["If a native serializer can't be removed yet, HMAC-sign payloads with a key from a secret manager and verify before decoding."],
    ),
    "xxe": dict(
        inventory=["XML parser APIs and their default handling of DTDs, external entities, parameter entities and XInclude.",
                   "Configuration flags that disable each feature.",
                   "Libraries that parse XML internally (SAML, SOAP, SVG, Office formats, RSS)."],
        examples=["Java factories need `disallow-doctype-decl`; .NET safe by default on modern frameworks; Python use `defusedxml`; PHP avoid `LIBXML_NOENT`; Go `encoding/xml` safe."],
        keywords="`xml`, `parse`, `DOCTYPE`, `DTD`, `entity`, `SAX`, `DOM`, `XInclude`, `SAML`, `SOAP`, `svg`",
        trace=["Trace untrusted XML into each parser and read the parser's full configuration."],
        safe=["Parsers with DTDs disabled, or with external entities, parameter entities and XInclude all disabled, plus entity-expansion limits."],
        misses=["One parser hardened, another left default.", "Hardening applied after parser creation.", "XML hidden inside other formats."],
        fix='''
parser = xml_parser(dtd=False, external_entities=False, parameter_entities=False,
                    xinclude=False, network=False, max_entity_expansion=small)
doc = parser.parse(untrusted)
''',
        fix_notes=["Prefer JSON where XML isn't required; keep XML libraries updated."],
    ),
    "redirect": dict(
        inventory=["Server redirect APIs and `Location` header setters.",
                   "Client-side navigation APIs (if applicable).",
                   "Framework helpers that validate local URLs.",
                   "OAuth/SSO redirect URI handling."],
        examples=["ASP.NET `LocalRedirect`; Django `url_has_allowed_host_and_scheme`; Rails `url_from`; Express `res.redirect` (unsafe by itself)."],
        keywords="`redirect`, `Location`, `next`, `returnTo`, `return_url`, `callback`, `continue`, `navigate`",
        trace=["Trace redirect targets from parameters, headers, cookies, deep links and storage."],
        safe=["Targets from a server-side map.", "Relative paths starting with a single `/` (not `//` or `/\\evil.com`).", "Exact origin allow-lists on parsed URLs."],
        misses=["Prefix/substring host checks.", "Backslash and encoded variants.", "`javascript:` targets."],
        fix='''
def safe_next(next):
    if next.starts_with("/") and not next.starts_with("//") and not next.starts_with("/\\\\"):
        return next
    return "/"
''',
        fix_notes=["For OAuth, require exact-match registered redirect URIs and PKCE."],
    ),
    "upload": dict(
        inventory=["Multipart/upload handling APIs and their size limits.",
                   "Content-type detection libraries (magic bytes).",
                   "Storage APIs (local disk, object storage, pre-signed URLs).",
                   "How stored files are served (static handlers, download endpoints)."],
        examples=["Flask `secure_filename`; multer `limits`/`fileFilter`; Go `http.MaxBytesReader` + `http.DetectContentType`; Laravel `mimes:`/`max:`; Rails ActiveStorage validations."],
        keywords="`upload`, `multipart`, `file`, `filename`, `content-type`, `mime`, `presign`, `attachment`, `storage`",
        trace=["Follow each upload from entry point to storage, processing and serving."],
        safe=["Server-side extension allow-list plus content sniffing, generated names, non-executable private storage, forced download headers or separate domain, size limits, per-user access checks."],
        misses=["Double extensions and server-config files (`.htaccess`).", "Polyglots.", "Pre-signed URLs without conditions.", "Image/document parsers on untrusted files."],
        fix='''
limit_request_size(10 MB)
kind = sniff_content_type(first_bytes(file))
if kind not in {"image/png", "image/jpeg", "application/pdf"}: reject(415)
store(private_bucket, key=random_uuid() + extension_for(kind), owner=current_user)
serve_with(headers={"Content-Disposition": "attachment", "X-Content-Type-Options": "nosniff"})
''',
        fix_notes=["Re-encode images; rasterise or sanitise SVG; scan files shared between users."],
    ),
    "crypto": dict(
        inventory=["The CSPRNG API and the non-cryptographic RNG(s) to flag.",
                   "Password hashing libraries (argon2id, bcrypt, scrypt, PBKDF2).",
                   "AEAD encryption APIs (AES-GCM, ChaCha20-Poly1305) and how nonces are supplied.",
                   "Constant-time comparison function.",
                   "JWT/JOSE libraries and how algorithms, audience and issuer are enforced."],
        examples=["Go `crypto/rand` vs `math/rand`; JS `crypto.randomBytes` vs `Math.random`; Python `secrets` vs `random`; Java `SecureRandom` vs `Random`; PHP `random_bytes` vs `mt_rand`."],
        keywords="`random`, `rand`, `md5`, `sha1`, `sha256`, `des`, `rc4`, `ecb`, `cbc`, `iv`, `nonce`, `jwt`, `verify`, `decode`, `compare`, `==`",
        trace=["Determine the purpose of every random value, hash, cipher and JWT check."],
        safe=["CSPRNG for secrets; slow password hashes; AEAD with unique nonces; pinned JWT algorithms with claims validated; constant-time comparisons.",
              "Weak hashes used for clearly non-security purposes (cite the evidence)."],
        misses=["Predictable tokens from time or IDs.", "Unauthenticated encryption.", "Keys in code or client apps.", "Short OTPs without attempt limits."],
        fix='''
token = csprng_bytes(32)
hash  = argon2id(password)
box   = aead_encrypt(key_from_kms, plaintext, nonce=csprng_bytes(12))
claims = jwt_verify(token, public_key, algorithms=["RS256"], audience="api", issuer=ISSUER)
ok    = constant_time_equal(expected_mac, given_mac)
''',
        fix_notes=["Prefer high-level libraries (libsodium, Tink) over raw primitives."],
    ),
    "tls": dict(
        inventory=["HTTP/TLS client configuration options that disable certificate or hostname verification.",
                   "How to trust a private CA without disabling verification.",
                   "Platform network configuration files (mobile, containers).",
                   "Database, queue and mail client TLS settings."],
        examples=["Go `InsecureSkipVerify`; Node `rejectUnauthorized: false`; Python `verify=False`; Java trust-all `TrustManager`; .NET `ServerCertificateCustomValidationCallback => true`; Dart `badCertificateCallback`."],
        keywords="`verify`, `insecure`, `skip`, `trust`, `certificate`, `hostname`, `ssl`, `tls`, `http://`, `cleartext`",
        trace=["Find the conditions under which each insecure setting is active, and whether production can meet them."],
        safe=["Private CA added to the trust store with verification left on; insecure code only in tests."],
        misses=["Environment flags set in deployment manifests.", "Hostname verification disabled separately.", "Cleartext internal traffic."],
        fix='''
client = http_client(trust_store=system_roots + [internal_ca], verify_hostname=True, min_tls="1.2")
''',
        fix_notes=["Enforce HTTPS everywhere; HSTS for web apps."],
    ),
    "secrets": dict(
        inventory=["Configuration loading mechanisms (env vars, config files, secret managers).",
                   "Where build-time values end up (compiled binaries, client bundles, assets).",
                   "Files that commonly hold secrets in this ecosystem (dotenv, settings files, manifests)."],
        examples=["Next.js `NEXT_PUBLIC_*` inlined into bundles; Flutter `--dart-define` in binaries; Django `SECRET_KEY`; Rails `master.key`; Laravel `APP_KEY`."],
        keywords="`password`, `secret`, `token`, `api_key`, `apikey`, `private_key`, `BEGIN PRIVATE KEY`, `AKIA`, `sk_live_`, `credentials`",
        trace=["For each hit, determine whether it is real, what it unlocks, and whether it ships to clients or sits only in history."],
        safe=["Values read at runtime from the environment or a secret manager; placeholders; public identifiers designed for clients and restricted."],
        misses=["Git history.", "Client bundles and binaries.", "Seed scripts with default admin passwords.", "CI logs."],
        fix='''
api_key = env_or_secret_manager("API_KEY") or fail_fast("API_KEY missing")
# 1. rotate the exposed secret  2. remove it from code  3. optionally purge history
''',
        fix_notes=["Add pre-commit and CI secret scanning with push protection."],
    ),
    "logs": dict(
        inventory=["Logging libraries and their redaction features.",
                   "Framework request/response logging middleware.",
                   "Error pages and debug modes.",
                   "Crash reporting and analytics SDKs."],
        examples=["pino `redact`; Go `slog` `ReplaceAttr`; Django `sensitive_post_parameters`; Rails `filter_parameters`; Lombok `@ToString.Exclude`; Rust `secrecy`."],
        keywords="`log`, `logger`, `print`, `debug`, `trace`, `dump`, `inspect`, `password`, `token`, `Authorization`, `stack`",
        trace=["List the fields of every logged object, request, response and error; check production log levels."],
        safe=["Logging IDs only; redaction at the logger; generic error responses with a correlation ID; structured logging for log-injection safety."],
        misses=["Whole objects or errors that contain secrets.", "Tokens in URLs.", "Third-party SDK auto-capture.", "Debug flags on in production."],
        fix='''
logger = make_logger(redact=["password", "token", "authorization", "cookie", "card_number"])
logger.info("login", user_id=user.id)
respond(500, {"error": "internal error", "id": correlation_id})
''',
        fix_notes=["Allow-list fields to log instead of deny-listing."],
    ),
    "dos": dict(
        inventory=["The regex engine (backtracking or linear-time) and any timeout options.",
                   "Request body, upload and decompression limits.",
                   "Pagination and query-size controls.",
                   "Server, client and database timeouts.",
                   "Rate-limiting libraries or middleware."],
        examples=["Go `regexp` and Rust `regex` are linear-time; JS, Python, Java, PHP, Ruby, Dart backtrack; .NET has `NonBacktracking` and timeouts."],
        keywords="`regex`, `RegExp`, `match`, `limit`, `size`, `gzip`, `inflate`, `decompress`, `timeout`, `rate`, `throttle`, `page`",
        trace=["Find what bounds each regex input, read, allocation, loop, recursion and fan-out."],
        safe=["Length caps before matching; linear-time engines; body and decompression caps; capped pagination; timeouts; rate limits on auth, OTP and expensive endpoints."],
        misses=["Caps applied after the regex.", "Vulnerable regexes in validation libraries.", "Cost amplification (SMS, paid APIs)."],
        fix='''
if length(input) > 320: reject()
match_with_linear_engine(PATTERN, input)
body = read_at_most(request, 1 MB)
limit = clamp(requested_limit, 1, 100)
rate_limit("/login", per_ip=10/minute, per_account=5/minute)
''',
        fix_notes=["Set server timeouts (header, read, write, idle) and outbound client timeouts."],
    ),
    "protopoll": dict(
        inventory=["Whether the language has shared prototypes or mutable class attributes reachable by name.",
                   "Recursive merge/clone/set-by-path helpers.",
                   "Mass-assignment features (binding request data onto models).",
                   "Gadgets: code that reads options or flags from plain objects."],
        examples=["JS `__proto__`/`constructor.prototype` via deep merge; Python recursive `setattr` reaching `__class__`; Ruby `send(\"#{k}=\")`; mass assignment in Rails, Laravel, Spring, ASP.NET."],
        keywords="`merge`, `extend`, `assign`, `clone`, `set`, `__proto__`, `constructor`, `prototype`, `setattr`, `__dict__`, `fillable`, `permit`",
        trace=["Trace user-controlled keys and objects into recursive assignment and model binding."],
        safe=["Explicit field allow-lists; null-prototype objects or maps for user keys; schemas that strip unknown keys."],
        misses=["Key checks only at the top level.", "Blocking `__proto__` but not `constructor.prototype`.", "Vulnerable library versions in lockfiles."],
        fix='''
ALLOWED = {"display_name", "bio"}
for key, value in input.items():
    if key not in ALLOWED: reject()
    profile[key] = value
''',
        fix_notes=["Search for gadgets to judge impact, and fix the pollution even when no gadget is found yet."],
    ),
}
