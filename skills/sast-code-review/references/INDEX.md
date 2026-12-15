# Reference index

Open only the files you need. Path pattern: `references/<language-folder>/<class>.md`. If a class has no file for the language, use `references/language-agnostic/<class>.md`.

Tooling: `references/semgrep-opengrep.md` (running Semgrep/Opengrep, triage, writing rules).

## Go — `go/`

Covers net/http, Gin, Echo, Fiber, chi, gRPC, database/sql, pgx, GORM and sqlx.

| File | Class | CWE |
|---|---|---|
| `go/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `go/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `go/code-template-injection.md` | Code, expression and template injection | CWE-94, CWE-95, CWE-917, CWE-1336 |
| `go/xss.md` | Cross-site scripting | CWE-79 |
| `go/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `go/ssrf.md` | Server-side request forgery | CWE-918 |
| `go/unsafe-deserialization.md` | Unsafe deserialization | CWE-502 |
| `go/open-redirect.md` | Open redirect | CWE-601 |
| `go/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `go/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `go/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `go/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `go/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `go/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |

Not included for this language:

- **XML external entity injection:** `encoding/xml` does not resolve external entities. Review only cgo bindings to libxml2 (e.g. `lestrrat-go/libxml2`), using the C/C++ or agnostic XXE reference.
- **Prototype pollution:** Go has no prototypes. Watch instead for mass assignment, where `ShouldBind`/`json.Decode` fills struct fields such as `Role` or `IsAdmin` that users should not set.

## JavaScript/TypeScript — `javascript-typescript/`

Covers Node.js, Express, Fastify, NestJS, Koa, Next.js, React, Vue, Angular and browser code.

| File | Class | CWE |
|---|---|---|
| `javascript-typescript/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `javascript-typescript/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `javascript-typescript/code-template-injection.md` | Code, expression and template injection | CWE-94, CWE-95, CWE-917, CWE-1336 |
| `javascript-typescript/xss.md` | Cross-site scripting | CWE-79 |
| `javascript-typescript/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `javascript-typescript/ssrf.md` | Server-side request forgery | CWE-918 |
| `javascript-typescript/unsafe-deserialization.md` | Unsafe deserialization | CWE-502 |
| `javascript-typescript/xxe.md` | XML external entity injection | CWE-611, CWE-776 |
| `javascript-typescript/open-redirect.md` | Open redirect | CWE-601 |
| `javascript-typescript/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `javascript-typescript/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `javascript-typescript/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `javascript-typescript/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `javascript-typescript/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `javascript-typescript/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |
| `javascript-typescript/prototype-pollution.md` | Prototype pollution | CWE-1321 |

## Python — `python/`

Covers Django, Flask, FastAPI, Starlette, SQLAlchemy, Celery and scripts.

| File | Class | CWE |
|---|---|---|
| `python/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `python/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `python/code-template-injection.md` | Code, expression and template injection | CWE-94, CWE-95, CWE-917, CWE-1336 |
| `python/xss.md` | Cross-site scripting | CWE-79 |
| `python/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `python/ssrf.md` | Server-side request forgery | CWE-918 |
| `python/unsafe-deserialization.md` | Unsafe deserialization | CWE-502 |
| `python/xxe.md` | XML external entity injection | CWE-611, CWE-776 |
| `python/open-redirect.md` | Open redirect | CWE-601 |
| `python/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `python/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `python/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `python/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `python/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `python/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |
| `python/class-pollution.md` | Class pollution and mass assignment | CWE-1321 |

## Java/Kotlin — `java-kotlin/`

Covers Spring Boot, Spring MVC/WebFlux, Spring Security, Jakarta EE, Micronaut, Quarkus, Ktor, JPA/Hibernate, JDBC and MyBatis.

| File | Class | CWE |
|---|---|---|
| `java-kotlin/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `java-kotlin/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `java-kotlin/code-template-injection.md` | Code, expression and template injection | CWE-94, CWE-95, CWE-917, CWE-1336 |
| `java-kotlin/xss.md` | Cross-site scripting | CWE-79 |
| `java-kotlin/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `java-kotlin/ssrf.md` | Server-side request forgery | CWE-918 |
| `java-kotlin/unsafe-deserialization.md` | Unsafe deserialization | CWE-502 |
| `java-kotlin/xxe.md` | XML external entity injection | CWE-611, CWE-776 |
| `java-kotlin/open-redirect.md` | Open redirect | CWE-601 |
| `java-kotlin/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `java-kotlin/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `java-kotlin/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `java-kotlin/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `java-kotlin/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `java-kotlin/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |

Not included for this language:

- **Prototype pollution:** No prototypes in the JVM. Review mass assignment instead: `@RequestBody` binding into entities with privileged fields, and Spring `@InitBinder` allow-lists.

## C#/.NET — `csharp-dotnet/`

Covers ASP.NET Core (MVC, Razor Pages, minimal APIs, Blazor), Entity Framework Core, Dapper, ADO.NET, WCF and worker services.

| File | Class | CWE |
|---|---|---|
| `csharp-dotnet/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `csharp-dotnet/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `csharp-dotnet/code-template-injection.md` | Code, expression and template injection | CWE-94, CWE-95, CWE-917, CWE-1336 |
| `csharp-dotnet/xss.md` | Cross-site scripting | CWE-79 |
| `csharp-dotnet/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `csharp-dotnet/ssrf.md` | Server-side request forgery | CWE-918 |
| `csharp-dotnet/unsafe-deserialization.md` | Unsafe deserialization | CWE-502 |
| `csharp-dotnet/xxe.md` | XML external entity injection | CWE-611, CWE-776 |
| `csharp-dotnet/open-redirect.md` | Open redirect | CWE-601 |
| `csharp-dotnet/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `csharp-dotnet/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `csharp-dotnet/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `csharp-dotnet/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `csharp-dotnet/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `csharp-dotnet/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |

Not included for this language:

- **Prototype pollution:** No prototypes in .NET. Review over-posting/mass assignment instead: binding request bodies directly to EF entities with privileged properties.

## PHP — `php/`

Covers Laravel, Symfony, WordPress plugins and themes, CodeIgniter, Slim and plain PHP.

| File | Class | CWE |
|---|---|---|
| `php/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `php/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `php/code-template-injection.md` | Code, expression and template injection | CWE-94, CWE-95, CWE-917, CWE-1336 |
| `php/xss.md` | Cross-site scripting | CWE-79 |
| `php/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `php/ssrf.md` | Server-side request forgery | CWE-918 |
| `php/unsafe-deserialization.md` | Unsafe deserialization | CWE-502 |
| `php/xxe.md` | XML external entity injection | CWE-611, CWE-776 |
| `php/open-redirect.md` | Open redirect | CWE-601 |
| `php/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `php/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `php/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `php/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `php/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `php/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |

Not included for this language:

- **Prototype pollution:** PHP has no prototypes. Review mass assignment instead: Eloquent `$guarded = []` / `$fillable` gaps and `Model::create($request->all())`.

## Ruby — `ruby/`

Covers Ruby on Rails, Sinatra, Hanami, Grape, ActiveRecord, Sidekiq and Rake tasks.

| File | Class | CWE |
|---|---|---|
| `ruby/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `ruby/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `ruby/code-template-injection.md` | Code, expression and template injection | CWE-94, CWE-95, CWE-917, CWE-1336 |
| `ruby/xss.md` | Cross-site scripting | CWE-79 |
| `ruby/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `ruby/ssrf.md` | Server-side request forgery | CWE-918 |
| `ruby/unsafe-deserialization.md` | Unsafe deserialization | CWE-502 |
| `ruby/xxe.md` | XML external entity injection | CWE-611, CWE-776 |
| `ruby/open-redirect.md` | Open redirect | CWE-601 |
| `ruby/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `ruby/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `ruby/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `ruby/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `ruby/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `ruby/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |

Not included for this language:

- **Prototype pollution:** Ruby has no prototypes. Review mass assignment (`permit!`, missing strong parameters) and `send`/`public_send` with user method names instead (covered in the code injection reference).

## C/C++ — `c-cpp/`

Covers POSIX and Windows C, modern C++, embedded firmware, network daemons, parsers and native libraries.

| File | Class | CWE |
|---|---|---|
| `c-cpp/buffer-overflow.md` | Buffer overflow and out-of-bounds write | CWE-787, CWE-120, CWE-121, CWE-122 |
| `c-cpp/out-of-bounds-read.md` | Out-of-bounds read | CWE-125, CWE-126, CWE-127 |
| `c-cpp/use-after-free.md` | Use-after-free, double free and dangling references | CWE-416, CWE-415, CWE-825 |
| `c-cpp/integer-overflow.md` | Integer overflow, underflow and truncation | CWE-190, CWE-191, CWE-681, CWE-197 |
| `c-cpp/format-string.md` | Format string vulnerabilities | CWE-134 |
| `c-cpp/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `c-cpp/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `c-cpp/ssrf.md` | Server-side request forgery | CWE-918 |
| `c-cpp/xxe.md` | XML external entity injection | CWE-611, CWE-776 |
| `c-cpp/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `c-cpp/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `c-cpp/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `c-cpp/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `c-cpp/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |
| `c-cpp/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |

Not included for this language:

- **Cross-site scripting:** Only relevant for CGI or embedded web servers that emit HTML; use the agnostic XSS reference there.
- **Code, expression and template injection:** No eval. Review `dlopen`/`LoadLibrary` with user paths and embedded interpreters (Lua, Python) with the agnostic reference.
- **Unsafe deserialization:** No native object deserializer; hand-written binary parsers are covered by the memory-safety references.
- **Open redirect:** Only relevant for embedded web servers; use the agnostic reference.
- **Unrestricted file upload:** Only relevant for embedded web servers; use the agnostic reference.
- **Prototype pollution:** Not applicable.

## Rust — `rust/`

Covers Axum, Actix Web, Rocket, Warp, Tokio services, SQLx, Diesel, SeaORM, CLI tools and libraries with unsafe or FFI code.

| File | Class | CWE |
|---|---|---|
| `rust/unsafe-memory.md` | Unsafe code, FFI and memory safety | CWE-119, CWE-787, CWE-416, CWE-824 |
| `rust/integer-overflow.md` | Integer overflow, underflow and truncation | CWE-190, CWE-191, CWE-681, CWE-197 |
| `rust/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `rust/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `rust/xss.md` | Cross-site scripting | CWE-79 |
| `rust/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `rust/ssrf.md` | Server-side request forgery | CWE-918 |
| `rust/unsafe-deserialization.md` | Unsafe deserialization | CWE-502 |
| `rust/open-redirect.md` | Open redirect | CWE-601 |
| `rust/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `rust/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `rust/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `rust/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `rust/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `rust/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |

Not included for this language:

- **Code, expression and template injection:** No eval. Review embedded interpreters (`rhai`, `mlua`, `deno_core`, `wasmtime`) and `libloading` with user paths using the agnostic reference.
- **XML external entity injection:** `quick-xml` and `roxmltree` do not resolve external entities. Check only bindings to libxml2 (`libxml` crate) with the C/C++ reference.
- **Prototype pollution:** Not applicable. `serde` with `#[serde(deny_unknown_fields)]` covers the related mass-assignment concern.
- **Format string vulnerabilities:** `format!`-family macros require literal format strings, so classic format-string bugs can't occur in safe Rust; review FFI calls to C `printf` in the unsafe reference.

## Dart/Flutter — `dart-flutter/`

Covers Flutter mobile, web and desktop apps, server-side Dart (shelf, dart_frog, serverpod) and packages.

| File | Class | CWE |
|---|---|---|
| `dart-flutter/insecure-data-storage.md` | Insecure local data storage | CWE-922, CWE-312, CWE-313 |
| `dart-flutter/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `dart-flutter/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `dart-flutter/webview-js-injection.md` | WebView JavaScript injection | CWE-94, CWE-95, CWE-917, CWE-1336 |
| `dart-flutter/xss.md` | Cross-site scripting | CWE-79 |
| `dart-flutter/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `dart-flutter/ssrf.md` | Server-side request forgery | CWE-918 |
| `dart-flutter/deep-link-navigation.md` | Unsafe deep-link navigation and URL launching | CWE-601 |
| `dart-flutter/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `dart-flutter/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `dart-flutter/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `dart-flutter/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `dart-flutter/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `dart-flutter/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |

Not included for this language:

- **Unsafe deserialization:** No native object deserializer in Dart. Check custom factories that pick a class by a type name from JSON (cover with the agnostic reference).
- **XML external entity injection:** `package:xml` does not resolve external entities. Review only native plugins that parse XML.
- **Prototype pollution:** Not applicable.

## Mobile (Android/iOS native) — `mobile-android-ios/`

Covers Android (Kotlin/Java, manifest and resources), iOS (Swift/Objective-C, Info.plist and entitlements) and the native layers of cross-platform apps (Flutter, React Native).

| File | Class | CWE |
|---|---|---|
| `mobile-android-ios/insecure-data-storage.md` | Insecure local data storage | CWE-922, CWE-312, CWE-313 |
| `mobile-android-ios/exported-components-ipc.md` | Exported components and inter-process communication | CWE-926, CWE-925, CWE-927 |
| `mobile-android-ios/webview.md` | WebView and JavaScript bridge security | CWE-749, CWE-79, CWE-940 |
| `mobile-android-ios/deep-links-url-schemes.md` | Deep links and custom URL schemes | CWE-939, CWE-601, CWE-940 |
| `mobile-android-ios/crypto-keystore-keychain.md` | Mobile cryptography, Keystore/Keychain and local authentication | CWE-321, CWE-522, CWE-287, CWE-327 |
| `mobile-android-ios/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `mobile-android-ios/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `mobile-android-ios/sensitive-data-leaks.md` | Sensitive data leaks (logs, clipboard, screenshots, backups) | CWE-532, CWE-117, CWE-209 |
| `mobile-android-ios/file-provider-path-traversal.md` | File provider and content URI path traversal | CWE-22, CWE-23, CWE-73, CWE-98 |
| `mobile-android-ios/content-provider-sql-injection.md` | SQL injection in content providers and local databases | CWE-89, CWE-943 |

Not included for this language:

- **OS command and argument injection:** Rare in mobile apps; review `Runtime.exec`/`ProcessBuilder` with the Java/Kotlin reference.
- **Cross-site scripting:** Covered by the WebView reference in this folder.
- **Open redirect:** Covered by the deep links reference in this folder.
- **Unrestricted file upload:** Review the backend that receives uploads with that language's references.
- **Code, expression and template injection:** Covered by the WebView reference (JavaScript bridges) in this folder.
- **Unsafe deserialization:** Review `Parcelable`/`Serializable` extras and `NSKeyedUnarchiver` with the agnostic deserialization reference (use `unarchivedObject(ofClass:from:)` with secure coding on iOS).
- **Server-side request forgery:** Review backends; on-device fetches of user URLs belong to the WebView and deep links references.
- **XML external entity injection:** Rare on-device; use the Java/Kotlin reference for XML parsing in Android code.
- **ReDoS and resource exhaustion:** Use the language-specific reference (Java/Kotlin, Dart) for regex and resource limits.
- **Prototype pollution:** Not applicable.

## Language-agnostic (any other language) — `language-agnostic/`

Each file starts with Phase 0, which builds the sink inventory for the target language.

| File | Class | CWE |
|---|---|---|
| `language-agnostic/sql-nosql-injection.md` | SQL and NoSQL injection | CWE-89, CWE-943 |
| `language-agnostic/command-injection.md` | OS command and argument injection | CWE-78, CWE-88 |
| `language-agnostic/code-template-injection.md` | Code, expression and template injection | CWE-94, CWE-95, CWE-917, CWE-1336 |
| `language-agnostic/xss.md` | Cross-site scripting | CWE-79 |
| `language-agnostic/path-traversal.md` | Path traversal, zip-slip and file inclusion | CWE-22, CWE-23, CWE-73, CWE-98 |
| `language-agnostic/ssrf.md` | Server-side request forgery | CWE-918 |
| `language-agnostic/unsafe-deserialization.md` | Unsafe deserialization | CWE-502 |
| `language-agnostic/xxe.md` | XML external entity injection | CWE-611, CWE-776 |
| `language-agnostic/open-redirect.md` | Open redirect | CWE-601 |
| `language-agnostic/unrestricted-upload.md` | Unrestricted file upload | CWE-434 |
| `language-agnostic/insecure-crypto-randomness.md` | Insecure cryptography and randomness | CWE-327, CWE-328, CWE-330, CWE-338, CWE-916, CWE-208 |
| `language-agnostic/tls-verification-disabled.md` | Disabled TLS verification and cleartext transport | CWE-295, CWE-297, CWE-319 |
| `language-agnostic/hardcoded-credentials.md` | Hard-coded credentials and secrets | CWE-798, CWE-259, CWE-321 |
| `language-agnostic/sensitive-data-in-logs.md` | Sensitive data in logs and log injection | CWE-532, CWE-117, CWE-209 |
| `language-agnostic/redos-resource-exhaustion.md` | ReDoS and resource exhaustion | CWE-1333, CWE-400, CWE-770, CWE-409 |
| `language-agnostic/prototype-pollution.md` | Prototype pollution | CWE-1321 |

