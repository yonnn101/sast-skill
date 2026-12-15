LANG = dict(
    rulesets=['p/default', 'p/rust', 'p/secrets'], maturity='GA', semgrep_langs=['rust'],
    slug="rust", folder="rust", name="Rust", fence="rust",
    scope="Axum, Actix Web, Rocket, Warp, Tokio services, SQLx, Diesel, SeaORM, CLI tools and libraries with unsafe or FFI code",
    manifests="`Cargo.toml` and `Cargo.lock` (and workspace members)",
    entry_points="Axum/Actix/Rocket/Warp handlers and extractors, Tonic gRPC services, message consumers, CLI args (`clap`), `extern \"C\"` functions exported over FFI, `build.rs` scripts, parsers of files and network protocols",
    sources="extractors (`Query`, `Path`, `Json`, `Form`, `TypedHeader`, `HeaderMap`, `Multipart`, `Bytes`), Actix `web::Query/Path/Json/Form`, Rocket request guards and forms, gRPC requests, `std::env::args`, environment variables, files, sockets, pointers and lengths received over FFI",
    tools="`cargo clippy -- -W clippy::pedantic` (plus `clippy::undocumented_unsafe_blocks`, `clippy::indexing_slicing`, `clippy::arithmetic_side_effects` where useful), `cargo audit` / `cargo deny`, `cargo geiger` (unsafe usage), Miri (`cargo miri test`), Semgrep Rust rules, CodeQL for Rust, `cargo fuzz`",
    test="`cargo test` with `axum::body` / `tower::ServiceExt::oneshot`, or `actix_web::test`",
    glob="-g '*.rs' -g '!tests/**' -g '!benches/**' -g '!target/**'",
    skipped={
        "codei": "No eval. Review embedded interpreters (`rhai`, `mlua`, `deno_core`, `wasmtime`) and `libloading` with user paths using the agnostic skill.",
        "xxe": "`quick-xml` and `roxmltree` do not resolve external entities. Check only bindings to libxml2 (`libxml` crate) with the C/C++ skill.",
        "protopoll": "Not applicable. `serde` with `#[serde(deny_unknown_fields)]` covers the related mass-assignment concern.",
        "formatstring": "`format!`-family macros require literal format strings, so classic format-string bugs can't occur in safe Rust; review FFI calls to C `printf` in the unsafe skill.",
    },
)

ITEMS = {
    "unsafe": dict(
        libs="`unsafe` blocks and functions, `std::ptr`, `std::mem::transmute`, `MaybeUninit`, `from_raw_parts`, `get_unchecked`, `bindgen`/`cxx` FFI, `libc`, `Send`/`Sync` impls",
        grep=[r"\bunsafe\s*(\{|fn|impl)", r"get_unchecked(_mut)?\(|from_raw_parts(_mut)?\(|from_utf8_unchecked", r"transmute|MaybeUninit|assume_init|set_len\(", r"unsafe impl (Send|Sync)", r"extern\s+\"C\"|#\[no_mangle\]|CStr::from_ptr|CString::from_raw|Box::from_raw", r"\*mut |\*const |\.offset\(|\.add\("],
        sinks=[("`slice.get_unchecked(i)`, `from_raw_parts(ptr, len)` with input-derived `i`/`len`", "Out-of-bounds read/write"),
               ("`Vec::set_len`, `MaybeUninit::assume_init` without full initialisation", "Reading uninitialised memory"),
               ("`transmute` between types with different validity rules", "Invalid values (`bool`, enums, references)"),
               ("`unsafe impl Send/Sync` for types with interior raw pointers or non-thread-safe state", "Data races"),
               ("`CStr::from_ptr`, `Box::from_raw`, `CString::from_raw` at FFI boundaries", "Null, dangling or double-freed pointers"),
               ("Raw pointer arithmetic (`.add`, `.offset`)", "Out-of-bounds")],
        tools="`cargo geiger`, `cargo miri test`, `cargo clippy -- -W clippy::undocumented_unsafe_blocks`, `cargo fuzz` with sanitizers, `cargo audit` (RustSec advisories for unsound crates)",
        trace=["For each `unsafe` block, write down the invariant it relies on (bounds, initialisation, aliasing, lifetime, thread safety) and find where it is established.",
               "Check whether a *safe* public function can be called with inputs that break the invariant (that is an unsoundness bug even if current callers are fine).",
               "At FFI boundaries, check null handling, length/ownership agreements and who frees memory."],
        safe=["A `// SAFETY:` comment whose claim you verified against the code, with bounds or initialisation checked just before the unsafe operation.",
              "Safe abstractions from well-reviewed crates instead of hand-written unsafe.",
              "Miri and fuzzing passing on the relevant code paths (supporting evidence, not proof)."],
        misses=["Panics inside unsafe code leaving data half-initialised (unwind safety).",
                "Dependencies with RustSec unsoundness advisories (`cargo audit`).",
                "`#[repr(Rust)]` structs passed across FFI (layout not guaranteed)."],
        fix='''
// Before: pub fn byte_at(buf: &[u8], i: usize) -> u8 { unsafe { *buf.get_unchecked(i) } }
pub fn byte_at(buf: &[u8], i: usize) -> Option<u8> {
    buf.get(i).copied()
}

// FFI: validate before trusting
#[no_mangle]
pub extern "C" fn parse(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len > MAX_INPUT { return -1; }
    // SAFETY: ptr is non-null and the caller guarantees `len` readable bytes (documented contract).
    let data = unsafe { std::slice::from_raw_parts(ptr, len) };
    match parse_safe(data) { Ok(_) => 0, Err(_) => -1 }
}
''',
        test='''
#[test]
fn byte_at_out_of_range_is_none() {
    assert_eq!(byte_at(&[1, 2, 3], 10), None);
}
// Run `cargo +nightly miri test` to detect undefined behaviour in unsafe paths
''',
    ),
    "intoverflow": dict(
        libs="integer arithmetic (`+`, `-`, `*`, `as` casts), `usize` index math, money/quantity types, `checked_*`/`saturating_*`/`wrapping_*` methods",
        grep=[r"\bas\s+(u8|u16|u32|i8|i16|i32|usize|isize)\b", r"(len|size|count|amount|qty|quantity|offset)\s*[-+*]\s*", r"wrapping_(add|sub|mul)|overflowing_", r"overflow-checks\s*=\s*false", r"with_capacity\(|vec!\[[^;]+;\s*[a-z_]+\]"],
        sinks=[("`a + b`, `a * b` on input-derived values in release builds", "Wraps silently (overflow checks are off in release by default)"),
               ("`x as u32` / `as usize` from wider or signed types", "Silent truncation or sign change"),
               ("`len - header` where `header > len`", "Underflow wraps to a huge value in release"),
               ("`Vec::with_capacity(n)` / `vec![0; n]` with `n` from input", "Allocation from input (and from wrapped values)"),
               ("Money arithmetic in `i64`/`f64`", "Wrap, or rounding errors with floats")],
        trace=["Check `[profile.release] overflow-checks` in `Cargo.toml`.",
               "Follow input-derived integers into indexing, allocation, slicing and business calculations."],
        safe=["`checked_add`/`checked_mul`/`checked_sub` with errors handled; `try_from`/`try_into` for conversions; `overflow-checks = true` in release (turns wraps into panics); decimal types (`rust_decimal`) for money."],
        misses=["`as` casts from `f64` to integers (saturate, NaN becomes 0).",
                "Slicing `&buf[a..b]` after unchecked arithmetic (panics → DoS)."],
        fix='''
let total = price.checked_mul(qty).ok_or(Error::Overflow)?;
let body_len = len.checked_sub(HEADER).ok_or(Error::Truncated)?;
let n: u16 = u16::try_from(count).map_err(|_| Error::TooLarge)?;
// Cargo.toml: turn silent wraps into panics in release builds
// [profile.release]
// overflow-checks = true
''',
        test='''
#[test]
fn rejects_overflowing_total() {
    assert!(order_total(u64::MAX, 2).is_err());
}
''',
    ),
    "sqli": dict(
        libs="SQLx, Diesel, SeaORM, `tokio-postgres`, `rusqlite`, `mysql_async`, MongoDB Rust driver",
        grep=[r"format!\(\s*\"[^\"]*(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY)", r"sqlx::query(_as)?\(\s*&?format!|query(_as)?\(\s*&[a-z_]+\)", r"sql_query\(\s*format!|diesel::dsl::sql\(", r"Statement::from_string\(|\.execute\(\s*&format!|\.query\(\s*&format!", r"doc!\s*\{\s*\"\$where\""],
        sinks=[("`sqlx::query(&format!(\"... {x}\"))`", "Built SQL (the `query!` macros bind)"),
               ("Diesel `sql_query(format!(...))`, `dsl::sql(user)`", "Raw SQL"),
               ("SeaORM `Statement::from_string(.., format!(...))`", "Raw SQL"),
               ("`rusqlite`/`tokio-postgres` `execute(&format!(...), [])`", "Raw SQL"),
               ("Mongo `doc! { \"$where\": user }` or filters from user JSON", "Operator injection")],
        trace=["Trace every `format!` that builds query text."],
        safe=["`sqlx::query!(\"... WHERE id = $1\", id)` or `query(\"... $1\").bind(id)`; Diesel DSL; SeaORM entity queries; rusqlite `params![]`."],
        misses=["`ORDER BY` built with `format!` in otherwise bound queries."],
        fix='''
let user = sqlx::query_as::<_, User>("SELECT id, email FROM users WHERE email = $1")
    .bind(&email)
    .fetch_optional(&pool)
    .await?;
let col = match sort.as_str() { "name" => "name", _ => "created_at" };
let sql = format!("SELECT * FROM users ORDER BY {col} DESC"); // col is from a fixed set
''',
        test='''
#[sqlx::test]
async fn search_treats_injection_as_data(pool: PgPool) {
    assert!(find_by_email(&pool, "' OR '1'='1").await.unwrap().is_none());
}
''',
    ),
    "cmdi": dict(
        libs="`std::process::Command`, `tokio::process::Command`, `duct`, `xshell`",
        grep=[r"Command::new\(\s*\"(sh|bash|/bin/sh|cmd|cmd\.exe|powershell)\"", r"\.arg\(\s*\"(-c|/C|/c)\"", r"Command::new\(\s*[a-z_&]", r"cmd!\(|duct::cmd"],
        sinks=[("`Command::new(\"sh\").arg(\"-c\").arg(user)`", "Shell"),
               ("`Command::new(user_bin)`", "Attacker picks the program"),
               ("`.arg(user)` for tools that parse options", "Argument injection"),
               ("Windows `.bat`/`.cmd` targets", "Run through `cmd.exe` (Rust escapes since 1.77.2, but check the toolchain)")],
        trace=["Check shell usage and which `.arg` calls take user data."],
        safe=["`Command::new(\"convert\").arg(\"--\").arg(in).arg(out)` with validated values; `env_clear()` and a minimal environment."],
        misses=["Rust toolchains older than 1.77.2 on Windows (BatBadBut, CVE-2024-24576)."],
        fix='''
if !name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) || name.len() > 64 {
    return Err(Error::BadName);
}
let status = Command::new("convert")
    .arg("--").arg(format!("/srv/in/{name}")).arg("/srv/out/x.png")
    .env_clear().env("PATH", "/usr/bin")
    .status()?;
''',
        test='''
#[test]
fn convert_rejects_metacharacters() {
    for n in ["a.png; id", "$(id).png", "--help"] { assert!(convert(n).is_err(), "{n}"); }
}
''',
    ),
    "xss": dict(
        libs="Askama, Tera, Maud, Handlebars-rust, Leptos/Yew/Dioxus, `ammonia`",
        grep=[r"\|\s*safe\b", r"PreEscaped\(", r"autoescape\s*(false|off)|Tera::.*autoescape_on\(\s*vec!\[\]\s*\)", r"Html\(\s*format!|HttpResponse::Ok\(\)\.content_type\(\"text/html\"\)\.body\(\s*format!", r"inner_html|dangerously_set_inner_html"],
        sinks=[("Askama/Tera `{{ x|safe }}`", "Escaping disabled"),
               ("Maud `PreEscaped(x)`", "Raw HTML"),
               ("Tera with autoescape turned off", "No escaping"),
               ("Axum `Html(format!(\"<p>{x}</p>\"))`, Actix `.body(format!(...))` with HTML", "Raw output"),
               ("Leptos `inner_html=`, Yew/Dioxus `dangerous_inner_html`", "Raw HTML in WASM front ends")],
        trace=["Trace values into `|safe`, `PreEscaped` and formatted HTML responses."],
        safe=["Askama/Tera default autoescaping for `.html` templates; Maud's default escaping; `ammonia::clean(x)` before marking safe."],
        misses=["Tera templates with non-`.html` extensions (autoescape is extension-based)."],
        fix='''
#[derive(askama::Template)]
#[template(path = "comment.html")] // {{ body }} is escaped
struct CommentPage<'a> { body: &'a str }

let safe_html = ammonia::clean(&user_html); // then render with |safe
''',
        test='''
#[tokio::test]
async fn comment_is_escaped() {
    let body = render_comment("<script>alert(1)</script>").await;
    assert!(!body.contains("<script>alert(1)"));
}
''',
    ),
    "path": dict(
        libs="`std::fs`, `std::path`, `tokio::fs`, `tower-http::services::ServeDir`, `actix-files`, `zip`, `tar`",
        grep=[r"(fs|tokio::fs)::(read|read_to_string|write|remove_file|remove_dir_all|File::open|File::create|copy|rename)\(", r"\.join\(\s*[a-z_&]", r"NamedFile::open\(|ServeFile::new\(", r"ZipArchive|enclosed_name|\.unpack\(|Archive::new\("],
        sinks=[("`base.join(user)` then `fs::read`", "`join` with an absolute `user` replaces `base`; `..` escapes"),
               ("Actix `NamedFile::open(user)`", "Arbitrary download"),
               ("`zip` crate using `file.name()` instead of `enclosed_name()`", "Zip-slip"),
               ("`tar::Archive::unpack`", "Handles `..` but check symlink/hardlink behaviour for your version")],
        trace=["Trace path parts from extractors and archive entries."],
        safe=["`tower_http::services::ServeDir`/`actix_files::Files` for static serving; `canonicalize` then `starts_with(base)`; `zip` `enclosed_name()`; rejecting components other than `Component::Normal`."],
        misses=["`canonicalize` fails on non-existent paths (writes); validate components instead."],
        fix='''
use std::path::{Component, Path, PathBuf};
fn safe_join(base: &Path, user: &str) -> Option<PathBuf> {
    let p = Path::new(user);
    if p.components().any(|c| !matches!(c, Component::Normal(_))) { return None; }
    Some(base.join(p))
}
// zip
let out = match file.enclosed_name() { Some(p) => dest.join(p), None => return Err(Error::BadEntry) };
''',
        test='''
#[test]
fn safe_join_rejects_traversal() {
    let base = Path::new("/srv/data");
    assert!(safe_join(base, "../../etc/passwd").is_none());
    assert!(safe_join(base, "/etc/passwd").is_none());
}
''',
    ),
    "ssrf": dict(
        libs="`reqwest`, `hyper`, `ureq`, `surf`, `tokio::net::TcpStream`",
        grep=[r"reqwest::(get|Client)|\.get\(\s*&?[a-z_]+\s*\)\.send", r"Client::builder\(\)|redirect::Policy", r"ureq::(get|post|agent)", r"TcpStream::connect\(", r"hyper::Client|hyper_util"],
        sinks=[("`reqwest::get(user_url)`", "Attacker destination; follows up to 10 redirects by default"),
               ("`TcpStream::connect(user_addr)`", "Raw internal connections"),
               ("`ureq::get(user)`", "Attacker destination")],
        trace=["Trace URLs and hosts from extractors and stored integrations."],
        safe=["Host allow-lists on `url::Url::parse`; `redirect::Policy::none()`; a custom DNS resolver (`reqwest::dns::Resolve`) that drops private and loopback IPs."],
        misses=["DNS rebinding when checking with `lookup_host` separately."],
        fix='''
struct PublicOnly;
impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs: Vec<_> = tokio::net::lookup_host((name.as_str(), 0)).await?
                .filter(|a| { let ip = a.ip(); !(ip.is_loopback() || ip.is_unspecified() || is_private(ip)) })
                .collect();
            if addrs.is_empty() { return Err("blocked destination".into()); }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}
let client = reqwest::Client::builder()
    .dns_resolver(std::sync::Arc::new(PublicOnly))
    .redirect(reqwest::redirect::Policy::none())
    .timeout(std::time::Duration::from_secs(10))
    .build()?;
''',
        test='''
#[tokio::test]
async fn blocks_internal() {
    for u in ["http://127.0.0.1/", "http://169.254.169.254/", "http://[::1]/"] {
        assert!(fetch_preview(u).await.is_err(), "{u}");
    }
}
''',
    ),
    "deser": dict(
        libs="`serde` with `serde_json`, `serde_yaml`, `bincode`, `rmp-serde`, `ciborium`, `typetag`",
        grep=[r"bincode::(deserialize|decode)|rmp_serde::from_|ciborium::de", r"serde_yaml::from_", r"#\[serde\(untagged\)\]|typetag", r"Json<|from_slice\(|from_str\(", r"deny_unknown_fields|limit\("],
        sinks=[("`bincode::deserialize(untrusted)` without size limits", "Huge allocations from length prefixes"),
               ("`typetag` trait-object deserialization from input", "Input chooses the concrete type"),
               ("`serde_yaml` on untrusted input", "Alias expansion (billion laughs) on older versions"),
               ("Request bodies without size limits", "Memory exhaustion")],
        trace=["Find body size limits (Axum `DefaultBodyLimit`, Actix `JsonConfig::limit`)."],
        safe=["`serde_json` into concrete structs with `deny_unknown_fields`; `bincode` with `.with_limit(n)` (v1) or config limits (v2); body size limits."],
        misses=["Enums with `#[serde(untagged)]` causing expensive backtracking or surprising variants."],
        fix='''
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateOrder { sku: String, qty: u32 }
let app = Router::new().route("/orders", post(create)).layer(axum::extract::DefaultBodyLimit::max(64 * 1024));
''',
        test='''
#[tokio::test]
async fn rejects_unknown_fields() {
    let res = post_json("/orders", r#"{"sku":"a","qty":1,"is_admin":true}"#).await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
}
''',
    ),
    "redirect": dict(
        libs="Axum `Redirect`, Actix `HttpResponse::Found`/`Redirect`, Rocket `Redirect`",
        grep=[r"Redirect::(to|temporary|permanent|see_other)\(", r"HttpResponse::(Found|SeeOther|TemporaryRedirect)\(\)", r"header::LOCATION|\"Location\"", r"(next|return_to|redirect)"],
        sinks=[("`Redirect::to(&params.next)`", "Open redirect"),
               ("`HttpResponse::Found().insert_header((LOCATION, user))`", "Open redirect")],
        trace=["Trace `next`/`return_to` from query extractors."],
        safe=["Relative path checks plus `url::Url::parse` host checks."],
        misses=["Backslash and protocol-relative forms."],
        fix='''
fn safe_next(next: &str) -> &str {
    if next.starts_with('/') && !next.starts_with("//") && !next.starts_with("/\\\\") { next } else { "/" }
}
Redirect::to(safe_next(&q.next))
''',
        test='''
#[test]
fn safe_next_blocks_external() {
    for n in ["//evil.com", "/\\\\evil.com", "https://evil.com"] { assert_eq!(safe_next(n), "/"); }
}
''',
    ),
    "upload": dict(
        libs="Axum `Multipart`, `actix-multipart`, Rocket `TempFile`, `infer`/`tree_magic` for content detection, `image` crate",
        grep=[r"Multipart|TempFile|actix_multipart", r"file_name\(\)|\.filename\(", r"content_type\(\)", r"DefaultBodyLimit|PayloadConfig|limits"],
        sinks=[("`field.file_name()` used as a storage path", "Client name and path"),
               ("`field.content_type()` trusted", "Client-controlled"),
               ("No body limits (`DefaultBodyLimit::disable()`)", "Unbounded uploads"),
               ("`image::load_from_memory` on uploads without dimension limits", "Pixel bombs")],
        trace=["Follow uploads to storage, processing and serving."],
        safe=["Generated names, `infer::get(&bytes)` against an allow-list, body limits, private storage, `Content-Disposition: attachment`; `image::io::Reader` with `Limits`."],
        misses=["SVG served inline from the app origin."],
        fix='''
let bytes = field.bytes().await?;
let kind = infer::get(&bytes).ok_or(Error::Unsupported)?;
let ext = match kind.mime_type() { "image/png" => "png", "image/jpeg" => "jpg", "application/pdf" => "pdf", _ => return Err(Error::Unsupported) };
let path = storage.join(format!("{}.{}", uuid::Uuid::new_v4(), ext));
tokio::fs::write(&path, &bytes).await?;
''',
        test='''
#[tokio::test]
async fn rejects_html_upload() {
    let res = upload("x.png", b"<script>alert(1)</script>").await;
    assert_eq!(res.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}
''',
    ),
    "crypto": dict(
        libs="`rand` (`OsRng`, `thread_rng`), `getrandom`, RustCrypto crates (`aes-gcm`, `chacha20poly1305`, `argon2`, `sha2`, `hmac`), `ring`, `jsonwebtoken`, `subtle`",
        grep=[r"SmallRng|StdRng::seed_from_u64|rand::rngs::mock|fastrand", r"md5::|Md5::|Sha1::|sha1::", r"Ecb|des::|Rc4|aes::Aes\d+::new", r"Validation::|insecure_disable_signature_validation|validate_exp\s*=\s*false", r"==\s*(tag|mac|signature|token)\b|\b(tag|mac|signature|token)\s*=="],
        sinks=[("`SmallRng`, `StdRng::seed_from_u64`, `fastrand` for secrets", "Not suitable for secrets / predictable seeds"),
               ("`md5`/`sha1`/plain `sha2` for passwords", "Fast hash"),
               ("Raw block cipher use (`Aes128::new` + manual ECB)", "Weak modes"),
               ("`jsonwebtoken` `Validation` with `insecure_disable_signature_validation()` or broad algorithms", "Forged tokens"),
               ("`==` on MACs/tags", "Timing leak")],
        trace=["Determine each RNG/hash/cipher purpose."],
        safe=["`OsRng`/`rand::rng()` (ThreadRng, a CSPRNG) for tokens; `argon2` with `PasswordHasher`; `aes-gcm`/`chacha20poly1305` AEADs with unique nonces; `Validation::new(Algorithm::RS256)` with `set_audience`/`set_issuer`; `subtle::ConstantTimeEq` or `hmac::Mac::verify_slice`."],
        misses=["Nonce counters reset on restart with the same key."],
        fix='''
let mut token = [0u8; 32];
rand::rngs::OsRng.fill_bytes(&mut token);

let hash = argon2::Argon2::default().hash_password(pw.as_bytes(), &SaltString::generate(&mut OsRng))?.to_string();

let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
v.set_audience(&["api"]); v.set_issuer(&["https://auth.example.com"]);

mac.verify_slice(&tag)?; // constant-time
''',
        test='''
#[test]
fn rejects_alg_none() {
    assert!(verify_token("eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.").is_err());
}
''',
    ),
    "tls": dict(
        libs="`reqwest` (rustls or native-tls), `rustls`, `native-tls`, `tokio-rustls`, `hyper-rustls`, database TLS settings",
        grep=[r"danger_accept_invalid_certs\(\s*true\s*\)|danger_accept_invalid_hostnames\(\s*true\s*\)", r"dangerous\(\)|ServerCertVerifier|NoCertificateVerification", r"set_verify\(\s*SslVerifyMode::NONE", r"sslmode=disable|PgSslMode::Disable|ssl_mode\(\s*SslMode::Disabled", r"\"http://"],
        sinks=[("`reqwest::ClientBuilder::danger_accept_invalid_certs(true)`", "No validation"),
               ("`danger_accept_invalid_hostnames(true)`", "No hostname check"),
               ("rustls `.dangerous().set_certificate_verifier(...)` with a verifier that accepts everything", "No validation"),
               ("OpenSSL `SslVerifyMode::NONE`", "No validation"),
               ("DB `sslmode=disable` / `PgSslMode::Disable`", "Cleartext")],
        trace=["Check feature flags and env-based toggles enabling these builders."],
        safe=["`add_root_certificate` with an internal CA; default rustls verification."],
        misses=["`cfg(debug_assertions)` blocks that also compile into release-with-debug profiles."],
        fix='''
let ca = reqwest::Certificate::from_pem(&std::fs::read("/etc/ssl/internal-ca.pem")?)?;
let client = reqwest::Client::builder().add_root_certificate(ca).build()?;
''',
        test='''
#[tokio::test]
async fn rejects_self_signed() {
    assert!(api_client().get("https://self-signed.badssl.com/").send().await.is_err());
}
''',
    ),
    "secrets": dict(
        libs="`dotenvy`, `config`, `figment`, `secrecy`, cloud SDKs, `include_str!`/`include_bytes!`",
        grep=[r"(?i)(password|secret|api_?key|token)\s*(:\s*&str)?\s*=\s*\"[^\"]{6,}\"", r"(?i)const\s+[A-Z_]*(SECRET|KEY|TOKEN|PASSWORD)[A-Z_]*\s*:\s*&(str|\[u8)", r"include_(str|bytes)!\(\s*\"[^\"]*(key|pem|secret)", r"-----BEGIN (RSA |EC )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|sk_live_"],
        sinks=[("`const API_KEY: &str = \"...\"`", "Key in source and binary"),
               ("`include_bytes!(\"key.pem\")`", "Private key compiled into the binary"),
               ("Committed `.env` or `config/*.toml` with secrets", "Repo exposure")],
        tools="`gitleaks detect`, `trufflehog git file://.`",
        trace=["Check scope and whether values compile into release binaries."],
        safe=["`std::env::var` at startup with fail-fast; `secrecy::SecretString` to avoid accidental logging."],
        misses=["Secrets baked into Docker images via `ENV` or build args."],
        fix='''
let api_key = secrecy::SecretString::from(std::env::var("API_KEY").expect("API_KEY missing"));
''',
        test='''
#[test]
fn config_requires_api_key() {
    std::env::remove_var("API_KEY");
    assert!(Config::from_env().is_err());
}
''',
    ),
    "logs": dict(
        libs="`tracing`, `log`/`env_logger`, `tower-http::trace`, `secrecy`, Sentry",
        grep=[r"(info|debug|warn|error|trace)!\(.*\{:\?\}", r"#\[derive\([^)]*Debug[^)]*\)\]\s*(pub\s+)?struct\s+[A-Za-z]*(Login|Credential|Auth|Token|Secret|Payment|Card)", r"#\[instrument\]|#\[tracing::instrument\]", r"TraceLayer::new_for_http\(\)", r"println!\(|eprintln!\(|dbg!\("],
        sinks=[("`info!(\"{:?}\", req)` with `#[derive(Debug)]` structs holding secrets", "Debug output prints every field"),
               ("`#[instrument]` on functions taking passwords/tokens", "Arguments recorded as span fields"),
               ("`TraceLayer` with custom `on_request` logging headers", "`Authorization` in logs"),
               ("`dbg!`/`println!` left in production code", "Unstructured leakage")],
        trace=["Check Debug impls of logged types and `#[instrument(skip(...))]` lists."],
        safe=["`secrecy::SecretString` (Debug prints `[REDACTED]`); `#[instrument(skip(password))]`; manual `Debug` impls that hide fields."],
        misses=["Error types whose `Display` includes request bodies."],
        fix='''
#[derive(serde::Deserialize)]
struct Login { username: String, password: secrecy::SecretString }

#[tracing::instrument(skip(password))]
async fn login(username: &str, password: &secrecy::SecretString) -> Result<()> { /* ... */ Ok(()) }
''',
        test='''
#[test]
fn login_debug_hides_password() {
    let l = Login { username: "a".into(), password: "S3cret-Test-Value".to_string().into() };
    assert!(!format!("{l:?}").contains("S3cret-Test-Value"));
}
''',
    ),
    "dos": dict(
        libs="`regex` (linear time), `fancy-regex` (backtracking), body limits, `flate2`, `image`, `tower::limit`/`governor` rate limiting, recursion in parsers",
        grep=[r"fancy_regex|pcre2::", r"Regex::new\(\s*&?[a-z_]", r"DefaultBodyLimit::disable|PayloadConfig::new\(|limit\(\s*usize::MAX", r"GzDecoder|ZlibDecoder|DeflateDecoder", r"with_capacity\(\s*[a-z_]|vec!\[\s*0\s*;\s*[a-z_]", r"\.unwrap\(\)|\.expect\(|\[[a-z_]+\]"],
        sinks=[("`fancy_regex`/`pcre2` patterns on user input", "Backtracking (the default `regex` crate is linear)"),
               ("`Regex::new(user)`", "User patterns: compile cost and size (set `size_limit`)"),
               ("`DefaultBodyLimit::disable()`", "Unbounded bodies"),
               ("`GzDecoder` read to end without caps", "Decompression bomb"),
               ("`Vec::with_capacity(n)` with input `n`", "Allocation from input"),
               ("`unwrap()`/indexing on untrusted input in servers", "Panics; in some setups a panic kills the worker or the process")],
        trace=["Check limits on bodies, decompression, allocation and recursion; check panic handling (`catch_panic` layers, `panic = \"abort\"`)."],
        safe=["`regex` crate with `RegexBuilder::size_limit`; body limits; `Read::take(n)` on decoders; `tower::limit::ConcurrencyLimitLayer` / `governor` on auth routes."],
        misses=["Recursive `serde` deserialization of deeply nested JSON (serde_json has a recursion limit of 128 by default; custom deserializers may not)."],
        fix='''
let re = regex::RegexBuilder::new(&pattern).size_limit(1 << 20).build()?;
let mut out = Vec::new();
flate2::read::GzDecoder::new(body.as_ref()).take(10 * 1024 * 1024).read_to_end(&mut out)?;
let limit = q.limit.unwrap_or(20).clamp(1, 100);
''',
        test='''
#[tokio::test]
async fn rejects_huge_body() {
    let res = post_bytes("/import", vec![b'a'; 5 * 1024 * 1024]).await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
''',
    ),
}
