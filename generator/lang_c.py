LANG = dict(
    rulesets=['p/default', 'p/c', 'p/secrets'], maturity='GA', semgrep_langs=['c', 'cpp'],
    slug="c-cpp", folder="c-cpp", name="C/C++", fence="c",
    scope="POSIX and Windows C, modern C++, embedded firmware, network daemons, parsers and native libraries",
    manifests="build files (`CMakeLists.txt`, `Makefile`, `meson.build`, `*.vcxproj`), package manifests (`conanfile.*`, `vcpkg.json`) and vendored third-party directories",
    entry_points="`main` and `argv`/`envp`, socket `recv`/`read` loops, file and network protocol parsers, IPC (pipes, shared memory, D-Bus), CGI handlers, plugin/FFI boundaries called from other languages, setuid/privileged binaries, kernel/driver ioctl handlers",
    sources="`argv`, `getenv`, `read`/`recv`/`recvfrom`/`fread`/`fgets`/`getline`, `scanf` family, `mmap`ed files, network packets, file headers and length fields, IPC messages, data from FFI callers",
    tools="compiler warnings (`-Wall -Wextra -Wformat=2 -Wconversion`), `clang --analyze` / `scan-build`, `clang-tidy` (`bugprone-*`, `cert-*`), `cppcheck`, CodeQL for C/C++, Semgrep C rules, `flawfinder`; dynamic: ASan/UBSan/MSan builds and fuzzing (libFuzzer, AFL++)",
    test="a unit test (GoogleTest, Unity, cmocka) or a fuzz target run under AddressSanitizer",
    glob="-g '*.{c,h,cc,cpp,cxx,hpp,hh}' -g '!third_party/**' -g '!external/**'",
    skipped={
        "xss": "Only relevant for CGI or embedded web servers that emit HTML; use the agnostic XSS skill there.",
        "codei": "No eval. Review `dlopen`/`LoadLibrary` with user paths and embedded interpreters (Lua, Python) with the agnostic skill.",
        "deser": "No native object deserializer; hand-written binary parsers are covered by the memory-safety skills.",
        "redirect": "Only relevant for embedded web servers; use the agnostic skill.",
        "upload": "Only relevant for embedded web servers; use the agnostic skill.",
        "protopoll": "Not applicable.",
    },
)

ITEMS = {
    "bufoverflow": dict(
        libs="libc string/memory functions, custom buffer helpers, `std::vector`/`std::string`/`std::array`, `std::span` (C++20), parsers (protocol, image, compression)",
        grep=[r"\b(strcpy|strcat|sprintf|vsprintf|gets|stpcpy|wcscpy|wcscat)\s*\(", r"\b(memcpy|memmove|memset|strncpy|strncat|snprintf|wmemcpy)\s*\(", r"\[\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\]\s*=", r"\b(alloca|_alloca)\s*\(|char\s+[a-zA-Z_]+\[[A-Z_0-9]+\];", r"\b(scanf|sscanf|fscanf)\s*\([^)]*%s", r"\.data\(\)|operator\[\]|reinterpret_cast<"],
        sinks=[("`strcpy`, `strcat`, `sprintf`, `gets`, `stpcpy`", "No bounds at all"),
               ("`memcpy(dst, src, len)` with `len` from input", "Length not checked against `sizeof dst`"),
               ("`strncpy`/`strncat` misuse", "`strncpy` may not NUL-terminate; `strncat`'s size is remaining space, not total"),
               ("`snprintf` return value used as an offset", "Returns the would-be length; later writes overflow"),
               ("`scanf(\"%s\")` without width", "Unbounded"),
               ("Array writes `buf[i] = x` with `i` from input", "Out-of-bounds write"),
               ("VLAs/`alloca` with input sizes", "Stack exhaustion or overflow"),
               ("C++ `vec[i]`, `std::copy` into fixed buffers, `reinterpret_cast` on packet data", "Unchecked indexing")],
        trace=["For each write, find the destination size and what bounds the length or index.",
               "Follow length fields from packet/file headers through arithmetic (watch for integer overflow) to the copy."],
        safe=["Length checked against the destination capacity before the copy, using the same units (bytes vs elements) and accounting for the terminator.",
              "`snprintf`/`strlcpy` with `sizeof dst` and truncation handled.",
              "C++ `std::string`, `std::vector::at()`, `std::span` with bounds-checked access, or hardened standard library modes (`_GLIBCXX_ASSERTIONS`, libc++ hardening)."],
        misses=["Off-by-one with the NUL terminator (`buf[len] = 0` when `len == sizeof buf`).",
                "`sizeof(ptr)` instead of buffer size.",
                "Signed lengths that pass `len < max` when negative, then convert to huge `size_t`.",
                "Loops copying until a delimiter without checking the destination end."],
        fix='''
/* Before: strcpy(name, input); */
size_t n = strnlen(input, sizeof name);
if (n == sizeof name) return -1;           /* too long: reject */
memcpy(name, input, n + 1);

/* Length from a packet header */
if (hdr_len > sizeof buf || hdr_len > remaining) return -1;
memcpy(buf, payload, hdr_len);
''',
        test='''
/* Fuzz target: build with -fsanitize=address,fuzzer */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_packet(data, size);   /* ASan aborts on any overflow */
    return 0;
}
''',
    ),
    "oobread": dict(
        libs="parsers, `memcpy`/`memcmp` with input lengths, string functions on non-terminated buffers, lookup tables indexed by input",
        grep=[r"\b(memcpy|memcmp|memchr|strlen|strcmp|strchr)\s*\(", r"\[\s*[a-zA-Z_]+\s*\]", r"\+\s*(offset|off|idx|index|len)\b", r"ntohs|ntohl|be16toh|be32toh|le16toh|le32toh", r"table\[|lookup\["],
        sinks=[("`memcpy(out, pkt + off, len)` with `off`/`len` from input", "Reads past the packet"),
               ("`strlen`/`strcmp` on buffers that may not be NUL-terminated", "Reads past the end"),
               ("`table[input]` without range checks", "Out-of-bounds read"),
               ("Echoing `len` bytes back to the client", "Heartbleed-style disclosure")],
        trace=["Check every read against the *actual* received length, not a length claimed inside the data."],
        safe=["`if (off > total || len > total - off) return -1;` before access (written to avoid overflow); `strnlen` with a bound; `std::span::subspan` with checks."],
        misses=["Checks written as `off + len > total` (can overflow).",
                "Signed index checked only against the upper bound."],
        fix='''
if (off > total || len > total - off) return -1;   /* overflow-safe bounds check */
memcpy(out, pkt + off, len);
''',
        test='''
TEST(Parser, RejectsLengthBeyondPacket) {
    uint8_t pkt[4] = {0x00, 0xFF, 'a', 'b'};          /* claims 255 bytes, has 2 */
    EXPECT_EQ(parse_record(pkt, sizeof pkt), -1);
}
''',
    ),
    "uaf": dict(
        libs="`malloc`/`free`, `new`/`delete`, reference counting, callbacks and event loops, containers holding raw pointers or iterators, C++ smart pointers",
        grep=[r"\bfree\s*\(|\bdelete\b|\bdelete\[\]", r"realloc\s*\(", r"->release\(\)|Release\(\)|unref\(|_put\(", r"\.erase\(|\.clear\(\)|push_back\(|emplace_back\(", r"std::move\(|\.get\(\)"],
        sinks=[("Pointer used after `free`/`delete` on error or cleanup paths", "Use-after-free"),
               ("`free` reached twice through different paths", "Double free"),
               ("`realloc` leaving old pointers in use", "Dangling pointers"),
               ("Iterators/references into a `std::vector` used after `push_back`/`erase`", "Invalidated references"),
               ("Callbacks or timers holding pointers to objects freed elsewhere", "Use-after-free"),
               ("`unique_ptr::get()` stored after ownership moves", "Dangling pointer")],
        trace=["For each free/delete, list every other pointer to the same object and the paths that use it later.",
               "Pay special attention to error paths (`goto cleanup`) and asynchronous callbacks."],
        safe=["Pointer set to `NULL` after `free` and checked before use; single clear owner (RAII, `unique_ptr`); `shared_ptr`/`weak_ptr` for shared lifetimes."],
        misses=["`std::string_view`/`std::span` referring to temporaries.",
                "Lambdas capturing `this` or references and run after the object dies."],
        fix='''
/* C: single owner, clear on free */
free(sess->buf);
sess->buf = NULL;

// C++: express ownership
auto conn = std::make_shared<Connection>(fd);
timer.on_expire([weak = std::weak_ptr<Connection>(conn)] {
    if (auto c = weak.lock()) c->close();
});
''',
        test='''
/* Run the error-path test under ASan: -fsanitize=address */
TEST(Session, ErrorPathDoesNotReuseBuffer) {
    Session *s = session_new();
    ASSERT_NE(session_feed(s, bad_input, sizeof bad_input), 0);
    session_free(s);   /* ASan reports heap-use-after-free or double-free if present */
}
''',
    ),
    "intoverflow": dict(
        libs="size calculations for `malloc`/`new`, length fields, loop counters, money/quantity arithmetic, `int`/`size_t`/`ssize_t` conversions",
        grep=[r"malloc\s*\([^)]*\*|calloc\s*\(|new\s+[a-zA-Z_:]+\s*\[", r"\(int\)|\(short\)|\(uint16_t\)|\(uint8_t\)|static_cast<(int|short|uint16_t|uint8_t)>", r"\b(len|size|count|n)\s*[-+*]\s*", r"\b(int|long)\s+[a-z_]*(len|size|count)\b", r"__builtin_(add|mul|sub)_overflow|ckd_(add|mul|sub)"],
        sinks=[("`malloc(count * size)`", "Wraps to a small allocation"),
               ("`len + 1`, `len + header` on attacker lengths", "Wrap to zero or small"),
               ("`size_t` → `int` truncation, `int` → `size_t` sign extension", "Negative becomes huge, huge becomes small"),
               ("`len - hdr` where `hdr > len`", "Unsigned underflow"),
               ("Money/quantity arithmetic in fixed-width types", "Wrong balances")],
        trace=["Track the type and range of every operand from the input to the allocation, index or business value."],
        safe=["`calloc(count, size)` (checks overflow); `__builtin_mul_overflow`/C23 `ckd_mul`; explicit range checks before arithmetic; wide or arbitrary-precision types for money."],
        misses=["Implicit integer promotions (`uint16_t * uint16_t` computed in `int`).",
                "Compiler optimising away overflow checks that rely on signed overflow (undefined behaviour)."],
        fix='''
size_t bytes;
if (__builtin_mul_overflow(count, sizeof(struct item), &bytes) || bytes > MAX_ALLOC) return -1;
struct item *items = malloc(bytes);

if (hdr > len) return -1;          /* avoid unsigned underflow */
size_t body = len - hdr;
''',
        test='''
TEST(Alloc, RejectsOverflowingCount) {
    EXPECT_EQ(alloc_items(SIZE_MAX / 2 + 1), nullptr);
}
''',
    ),
    "formatstring": dict(
        libs="`printf` family, `syslog`, `err`/`warn`, custom logging wrappers with `va_list`, `std::format` (safe when the format is a compile-time string)",
        grep=[r"\b(printf|fprintf|sprintf|snprintf|vprintf|vfprintf|vsprintf|vsnprintf|syslog|dprintf)\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*[,)]", r"\b(printf|syslog)\s*\(\s*[a-zA-Z_]+\s*\)", r"fprintf\s*\(\s*(stderr|stdout|[a-z_]+)\s*,\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)", r"__attribute__\s*\(\(\s*format", r"std::vformat\(|fmt::vformat\(|fmt::runtime\("],
        sinks=[("`printf(user)`, `fprintf(f, user)`, `syslog(prio, user)`", "User controls the format"),
               ("Logging wrappers `log_msg(const char *fmt, ...)` called with user strings", "Same, one level removed"),
               ("`std::vformat(user, ...)`, `fmt::runtime(user)`", "Runtime format strings (exceptions or info leaks rather than writes)")],
        trace=["For each printf-style call whose format isn't a literal, trace it back to its source."],
        safe=["`printf(\"%s\", user)`; wrappers annotated with `__attribute__((format(printf, 1, 2)))` and `-Wformat-security` enabled; `std::format` with literal formats."],
        misses=["Wrappers without the `format` attribute, so the compiler can't warn."],
        fix='''
/* Before: syslog(LOG_INFO, msg); */
syslog(LOG_INFO, "%s", msg);

void log_msg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
''',
        test='''
TEST(Log, UserTextIsNotAFormat) {
    std::string out = capture_log([] { log_user_message("%x %x %n"); });
    EXPECT_NE(out.find("%x %x %n"), std::string::npos);
}
''',
    ),
    "cmdi": dict(
        libs="`system`, `popen`, `exec*` family, `posix_spawn`, `CreateProcess`, `ShellExecute`, `wordexp`",
        grep=[r"\b(system|popen|_popen|_wsystem)\s*\(", r"\bexecl?p?e?\s*\(\s*\"/bin/(ba)?sh\"", r"\b(execv|execvp|execve|posix_spawnp?)\s*\(", r"CreateProcess(A|W)?\s*\(|ShellExecute(Ex)?(A|W)?\s*\(", r"\bwordexp\s*\("],
        sinks=[("`system(cmd)` / `popen(cmd)` with input in `cmd`", "Shell"),
               ("`execl(\"/bin/sh\", \"sh\", \"-c\", cmd, NULL)`", "Shell"),
               ("`execvp(user_bin, argv)`", "Attacker picks the program (and `PATH` search)"),
               ("`CreateProcess(NULL, cmdline, ...)` with built command lines", "Windows command-line parsing; `.bat` runs through `cmd.exe`"),
               ("`wordexp(user)`", "Shell-like expansion")],
        trace=["Check how command strings are built (`snprintf` into a buffer, then `system`)."],
        safe=["`execv`/`posix_spawn` with a fixed absolute path and an argv array of validated values, `--` before user values; cleared environment."],
        misses=["setuid binaries calling `system` (environment and `PATH` attacks).",
                "`IFS`/`LD_PRELOAD` inherited from the caller."],
        fix='''
char *const argv[] = {"/usr/bin/convert", "--", in_path, out_path, NULL};
char *const envp[] = {"PATH=/usr/bin", NULL};
pid_t pid;
if (posix_spawn(&pid, argv[0], NULL, NULL, argv, envp) != 0) return -1;
''',
        test='''
TEST(Convert, RejectsMetacharacters) {
    EXPECT_EQ(convert_file("a.png; id"), -1);
    EXPECT_EQ(convert_file("--help"), -1);
}
''',
    ),
    "path": dict(
        libs="`fopen`, `open`/`openat`, `realpath`, `stat`, `unlink`, `rename`, archive libraries (libarchive, minizip), Windows `CreateFile`",
        grep=[r"\b(fopen|open|openat|creat|unlink|remove|rename|mkdir|rmdir|chmod|chown)\s*\(", r"\brealpath\s*\(|canonicalize_file_name", r"snprintf\s*\([^,]+,[^,]+,\s*\"%s/%s\"", r"archive_read_next_header|unzOpen|mz_zip", r"CreateFile(A|W)?\s*\("],
        sinks=[("`snprintf(path, n, \"%s/%s\", base, user); fopen(path)`", "Traversal"),
               ("Archive extraction using entry names", "Zip-slip, symlinks"),
               ("`realpath` + `strncmp(resolved, base, strlen(base))`", "Prefix check without separator; TOCTOU"),
               ("Privileged programs opening user paths", "Symlink attacks (CWE-59)")],
        trace=["Trace path components from argv, network input and archive entries."],
        safe=["`openat2(dirfd, name, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (Linux 5.6+); `realpath` then prefix check with a trailing `/`, plus `O_NOFOLLOW`; libarchive with `ARCHIVE_EXTRACT_SECURE_*` flags."],
        misses=["TOCTOU between `stat`/`realpath` and `open` in privileged code."],
        fix='''
/* Linux 5.6+: resolution confined to dirfd */
struct open_how how = { .flags = O_RDONLY, .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS };
int fd = syscall(SYS_openat2, base_fd, name, &how, sizeof how);

/* libarchive */
int flags = ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
''',
        test='''
TEST(Files, RejectsTraversal) {
    EXPECT_LT(open_user_file("../../etc/passwd"), 0);
    EXPECT_LT(open_user_file("/etc/passwd"), 0);
}
''',
    ),
    "ssrf": dict(
        libs="libcurl, raw sockets (`connect`), Boost.Beast/Asio, cpp-httplib, Poco",
        grep=[r"curl_easy_setopt\s*\([^,]+,\s*CURLOPT_URL", r"CURLOPT_PROTOCOLS|CURLOPT_FOLLOWLOCATION|CURLOPT_REDIR_PROTOCOLS", r"\bconnect\s*\(|getaddrinfo\s*\(", r"httplib::Client|Poco::Net::HTTPClientSession|beast::tcp_stream"],
        sinks=[("`curl_easy_setopt(h, CURLOPT_URL, user)`", "Any scheme libcurl supports (`file`, `gopher`, `dict`...) unless restricted"),
               ("`CURLOPT_FOLLOWLOCATION` 1 without redirect protocol limits", "Redirect to internal hosts"),
               ("`getaddrinfo(user_host)` + `connect`", "Raw connections to internal services")],
        trace=["Trace host/URL inputs; check the libcurl options set on each handle."],
        safe=["`CURLOPT_PROTOCOLS_STR \"https\"` (or `CURLOPT_PROTOCOLS`), `CURLOPT_REDIR_PROTOCOLS_STR`, `CURLOPT_FOLLOWLOCATION 0`, `CURLOPT_RESOLVE` pinned to a validated IP, or `CURLOPT_OPENSOCKETFUNCTION` that rejects private addresses."],
        misses=["DNS rebinding between validation and `connect`."],
        fix='''
curl_easy_setopt(h, CURLOPT_URL, url);
curl_easy_setopt(h, CURLOPT_PROTOCOLS_STR, "https");
curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);
curl_easy_setopt(h, CURLOPT_TIMEOUT, 10L);
curl_easy_setopt(h, CURLOPT_OPENSOCKETFUNCTION, reject_private_socket); /* checks the sockaddr */
''',
        test='''
TEST(Fetch, BlocksInternal) {
    EXPECT_NE(fetch_url("http://127.0.0.1/"), CURLE_OK);
    EXPECT_NE(fetch_url("file:///etc/passwd"), CURLE_OK);
}
''',
    ),
    "xxe": dict(
        libs="libxml2, Expat, Xerces-C, TinyXML-2, pugixml, RapidXML",
        grep=[r"XML_PARSE_NOENT|XML_PARSE_DTDLOAD|XML_PARSE_DTDATTR|XML_PARSE_HUGE", r"xmlReadMemory|xmlReadFile|xmlCtxtRead|xmlParseMemory|xmlParseFile", r"xmlSubstituteEntitiesDefault\s*\(\s*1|xmlLoadExtDtdDefaultValue", r"XercesDOMParser|setDisableDefaultEntityResolution|setCreateEntityReferenceNodes", r"XML_SetExternalEntityRefHandler|XML_SetParamEntityParsing"],
        sinks=[("libxml2 `xmlReadMemory(..., XML_PARSE_NOENT | XML_PARSE_DTDLOAD)`", "External entities"),
               ("`xmlSubstituteEntitiesDefault(1)`", "Global entity substitution"),
               ("`XML_PARSE_HUGE`", "Removes size limits (DoS)"),
               ("Xerces-C without disabling external entities", "External entities"),
               ("Expat with external entity handlers fetching resources", "External entities")],
        trace=["Check flags at every parse call and any global settings."],
        safe=["libxml2 without `NOENT`/`DTDLOAD`, with `XML_PARSE_NONET`; Expat ≥ 2.4 (billion-laughs protection); pugixml/TinyXML-2 (no DTD processing)."],
        misses=["Old bundled libxml2/Expat copies in `third_party/`."],
        fix='''
xmlDocPtr doc = xmlReadMemory(buf, len, "in.xml", NULL, XML_PARSE_NONET | XML_PARSE_NOERROR);
/* never pass XML_PARSE_NOENT, XML_PARSE_DTDLOAD or XML_PARSE_HUGE for untrusted XML */
''',
        test='''
TEST(Xml, DoesNotExpandExternalEntities) {
    const char *x = "<?xml version=\\"1.0\\"?><!DOCTYPE r [<!ENTITY e SYSTEM \\"file:///etc/passwd\\">]><r>&e;</r>";
    EXPECT_EQ(std::string(parse_text(x)).find("root:"), std::string::npos);
}
''',
    ),
    "crypto": dict(
        libs="OpenSSL/BoringSSL/LibreSSL, libsodium, mbedTLS, wolfSSL, `rand`/`random`, `getrandom`, Windows CNG",
        grep=[r"\b(rand|random|drand48|srand)\s*\(", r"EVP_(md5|sha1)\s*\(|MD5\s*\(|SHA1\s*\(", r"EVP_(des|rc4|bf|aes_\d+_ecb)|DES_|RC4\s*\(", r"\b(memcmp|strcmp)\s*\([^)]*(mac|hmac|tag|digest|token)", r"EVP_EncryptInit_ex\([^)]*,\s*NULL\s*\)|static\s+(const\s+)?unsigned char\s+(key|iv)\["],
        sinks=[("`rand()`/`random()` for keys, nonces, tokens", "Predictable"),
               ("`MD5`/`SHA1`/plain SHA-256 for passwords", "Fast or broken hashes"),
               ("DES/RC4/Blowfish/ECB modes", "Weak encryption"),
               ("Static keys/IVs in source", "Shared secrets, nonce reuse"),
               ("`memcmp` on MACs/tags", "Timing leak")],
        trace=["Determine each primitive's purpose and key/nonce source."],
        safe=["`getrandom`/`arc4random_buf`/`RAND_bytes`/`BCryptGenRandom`; libsodium `crypto_pwhash` (Argon2id), `crypto_aead_*`; AES-GCM with unique nonces; `CRYPTO_memcmp`/`sodium_memcmp`."],
        misses=["Unchecked return values from `RAND_bytes`/`EVP_*` (failure leaves buffers zeroed)."],
        fix='''
unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
crypto_aead_xchacha20poly1305_ietf_keygen(key);
unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
randombytes_buf(nonce, sizeof nonce);
if (sodium_memcmp(tag, expected, 16) != 0) return -1;
''',
        test='''
TEST(Token, UsesFullEntropy) {
    std::set<std::string> seen;
    for (int i = 0; i < 10000; i++) ASSERT_TRUE(seen.insert(new_token()).second);
}
''',
    ),
    "tls": dict(
        libs="OpenSSL `SSL_CTX`, libcurl, mbedTLS, wolfSSL, Schannel",
        grep=[r"SSL_VERIFY_NONE|SSL_CTX_set_verify\s*\(", r"CURLOPT_SSL_VERIFYPEER\s*,\s*0|CURLOPT_SSL_VERIFYHOST\s*,\s*0", r"SSL_set1_host|X509_VERIFY_PARAM_set1_host|SSL_get_verify_result", r"MBEDTLS_SSL_VERIFY_NONE|MBEDTLS_SSL_VERIFY_OPTIONAL|wolfSSL_CTX_set_verify\([^)]*NONE", r"TLS1_VERSION|SSLv3|TLSv1_method"],
        sinks=[("`SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL)`", "No validation"),
               ("Missing `SSL_set1_host`/hostname check", "Any valid certificate is accepted (CWE-297)"),
               ("libcurl `VERIFYPEER 0`/`VERIFYHOST 0`", "No validation"),
               ("mbedTLS `VERIFY_OPTIONAL` without checking the result", "Errors ignored"),
               ("TLS 1.0/1.1/SSLv3 enabled", "Downgrade")],
        trace=["Check each context setup and whether verification results are checked."],
        safe=["`SSL_VERIFY_PEER` with a CA store and `SSL_set1_host`; libcurl defaults; minimum TLS 1.2."],
        misses=["Verify callbacks that return 1 unconditionally."],
        fix='''
SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
SSL_CTX_load_verify_locations(ctx, "/etc/ssl/internal-ca.pem", NULL);
SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
SSL_set1_host(ssl, hostname);
''',
        test='''
TEST(Tls, RejectsWrongHost) {
    EXPECT_NE(connect_tls("wrong.host.badssl.com", 443), 0);
}
''',
    ),
    "secrets": dict(
        libs="embedded firmware configs, build-time defines, key arrays, default credentials in device code",
        grep=[r"(?i)#define\s+[A-Z_]*(PASSWORD|SECRET|API_?KEY|TOKEN)\s+\"", r"(?i)(password|secret|apikey|token)\s*\[\s*\]\s*=\s*\"", r"static\s+(const\s+)?(unsigned\s+)?char\s+[a-z_]*key\[\]\s*=\s*\{", r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", r"\"admin\"\s*,\s*\"(admin|password|1234)\""],
        sinks=[("`#define API_KEY \"...\"`, literal password strings", "In the binary (`strings` reveals them)"),
               ("Key byte arrays in source", "Shared across every device/install"),
               ("Default/backdoor credentials in firmware", "Device takeover")],
        tools="`gitleaks detect`, `trufflehog git file://.`, `strings`/`binwalk` on built firmware",
        trace=["Check whether each value ships in release builds."],
        safe=["Per-device keys provisioned at manufacture into secure storage (TPM, secure element); runtime config files outside the repo."],
        misses=["Debug UART/telnet passwords in firmware."],
        fix='''
/* Load from protected storage at runtime instead of compiling in */
if (secure_store_read("api_key", key, sizeof key) != 0) return -1;
''',
        test='''
/* CI step (shell), fails the build if a secret pattern appears in the release binary:
 *   ! strings build/app | grep -E 'sk_live_|BEGIN PRIVATE KEY'
 */
TEST(Config, KeyLoadedAtRuntime) {
    secure_store_clear("api_key");
    EXPECT_NE(load_api_key(), 0);   /* no compiled-in fallback */
}
''',
    ),
    "logs": dict(
        libs="`printf`/`fprintf(stderr)`, `syslog`, spdlog, glog, custom loggers",
        grep=[r"(printf|fprintf|syslog|LOG_[A-Z]+|spdlog::(info|debug|error)|LOG\((INFO|ERROR|WARNING)\))\s*\(.*(pass|key|token|secret|pin)", r"hexdump|dump_hex|print_hex", r"#ifdef\s+DEBUG|NDEBUG", r"\\n.*%s"],
        sinks=[("Logging passwords, keys, tokens, PINs", "Secrets in logs"),
               ("Hex dumps of packets/buffers containing credentials or keys", "Secrets in logs"),
               ("Debug logging compiled into release builds", "Sensitive output in production"),
               ("User strings logged raw to text logs", "Log injection (CR/LF)")],
        trace=["Check which logs survive in release builds (`NDEBUG`, log levels)."],
        safe=["Redacted fields; debug dumps behind compile-time flags that are off in release; escaping control characters."],
        misses=["Crash dumps/core files containing keys."],
        fix='''
syslog(LOG_INFO, "login user_id=%u", user_id);        /* never the password */
sanitize_ctrl_chars(user_text);                       /* escape \\r \\n before logging */
''',
        test='''
TEST(Log, PasswordNotLogged) {
    std::string out = capture_log([] { login("alice", "S3cret-Test-Value"); });
    EXPECT_EQ(out.find("S3cret-Test-Value"), std::string::npos);
}
''',
    ),
    "dos": dict(
        libs="POSIX regex, PCRE2, `std::regex`, zlib, allocation from length fields, recursion in parsers, thread/connection handling",
        grep=[r"regcomp\s*\(|pcre2?_compile|std::regex", r"\b(malloc|calloc|realloc|new)\b[^;]*(len|size|count)", r"inflate\s*\(|uncompress\s*\(|BZ2_bzDecompress|LZ4_decompress", r"\bpthread_create\s*\(|std::thread\s*\(", r"recursive|depth"],
        sinks=[("`std::regex`/PCRE on user input with backtracking patterns", "ReDoS (`std::regex` is notoriously slow and recursive)"),
               ("`malloc(len)` with `len` from a header", "Memory exhaustion"),
               ("`inflate` without output caps", "Decompression bomb"),
               ("Recursive descent parsers without depth limits", "Stack exhaustion"),
               ("Thread or connection per request without limits", "Resource exhaustion")],
        trace=["Check caps on lengths, depth and concurrency."],
        safe=["RE2 or PCRE2 with match limits (`pcre2_set_match_limit`); maximum allocation sizes; output caps on decompression; depth counters; bounded pools."],
        misses=["`std::regex` stack overflow on long inputs (libstdc++ recursion)."],
        fix='''
if (hdr_len > MAX_MSG) return -1;
pcre2_match_context *mc = pcre2_match_context_create(NULL);
pcre2_set_match_limit(mc, 100000);
if (++depth > MAX_DEPTH) return -1;   /* in recursive parse functions */
''',
        test='''
TEST(Parser, RejectsDeepNesting) {
    std::string deep(100000, '[');
    EXPECT_EQ(parse_json(deep.c_str()), -1);
}
''',
    ),
    "sqli": dict(
        libs="SQLite C API, libpq, MySQL C API, ODBC, SOCI, sqlpp11",
        grep=[r"sqlite3_exec\s*\(", r"snprintf\s*\([^;]*(SELECT|INSERT|UPDATE|DELETE)", r"PQexec\s*\(|mysql_query\s*\(|mysql_real_query\s*\(", r"SQLExecDirect\s*\(", r"sqlite3_mprintf\s*\([^;]*%s"],
        sinks=[("`snprintf(sql, ..., \"... '%s'\", user); sqlite3_exec(db, sql, ...)`", "Built SQL"),
               ("`PQexec(conn, built)`, `mysql_query(conn, built)`", "Built SQL"),
               ("`sqlite3_mprintf(\"%s\")`", "Unescaped (`%q`/`%Q` escape)"),
               ("ODBC `SQLExecDirect` with built strings", "Built SQL")],
        trace=["Trace format arguments into SQL buffers."],
        safe=["`sqlite3_prepare_v2` + `sqlite3_bind_*`; `PQexecParams`; MySQL prepared statements; `sqlite3_mprintf(\"%q\")` for legacy code."],
        misses=["Truncation of built SQL buffers changing query meaning."],
        fix='''
sqlite3_stmt *st;
sqlite3_prepare_v2(db, "SELECT id FROM users WHERE email = ?1", -1, &st, NULL);
sqlite3_bind_text(st, 1, email, -1, SQLITE_TRANSIENT);
''',
        test='''
TEST(Db, InjectionTreatedAsData) {
    EXPECT_EQ(count_users_by_email(db, "' OR '1'='1"), 0);
}
''',
    ),
}
