LANG = dict(
    rulesets=['p/default', 'p/golang', 'p/secrets'], maturity='GA', semgrep_langs=['go'],
    slug="go", folder="go", name="Go", fence="go",
    scope="net/http, Gin, Echo, Fiber, chi, gRPC, database/sql, pgx, GORM and sqlx",
    manifests="`go.mod` and `go.sum`",
    entry_points="`http.HandleFunc`/`mux.Handle` handlers, Gin/Echo/Fiber/chi routes, gRPC service methods, message consumers (Kafka, NATS, RabbitMQ), cron jobs, `os.Args`/`flag` CLI input",
    sources="`r.URL.Query()`, `r.FormValue`, `r.PostForm`, `r.Header`, `r.Cookie`, `r.Body` decoded with `json.NewDecoder`, `mux.Vars`/`chi.URLParam`, Gin `c.Query`/`c.Param`/`c.PostForm`/`c.ShouldBind*`/`c.GetHeader`, Echo `c.QueryParam`/`c.Param`/`c.Bind`, Fiber `c.Query`/`c.Params`/`c.BodyParser`, gRPC request messages, message payloads, `os.Getenv` where attackers can influence it",
    tools="`gosec ./...`, `semgrep --config p/golang` (or Opengrep with Go rules), CodeQL for Go, `govulncheck ./...` for vulnerable dependencies",
    test="`go test` with `net/http/httptest`",
    glob="-g '*.go' -g '!*_test.go'",
    skipped={
        "xxe": "`encoding/xml` does not resolve external entities. Review only cgo bindings to libxml2 (e.g. `lestrrat-go/libxml2`), using the C/C++ or agnostic XXE skill.",
        "protopoll": "Go has no prototypes. Watch instead for mass assignment, where `ShouldBind`/`json.Decode` fills struct fields such as `Role` or `IsAdmin` that users should not set.",
    },
)

ITEMS = {
    "sqli": dict(
        libs="`database/sql`, `pgx`, `sqlx`, `gorm`, `ent`, `sqlc`, `squirrel`, `go-sqlite3`, MongoDB `mongo-driver`",
        grep=[r"fmt\.Sprintf\(.*(SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER BY)", r"\.(Query|QueryRow|Exec|QueryContext|ExecContext|QueryRowContext)\([^\"`]*\+",
              r"\.Raw\(|\.Exec\(fmt", r"\.(Where|Order|Group|Having|Select|Joins)\([a-zA-Z_]+\)", r"bson\.(M|D)\{.*\$where|\$regex"],
        sinks=[("`db.Query/Exec(fmt.Sprintf(...))` or `+` concatenation", "Builds SQL text from data"),
               ("pgx `conn.Query(ctx, builtSQL)`", "Same; pgx binds only `$n` arguments"),
               ("GORM `.Raw(fmt.Sprintf(...))`, `.Exec(built)`", "Raw SQL with interpolated data"),
               ("GORM `.Where(userString)` with a single string argument", "GORM treats a lone string as a SQL condition"),
               ("GORM `.Order(user)`, `.Group(user)`, `.Select(user)`, `.Joins(user)`", "Identifiers can't be bound; needs an allow-list"),
               ("sqlx `Select/Get(&v, built)`, `sqlx.In` with built strings", "Built query text"),
               ("squirrel `sq.Expr(built)`, `.Where(\"a = \" + x)`", "Raw expressions"),
               ("mongo-driver filters from decoded request maps (`bson.M(reqMap)`), `$where`, `$regex` from input", "Operator injection, server-side JS, ReDoS")],
        trace=["For each non-constant query string, find every `fmt.Sprintf` verb or `+` operand and trace it to its origin.",
               "For GORM, check whether `.Where` receives a string with `?` placeholders and separate arguments, or a single built string.",
               "For MongoDB, check whether filters are built from `map[string]interface{}` decoded from JSON (which allows `{\"$ne\": ...}`) or from typed structs."],
        safe=["Placeholders with separate arguments: `db.QueryContext(ctx, \"... WHERE id = $1\", id)`, `?` for MySQL/SQLite.",
              "GORM `.Where(\"name = ?\", name)`, `.Where(&User{Name: name})`, `.First(&u, id)` with an integer `id`.",
              "`sqlc`-generated code (queries are constant).",
              "Identifiers picked from a `map[string]string` allow-list.",
              "Values parsed with `strconv.Atoi`/`ParseInt` with the error handled before use.",
              "Mongo filters built from typed structs or explicit `bson.D{{\"field\", value}}` where `value` is a string or number."],
        misses=["`ORDER BY` / `LIMIT` built with `fmt.Sprintf` in otherwise parameterised code.",
                "GORM `.Where(fmt.Sprintf(...))` or `.Where(userInput)` hidden in a repository helper.",
                "`LIKE` with user `%`/`_` (not injection, but full scans).",
                "Second-order: a value stored safely, later read and formatted into another query.",
                "Mongo `$regex` with user input (also ReDoS on the database)."],
        fix='''
// Parameterised value
row := db.QueryRowContext(ctx, "SELECT id, email FROM users WHERE email = $1", email)

// GORM
db.Where("email = ? AND tenant_id = ?", email, tenantID).First(&u)

// Identifier allow-list
var sortCols = map[string]string{"name": "name", "created": "created_at"}
col, ok := sortCols[c.Query("sort")]
if !ok { col = "created_at" }
db.Order(col + " DESC").Find(&rows)

// Mongo: typed filter, scalar value
filter := bson.D{{Key: "username", Value: req.Username}} // req.Username is a string field
''',
        test='''
func TestSearchRejectsInjection(t *testing.T) {
    req := httptest.NewRequest("GET", "/users?email="+url.QueryEscape("' OR '1'='1"), nil)
    rec := httptest.NewRecorder()
    router.ServeHTTP(rec, req)
    if strings.Count(rec.Body.String(), "\\"id\\"") > 0 {
        t.Fatal("injection payload returned rows")
    }
}
''',
    ),
    "cmdi": dict(
        libs="`os/exec`, `syscall.Exec`, wrappers such as `go-cmd`, `sh` packages",
        grep=[r"exec\.Command(Context)?\(\s*\"(sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe|powershell)\"", r"exec\.Command(Context)?\([a-zA-Z_]", r"syscall\.Exec\(", r"\"-c\""],
        sinks=[("`exec.Command(\"sh\", \"-c\", x)` / `bash -c` / `cmd /C`", "A shell parses `x`"),
               ("`exec.Command(userBinary, ...)`", "Attacker picks the program"),
               ("`exec.Command(\"git\"/\"tar\"/\"curl\"/\"ffmpeg\"..., userArg)`", "Argument injection when `userArg` starts with `-`"),
               ("`cmd.Env = append(os.Environ(), userEnv...)`", "Environment injection (`LD_PRELOAD`, `GIT_SSH_COMMAND`)"),
               ("`syscall.Exec` with built argv", "Same risks as above")],
        trace=["For each `exec.Command`, list which arguments are constants and which are variables; trace each variable.",
               "Check whether a variable argument can begin with `-` and whether `--` precedes it."],
        safe=["Constant binary, no shell, user values validated by an allow-list or a strict regex before use, and placed after `--`.",
              "Fully constant commands.",
              "Values that are server-generated (UUIDs, temp file paths from `os.CreateTemp`)."],
        misses=["`fmt.Sprintf` building a command string later passed to `sh -c` in a helper.",
                "Filenames from uploads or archive entries passed to `ffmpeg`, `convert`, `tar`.",
                "Git operations with user-supplied repository URLs or ref names (`--upload-pack`, `ext::` transport).",
                "Windows builds running `.bat`/`.cmd` files, which go through `cmd.exe` parsing."],
        fix='''
// No shell, fixed binary, "--" ends option parsing
cmd := exec.CommandContext(ctx, "convert", "--", inPath, outPath)
cmd.Env = []string{"PATH=/usr/bin"} // minimal environment
out, err := cmd.CombinedOutput()

// Allow-list any user-chosen value
var formats = map[string]bool{"png": true, "jpg": true}
if !formats[format] { return errBadFormat }
''',
        test='''
func TestConvertRejectsShellMetachars(t *testing.T) {
    for _, name := range []string{"a.png; id", "$(id).png", "--version"} {
        if err := Convert(context.Background(), name, "out.png"); err == nil {
            t.Fatalf("expected rejection for %q", name)
        }
    }
}
''',
    ),
    "codei": dict(
        libs="`text/template`, `html/template`, `yaegi`, `expr`/`govaluate`/`gval` expression engines, `plugin`, `otto`/`goja` JS engines",
        grep=[r"template\.New\([^)]*\)\.Parse\(", r"\.Parse\([a-zA-Z_]+\)", r"yaegi|interp\.New", r"govaluate|expr\.(Compile|Eval)|gval\.", r"goja\.New|otto\.New", r"plugin\.Open\("],
        sinks=[("`template.New(\"x\").Parse(userString)` (text or html/template)", "User controls template source; can call exported methods on passed data and read fields"),
               ("`yaegi` `interp.Eval(user)`", "Runs arbitrary Go"),
               ("`goja`/`otto` `vm.RunString(user)`", "Runs arbitrary JS inside the process"),
               ("`expr.Compile(user, expr.Env(env))`, `govaluate.NewEvaluableExpression(user)`", "Expression engines; safe only with a minimal environment"),
               ("`plugin.Open(userPath)`", "Loads arbitrary code")],
        trace=["For each `Parse`/`Compile`/`Eval`, find where the template or expression text comes from (file embedded with `embed`, DB, request).",
               "For expression engines, list what the environment exposes (functions, structs with methods)."],
        safe=["Templates parsed from files in the repo (`template.ParseFS(embedFS, ...)`), with user data passed only to `Execute`.",
              "Expression engines given a minimal environment of plain values and no functions with side effects, plus input length limits."],
        misses=["Email or notification templates editable by tenants or admins and parsed with `text/template`.",
                "Data structs passed to templates that expose methods with side effects (`Delete()`, `Exec()`).",
                "`text/template` used for HTML output (XSS, see the Go XSS skill)."],
        fix='''
// Template source is trusted; user data is passed only as data
//go:embed templates/*.tmpl
var tmplFS embed.FS
var tmpl = template.Must(template.ParseFS(tmplFS, "templates/*.tmpl"))
err := tmpl.ExecuteTemplate(w, "welcome.tmpl", struct{ Name string }{Name: name})

// If users must customise text, use simple placeholder substitution
msg := strings.NewReplacer("{{name}}", html.EscapeString(name)).Replace(trustedText)
''',
        test='''
func TestWelcomeDoesNotEvaluateUserTemplate(t *testing.T) {
    out := renderWelcome("{{printf \\"%s\\" .}}")
    if !strings.Contains(out, "{{printf") {
        t.Fatal("user input was evaluated as template code")
    }
}
''',
    ),
    "xss": dict(
        libs="`html/template`, `text/template`, `templ`, Gin `c.HTML`/`c.String`/`c.Data`, Echo `c.HTML`, `bluemonday`",
        grep=[r"\"text/template\"", r"template\.(HTML|JS|URL|HTMLAttr|CSS|JSStr|Srcset)\(", r"c\.(Data|String|HTML)\(", r"w\.Write\(\[\]byte\(|fmt\.Fprint(f|ln)?\(w,", r"Content-Type\", \"text/html"],
        sinks=[("`text/template` rendering HTML", "No contextual escaping at all"),
               ("`template.HTML(x)`, `template.JS(x)`, `template.URL(x)`, `template.HTMLAttr(x)`", "Marks data as trusted and disables escaping"),
               ("`fmt.Fprintf(w, ...)` / `w.Write` / Gin `c.String`, `c.Data` with user data and an HTML content type", "Raw output"),
               ("`templ.Raw(x)` / `@templ.Raw`", "Bypasses templ escaping"),
               ("User data in `href`/`src` attributes", "`html/template` filters `javascript:` URLs, but `template.URL(x)` disables that")],
        trace=["Confirm which template package each file imports (`html/template` vs `text/template`).",
               "For each `template.HTML/JS/URL` conversion, trace its argument; a constant or sanitised value is fine.",
               "For raw writes, check the response `Content-Type` and whether user data is included."],
        safe=["`html/template` with user data passed as plain strings (contextual auto-escaping).",
              "`template.HTML(bluemonday.UGCPolicy().Sanitize(x))` for rich text.",
              "JSON APIs using `c.JSON`/`json.NewEncoder` with `Content-Type: application/json`."],
        misses=["`text/template` imported in a file that renders HTML emails or pages.",
                "Error pages that echo the request path or query.",
                "Markdown rendered to HTML (e.g. goldmark with `html.WithUnsafe()`) then wrapped in `template.HTML`.",
                "User uploads served with `http.ServeContent` and a sniffed `text/html` type."],
        fix='''
import "html/template" // never text/template for HTML

tmpl := template.Must(template.New("p").Parse(`<p>Hello, {{.Name}}</p><a href="{{.URL}}">site</a>`))
tmpl.Execute(w, map[string]string{"Name": name, "URL": userURL}) // URL is filtered; javascript: becomes #ZgotmplZ

// Rich text: sanitize, then mark as HTML
safe := template.HTML(bluemonday.UGCPolicy().Sanitize(bio))
''',
        test='''
func TestProfileEscapesName(t *testing.T) {
    rec := httptest.NewRecorder()
    renderProfile(rec, "<script>alert(1)</script>")
    if strings.Contains(rec.Body.String(), "<script>alert(1)") {
        t.Fatal("unescaped script in output")
    }
}
''',
    ),
    "path": dict(
        libs="`os`, `io/fs`, `path/filepath`, `net/http` `ServeFile`/`FileServer`, `archive/zip`, `archive/tar`, Gin `c.File`/`c.FileAttachment`/`c.SaveUploadedFile`",
        grep=[r"filepath\.Join\(", r"os\.(Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll|Mkdir|MkdirAll)\(", r"http\.ServeFile\(|c\.File\(|c\.FileAttachment\(", r"zip\.OpenReader|tar\.NewReader|\.Name\b.*filepath\.Join"],
        sinks=[("`os.Open/ReadFile/WriteFile/Create/Remove(filepath.Join(base, user))`", "`filepath.Join` cleans `..` but the result can still leave `base`"),
               ("`http.ServeFile(w, r, userPath)` / Gin `c.File(userPath)`", "`ServeFile` rejects `..` in `r.URL.Path` only, not in a separate parameter"),
               ("`archive/zip`/`archive/tar` extraction using `f.Name`/`hdr.Name`", "Zip-slip; Go 1.20+ returns `ErrInsecurePath` only when `GODEBUG` enables it for zip/tar readers, so check explicitly"),
               ("`c.SaveUploadedFile(file, dir + file.Filename)`", "Upload name used as path")],
        trace=["Trace every path component to its source (query, form, upload name, archive entry, DB).",
               "Look for a containment check after `filepath.Join`/`filepath.Abs`, or use of `os.Root`."],
        safe=["Go 1.24+ `os.OpenRoot(base)` / `root.Open(name)` (refuses paths that escape, including via symlinks).",
              "`http.FileServer(http.Dir(base))` or `http.FS(fsys)` for static serving.",
              "`fs.ValidPath(name)` plus `fs.FS` access (`os.DirFS`), which rejects `..` and absolute paths.",
              "Explicit check: `strings.HasPrefix(p, filepath.Clean(base)+string(os.PathSeparator))` after `filepath.Join`.",
              "Names that are server-generated IDs."],
        misses=["Prefix checks without a separator (`/srv/data-evil`).",
                "Symlinks inside `base` (only `os.Root` and `filepath.EvalSymlinks` handle these).",
                "Archive entries that are symlinks, then a later entry written through the symlink.",
                "Windows paths with `\\` or drive letters on Windows builds."],
        fix='''
// Go 1.24+
root, err := os.OpenRoot("/srv/data")
if err != nil { return err }
defer root.Close()
f, err := root.Open(name) // fails if name escapes /srv/data
// Older Go
base := filepath.Clean("/srv/data")
p := filepath.Join(base, name)
if !strings.HasPrefix(p, base+string(os.PathSeparator)) { return errBadPath }

// Zip extraction
for _, f := range zr.File {
    if !filepath.IsLocal(f.Name) || f.Mode()&os.ModeSymlink != 0 { return errBadEntry }
    dst := filepath.Join(dest, f.Name)
    // ... write with size limits
}
''',
        test='''
func TestDownloadRejectsTraversal(t *testing.T) {
    for _, n := range []string{"../../etc/passwd", "/etc/passwd", "..%2f..%2fetc%2fpasswd"} {
        rec := httptest.NewRecorder()
        router.ServeHTTP(rec, httptest.NewRequest("GET", "/download?name="+n, nil))
        if rec.Code == http.StatusOK { t.Fatalf("traversal allowed for %q", n) }
    }
}
''',
    ),
    "ssrf": dict(
        libs="`net/http`, `resty`, `req`, `httputil.ReverseProxy`, `net.Dial`, headless browsers (`chromedp`)",
        grep=[r"http\.(Get|Post|Head|PostForm)\(", r"http\.NewRequest(WithContext)?\(", r"\.Do\(req", r"net\.Dial(Timeout)?\(|Dialer\{", r"ReverseProxy|NewSingleHostReverseProxy", r"chromedp\.Navigate"],
        sinks=[("`http.Get(userURL)`, `http.NewRequest(..., userURL, ...)` + `client.Do`", "Fetches attacker-chosen destinations"),
               ("`httputil.NewSingleHostReverseProxy(userTarget)`", "Proxies to attacker-chosen host"),
               ("`net.Dial(\"tcp\", userAddr)`", "Raw connections to internal services"),
               ("`chromedp.Navigate(userURL)`", "Headless browser reaches internal URLs and `file://`"),
               ("`\"https://\" + userHost + \"/api\"` string building", "Host injection")],
        trace=["Trace the URL, host and port to their sources, including stored webhook and integration settings.",
               "Check whether the client is `http.DefaultClient` (follows up to 10 redirects, no timeout) or a hardened client."],
        safe=["Fixed host in code/config; user input only in a path segment escaped with `url.PathEscape`.",
              "Exact allow-list of hosts checked on `url.Parse` output, with redirects disabled or re-validated.",
              "A `net.Dialer` `Control` hook that rejects private, loopback, link-local and unspecified IPs at connect time (defeats DNS rebinding)."],
        misses=["Validation with `net.LookupIP` followed by a separate `http.Get` (DNS rebinding window).",
                "`http.DefaultClient` following redirects to `169.254.169.254`.",
                "IPv6 and IPv4-mapped addresses not covered by checks (`[::ffff:127.0.0.1]`).",
                "OIDC discovery or JWKS URLs taken from tokens or tenant config."],
        fix='''
func safeClient() *http.Client {
    d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, addr string, _ syscall.RawConn) error {
        host, _, err := net.SplitHostPort(addr)
        if err != nil { return err }
        ip := net.ParseIP(host)
        if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
            ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
            return fmt.Errorf("blocked destination %s", ip)
        }
        return nil
    }}
    return &http.Client{
        Timeout:       10 * time.Second,
        Transport:     &http.Transport{DialContext: d.DialContext, Proxy: nil},
        CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
    }
}
// Also: require https and check u.Hostname() against an allow-list when the feature allows it
''',
        test='''
func TestWebhookBlocksInternal(t *testing.T) {
    for _, u := range []string{"http://127.0.0.1/", "http://169.254.169.254/", "http://[::1]/", "http://2130706433/"} {
        if _, err := safeClient().Get(u); err == nil { t.Fatalf("allowed %s", u) }
    }
}
''',
    ),
    "deser": dict(
        libs="`encoding/gob`, `encoding/json`, `gopkg.in/yaml.v3`, `msgpack`, `protobuf`, custom type registries",
        grep=[r"gob\.NewDecoder\(", r"yaml\.Unmarshal\(", r"map\[string\]interface\{\}|map\[string\]any", r"reflect\.New\(|registry\[.*\]\(", r"msgpack\.Unmarshal|cbor\.Unmarshal"],
        sinks=[("`gob.NewDecoder(untrusted).Decode(&v)`", "Gob is not designed for untrusted input; can exhaust memory"),
               ("Custom registries mapping a type name from input to a constructor", "Input chooses the type (polymorphic deserialization)"),
               ("`json`/`yaml`/`msgpack` decode without size limits", "Memory exhaustion"),
               ("Decoding into `interface{}` and then type-switching into privileged behaviour", "Type confusion")],
        trace=["Find where decoded bytes come from (request body, cookie, cache, queue, file).",
               "Check whether the target is a concrete struct or an interface, and whether a type name in the input selects behaviour."],
        safe=["`json.NewDecoder(http.MaxBytesReader(...))` into concrete structs, with `DisallowUnknownFields` where useful.",
              "Protobuf messages with size limits.",
              "Gob used only between trusted services over authenticated channels."],
        misses=["Session or state cookies encoded with gob without an HMAC (use `securecookie` with keys).",
                "YAML anchors/aliases expanding large documents (billion-laughs style) in older yaml libraries."],
        fix='''
r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
dec := json.NewDecoder(r.Body)
dec.DisallowUnknownFields()
var req CreateOrderRequest // concrete type
if err := dec.Decode(&req); err != nil { http.Error(w, "bad request", 400); return }

// Polymorphism: map a short discriminator to an allow-listed set
var kinds = map[string]func() Event{"created": func() Event { return &Created{} }}
''',
        test='''
func TestDecodeRejectsUnknownType(t *testing.T) {
    body := strings.NewReader(`{"kind":"os/exec.Cmd","data":{}}`)
    if _, err := decodeEvent(body); err == nil { t.Fatal("unknown kind accepted") }
}
''',
    ),
    "redirect": dict(
        libs="`net/http` `http.Redirect`, Gin `c.Redirect`, Echo `c.Redirect`, OAuth libraries (`golang.org/x/oauth2`)",
        grep=[r"http\.Redirect\(", r"c\.Redirect\(", r"Header\(\)\.Set\(\"Location\"", r"(next|returnTo|redirect|return_url|continue)"],
        sinks=[("`http.Redirect(w, r, user, code)`", "Redirect to attacker URL"),
               ("Gin/Echo `c.Redirect(code, user)`", "Same"),
               ("`w.Header().Set(\"Location\", user)`", "Same"),
               ("OAuth `redirect_uri` comparison by `strings.HasPrefix`", "Code theft")],
        trace=["Trace `next`/`returnTo`/`redirect` parameters, cookies and stored values to the redirect call."],
        safe=["Targets from a server-side map.",
              "Relative paths that start with a single `/` and not `//` or `/\\evil.com`, after `url.Parse` confirms no scheme or host.",
              "`url.Parse` + exact host allow-list."],
        misses=["`strings.HasPrefix(target, \"https://example.com\")` (accepts `example.com.evil.com`).",
                "Backslash variants and encoded slashes that browsers normalise.",
                "Login flows that append tokens to the redirect URL."],
        fix='''
func safeNext(next string) string {
    u, err := url.Parse(next)
    if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(u.Path, "/") ||
        strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\\\") {
        return "/"
    }
    return u.RequestURI()
}
http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusFound)
''',
        test='''
func TestSafeNext(t *testing.T) {
    for _, in := range []string{"//evil.com", "/\\\\evil.com", "https://evil.com", "javascript:alert(1)"} {
        if got := safeNext(in); got != "/" { t.Fatalf("%q -> %q", in, got) }
    }
}
''',
    ),
    "upload": dict(
        libs="`mime/multipart`, `r.FormFile`, Gin `c.FormFile`/`c.SaveUploadedFile`, Echo `c.FormFile`, object storage SDKs (S3 pre-signed URLs)",
        grep=[r"FormFile\(|MultipartForm|ParseMultipartForm\(", r"SaveUploadedFile\(", r"\.Filename", r"PresignPutObject|PresignedPutObject|presign"],
        sinks=[("`os.Create(filepath.Join(dir, hdr.Filename))` / `c.SaveUploadedFile(f, dir+f.Filename)`", "Client-chosen name and path"),
               ("`r.ParseMultipartForm(maxMemory)`", "Limits memory only; extra data spills to disk, so total size is unbounded"),
               ("`hdr.Header.Get(\"Content-Type\")` used for validation", "Client-controlled"),
               ("Pre-signed PUT URLs without content-type/length conditions", "Client uploads any type or size"),
               ("`http.ServeFile` of uploads from the app origin", "Inline HTML/SVG becomes stored XSS")],
        trace=["Follow each upload from the handler to storage, any processing (image decode, unzip), and the endpoint that serves it."],
        safe=["`http.MaxBytesReader` on the body; `http.DetectContentType` on the first 512 bytes against an allow-list; server-generated names; storage outside served paths; serving with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`."],
        misses=["Image decoding of huge dimensions (`image.DecodeConfig` first to cap width x height).",
                "Zip uploads extracted without size, count and path checks.",
                "Per-tenant access checks missing on the download endpoint."],
        fix='''
r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
file, _, err := r.FormFile("file")
if err != nil { http.Error(w, "too large or missing", 400); return }
defer file.Close()
head := make([]byte, 512)
n, _ := io.ReadFull(file, head)
ext, ok := map[string]string{"image/png": ".png", "image/jpeg": ".jpg", "application/pdf": ".pdf"}[http.DetectContentType(head[:n])]
if !ok { http.Error(w, "unsupported type", 415); return }
name := uuid.NewString() + ext
// write head[:n] + rest of file to storage under name; record owner ID
''',
        test='''
func TestUploadRejectsHTML(t *testing.T) {
    body, ct := multipartBody(t, "file", "x.png", []byte("<html><script>alert(1)</script>"))
    rec := httptest.NewRecorder()
    router.ServeHTTP(rec, withCT(httptest.NewRequest("POST", "/upload", body), ct))
    if rec.Code != http.StatusUnsupportedMediaType { t.Fatalf("got %d", rec.Code) }
}
''',
    ),
    "crypto": dict(
        libs="`crypto/*`, `golang.org/x/crypto` (bcrypt, argon2, scrypt, chacha20poly1305), `math/rand`, `math/rand/v2`, JWT libraries (`golang-jwt/jwt`, `lestrrat-go/jwx`)",
        grep=[r"\"math/rand(/v2)?\"", r"crypto/(md5|sha1|des|rc4)\"", r"cipher\.NewCBC(En|De)crypter|NewECB", r"jwt\.Parse\(|ParseWithClaims\(|jwt\.WithValidMethods", r"subtle\.ConstantTimeCompare|hmac\.Equal|== *(token|sig|mac|hash)"],
        sinks=[("`math/rand` / `math/rand/v2` for tokens, IDs, OTPs, nonces", "Not a CSPRNG"),
               ("`crypto/md5`, `crypto/sha1`, `sha256.Sum256(password)` for passwords", "Fast hashes; crackable"),
               ("`crypto/des`, `crypto/rc4`, CBC without a MAC, custom ECB loops", "Weak or unauthenticated encryption"),
               ("Fixed or reused GCM nonce", "Catastrophic for AES-GCM"),
               ("`jwt.Parse` keyfunc that doesn't check `token.Method`, or no `jwt.WithValidMethods`", "Algorithm confusion"),
               ("`==` / `bytes.Equal` on MACs or tokens", "Timing side channel")],
        trace=["For each RNG or hash call, find what the output is used for (token, password, cache key)."],
        safe=["`crypto/rand.Read`, `rand.Text()` (Go 1.24+) for tokens.",
              "`bcrypt.GenerateFromPassword(pw, bcrypt.DefaultCost)` or `argon2.IDKey` with recommended parameters.",
              "AES-GCM or `chacha20poly1305` with nonces from `crypto/rand`.",
              "`jwt.Parse(t, keyfunc, jwt.WithValidMethods([]string{\"RS256\"}), jwt.WithAudience(...), jwt.WithIssuer(...))`.",
              "`hmac.Equal` / `subtle.ConstantTimeCompare`.",
              "MD5/SHA-1 for ETags or cache keys (cite the use)."],
        misses=["Secret keys as string constants (see the Go hard-coded credentials skill).",
                "`bcrypt` input over 72 bytes silently truncated (`bcrypt.GenerateFromPassword` returns an error since x/crypto 2023+; check the version).",
                "OTP codes from `rand.Intn(1000000)`."],
        fix='''
// Token
buf := make([]byte, 32)
if _, err := crand.Read(buf); err != nil { return err } // crand "crypto/rand"
token := base64.RawURLEncoding.EncodeToString(buf)

// Password
hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)

// JWT
tok, err := jwt.Parse(raw, keyFunc, jwt.WithValidMethods([]string{"RS256"}),
    jwt.WithIssuer("https://auth.example.com"), jwt.WithAudience("api"))

// Comparison
if !hmac.Equal(gotMAC, wantMAC) { return errBadSig }
''',
        test='''
func TestJWTRejectsNoneAlg(t *testing.T) {
    raw := "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9."
    if _, err := ParseToken(raw); err == nil { t.Fatal("alg none accepted") }
}
''',
    ),
    "tls": dict(
        libs="`crypto/tls`, `net/http` Transport, gRPC credentials, database drivers (`sslmode`)",
        grep=[r"InsecureSkipVerify: *true", r"VerifyPeerCertificate|VerifyConnection", r"MinVersion: *tls\.VersionTLS1[01]", r"grpc\.WithInsecure|insecure\.NewCredentials", r"sslmode=disable|tls=false", r"\"http://"],
        sinks=[("`tls.Config{InsecureSkipVerify: true}`", "No chain or hostname check"),
               ("Custom `VerifyPeerCertificate` returning `nil` without verifying", "Replaces validation"),
               ("`MinVersion` below TLS 1.2", "Downgrade"),
               ("gRPC `grpc.WithTransportCredentials(insecure.NewCredentials())` across networks", "Cleartext"),
               ("DB DSN `sslmode=disable` across untrusted networks; `http://` API base URLs", "Cleartext")],
        trace=["Find how the insecure branch is selected (flag, env var, build tag) and whether production can select it."],
        safe=["`RootCAs` set to an internal CA pool, with verification left on.",
              "Insecure settings only in `_test.go` files.",
              "gRPC insecure credentials over a Unix socket or localhost sidecar (service mesh with mTLS)."],
        misses=["`InsecureSkipVerify` behind `if os.Getenv(\"DEV\") != \"\"` with the env var set in deployment manifests.",
                "`ServerName` not set when dialling by IP with a custom config."],
        fix='''
pool, _ := x509.SystemCertPool()
pool.AppendCertsFromPEM(internalCA)
tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
''',
        test='''
func TestClientRejectsSelfSigned(t *testing.T) {
    srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
    defer srv.Close()
    if _, err := NewAPIClient().Get(srv.URL); err == nil { t.Fatal("self-signed cert accepted") }
}
''',
    ),
    "secrets": dict(
        libs="config loaders (`viper`, `envconfig`), cloud SDKs, JWT and payment SDKs",
        grep=[r"(?i)(password|passwd|secret|api_?key|token|private_?key)\s*[:=]\s*\"[^\"]{6,}\"", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", r"AKIA[0-9A-Z]{16}", r"sk_live_[0-9a-zA-Z]{10,}", r"(postgres|mysql|mongodb(\+srv)?)://[^:]+:[^@]+@"],
        sinks=[("`const jwtSecret = \"...\"`, `[]byte(\"key\")` for HMAC/AES", "Key in source"),
               ("DSNs with passwords in code or committed config", "Database access"),
               ("`viper` defaults containing real secrets", "Shipped default"),
               ("Seed or migration code creating admin users with fixed passwords", "Default credentials")],
        tools="`gitleaks detect` (tree and history), `trufflehog git file://.`, `gosec` rule G101",
        trace=["For each hit, check if it is a real secret, which system it unlocks, and whether it is in history only."],
        safe=["Values read from `os.Getenv`/a secret manager at runtime, with fail-fast if missing.",
              "Obvious placeholders, test keys in `_test.go` that aren't valid anywhere."],
        misses=["Secrets in `docker-compose.yml`, Helm values, `.env` files committed beside the Go code.",
                "Keys compiled in with `-ldflags -X main.apiKey=...` (still in the binary)."],
        fix='''
secret := os.Getenv("JWT_SECRET")
if len(secret) < 32 { log.Fatal("JWT_SECRET missing or too short") }
// Rotate the old secret first; then remove it from code and history
''',
        test='''
func TestConfigRequiresSecret(t *testing.T) {
    t.Setenv("JWT_SECRET", "")
    if _, err := LoadConfig(); err == nil { t.Fatal("expected error without JWT_SECRET") }
}
''',
    ),
    "logs": dict(
        libs="`log`, `log/slog`, `zap`, `logrus`, `zerolog`, Gin logger middleware, GORM logger, `httputil.DumpRequest`",
        grep=[r"log\.(Print|Printf|Println|Fatal)|slog\.(Info|Debug|Warn|Error)", r"zap\.(Any|Reflect)\(|logrus\.WithFields", r"%\+v|%#v", r"httputil\.Dump(Request|Response)", r"\.Debug\(\)|logger\.Info"],
        sinks=[("`log.Printf(\"%+v\", req)` / `zap.Any(\"req\", req)`", "Dumps every field, including passwords and tokens"),
               ("`httputil.DumpRequest(r, true)`", "Includes `Authorization` and body"),
               ("Gin default logger with tokens in query strings", "Tokens in access logs"),
               ("GORM `db.Debug()` or logger level Info", "SQL with bound values"),
               ("Error responses with `err.Error()` from DB/internal calls", "Information disclosure (CWE-209)")],
        trace=["For each log call with a struct, request or error, list which fields it can contain."],
        safe=["Logging IDs only; `slog` `ReplaceAttr` or zap field filtering that redacts sensitive keys; structured JSON handlers (newlines escaped)."],
        misses=["Struct types without a `LogValue()`/`String()` method that hides secret fields.",
                "Panic recovery middleware printing full requests.",
                "Text log handlers writing user strings containing `\\n`."],
        fix='''
type Credentials struct {
    Username string
    Password string
}
func (c Credentials) LogValue() slog.Value { // slog.LogValuer
    return slog.GroupValue(slog.String("username", c.Username), slog.String("password", "[REDACTED]"))
}
logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
    ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
        switch strings.ToLower(a.Key) {
        case "password", "token", "authorization", "cookie", "pan", "cvv":
            return slog.String(a.Key, "[REDACTED]")
        }
        return a
    },
}))
''',
        test='''
func TestLoginDoesNotLogPassword(t *testing.T) {
    var buf bytes.Buffer
    logger = slog.New(slog.NewJSONHandler(&buf, nil))
    login("alice", "S3cret-Test-Value")
    if strings.Contains(buf.String(), "S3cret-Test-Value") { t.Fatal("password logged") }
}
''',
    ),
    "dos": dict(
        libs="`net/http` Server, `io`, `compress/gzip`, `image`, `regexp`, GraphQL servers (`gqlgen`), rate limiters (`x/time/rate`)",
        grep=[r"io\.ReadAll\(", r"&http\.Server\{|http\.ListenAndServe\(", r"gzip\.NewReader|zlib\.NewReader|zip\.NewReader", r"make\(\[\][a-z]+, *[a-zA-Z_]", r"go func\(", r"(limit|pageSize|per_page)"],
        sinks=[("`io.ReadAll(r.Body)` without `http.MaxBytesReader`", "Unbounded memory"),
               ("`http.ListenAndServe` / `http.Server` without `ReadHeaderTimeout`", "Slowloris (gosec G112)"),
               ("`gzip.NewReader` without `io.LimitReader`", "Decompression bomb"),
               ("`make([]byte, n)` with `n` from input", "Allocation from input"),
               ("`go func()` per item of a user-supplied list", "Unbounded goroutines"),
               ("Unbounded `limit` query parameters; gqlgen without complexity limits", "Expensive queries"),
               ("`http.Client{}` with no timeout", "Hung outbound calls tie up workers")],
        trace=["Check what bounds each read, allocation, loop and goroutine fan-out.",
               "Note: Go `regexp` is RE2 (linear time), so classic ReDoS doesn't apply; still cap input length for very large inputs."],
        safe=["`http.MaxBytesReader`, server timeouts set, `io.LimitReader` around decompressors, worker pools / `errgroup.SetLimit`, capped pagination, `rate.Limiter` on auth and OTP endpoints."],
        misses=["`image.Decode` without `image.DecodeConfig` dimension checks.",
                "bcrypt on unauthenticated login without rate limits (CPU exhaustion).",
                "SMS/OTP send endpoints without per-number limits."],
        fix='''
srv := &http.Server{Addr: ":8080", Handler: h,
    ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
    WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}

r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
zr, _ := gzip.NewReader(r.Body)
data, err := io.ReadAll(io.LimitReader(zr, 10<<20))

limit := min(max(parsedLimit, 1), 100)
g, ctx := errgroup.WithContext(ctx); g.SetLimit(8)
''',
        test='''
func TestRejectsHugeBody(t *testing.T) {
    big := strings.NewReader(strings.Repeat("a", 5<<20))
    rec := httptest.NewRecorder()
    router.ServeHTTP(rec, httptest.NewRequest("POST", "/import", big))
    if rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusBadRequest {
        t.Fatalf("got %d", rec.Code)
    }
}
''',
    ),
}
