LANG = dict(
    rulesets=['p/default', 'p/php', 'p/secrets'], maturity='GA', semgrep_langs=['php'],
    slug="php", folder="php", name="PHP", fence="php",
    scope="Laravel, Symfony, WordPress plugins and themes, CodeIgniter, Slim and plain PHP",
    manifests="`composer.json`, `composer.lock` and the PHP version (`php -v`, `composer.json` `require.php`)",
    entry_points="Laravel routes and controllers, Symfony controllers, WordPress hooks (`add_action`, `wp_ajax_*`, `wp_ajax_nopriv_*`, REST routes via `register_rest_route`), plain `.php` files reachable over HTTP, queue jobs, Artisan/console commands, cron scripts",
    sources="`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER` (headers, `REQUEST_URI`, `PHP_SELF`), `php://input`, Laravel `$request->input()/query()/all()/file()/header()`, Symfony `$request->query/request/headers/cookies/files`, WordPress `$_GET`/`$_POST` and REST `$request->get_param()`",
    tools="`semgrep --config p/php` (or Opengrep), Psalm with taint analysis (`--taint-analysis`), PHPStan security rules, `composer audit`",
    test="PHPUnit or Pest with Laravel/Symfony HTTP test helpers",
    glob="-g '*.{php,phtml,inc,twig,blade.php}' -g '!vendor/**' -g '!tests/**'",
    skipped={"protopoll": "PHP has no prototypes. Review mass assignment instead: Eloquent `$guarded = []` / `$fillable` gaps and `Model::create($request->all())`."},
)

ITEMS = {
    "sqli": dict(
        libs="PDO, mysqli, Laravel Query Builder/Eloquent, Doctrine DBAL/ORM, WordPress `$wpdb`, MongoDB PHP library",
        grep=[r"(mysqli_query|mysql_query|->query|->exec)\(\s*[\"'][^\"']*\$", r"(mysqli_query|->query|->exec)\([^)]*\.\s*\$", r"DB::(raw|select|statement|unprepared)\(|->(whereRaw|orderByRaw|selectRaw|havingRaw|groupByRaw)\(", r"\$wpdb->(query|get_results|get_row|get_var|get_col)\(\s*[\"'][^\"']*\$", r"createQuery\([^)]*\.\s*\$|->(orderBy|addOrderBy)\(\s*\$"],
        sinks=[("`mysqli_query($c, \"... $x\")`, `$pdo->query(\"... $x\")`", "Interpolated SQL"),
               ("Laravel `DB::raw`, `whereRaw`/`orderByRaw`/`selectRaw` with interpolation, `DB::unprepared`", "Raw SQL"),
               ("Laravel `->orderBy($request->sort)`, `->where($request->column, ...)`", "Identifier injection"),
               ("WordPress `$wpdb->query/get_results(\"... $x\")` without `$wpdb->prepare`", "Raw SQL"),
               ("Doctrine DQL `createQuery(\"... \" . $x)`", "DQL injection"),
               ("`addslashes`/`mysqli_real_escape_string` instead of binding", "Context-dependent; unsafe in numeric or identifier positions")],
        trace=["Check interpolation inside double-quoted strings (`\"... $x ...\"`, `{$x}`) as well as `.` concatenation."],
        safe=["PDO/mysqli prepared statements with bound values; Laravel query builder methods with values; `whereRaw('a = ?', [$x])`; `$wpdb->prepare('... %s', $x)`; Doctrine `setParameter`; identifiers from an allow-list."],
        misses=["`$wpdb->prepare` with the user value concatenated into the format string itself.",
                "Laravel `->where($column, $value)` with user-controlled `$column`.",
                "`PDO::ATTR_EMULATE_PREPARES` with mismatched charsets on old setups."],
        fix='''
$stmt = $pdo->prepare('SELECT id FROM users WHERE email = ?');
$stmt->execute([$email]);
$users = DB::table('users')->where('email', $request->input('email'))->get();
$sort = in_array($request->query('sort'), ['name', 'created_at'], true) ? $request->query('sort') : 'created_at';
$rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->prefix}orders WHERE user_id = %d", $user_id));
''',
        test='''
public function test_search_treats_injection_as_data(): void
{
    $this->getJson('/users?email=' . urlencode("' OR '1'='1"))->assertOk()->assertJsonCount(0);
}
''',
    ),
    "cmdi": dict(
        libs="`exec`, `system`, `shell_exec`, `passthru`, `popen`, `proc_open`, backticks, `mail()`, Symfony Process, Laravel `Process`",
        grep=[r"\b(exec|system|shell_exec|passthru|popen|proc_open|pcntl_exec)\(", r"`[^`]*\$[^`]*`", r"\bmail\([^)]*,[^)]*,[^)]*,[^)]*,", r"Process::fromShellCommandline\(|Process::run\(\s*[\"'][^\"']*\$", r"escapeshellcmd\("],
        sinks=[("`system(\"convert $x out.png\")`, `exec`, `shell_exec`, `passthru`, backticks", "Shell"),
               ("`proc_open(string, ...)`", "Shell when given a string (array form since PHP 7.4 avoids it)"),
               ("`mail($to, $s, $m, $h, $params)` with user `$params`", "Sendmail argument injection"),
               ("Symfony `Process::fromShellCommandline($x)`, Laravel `Process::run(\"... $x\")`", "Shell"),
               ("`escapeshellcmd($cmd)`", "Doesn't stop argument injection")],
        trace=["Check whether `escapeshellarg` wraps *each* user value and whether options can still be injected."],
        safe=["`proc_open([...], ...)` array form; Symfony `new Process(['convert', '--', $in, $out])`; Laravel `Process::run(['convert', '--', $in, $out])`; validated values."],
        misses=["ImageMagick/Ghostscript invoked with user filenames.",
                "`escapeshellarg` on Windows (different quoting rules)."],
        fix='''
if (!preg_match('/^[\\w.-]{1,64}$/D', $name)) { throw new InvalidArgumentException('bad name'); }
$process = new Symfony\\Component\\Process\\Process(['convert', '--', "/srv/in/$name", '/srv/out/x.png']);
$process->setTimeout(10)->mustRun();
''',
        test='''
public function test_convert_rejects_metacharacters(): void
{
    foreach (['a.png; id', '$(id).png', '--help'] as $n) {
        try { convert($n); $this->fail("accepted $n"); } catch (InvalidArgumentException) { $this->addToAssertionCount(1); }
    }
}
''',
    ),
    "codei": dict(
        libs="`eval`, `assert`, `create_function`, `preg_replace` `/e`, `call_user_func`, `include`/`require`, Twig, Smarty, Blade",
        grep=[r"\beval\(|\bassert\(\s*\$|create_function\(", r"preg_replace\(\s*[\"'].*/[a-z]*e[a-z]*[\"']", r"call_user_func(_array)?\(\s*\$|\$[a-zA-Z_]+\(\s*\$|new \$[a-zA-Z_]+\(", r"(include|require)(_once)?\s*\(?\s*\$", r"createTemplate\(|->fetch\(\s*[\"']string:|Blade::render\(\s*\$|eval:"],
        sinks=[("`eval($x)`, `assert($x)` (string form, PHP < 8), `create_function` (removed in 8)", "Code execution"),
               ("`preg_replace('/.../e', ...)` (removed in PHP 7)", "Code execution in legacy code"),
               ("`call_user_func($_GET['f'])`, variable functions `$f()`, `new $class()`", "Arbitrary function/class"),
               ("`include/require($x)`", "Local/remote file inclusion → code execution"),
               ("Twig `createTemplate($user)`, Smarty `string:` resources, `Blade::render($user)`", "SSTI")],
        trace=["Trace callable names, class names and include paths to sources."],
        safe=["Dispatch through an allow-list array; templates from files with data; `include` paths from constants."],
        misses=["Log poisoning + LFI chains; `phar://` wrappers on file functions (PHP < 8).",
                "WordPress shortcodes evaluating user content."],
        fix='''
$actions = ['export' => fn() => export_csv(), 'archive' => fn() => archive_items()];
$fn = $actions[$_GET['action'] ?? ''] ?? null;
if ($fn === null) { http_response_code(400); exit; }
$fn();
// Templates: data only
echo $twig->render('welcome.html.twig', ['name' => $name]);
''',
        test='''
public function test_unknown_action_rejected(): void
{
    $this->get('/run?action=system')->assertStatus(400);
}
''',
    ),
    "xss": dict(
        libs="plain `echo`/`print`, Blade, Twig, Smarty, WordPress escaping functions (`esc_html`, `esc_attr`, `esc_url`, `wp_kses`), HTML Purifier",
        grep=[r"(echo|print)\s+[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER)", r"<\?=\s*\$", r"\{!!.*!!\}", r"\|\s*raw\b|autoescape\s+false", r"\$_SERVER\[.PHP_SELF.\]", r"echo\s+\$[a-zA-Z_]+\s*;"],
        sinks=[("`echo $_GET['q']`, `<?= $x ?>`", "Unescaped output in plain PHP"),
               ("Blade `{!! $x !!}`", "Unescaped Blade output"),
               ("Twig `{{ x|raw }}`, `{% autoescape false %}`", "Escaping disabled"),
               ("`$_SERVER['PHP_SELF']` in form actions", "Reflected XSS via path"),
               ("WordPress output without `esc_html`/`esc_attr`/`esc_url`", "Unescaped output")],
        trace=["Trace values into every echo/template output and check the escaping function matches the context."],
        safe=["`htmlspecialchars($x, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')`; Blade `{{ }}`; Twig autoescape; WordPress `esc_*` matched to context; HTML Purifier/`wp_kses` for rich text."],
        misses=["`esc_html` used inside attributes or URLs (use `esc_attr`/`esc_url`).",
                "JSON embedded in `<script>` without `JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT`."],
        fix='''
function e(string $s): string { return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }
echo '<p>' . e($comment) . '</p>';
// WordPress
printf('<a href="%s" title="%s">%s</a>', esc_url($url), esc_attr($title), esc_html($label));
// Data in scripts
echo '<script>var data = ' . json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) . ';</script>';
''',
        test='''
public function test_comment_is_escaped(): void
{
    $this->get('/comments?q=' . urlencode('<script>alert(1)</script>'))->assertDontSee('<script>alert(1)', false);
}
''',
    ),
    "path": dict(
        libs="`file_get_contents`, `fopen`, `readfile`, `file_put_contents`, `unlink`, `include`, Laravel `Storage`/`response()->download`, `ZipArchive`, `PharData`",
        grep=[r"(file_get_contents|fopen|readfile|file|file_put_contents|unlink|copy|rename|opendir|scandir)\(\s*[^)]*\$", r"(include|require)(_once)?\s*\(?\s*[^;]*\$", r"response\(\)->(download|file)\(|Storage::(get|download|path)\(", r"ZipArchive|extractTo\(|PharData", r"phar://"],
        sinks=[("`file_get_contents($dir . $_GET['f'])`, `readfile`, `fopen`", "Arbitrary read (and URL wrappers)"),
               ("`include($_GET['page'] . '.php')`", "LFI/RFI"),
               ("`unlink($dir . $name)`, `file_put_contents($dir . $name, ...)`", "Arbitrary delete/write"),
               ("`ZipArchive::extractTo` on untrusted archives (check PHP version)", "Zip-slip on old versions"),
               ("`phar://` paths passed to file functions", "Deserialization on PHP < 8")],
        trace=["Trace path parts and check for wrappers (`php://`, `phar://`, `data://`, `http://`)."],
        safe=["`basename($name)` plus a fixed directory; `realpath()` then a prefix check with a trailing `/`; Laravel `Storage` disks with sanitised names; include paths from an allow-list."],
        misses=["`realpath` returning `false` for missing files and the check comparing `false`.",
                "Null-byte truncation on very old PHP (< 5.3.4)."],
        fix='''
$base = realpath('/srv/data') . DIRECTORY_SEPARATOR;
$full = realpath($base . $name);
if ($full === false || strncmp($full, $base, strlen($base)) !== 0) { http_response_code(400); exit; }
readfile($full);
// Includes: allow-list
$pages = ['home' => 'home.php', 'about' => 'about.php'];
include __DIR__ . '/pages/' . ($pages[$_GET['p'] ?? ''] ?? 'home.php');
''',
        test='''
public function test_download_rejects_traversal(): void
{
    $this->get('/download?name=' . urlencode('../../etc/passwd'))->assertStatus(400);
}
''',
    ),
    "ssrf": dict(
        libs="`file_get_contents`/`fopen` with URLs, cURL, Guzzle, Laravel `Http`, Symfony HttpClient, `getimagesize`, `simplexml_load_file`, WordPress `wp_remote_get`",
        grep=[r"file_get_contents\(\s*\$|fopen\(\s*\$", r"curl_setopt\([^,]+,\s*CURLOPT_URL|curl_init\(\s*\$", r"Http::(get|post)\(\s*\$|->request\([^,]+,\s*\$|new Client\(", r"getimagesize\(\s*\$|simplexml_load_file\(\s*\$", r"wp_remote_(get|post|request)\(\s*\$|wp_safe_remote"],
        sinks=[("`file_get_contents($url)`", "Any wrapper: `http`, `ftp`, `file`, `php://`"),
               ("cURL with `CURLOPT_URL` from input", "Also `gopher://`, `dict://`, `file://` unless `CURLOPT_PROTOCOLS` restricts"),
               ("Guzzle/Laravel `Http::get($url)`", "Attacker destination; follows redirects by default"),
               ("WordPress `wp_remote_get($url)`", "Not restricted (`wp_safe_remote_get` is)")],
        trace=["Trace URLs from requests and plugin/tenant settings."],
        safe=["Host allow-lists on `parse_url`; `CURLOPT_PROTOCOLS`/`CURLOPT_REDIR_PROTOCOLS` limited to HTTPS; redirects off; `CURLOPT_RESOLVE` pinning a validated IP; WordPress `wp_safe_remote_get`."],
        misses=["`parse_url` vs cURL parser differences (`http://a@b@c`)."],
        fix='''
$u = parse_url($url);
if (($u['scheme'] ?? '') !== 'https' || !in_array($u['host'] ?? '', ALLOWED_HOSTS, true)) { throw new RuntimeException('blocked'); }
$ip = gethostbyname($u['host']);
if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { throw new RuntimeException('blocked'); }
$ch = curl_init($url);
curl_setopt_array($ch, [CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_FOLLOWLOCATION => false,
    CURLOPT_RESOLVE => ["{$u['host']}:443:$ip"], CURLOPT_TIMEOUT => 5, CURLOPT_RETURNTRANSFER => true]);
''',
        test='''
public function test_preview_blocks_internal(): void
{
    foreach (['http://127.0.0.1/', 'http://169.254.169.254/', 'file:///etc/passwd'] as $u) {
        $this->postJson('/preview', ['url' => $u])->assertStatus(422);
    }
}
''',
    ),
    "deser": dict(
        libs="`unserialize`, `phar://` wrapper, Laravel encrypted cookies/`decrypt`, Symfony Serializer, `igbinary`, YAML extension",
        grep=[r"\bunserialize\(", r"phar://|PharData|Phar::", r"maybe_unserialize\(", r"yaml_parse\(|igbinary_unserialize\(", r"allowed_classes"],
        sinks=[("`unserialize($_COOKIE['x'])` and other user data", "Object injection → POP gadget chains (Laravel, Symfony, Monolog, Guzzle have known chains)"),
               ("WordPress `maybe_unserialize` on user-supplied meta", "Object injection"),
               ("`phar://` paths reaching `file_exists`, `fopen`, `getimagesize` (PHP < 8.0)", "Implicit deserialization"),
               ("`yaml_parse` with callbacks/tags", "Object construction")],
        trace=["Trace serialized strings from cookies, hidden fields, DB columns written by users and caches."],
        safe=["`json_decode($x, true)` with validation; `unserialize($x, ['allowed_classes' => false])` for legacy data (still prefer JSON)."],
        misses=["Leaked Laravel `APP_KEY` allowing forged encrypted payloads that are unserialized."],
        fix='''
$data = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
// Legacy only
$legacy = unserialize($raw, ['allowed_classes' => false]);
''',
        test='''
public function test_cookie_rejects_objects(): void
{
    $evil = serialize(new ArrayObject([1]));
    $this->withCookie('prefs', $evil)->get('/')->assertStatus(400);
}
''',
    ),
    "xxe": dict(
        libs="`DOMDocument`, `SimpleXML`, `XMLReader`, `libxml_*`, SOAP (`SoapServer`/`SoapClient`), SVG/Office libraries (PhpSpreadsheet, PhpWord)",
        grep=[r"LIBXML_NOENT|LIBXML_DTDLOAD|LIBXML_DTDATTR", r"->loadXML\(|->load\(|simplexml_load_(string|file)\(", r"XMLReader::(open|xml)\(|->setParserProperty\(XMLReader::SUBST_ENTITIES", r"libxml_disable_entity_loader\(\s*false", r"new SoapServer\("],
        sinks=[("`loadXML($x, LIBXML_NOENT)`, `simplexml_load_string($x, ..., LIBXML_NOENT)`", "Entity substitution enabled"),
               ("`LIBXML_DTDLOAD`/`LIBXML_DTDATTR`", "External DTDs loaded"),
               ("`XMLReader` with `SUBST_ENTITIES`", "Entity substitution"),
               ("libxml2 < 2.9 (very old systems)", "External entities on by default")],
        trace=["Check the libxml version (`LIBXML_DOTTED_VERSION`) and every flag passed to parsers."],
        safe=["Default flags on PHP 8 with libxml2 ≥ 2.9; `LIBXML_NONET`."],
        misses=["Old PhpSpreadsheet/PhpWord versions parsing uploaded Office files."],
        fix='''
$doc = new DOMDocument();
$doc->loadXML($xml, LIBXML_NONET); // never LIBXML_NOENT / LIBXML_DTDLOAD for untrusted XML
''',
        test='''
public function test_xxe_not_expanded(): void
{
    $xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>';
    $this->assertStringNotContainsString('root:', parse_xml($xml));
}
''',
    ),
    "redirect": dict(
        libs="`header('Location: ...')`, Laravel `redirect()`/`redirect()->to()`/`redirect()->intended()`, Symfony `RedirectResponse`, WordPress `wp_redirect`/`wp_safe_redirect`",
        grep=[r"header\(\s*[\"']Location:\s*[\"']?\s*\.\s*\$|header\(\s*[\"']Location:[^)]*\$", r"redirect\(\s*\$|redirect\(\)->(to|away)\(\s*\$", r"new RedirectResponse\(\s*\$", r"wp_redirect\(\s*\$"],
        sinks=[("`header('Location: ' . $_GET['next'])`", "Open redirect (and header injection on old PHP)"),
               ("Laravel `redirect($request->next)`, `redirect()->away($x)`", "Open redirect"),
               ("Symfony `new RedirectResponse($x)`", "Open redirect"),
               ("WordPress `wp_redirect($x)`", "Not restricted (use `wp_safe_redirect`)")],
        trace=["Trace `next`/`return`/`redirect_to` from request and session."],
        safe=["Relative-path checks; host allow-lists on `parse_url`; WordPress `wp_safe_redirect` with `allowed_redirect_hosts`."],
        misses=["`strpos($url, 'example.com') !== false` checks."],
        fix='''
function safe_next(?string $next): string {
    if (!is_string($next) || !str_starts_with($next, '/') || str_starts_with($next, '//') || str_starts_with($next, '/\\\\')) return '/';
    return parse_url($next, PHP_URL_HOST) === null ? $next : '/';
}
return redirect(safe_next($request->query('next')));
''',
        test='''
public function test_next_is_local(): void
{
    foreach (['//evil.com', '/\\\\evil.com', 'https://evil.com'] as $n) {
        $this->get('/done?next=' . urlencode($n))->assertRedirect('/');
    }
}
''',
    ),
    "upload": dict(
        libs="`$_FILES`, `move_uploaded_file`, Laravel `UploadedFile`/`store()`/validation rules, Symfony `UploadedFile`, WordPress `wp_handle_upload`, `finfo`",
        grep=[r"\$_FILES\[", r"move_uploaded_file\(", r"getClientOriginalName\(|getClientOriginalExtension\(|getClientMimeType\(", r"->storeAs\(|->move\(", r"upload_max_filesize|post_max_size"],
        sinks=[("`move_uploaded_file($tmp, 'uploads/' . $_FILES['f']['name'])`", "Client name; `.php` into a served directory = RCE"),
               ("`$_FILES['f']['type']`, `getClientMimeType()`", "Client-controlled"),
               ("Laravel `storeAs('public', $file->getClientOriginalName())`", "Client name in public storage"),
               ("Uploads under the web root executed by PHP-FPM/Apache", "Code execution")],
        trace=["Follow each upload to storage and check whether the directory executes PHP (`.htaccess`, nginx `location ~ \\.php$`)."],
        safe=["`finfo` content checks plus an extension allow-list; generated names; storage outside the web root; Laravel `mimes:`/`max:` rules plus `store()` with generated names; web server config denying PHP execution in upload directories."],
        misses=["`.htaccess`, `.user.ini`, `.phar`, `.phtml`, `.php5` uploads; double extensions with Apache `AddHandler`."],
        fix='''
$request->validate(['file' => 'required|file|max:10240|mimes:png,jpg,pdf']);
$path = $request->file('file')->store('uploads', 'private'); // generated name, private disk
// Plain PHP
$finfo = new finfo(FILEINFO_MIME_TYPE);
$mime = $finfo->file($_FILES['f']['tmp_name']);
$ext = ['image/png' => 'png', 'image/jpeg' => 'jpg', 'application/pdf' => 'pdf'][$mime] ?? null;
if ($ext === null) { http_response_code(415); exit; }
move_uploaded_file($_FILES['f']['tmp_name'], '/srv/private/' . bin2hex(random_bytes(16)) . ".$ext");
''',
        test='''
public function test_upload_rejects_php(): void
{
    $file = UploadedFile::fake()->createWithContent('x.php', '<?php system($_GET[1]);');
    $this->post('/upload', ['file' => $file])->assertSessionHasErrors('file');
}
''',
    ),
    "crypto": dict(
        libs="`random_bytes`/`random_int`, `password_hash`, `hash_hmac`, `hash_equals`, OpenSSL extension, Sodium, `firebase/php-jwt`, `lcobucci/jwt`",
        grep=[r"\b(rand|mt_rand|uniqid|lcg_value|str_shuffle|array_rand)\(", r"\b(md5|sha1)\(\s*\$|hash\(\s*[\"'](md5|sha1|sha256)[\"']\s*,\s*\$pass", r"openssl_encrypt\([^)]*(ecb|des|rc4)|mcrypt_", r"JWT::decode\(|->parse\(", r"==\s*\$(hash|token|signature|hmac)|strcmp\(\s*\$(hash|token)"],
        sinks=[("`rand`, `mt_rand`, `uniqid`, `str_shuffle` for tokens", "Predictable"),
               ("`md5($password)`, `sha1($password)`, `hash('sha256', $password)`", "Fast hash"),
               ("`openssl_encrypt(..., 'aes-128-ecb')`, DES, RC4, `mcrypt_*`", "Weak encryption"),
               ("`firebase/php-jwt` old versions without key/algorithm binding (`new Key($k, 'RS256')` required in v6+)", "Algorithm confusion"),
               ("`==` comparisons of hashes", "Type juggling (`\"0e123\" == \"0e456\"`) and timing")],
        trace=["Find each token's and hash's purpose; check JWT library versions in `composer.lock`."],
        safe=["`random_bytes`, `random_int`, `bin2hex(random_bytes(32))`; `password_hash($pw, PASSWORD_DEFAULT|PASSWORD_ARGON2ID)` + `password_verify`; Sodium `sodium_crypto_aead_*`; `hash_equals`; php-jwt v6 `JWT::decode($t, new Key($k, 'RS256'))`."],
        misses=["Laravel `APP_KEY` weak or leaked; `Str::random` is fine (CSPRNG).",
                "Loose comparisons in authentication code."],
        fix='''
$token = bin2hex(random_bytes(32));
$hash = password_hash($password, PASSWORD_ARGON2ID);
if (!password_verify($password, $hash)) { /* reject */ }
$claims = JWT::decode($jwt, new Key($publicKey, 'RS256'));
if (!hash_equals($expected, $provided)) { /* reject */ }
''',
        test='''
public function test_jwt_rejects_none(): void
{
    $this->withHeader('Authorization', 'Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.')->getJson('/me')->assertStatus(401);
}
''',
    ),
    "tls": dict(
        libs="cURL, Guzzle (`verify`), Laravel `Http::withoutVerifying`, stream contexts, Symfony HttpClient, PDO MySQL SSL options",
        grep=[r"CURLOPT_SSL_VERIFYPEER\s*(=>|,)\s*(false|0)", r"CURLOPT_SSL_VERIFYHOST\s*(=>|,)\s*(false|0|1)\b", r"[\"']verify[\"']\s*=>\s*false|withoutVerifying\(\)", r"verify_peer(_name)?[\"']\s*=>\s*false", r"MYSQL_ATTR_SSL_VERIFY_SERVER_CERT\s*=>\s*false|[\"']http://"],
        sinks=[("`CURLOPT_SSL_VERIFYPEER => false`, `CURLOPT_SSL_VERIFYHOST => 0`", "No validation"),
               ("Guzzle `'verify' => false`, Laravel `Http::withoutVerifying()`", "No validation"),
               ("Stream context `'verify_peer' => false`", "No validation"),
               ("PDO MySQL `MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => false`", "DB MITM"),
               ("`http://` API endpoints", "Cleartext")],
        trace=["Check env gating (`APP_ENV`, `WP_DEBUG`) for each insecure setting."],
        safe=["`CURLOPT_CAINFO`/Guzzle `'verify' => '/path/ca.pem'` with verification on."],
        misses=["WordPress `sslverify => false` in `wp_remote_*` args."],
        fix='''
$client = new GuzzleHttp\\Client(['verify' => '/etc/ssl/internal-ca.pem', 'timeout' => 10]);
''',
        test='''
public function test_client_rejects_bad_cert(): void
{
    $this->expectException(GuzzleHttp\\Exception\\ConnectException::class);
    api_client()->get('https://self-signed.badssl.com/');
}
''',
    ),
    "secrets": dict(
        libs="`.env` (vlucas/phpdotenv), Laravel `config/*.php`, Symfony secrets vault, `wp-config.php`",
        grep=[r"(?i)(password|secret|api_?key|token)[\"']?\s*(=>|=)\s*[\"'][^\"'$]{6,}[\"']", r"define\(\s*[\"'](DB_PASSWORD|AUTH_KEY|SECURE_AUTH_KEY|NONCE_KEY)[\"']\s*,\s*[\"'][^\"']{6,}", r"APP_KEY=base64:", r"-----BEGIN (RSA |EC )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|sk_live_"],
        sinks=[("Committed `.env` with `APP_KEY`, DB and API secrets", "Laravel `APP_KEY` leaks allow cookie forgery and, with encrypted serialized payloads, RCE"),
               ("`wp-config.php` committed with salts and DB password", "Site takeover"),
               ("`config/*.php` defaults with real secrets (`env('X', 'real-secret')`)", "Shipped default")],
        tools="`gitleaks detect`, `trufflehog git file://.`",
        trace=["Check scope, environment and history for each hit."],
        safe=["`env('X')` without real defaults; Symfony secrets vault with the decrypt key outside the repo; `.env.example` with placeholders."],
        misses=["Backup files (`.env.bak`, `wp-config.php~`) committed or served."],
        fix='''
'key' => env('STRIPE_SECRET'), // no literal default
// Rotate exposed keys (php artisan key:generate rotates APP_KEY; plan for re-encryption)
''',
        test='''
public function test_env_not_committed(): void
{
    $this->assertFileDoesNotExist(base_path('.env.production'));
}
''',
    ),
    "logs": dict(
        libs="Monolog, Laravel `Log`, `error_log`, `var_dump`/`print_r`, `APP_DEBUG`/`display_errors`, Sentry",
        grep=[r"Log::(info|debug|error|warning)\(.*(\$request->all\(\)|password|token)", r"error_log\(\s*(print_r|var_export|json_encode)\(\s*\$_(POST|REQUEST|SERVER)", r"var_dump\(|print_r\(\s*\$_", r"APP_DEBUG=true|display_errors\s*=\s*(On|1)|WP_DEBUG_DISPLAY.*true", r"\$hidden\s*="],
        sinks=[("`Log::info('req', $request->all())`", "Passwords and tokens"),
               ("`error_log(print_r($_POST, true))`", "Same"),
               ("`APP_DEBUG=true`, `display_errors=On` in production", "Stack traces with env values (Laravel Ignition)"),
               ("Eloquent models without `$hidden` serialised into logs/responses", "Password hashes and tokens")],
        trace=["Check production config and which fields reach each log call."],
        safe=["`$request->except(['password', 'password_confirmation', 'token'])`; Monolog processors that redact; `APP_DEBUG=false`."],
        misses=["Laravel `dontFlash`/`dontReport` not covering custom secret fields."],
        fix='''
Log::info('login attempt', ['user_id' => $user?->id]);
Log::debug('payload', $request->except(['password', 'password_confirmation', 'card_number', 'cvv']));
protected $hidden = ['password', 'remember_token', 'api_token'];
''',
        test='''
public function test_login_does_not_log_password(): void
{
    Log::spy();
    $this->post('/login', ['email' => 'a@b.c', 'password' => 'S3cret-Test-Value']);
    Log::shouldNotHaveReceived('info', fn ($m, $ctx = []) => str_contains(json_encode($ctx), 'S3cret-Test-Value'));
}
''',
    ),
    "dos": dict(
        libs="PCRE (`preg_*`), `pcre.backtrack_limit`, Laravel throttle middleware, `gzdecode`/`zlib`, GD/Imagick, GraphQL (Lighthouse)",
        grep=[r"preg_(match|replace|split|match_all)\(", r"preg_match\(\s*\$", r"===?\s*false|!preg_match|if\s*\(\s*preg_match", r"gzdecode\(|gzuncompress\(|gzinflate\(", r"->paginate\(\s*\$request|->take\(\s*\$request|limit\(\s*\$request", r"throttle:|RateLimiter::"],
        sinks=[("`preg_match($userPattern, ...)`", "User-controlled pattern"),
               ("Backtracking patterns on user input", "CPU; PCRE stops at `pcre.backtrack_limit` and returns `false`"),
               ("`if (!preg_match(...))` treating `false` as no-match", "Fail-open validation when the limit is hit"),
               ("`gzdecode($body)` without a max length", "Decompression bomb"),
               ("`->paginate($request->per_page)` uncapped", "Expensive queries"),
               ("Auth/OTP routes without `throttle`", "Brute force, cost")],
        trace=["Check how `preg_*` return values are handled (`false` vs `0`)."],
        safe=["Length caps; atomic groups/possessive quantifiers; `=== 1` checks with `preg_last_error()`; `gzdecode($x, $max)`; capped pagination; `throttle` middleware."],
        misses=["Imagick processing of user images without resource limits (`Imagick::setResourceLimit`)."],
        fix='''
if (strlen($email) > 320) { throw new InvalidArgumentException(); }
$r = preg_match('/^[^@\\s]{1,64}@[^@\\s]{1,255}$/D', $email);
if ($r === false) { throw new RuntimeException('regex error: ' . preg_last_error_msg()); }
if ($r !== 1) { throw new InvalidArgumentException(); }
$perPage = min(max((int) $request->query('per_page', 20), 1), 100);
Route::post('/login', LoginController::class)->middleware('throttle:10,1');
''',
        test='''
public function test_email_check_fails_closed(): void
{
    $this->expectException(InvalidArgumentException::class);
    validate_email(str_repeat('a', 50000) . '!');
}
''',
    ),
}
