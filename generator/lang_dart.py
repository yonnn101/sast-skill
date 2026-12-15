LANG = dict(
    rulesets=['p/default', 'p/secrets'], maturity='Experimental', semgrep_langs=['dart'],
    slug="dart-flutter", folder="dart-flutter", name="Dart/Flutter", fence="dart",
    scope="Flutter mobile, web and desktop apps, server-side Dart (shelf, dart_frog, serverpod) and packages",
    manifests="`pubspec.yaml`, `pubspec.lock`, and the platform folders (`android/`, `ios/`, `web/`) for native configuration",
    entry_points="Flutter screens receiving route arguments, deep-link handlers (`go_router`/`auto_route` routes, `app_links`/`uni_links` streams), push notification handlers, WebView JavaScript channels, platform channels (`MethodChannel`), background isolates, and on the server: shelf/dart_frog/serverpod route handlers",
    sources="deep-link URIs and query parameters, route arguments, push payloads, WebView JavaScript channel messages, platform channel arguments, clipboard, files picked by the user, QR codes, API responses from servers the app doesn't fully trust, and on the server: `request.url.queryParameters`, `request.readAsString()`, headers, multipart bodies",
    tools="`dart analyze` with lints (`package:lints`, `flutter_lints`), Semgrep Dart rules (Experimental maturity) or Opengrep, MobSF on built APK/IPA (scans native config and binaries, not Dart source), `dart pub outdated` / OSV for dependencies",
    test="`flutter test` / `dart test` (widget tests, unit tests, `package:shelf` handler tests)",
    glob="-g '*.dart' -g '!test/**' -g '!*.g.dart' -g '!*.freezed.dart' -g '!build/**'",
    skipped={
        "deser": "No native object deserializer in Dart. Check custom factories that pick a class by a type name from JSON (cover with the agnostic skill).",
        "xxe": "`package:xml` does not resolve external entities. Review only native plugins that parse XML.",
        "protopoll": "Not applicable.",
    },
)

ITEMS = {
    "storage": dict(
        libs="`shared_preferences`, `flutter_secure_storage`, `hive`/`isar`/`sqflite`/`drift`, `path_provider`, `get_storage`",
        grep=[r"SharedPreferences|prefs\.set(String|Bool|Int)\(", r"FlutterSecureStorage|AndroidOptions|IOSOptions|KeychainAccessibility", r"Hive\.(openBox|box)|HiveAesCipher|Isar\.open", r"getExternalStorageDirectory|getApplicationDocumentsDirectory|getTemporaryDirectory", r"(token|refresh|password|pin|secret|jwt)"],
        sinks=[("`prefs.setString('token', jwt)`", "SharedPreferences/NSUserDefaults are plaintext and included in backups"),
               ("Hive/Isar/sqflite databases without encryption holding tokens or PII", "Plaintext files in the app sandbox"),
               ("Files under `getExternalStorageDirectory()`", "Readable by other apps on older Android"),
               ("`flutter_secure_storage` with weak options (e.g. iOS `KeychainAccessibility.always`)", "Weaker protection than needed")],
        trace=["List everything the app persists, and classify it (tokens, PINs, keys, PII, cache).",
               "Check logout code removes stored tokens and caches."],
        safe=["`flutter_secure_storage` for tokens and keys (Keychain / Android Keystore-backed), with `first_unlock` or stricter accessibility on iOS.",
              "Encrypted Hive boxes or SQLCipher with keys kept in secure storage.",
              "Non-sensitive preferences in SharedPreferences."],
        misses=["Android `allowBackup=\"true\"` (default) copying app data into backups.",
                "Tokens cached in memory dumps or in `print` output (see the logs skill).",
                "Screenshots of sensitive screens in the app switcher."],
        fix='''
const storage = FlutterSecureStorage(
  aOptions: AndroidOptions(encryptedSharedPreferences: true),
  iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device),
);
await storage.write(key: 'refresh_token', value: token);
// On logout
await storage.deleteAll();
''',
        test='''
test('token is not stored in shared preferences', () async {
  SharedPreferences.setMockInitialValues({});
  await authRepo.saveSession(fakeSession);
  final prefs = await SharedPreferences.getInstance();
  expect(prefs.getKeys().any((k) => k.contains('token')), isFalse);
});
''',
    ),
    "sqli": dict(
        libs="`sqflite`, `drift` (moor), `sqlite3` package, `postgres` package (server), `mongo_dart`",
        grep=[r"rawQuery\(|rawInsert\(|rawUpdate\(|rawDelete\(|execute\(", r"customSelect\(|customStatement\(|customUpdate\(", r"(rawQuery|execute|customSelect)\(\s*.[^,]*\$\{?[a-zA-Z_]", r"where:\s*.[^,]*\$\{?[a-zA-Z_]", r"orderBy:\s*[a-zA-Z_]"],
        sinks=[("sqflite `rawQuery('... $x')`, `rawInsert`, `rawUpdate`, `rawDelete`", "Interpolated SQL"),
               ("sqflite `query(table, where: 'name = \"$x\"')`", "Interpolated `where`"),
               ("`orderBy: userValue`", "Identifier injection"),
               ("drift `customSelect('... $x')`", "Raw SQL"),
               ("server `postgres` `connection.execute('... $x')`", "Raw SQL")],
        trace=["Trace values from deep links, route args, search fields and API responses into queries."],
        safe=["sqflite `rawQuery('... WHERE id = ?', [id])` or `query(table, where: 'id = ?', whereArgs: [id])`; drift's typed query API or `customSelect` with `variables:`; allow-listed `orderBy`."],
        misses=["Local injection still matters: shared databases exposed through content providers (Android) or data synced back to servers."],
        fix='''
final rows = await db.rawQuery('SELECT * FROM notes WHERE title LIKE ?', ['%$term%']);
final user = await db.query('users', where: 'email = ?', whereArgs: [email]);
const sorts = {'title': 'title', 'date': 'created_at'};
final orderBy = sorts[sortParam] ?? 'created_at';
''',
        test='''
test('search treats injection as data', () async {
  final db = await openTestDb();
  expect(await repo(db).search("' OR '1'='1"), isEmpty);
});
''',
    ),
    "cmdi": dict(
        libs="`dart:io` `Process.run`/`Process.start`, `process_run`, desktop and server-side Dart",
        grep=[r"Process\.(run|start|runSync)\(", r"runInShell:\s*true", r"Process\.(run|start)\(\s*.(sh|bash|cmd|powershell)", r"\[.-c.,"],
        sinks=[("`Process.run(cmd, args, runInShell: true)`", "Shell parsing of args"),
               ("`Process.run('sh', ['-c', user])`", "Shell"),
               ("`Process.run('git', [userArg])`", "Argument injection"),
               ("`Process.run(userExecutable, ...)`", "Attacker picks the program")],
        trace=["Relevant for desktop apps and server-side Dart; trace values from files, network and UI."],
        safe=["`Process.run('convert', ['--', inPath, outPath])` (no shell; `runInShell` defaults to false) with validated values."],
        misses=["Windows `.bat` targets.",
                "Desktop apps opening user-provided files with `Process.run('open', [path])`/`xdg-open` (prefer `url_launcher` with checks)."],
        fix='''
final ok = RegExp(r'^[\\w.-]{1,64}$').hasMatch(name);
if (!ok) throw ArgumentError('bad name');
final r = await Process.run('convert', ['--', '/srv/in/$name', '/srv/out/x.png']);
''',
        test='''
test('rejects metacharacters', () {
  for (final n in ['a.png; id', r'$(id).png', '--help']) {
    expect(() => convert(n), throwsArgumentError);
  }
});
''',
    ),
    "codei": dict(
        title="WebView JavaScript injection", slug="webview-js-injection",
        what="Dart has no `eval`, but Flutter apps often run JavaScript inside WebViews. Building JavaScript source from untrusted data (`runJavaScript`), or exposing JavaScript channels to untrusted pages, lets attackers execute script in the WebView and call into the app.",
        libs="`webview_flutter`, `flutter_inappwebview`, `flutter_webview_plugin` (deprecated), JavaScript channels",
        grep=[r"runJavaScript(ReturningResult)?\(|evaluateJavascript\(|evalJavascript\(", r"addJavaScriptChannel\(|addJavascriptHandler\(|JavascriptChannel\(", r"JavaScriptMode\.unrestricted|javaScriptEnabled:\s*true", r"loadRequest\(|loadUrl\(|initialUrlRequest", r"setNavigationDelegate|shouldOverrideUrlLoading"],
        sinks=[("`controller.runJavaScript(\"show('$msg')\")`", "Script built from data: quotes in `msg` break out"),
               ("`addJavaScriptChannel('App', onMessageReceived: ...)` on pages loading untrusted URLs", "Any page can call native code"),
               ("`loadRequest(Uri.parse(deepLinkUrl))` with JavaScript unrestricted", "Attacker page runs inside the app"),
               ("No `NavigationDelegate` restricting navigation", "Untrusted origins reach JS channels")],
        trace=["Trace URLs loaded into WebViews from deep links, push payloads and API data.",
               "List every JS channel/handler and what it can do (tokens, payments, file access)."],
        safe=["Passing data as JSON with `jsonEncode` into a fixed script (`runJavaScript('show(${jsonEncode(msg)})')`); JS channels only on trusted, allow-listed origins enforced in `NavigationDelegate`; JavaScript disabled when not needed."],
        misses=["Channel handlers that trust `message.message` without checking the current page origin.",
                "Third-party content (ads, embedded iframes) inside a WebView with channels."],
        exploit=["A deep link opens `https://attacker.example/` in the in-app WebView; the page calls `App.postMessage('getToken')` and the handler returns the session token."],
        fix='''
await controller.runJavaScript('showMessage(${jsonEncode(message)});');

controller
  ..setJavaScriptMode(JavaScriptMode.unrestricted)
  ..setNavigationDelegate(NavigationDelegate(onNavigationRequest: (req) {
      final host = Uri.parse(req.url).host;
      return const {'app.example.com'}.contains(host) ? NavigationDecision.navigate : NavigationDecision.prevent;
    }))
  ..addJavaScriptChannel('App', onMessageReceived: (m) async {
      final url = await controller.currentUrl();
      if (url == null || Uri.parse(url).host != 'app.example.com') return;
      handleTrustedMessage(m.message);
    });
''',
        test='''
test('message is passed as a JSON string literal, not as code', () {
  const payload = '"); stealToken(); ("';
  expect(buildShowScript(payload), 'showMessage(${jsonEncode(payload)});');
});
''',
    ),
    "xss": dict(
        libs="`webview_flutter` `loadHtmlString`, `flutter_html`, `flutter_widget_from_html`, Flutter web `dart:html`/`package:web` (`innerHtml`, `setInnerHtml`), `HtmlElementView`, server-side HTML rendering in shelf",
        grep=[r"loadHtmlString\(", r"innerHtml\s*=|setInnerHtml\(|NodeValidator|NodeTreeSanitizer\.trusted", r"Html\(\s*data:|HtmlWidget\(", r"HtmlElementView|platformViewRegistry", r"Response\.ok\([^)]*<[a-z]"],
        sinks=[("`controller.loadHtmlString('<p>$userText</p>')`", "HTML injection into a WebView (with JS enabled → script)"),
               ("Flutter web `element.innerHtml = x`, `setInnerHtml(x, treeSanitizer: NodeTreeSanitizer.trusted)`", "DOM XSS"),
               ("`flutter_html`/`HtmlWidget` rendering untrusted HTML with custom renderers or WebView fallbacks", "Script or link injection depending on configuration"),
               ("shelf `Response.ok('<p>$x</p>', headers: {'content-type': 'text/html'})`", "Reflected XSS on the server")],
        trace=["Trace untrusted text into HTML strings and WebViews."],
        safe=["Rendering text with Flutter `Text` widgets (no HTML parsing); `htmlEscape.convert(x)` from `dart:convert` before building HTML; Flutter web default `setInnerHtml` sanitizer (without `trusted`)."],
        misses=["`url_launcher`/link taps in rendered HTML opening `javascript:` or custom schemes."],
        fix='''
import 'dart:convert' show htmlEscape;
await controller.loadHtmlString('<p>${htmlEscape.convert(userText)}</p>');
// Prefer native widgets
Text(userText);
''',
        test='''
test('user text is escaped before loading', () {
  final html = buildHtml('<img src=x onerror=alert(1)>');
  expect(html.contains('<img'), isFalse);
});
''',
    ),
    "path": dict(
        libs="`dart:io` `File`/`Directory`, `path` package, `path_provider`, `archive` package, `file_picker`, server-side static handlers (`shelf_static`)",
        grep=[r"File\(\s*.\$|File\(\s*[a-zA-Z_]+\s*\)|File\(p\.join\(", r"Directory\(\s*.\$|\.delete\(|\.rename\(", r"ZipDecoder\(\)|extractArchiveToDisk|ArchiveFile|\.name\b", r"createStaticHandler|shelf_static"],
        sinks=[("`File('${dir.path}/$name')` with `name` from a deep link, server or archive", "Traversal"),
               ("`p.join(dir, user)`", "Absolute `user` replaces `dir`; `..` escapes"),
               ("`archive` extraction writing `file.name` (`extractArchiveToDisk`, manual loops)", "Zip-slip (check package version)"),
               ("Server `createStaticHandler` with symlinks followed", "Escape via symlinks")],
        trace=["Trace file names from deep links, downloads, sync APIs and archives."],
        safe=["`p.isWithin(base, p.normalize(p.join(base, name)))`; generated file names; `shelf_static` defaults (`serveFilesOutsidePath: false`)."],
        misses=["Downloaded file names from `Content-Disposition` headers used directly."],
        fix='''
import 'package:path/path.dart' as p;
String safePath(String base, String name) {
  final full = p.normalize(p.join(base, name));
  if (!p.isWithin(base, full)) throw ArgumentError('bad path');
  return full;
}
''',
        test='''
test('safePath rejects traversal', () {
  expect(() => safePath('/data/app', '../../etc/passwd'), throwsArgumentError);
  expect(() => safePath('/data/app', '/etc/passwd'), throwsArgumentError);
});
''',
    ),
    "ssrf": dict(
        libs="`http`, `dio`, `dart:io` `HttpClient` — mainly in server-side Dart, or apps that fetch user-supplied URLs (link previews, image loaders) inside corporate networks",
        grep=[r"http\.(get|post|read)\(\s*Uri\.parse\(", r"dio\.(get|post|request|download)\(", r"HttpClient\(\)\.(getUrl|openUrl)\(", r"Uri\.parse\(\s*[a-zA-Z_]", r"followRedirects|maxRedirects"],
        sinks=[("Server-side `http.get(Uri.parse(userUrl))`", "Attacker destination"),
               ("`dio.download(userUrl, path)`", "Fetch + file write"),
               ("Link preview features fetching arbitrary URLs from the device on internal Wi-Fi", "Device-side internal network probing")],
        trace=["For server code, trace URLs from requests; for apps, check whether a backend fetches URLs on the app's behalf (review that backend too)."],
        safe=["Host allow-lists on `Uri.parse`; https only; redirects disabled (`followRedirects: false`); IP checks after `InternetAddress.lookup` on the server."],
        misses=["Backend proxy endpoints that the app calls with a `url` parameter."],
        fix='''
final u = Uri.parse(userUrl);
if (u.scheme != 'https' || !allowedHosts.contains(u.host)) throw ArgumentError('blocked');
final addrs = await InternetAddress.lookup(u.host);
if (addrs.any((a) => a.isLoopback || a.isLinkLocal || _isPrivate(a))) throw ArgumentError('blocked');
final res = await dio.getUri(u, options: Options(followRedirects: false));
''',
        test='''
test('blocks internal URLs', () async {
  for (final u in ['http://127.0.0.1/', 'https://169.254.169.254/']) {
    expect(() => preview(u), throwsArgumentError);
  }
});
''',
    ),
    "redirect": dict(
        title="Unsafe deep-link navigation and URL launching", slug="deep-link-navigation",
        what="Deep links and server data decide where the app navigates or which URL it opens. Without checks, attackers can open sensitive screens with pre-filled data, launch `javascript:`/`file:`/custom schemes, open attacker pages in WebViews, or bounce OAuth flows to their own app.",
        libs="`go_router`, `auto_route`, `Navigator`, `app_links`/`uni_links`, `url_launcher`, `flutter_custom_tabs`, OAuth packages (`flutter_appauth`)",
        grep=[r"launchUrl\(|launchUrlString\(|launch\(", r"context\.(go|push)\(\s*[a-zA-Z_]|GoRouter\(|redirect:", r"uriLinkStream|getInitialLink|AppLinks\(\)", r"Navigator\.(pushNamed|push)\(", r"redirectUrl|callbackUrlScheme"],
        sinks=[("`launchUrl(Uri.parse(param))`", "Opens any scheme (`javascript:`, `file:`, `intent:`, other apps)"),
               ("`context.go(deepLink.queryParameters['next']!)`", "Navigation to arbitrary routes"),
               ("Deep-link routes that perform actions (transfer, delete, change email) on open", "Actions without user confirmation"),
               ("OAuth redirect via a custom scheme without PKCE", "Code interception by another app")],
        trace=["List every route reachable from a deep link and what it does on open.",
               "Trace URL parameters into `launchUrl`, `go`/`push` and WebViews."],
        safe=["Route allow-lists in `GoRouter.redirect`; scheme allow-lists (`https`, `mailto`) before `launchUrl`; confirmation screens and re-authentication for sensitive actions; App Links/Universal Links with verified domains; PKCE for OAuth."],
        misses=["Deep links bypassing the auth guard because `redirect` only runs for in-app navigation in some router setups."],
        exploit=["`myapp://pay?to=attacker&amount=1000` opens a pre-filled payment screen with a single tap to confirm.",
                 "`myapp://open?url=javascript:...` passed to `launchUrl`."],
        fix='''
Future<void> safeLaunch(String raw) async {
  final u = Uri.tryParse(raw);
  if (u == null || !(u.scheme == 'https' || u.scheme == 'mailto')) return;
  await launchUrl(u, mode: LaunchMode.externalApplication);
}

final router = GoRouter(
  redirect: (context, state) {
    final loggedIn = auth.isLoggedIn;
    if (!loggedIn && state.matchedLocation != '/login') return '/login';
    if (!allowedDeepLinkRoutes.contains(state.matchedLocation)) return '/';
    return null;
  },
  routes: [...],
);
''',
        test='''
test('safeLaunch ignores dangerous schemes', () async {
  for (final u in ['javascript:alert(1)', 'file:///etc/hosts', 'intent://x']) {
    await safeLaunch(u);
    verifyNever(() => launcher.launchUrl(any()));
  }
});
''',
    ),
    "upload": dict(
        libs="`image_picker`, `file_picker`, `dio` `FormData`/`MultipartFile`, `http.MultipartRequest`, server-side `shelf_multipart`, `mime`",
        grep=[r"MultipartFile\.(fromFile|fromBytes|fromPath)\(|MultipartRequest\(", r"filename:", r"ImagePicker|FilePicker", r"shelf_multipart|MimeMultipartTransformer", r"lookupMimeType\("],
        sinks=[("App-side checks (extension, size) as the only control", "Attackers bypass the app and call the API directly"),
               ("Server-side Dart writing uploads with the client filename", "Traversal and type issues"),
               ("Uploads of photos with EXIF location left in", "Privacy leak (OWASP Mobile M6)")],
        trace=["Identify the backend that receives uploads and review it with that language's upload skill; in the app, check metadata stripping and what is sent."],
        safe=["Server-side validation (type, size, name) on the backend; EXIF stripping before upload where privacy matters."],
        misses=["Pre-signed upload URLs issued to the app without content-type/size conditions."],
        fix='''
// App: strip metadata and resize before upload (e.g. with package:image)
final img = decodeImage(bytes)!;
final clean = encodeJpg(copyResize(img, width: 1600)); // re-encoding drops EXIF
await dio.post('/upload', data: FormData.fromMap({'file': MultipartFile.fromBytes(clean, filename: 'photo.jpg')}));
// Server: validate again; never trust the client
''',
        test='''
test('uploaded image has no EXIF', () async {
  final out = await prepareUpload(sampleJpegWithGps);
  expect(readExif(out).containsKey('GPSLatitude'), isFalse);
});
''',
    ),
    "crypto": dict(
        libs="`dart:math` `Random`, `crypto` package (hashes/HMAC only), `cryptography`, `pointycastle`, `encrypt`, `local_auth`, `dart_jsonwebtoken`",
        grep=[r"Random\(\)|Random\(\s*\d", r"md5\.convert|sha1\.convert|sha256\.convert\(utf8\.encode\(\s*(password|pin)", r"AESMode\.ecb|ECBBlockCipher|IV\.fromLength\(\s*16\s*\)|IV\.fromUtf8\(", r"Key\.fromUtf8\(|Key\.fromBase64\(\s*.[A-Za-z0-9+/=]{16,}", r"local_auth|authenticate\(", r"==\s*(signature|mac|hmac|token)"],
        sinks=[("`Random()` for tokens, nonces, OTPs", "Not a CSPRNG"),
               ("`sha256.convert(password)` for local PIN/password storage", "Fast hash"),
               ("`encrypt` `AES(key, mode: AESMode.ecb)`, `IV.fromLength(16)` (all zeros in some versions), `IV.fromUtf8('static')`", "Weak modes, static IVs"),
               ("`Key.fromUtf8('hard-coded-key')`", "Key in the app binary"),
               ("`local_auth.authenticate()` result used as the only gate", "Bypassable on rooted/jailbroken devices; see the mobile Keystore skill"),
               ("`==` on MACs", "Timing leak")],
        trace=["Find each RNG, hash, cipher and key source; check whether keys live in secure storage."],
        safe=["`Random.secure()`; `cryptography` `AesGcm`/`Xchacha20` with random nonces; `Argon2id`/`Pbkdf2` from `cryptography` for PIN-derived keys; keys generated per device and stored in `flutter_secure_storage`; server-side verification for anything security-relevant."],
        misses=["Client-side encryption giving a false sense of security for data the server could protect."],
        fix='''
final rng = Random.secure();
final bytes = List<int>.generate(32, (_) => rng.nextInt(256));
final algorithm = AesGcm.with256bits();
final secretKey = await algorithm.newSecretKey();          // store via flutter_secure_storage
final box = await algorithm.encrypt(utf8.encode(plain), secretKey: secretKey); // random nonce
''',
        test='''
test('tokens are unique and full length', () {
  final seen = <String>{};
  for (var i = 0; i < 10000; i++) {
    final t = newToken();
    expect(t.length, greaterThanOrEqualTo(43));
    expect(seen.add(t), isTrue);
  }
});
''',
    ),
    "tls": dict(
        libs="`dart:io` `HttpClient`/`SecurityContext`, `dio` (`IOHttpClientAdapter`), `http` (`IOClient`), certificate pinning packages, Android `network_security_config.xml`, iOS `Info.plist` ATS",
        grep=[r"badCertificateCallback", r"onHttpClientCreate|createHttpClient|IOHttpClientAdapter", r"SecurityContext\(|setTrustedCertificatesBytes", r"cleartextTrafficPermitted|usesCleartextTraffic|NSAllowsArbitraryLoads", r"Uri\.parse\(\s*.http://|baseUrl:\s*.http://"],
        sinks=[("`HttpClient()..badCertificateCallback = (_, __, ___) => true`", "Accepts any certificate"),
               ("Dio `IOHttpClientAdapter(createHttpClient: ...)` with a trust-all callback", "Same"),
               ("`android:usesCleartextTraffic=\"true\"`, `cleartextTrafficPermitted`, iOS `NSAllowsArbitraryLoads`", "Cleartext allowed (platform config in `android/`, `ios/`)"),
               ("`http://` base URLs", "Cleartext")],
        trace=["Check `kDebugMode`/flavor gating and whether release builds include the callback."],
        safe=["`SecurityContext(withTrustedRoots: true)` plus an internal CA; pinning that adds to (not replaces) default validation; HTTPS-only base URLs."],
        misses=["Callbacks added for proxy debugging (Charles/mitmproxy) and left in release builds."],
        fix='''
final ctx = SecurityContext(withTrustedRoots: true);
// optional: ctx.setTrustedCertificatesBytes(internalCaPem);
final client = HttpClient(context: ctx); // no badCertificateCallback
dio.httpClientAdapter = IOHttpClientAdapter(createHttpClient: () => HttpClient(context: ctx));
''',
        test='''
test('client rejects self-signed certificates', () async {
  expect(() => apiClient().get('https://self-signed.badssl.com/'), throwsA(isA<HandshakeException>()));
});
''',
    ),
    "secrets": dict(
        libs="`--dart-define`/`--dart-define-from-file`, `flutter_dotenv` (`.env` bundled as an asset), `envied`, `firebase_options.dart`, `google-services.json`, `GoogleService-Info.plist`",
        grep=[r"(?i)(api_?key|secret|token|password)\s*=\s*.[A-Za-z0-9_\-]{16,}", r"String\.fromEnvironment\(", r"flutter_dotenv|dotenv\.(env|load)", r"@Envied|@EnviedField", r"sk_live_|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----"],
        sinks=[("Constants holding secret API keys", "Extracted from the APK/IPA in minutes"),
               ("`String.fromEnvironment('KEY')` / `--dart-define`", "Compiled into the binary (still public)"),
               ("`flutter_dotenv` `.env` listed under `assets:`", "Shipped as a readable asset"),
               ("`envied` with `obfuscate: true`", "Obfuscation, not protection"),
               ("Third-party *secret* keys (payment, email, AI APIs) in the app", "Account abuse")],
        trace=["Classify each value: public identifier designed for clients (Firebase API key, Maps key restricted by package/bundle ID) vs. a real secret."],
        safe=["Public, restricted identifiers; secrets kept on a backend that the app calls with user authentication."],
        misses=["Firebase/Supabase keys paired with permissive security rules (fix the rules).",
                "Keys in git history or CI logs."],
        fix='''
// Before: const stripeSecret = 'sk_live_...';
// After: the app calls your backend, which holds the secret
final res = await dio.post('/payments/intent', data: {'amount': amount}, options: Options(headers: {'Authorization': 'Bearer $userToken'}));
''',
        test='''
test('no secret key patterns in lib/', () {
  final hits = Directory('lib').listSync(recursive: true).whereType<File>()
      .where((f) => RegExp(r'sk_live_|AKIA[0-9A-Z]{16}').hasMatch(f.readAsStringSync()));
  expect(hits, isEmpty);
});
''',
    ),
    "logs": dict(
        libs="`print`, `debugPrint`, `dart:developer` `log`, `logger`/`logging` packages, Dio `LogInterceptor`, Crashlytics/Sentry, analytics SDKs",
        grep=[r"\bprint\(|debugPrint\(|log\(", r"LogInterceptor\(", r"(print|debugPrint|log|logger\.[a-z]+)\(.*(token|password|pin|otp|card|Authorization)", r"FirebaseCrashlytics\.instance\.(log|setCustomKey)|Sentry\.(captureMessage|addBreadcrumb)", r"FirebaseAnalytics\.instance\.logEvent\("],
        sinks=[("`print`/`debugPrint` of tokens, OTPs, card data", "Visible in device logs (`adb logcat`, Console.app) even in release builds"),
               ("Dio `LogInterceptor(requestHeader: true, requestBody: true, responseBody: true)` in release", "Headers and bodies in logs"),
               ("Crashlytics/Sentry breadcrumbs with PII or tokens", "Data sent to third parties"),
               ("Analytics events carrying PII", "Privacy (OWASP Mobile M6)")],
        trace=["Check `kReleaseMode`/`kDebugMode` gating around logging and interceptors."],
        safe=["Logging wrapped in `if (kDebugMode)`; release builds overriding `debugPrint`; interceptors added only in debug; redaction before crash reporting."],
        misses=["`print` in background isolates and plugins.",
                "Error widgets showing exception text with server responses to users."],
        fix='''
if (kDebugMode) {
  dio.interceptors.add(LogInterceptor(requestHeader: false, requestBody: false));
}
void main() {
  if (kReleaseMode) debugPrint = (String? message, {int? wrapWidth}) {};
  runApp(const App());
}
''',
        test='''
test('auth repository does not print tokens', () async {
  final printed = <String>[];
  await runZoned(() => authRepo.login('a', 'S3cret-Test-Value'),
      zoneSpecification: ZoneSpecification(print: (_, __, ___, line) => printed.add(line)));
  expect(printed.join('\\n').contains('S3cret-Test-Value'), isFalse);
});
''',
    ),
    "dos": dict(
        libs="`RegExp` (backtracking engine), JSON decoding of large responses, image decoding, server-side request handling (shelf)",
        grep=[r"RegExp\(\s*[a-zA-Z_]", r"RegExp\(r?.[^)]*(\([^)]*[+*]\)[+*]|\.\*[^)]*\.\*)", r"jsonDecode\(|json\.decode\(", r"readAsString\(\)|readAsBytes\(\)", r"Image\.memory\(|decodeImage\("],
        sinks=[("`RegExp(userPattern)`", "User-controlled pattern"),
               ("Backtracking patterns on user input (email/URL validators)", "UI jank or ANR on the device; CPU on servers"),
               ("`jsonDecode` of huge responses on the UI isolate", "Freezes the app (use `compute`/isolates)"),
               ("Server `request.readAsString()` without size limits", "Memory exhaustion"),
               ("Decoding very large images from untrusted sources", "Out-of-memory crashes")],
        trace=["Check input length caps before regex and where heavy work runs (UI isolate vs background)."],
        safe=["Length caps before matching; simple non-nested patterns; `compute()` for heavy decoding; server body limits."],
        misses=["OTP/SMS endpoints the app calls without server-side rate limits (review the backend)."],
        fix='''
final email = RegExp(r'^[^@\\s]{1,64}@[^@\\s]{1,255}$');
bool isEmail(String s) => s.length <= 320 && email.hasMatch(s);
final data = await compute(jsonDecode, body); // off the UI isolate
''',
        test='''
test('email check is fast on hostile input', () {
  final sw = Stopwatch()..start();
  isEmail('a' * 50000 + '!');
  expect(sw.elapsedMilliseconds, lessThan(50));
});
''',
    ),
}
