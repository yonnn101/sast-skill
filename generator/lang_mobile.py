LANG = dict(
    rulesets=['p/default', 'p/kotlin', 'p/java', 'p/swift', 'p/secrets'], maturity='Mixed', semgrep_langs=['kotlin', 'java', 'swift'],
    slug="mobile", folder="mobile-android-ios", name="Mobile (Android/iOS native)", fence="kotlin",
    scope="Android (Kotlin/Java, manifest and resources), iOS (Swift/Objective-C, Info.plist and entitlements) and the native layers of cross-platform apps (Flutter, React Native)",
    manifests="`AndroidManifest.xml`, `build.gradle(.kts)`, `res/xml/*` (network security, backup rules, file provider paths), `Info.plist`, `*.entitlements`, `Podfile.lock`/`Package.resolved`",
    entry_points="exported activities, services, broadcast receivers and content providers, intent filters and App Links, iOS URL schemes, Universal Links, app extensions, push notification handlers, WebView bridges, pasteboard and file-sharing handlers",
    sources="`intent.data`, `intent.extras`, `getIntent()`, deep-link URIs, content provider queries (`uri`, `selection`, `projection`), broadcast extras, `UIApplication open url`, `NSUserActivity` for Universal Links, pasteboard, push payloads, files shared into the app, WebView `postMessage`/JavaScript interface calls",
    tools="MobSF (static analysis of APK/IPA), `semgrep --config p/kotlin --config p/java --config p/swift` (or Opengrep), CodeQL for Java/Kotlin and Swift, Android Lint security checks, `apkleaks`/`jadx` for reviewing built APKs, OWASP MASVS/MASTG test cases",
    test="Android instrumented tests (Espresso, `adb shell am start` checks) or XCTest/XCUITest",
    glob="-g '*.{kt,java,swift,m,mm,xml,plist,entitlements}' -g '!**/test/**' -g '!**/androidTest/**' -g '!Pods/**' -g '!build/**'",
    skipped={
        "cmdi": "Rare in mobile apps; review `Runtime.exec`/`ProcessBuilder` with the Java/Kotlin skill.",
        "xss": "Covered by the WebView skill in this folder.",
        "redirect": "Covered by the deep links skill in this folder.",
        "upload": "Review the backend that receives uploads with that language's skill.",
        "codei": "Covered by the WebView skill (JavaScript bridges) in this folder.",
        "deser": "Review `Parcelable`/`Serializable` extras and `NSKeyedUnarchiver` with the agnostic deserialization skill (use `unarchivedObject(ofClass:from:)` with secure coding on iOS).",
        "ssrf": "Review backends; on-device fetches of user URLs belong to the WebView and deep links skills.",
        "xxe": "Rare on-device; use the Java/Kotlin skill for XML parsing in Android code.",
        "dos": "Use the language-specific skill (Java/Kotlin, Dart) for regex and resource limits.",
        "protopoll": "Not applicable.",
    },
)

ITEMS = {
    "storage": dict(
        libs="Android `SharedPreferences`, `EncryptedSharedPreferences`/Jetpack Security (deprecated in 2025; check status), DataStore, Room/SQLite, SQLCipher, external storage, `allowBackup`/`dataExtractionRules`; iOS `UserDefaults`, Keychain, Core Data, file protection classes, `NSURLCache`",
        grep=[r"getSharedPreferences\(|PreferenceManager|edit\(\)\.put(String|Boolean|Int)", r"EncryptedSharedPreferences|MasterKey|DataStore", r"getExternalStorage|Environment\.getExternalStorageDirectory|MODE_WORLD_(READABLE|WRITEABLE)", r"android:allowBackup=\"true\"|dataExtractionRules|fullBackupContent", r"UserDefaults\.standard\.set\(|NSUserDefaults", r"kSecAttrAccessible(Always|AfterFirstUnlock\b)|NSFileProtectionNone|\.noFileProtection"],
        sinks=[("`SharedPreferences`/`UserDefaults` storing tokens, PINs, keys or PII", "Plaintext and included in backups"),
               ("External/shared storage, `MODE_WORLD_READABLE`", "Readable by other apps"),
               ("`android:allowBackup=\"true\"` without exclusion rules", "App data copied to cloud/ADB backups"),
               ("Room/Core Data/SQLite databases with sensitive rows, unencrypted", "Plaintext on disk"),
               ("Keychain items with `kSecAttrAccessibleAlways` or without `ThisDeviceOnly`", "Weak protection, migrates to other devices"),
               ("Files with `NSFileProtectionNone`", "Readable while the device is locked"),
               ("HTTP caches (`NSURLCache`, OkHttp cache) of sensitive responses", "Plaintext responses on disk")],
        trace=["List everything the app writes to disk and classify it.",
               "Check logout and account-switch flows clear tokens, caches and databases."],
        safe=["Android Keystore-backed encryption (Tink, or key in Keystore + AES-GCM) for secrets; iOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or `AfterFirstUnlockThisDeviceOnly` for background use); `allowBackup=\"false\"` or explicit exclusion rules; `Cache-Control: no-store` for sensitive responses."],
        misses=["WebView storage (cookies, localStorage) holding session tokens.",
                "Keyboard caches and autofill on sensitive fields (`inputType=textNoSuggestions`, `autocorrectionType = .no`, `isSecureTextEntry`).",
                "Screenshots in the app switcher (`FLAG_SECURE`, blur on `applicationWillResignActive`)."],
        fix='''
// Android: key in Keystore, data encrypted with AES-GCM (Tink shown)
AeadConfig.register()
val handle = AndroidKeysetManager.Builder()
    .withSharedPref(context, "keyset", "keyset_prefs")
    .withKeyTemplate(KeyTemplates.get("AES256_GCM"))
    .withMasterKeyUri("android-keystore://app_master_key")
    .build().keysetHandle
val aead = handle.getPrimitive(Aead::class.java)
val ct = aead.encrypt(token.toByteArray(), "refresh_token".toByteArray())

// iOS (Swift)
// let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
//     kSecAttrAccount as String: "refresh_token",
//     kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
//     kSecValueData as String: Data(token.utf8)]
// SecItemAdd(q as CFDictionary, nil)
''',
        test='''
@Test
fun tokenIsNotStoredInPlainPrefs() {
    authRepo.saveSession(fakeSession)
    val prefs = context.getSharedPreferences("app", Context.MODE_PRIVATE)
    assertFalse(prefs.all.values.any { it.toString().contains(fakeSession.refreshToken) })
}
''',
    ),
    "ipc": dict(
        libs="Android activities, services, receivers, content providers, `PendingIntent`, `FileProvider`; iOS URL schemes, app extensions, `UIPasteboard`, app groups",
        grep=[r"android:exported=\"true\"", r"<intent-filter", r"<provider[^>]*android:exported=\"true\"|grantUriPermissions", r"PendingIntent\.get(Activity|Service|Broadcast)\(|FLAG_MUTABLE", r"sendBroadcast\(|sendOrderedBroadcast\(|registerReceiver\(", r"getParcelableExtra|getSerializableExtra|intent\.getStringExtra", r"UIPasteboard\.general|CFBundleURLSchemes"],
        sinks=[("`android:exported=\"true\"` (or an intent filter) on components without `android:permission`", "Any app can start or bind them"),
               ("Exported content providers / `grantUriPermissions` with broad paths", "Other apps read app data"),
               ("Activities acting on extras (skip login, open URLs, forward intents)", "Intent redirection / auth bypass"),
               ("Implicit intents/broadcasts with sensitive extras", "Intercepted by other apps"),
               ("`PendingIntent` with `FLAG_MUTABLE` and an implicit base intent", "Hijacked to act with the app's identity"),
               ("`registerReceiver` without `RECEIVER_NOT_EXPORTED` (Android 14+ requires a flag)", "Exported dynamic receivers"),
               ("iOS general pasteboard for OTPs/tokens", "Readable by other apps")],
        trace=["List every exported component from the merged manifest (`build/intermediates/merged_manifests`), including those added by libraries.",
               "For each, trace extras and data URIs into actions, navigation and file access."],
        safe=["`android:exported=\"false\"` unless required; signature-level `android:permission`; explicit intents; `PendingIntent.FLAG_IMMUTABLE`; `FileProvider` with narrow `paths.xml`; iOS Universal Links instead of custom schemes for sensitive flows; local-only pasteboard items with expiry."],
        misses=["Intent redirection: an exported activity that calls `startActivity(intent.getParcelableExtra(\"next\"))`.",
                "Library-provided exported components in the merged manifest."],
        fix='''
<!-- AndroidManifest.xml -->
<activity android:name=".TransferActivity" android:exported="false" />
<provider android:name="androidx.core.content.FileProvider"
    android:authorities="${applicationId}.files" android:exported="false" android:grantUriPermissions="true">
    <meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/file_paths" />
</provider>

// Kotlin
val pi = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
ContextCompat.registerReceiver(ctx, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
''',
        test='''
@Test
fun transferActivityIsNotExported() {
    val info = context.packageManager.getActivityInfo(ComponentName(context, TransferActivity::class.java), 0)
    assertFalse(info.exported)
}
''',
    ),
    "webview": dict(
        libs="Android `WebView`/`WebSettings`/`WebViewClient`/`addJavascriptInterface`; iOS `WKWebView`/`WKScriptMessageHandler`/`WKUserContentController`; React Native WebView; Flutter WebView plugins",
        grep=[r"setJavaScriptEnabled\(true\)|javaScriptEnabled\s*=\s*true", r"addJavascriptInterface\(|@JavascriptInterface", r"setAllowFileAccess(FromFileURLs)?\(true\)|setAllowUniversalAccessFromFileURLs\(true\)|allowFileAccess\s*=\s*true", r"setMixedContentMode\(.*ALWAYS_ALLOW|onReceivedSslError", r"loadUrl\(|loadData(WithBaseURL)?\(|evaluateJavascript\(", r"WKScriptMessageHandler|addScriptMessageHandler|evaluateJavaScript\(|allowFileAccessFromFileURLs"],
        sinks=[("`loadUrl(intent.data.toString())`", "Attacker page in the app's WebView"),
               ("`addJavascriptInterface(obj, \"App\")` / `WKScriptMessageHandler` on untrusted content", "Web content calls native code"),
               ("`setAllowFileAccess(true)`, `setAllowUniversalAccessFromFileURLs(true)`", "Local file theft"),
               ("`onReceivedSslError { handler.proceed() }`", "TLS bypass"),
               ("`evaluateJavascript(\"f('$x')\")`", "Script injection"),
               ("Mixed content allowed", "Network attackers inject script")],
        trace=["List every WebView, what it loads (and from where), and which bridges it exposes."],
        safe=["Loading only allow-listed HTTPS origins enforced in `shouldOverrideUrlLoading`/`decidePolicyFor`; bridges registered only for trusted origins (check origin in the handler); file access off; `WebViewAssetLoader` for local content; data passed with JSON encoding."],
        misses=["Bridges exposed to iframes or third-party scripts on a trusted page.",
                "Custom tabs/SFSafariViewController preferred for third-party content but WebView used instead."],
        fix='''
webView.settings.apply {
    javaScriptEnabled = true
    allowFileAccess = false
    allowContentAccess = false
    mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
}
webView.webViewClient = object : WebViewClientCompat() {
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
        request.url.host != "app.example.com" || request.url.scheme != "https"
}
// Bridge only for the trusted origin (androidx.webkit)
WebViewCompat.addWebMessageListener(webView, "App", setOf("https://app.example.com")) { _, msg, _, _, _ -> handle(msg.data) }
''',
        test='''
@Test
fun webViewRejectsUntrustedOrigin() {
    launchDeepLink("myapp://open?url=https://attacker.example/")
    onWebView().check(webMatches(getCurrentUrl(), not(containsString("attacker.example"))))
}
''',
    ),
    "deeplink": dict(
        libs="Android intent filters, App Links (`autoVerify`, `assetlinks.json`), Navigation component deep links; iOS URL schemes, Universal Links (`apple-app-site-association`), `onOpenURL`, SceneDelegate; OAuth (AppAuth)",
        grep=[r"<data android:scheme=|android:autoVerify", r"intent\.data|getQueryParameter\(|uri\.getQueryParameter", r"navDeepLink|deepLink\s*\{|<deepLink", r"CFBundleURLSchemes|applinks:|onOpenURL|application\(_:open:|continue userActivity", r"redirect_uri|redirectUri|AuthorizationRequest"],
        sinks=[("Custom schemes (`myapp://`) handling sensitive flows", "Any app can register the same scheme"),
               ("Handlers performing actions on open (payments, account changes)", "One-tap attacks"),
               ("Parameters used as URLs, file paths or WebView content", "Open redirect, file access, XSS in WebViews"),
               ("App Links without `autoVerify` / unverified domains", "Links can be claimed by other apps"),
               ("OAuth via custom schemes without PKCE", "Authorization code interception")],
        trace=["List every handled scheme/host/path and what each handler does with parameters."],
        safe=["Verified App Links / Universal Links for sensitive flows; parameters validated against allow-lists; confirmation and re-authentication for actions; PKCE for OAuth."],
        misses=["Deep links reaching screens behind login because the handler bypasses the auth check."],
        fix='''
override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    val uri = intent.data ?: return
    if (uri.scheme != "https" || uri.host != "app.example.com") return
    when (uri.path) {
        "/pay" -> showPaymentConfirmation(PaymentRequest.parse(uri)) // never auto-execute
        else -> openHome()
    }
}
''',
        test='''
@Test
fun payDeepLinkRequiresConfirmation() {
    launchDeepLink("https://app.example.com/pay?to=x&amount=1000")
    onView(withId(R.id.confirm_button)).check(matches(isDisplayed()))
    verify(paymentService, never()).execute(any())
}
''',
    ),
    "keystore": dict(
        libs="Android Keystore (`KeyGenParameterSpec`), `BiometricPrompt` with `CryptoObject`, Tink; iOS Keychain, Secure Enclave (`SecKeyCreateRandomKey`), `LocalAuthentication` (`LAContext`), `SecAccessControl`",
        grep=[r"KeyGenParameterSpec|KeyStore\.getInstance\(\"AndroidKeyStore\"\)", r"BiometricPrompt|authenticate\(\s*promptInfo\s*\)|CryptoObject", r"setUserAuthenticationRequired|setInvalidatedByBiometricEnrollment", r"LAContext|evaluatePolicy\(", r"SecAccessControlCreateWithFlags|kSecAttrTokenIDSecureEnclave", r"SecretKeySpec\(\s*\"|\.toByteArray\(\)\s*,\s*\"AES\""],
        sinks=[("`BiometricPrompt.authenticate(promptInfo)` without a `CryptoObject`", "Success is just a callback; hookable on rooted devices"),
               ("iOS `LAContext.evaluatePolicy` result used as the only gate", "Same"),
               ("`SecretKeySpec(\"hardcoded\".toByteArray(), \"AES\")`", "Key in the binary"),
               ("Keys generated outside Keystore/Keychain and stored in files/prefs", "Extractable"),
               ("`KeyGenParameterSpec` without `setUserAuthenticationRequired` for keys meant to be biometric-bound", "Not actually bound")],
        trace=["For each local-auth prompt, find what is unlocked: a key operation, or just a boolean."],
        safe=["Biometric prompt with a `CryptoObject` whose key requires user authentication; iOS Keychain items with `SecAccessControl` (`.biometryCurrentSet`) so the OS releases the secret only after authentication; keys generated in Keystore/Secure Enclave."],
        misses=["Fallback paths (\"use PIN\") that skip the cryptographic binding."],
        fix='''
val spec = KeyGenParameterSpec.Builder("vault_key", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setUserAuthenticationRequired(true)
    .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
    .setInvalidatedByBiometricEnrollment(true)
    .build()
KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, loadKey("vault_key")) }
biometricPrompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher)) // use result.cryptoObject.cipher
''',
        test='''
@Test
fun vaultKeyRequiresUserAuth() {
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val key = ks.getKey("vault_key", null) as SecretKey
    val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java) as KeyInfo
    assertTrue(info.isUserAuthenticationRequired)
}
''',
    ),
    "tls": dict(
        libs="Android `network_security_config.xml`, `usesCleartextTraffic`, OkHttp `CertificatePinner`, custom `TrustManager`s; iOS App Transport Security (`NSAppTransportSecurity`), `URLSessionDelegate` trust evaluation, TrustKit",
        grep=[r"cleartextTrafficPermitted=\"true\"|usesCleartextTraffic=\"true\"", r"<certificates src=\"user\"", r"X509TrustManager|checkServerTrusted|HostnameVerifier", r"onReceivedSslError|handler\.proceed\(\)", r"NSAllowsArbitraryLoads|NSExceptionAllowsInsecureHTTPLoads|NSExceptionMinimumTLSVersion", r"didReceive challenge|serverTrust|URLCredential\(trust:"],
        sinks=[("`cleartextTrafficPermitted=\"true\"` (base config) or `usesCleartextTraffic=\"true\"`", "Plain HTTP allowed"),
               ("`<certificates src=\"user\"/>` in release configs", "User-installed CAs trusted (MITM proxies)"),
               ("Trust-all `X509TrustManager`, permissive `HostnameVerifier`", "No validation"),
               ("WebView `onReceivedSslError { handler.proceed() }`", "TLS errors ignored"),
               ("iOS `NSAllowsArbitraryLoads = YES`", "ATS disabled"),
               ("`URLSessionDelegate` accepting `serverTrust` without evaluation", "No validation")],
        trace=["Check debug vs release overlays (`<debug-overrides>`, build-type manifests, xcconfig)."],
        safe=["Default Network Security Config (no cleartext, system CAs only) with `<debug-overrides>` for development; pinning that adds to default validation with backup pins; ATS on, with narrowly scoped exceptions."],
        misses=["Third-party SDKs bundling their own insecure HTTP clients."],
        fix='''
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors><certificates src="system" /></trust-anchors>
    </base-config>
    <debug-overrides>
        <trust-anchors><certificates src="user" /></trust-anchors>
    </debug-overrides>
</network-security-config>
''',
        test='''
@Test
fun cleartextIsBlocked() {
    assertFalse(NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted("api.example.com"))
}
''',
    ),
    "secrets": dict(
        libs="`BuildConfig` fields, `strings.xml`, `gradle.properties`, `local.properties`, `google-services.json`, iOS `Info.plist`, xcconfig files, bundled config JSON",
        grep=[r"buildConfigField\s*\(?\s*\"String\"\s*,\s*\"[A-Z_]*(KEY|SECRET|TOKEN)", r"<string name=\"[a-z_]*(key|secret|token|password)[a-z_]*\">", r"(?i)(api_?key|secret|token|password)\s*=\s*\"[A-Za-z0-9_\-]{16,}\"", r"sk_live_|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----", r"<key>[A-Za-z]*(Key|Secret|Token)</key>"],
        sinks=[("`buildConfigField` / `strings.xml` / `Info.plist` holding secret keys", "Extractable from the APK/IPA"),
               ("Native libraries (`.so`) or obfuscated strings holding keys", "Still extractable"),
               ("Third-party secret keys (payment, email, AI APIs)", "Account abuse"),
               ("Signing keystores and `keystore.properties` committed", "App impersonation")],
        tools="`gitleaks detect`, `trufflehog git file://.`, `apkleaks -f app-release.apk`, MobSF",
        trace=["Classify each key: client identifier designed to be public and restricted (Maps key restricted by package/bundle ID, Firebase config) vs. real secret."],
        safe=["Public, restricted identifiers; secrets on a backend; per-user tokens issued after authentication; Play Integrity / App Attest to raise abuse cost."],
        misses=["Upload/signing keys in CI logs or committed `local.properties`."],
        fix='''
// Before: buildConfigField("String", "PAYMENT_SECRET", "\\"sk_live_...\\"")
// After: the app requests a short-lived, user-scoped token from your backend
val res = api.createPaymentIntent(amount, authHeader = "Bearer $userToken")
''',
        test='''
@Test
fun buildConfigHasNoSecretKeys() {
    val fields = BuildConfig::class.java.declaredFields.map { it.name }
    assertTrue(fields.none { it.contains("SECRET") })
}
''',
    ),
    "logs": dict(
        title="Sensitive data leaks (logs, clipboard, screenshots, backups)", slug="sensitive-data-leaks",
        libs="Android `Log.*`, Timber, `FLAG_SECURE`, clipboard (`ClipboardManager`), backup rules; iOS `NSLog`/`os_log`/`print`, `UIPasteboard`, app switcher snapshots; crash reporters and analytics SDKs",
        grep=[r"Log\.(v|d|i|w|e)\(|Timber\.(v|d|i|w|e)\(|println\(", r"NSLog\(|os_log\(|print\(", r"FLAG_SECURE|setRecentsScreenshotEnabled|ignoresSafeArea|applicationWillResignActive", r"ClipboardManager|setPrimaryClip|UIPasteboard\.general", r"logEvent\(|setUserProperty\(|Crashlytics|SentrySDK"],
        sinks=[("`Log.d(TAG, \"token=$token\")`, `NSLog(@\"%@\", token)`, `print(token)`", "Readable with `adb logcat`/Console and in bug reports"),
               ("Release builds without stripping debug logs (ProGuard/R8 `assumenosideeffects`)", "Logs ship to production"),
               ("Sensitive screens without `FLAG_SECURE` / snapshot blurring", "Screenshots and app-switcher previews"),
               ("Copying OTPs/tokens/card numbers to the clipboard", "Other apps read the clipboard"),
               ("Analytics/crash SDK events with PII or tokens", "Third-party exposure")],
        trace=["Check release build configuration and SDK data collection settings."],
        safe=["Timber with no tree planted in release; R8 rules removing `Log.d/v`; `os_log` with `privacy: .private`; `FLAG_SECURE` on sensitive screens; clipboard items marked sensitive (`ClipDescription.EXTRA_IS_SENSITIVE`, Android 13+) or avoided."],
        misses=["WebView console messages forwarded to logcat.",
                "Notification content showing OTPs on the lock screen."],
        fix='''
if (BuildConfig.DEBUG) Timber.plant(Timber.DebugTree())     // no logging tree in release
window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
val clip = ClipData.newPlainText("otp", otp).apply {
    description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
}
// proguard-rules.pro
// -assumenosideeffects class android.util.Log { public static *** d(...); public static *** v(...); }
''',
        test='''
@Test
fun paymentScreenIsSecure() {
    val scenario = ActivityScenario.launch(PaymentActivity::class.java)
    scenario.onActivity { assertTrue(it.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0) }
}
''',
    ),
    "path": dict(
        title="File provider and content URI path traversal", slug="file-provider-path-traversal",
        libs="`FileProvider`, custom `ContentProvider.openFile`, `ContentResolver.openInputStream` on shared URIs, `DocumentFile`, `Intent.ACTION_SEND` handlers, iOS document pickers and share extensions",
        grep=[r"openFile\(|openAssetFile\(", r"<root-path|<external-path|<files-path[^>]*path=\"\.\"", r"getLastPathSegment\(|uri\.path|OpenableColumns\.DISPLAY_NAME", r"ACTION_SEND|EXTRA_STREAM", r"File\(\s*(filesDir|cacheDir|context\.filesDir)\s*,\s*[a-z]"],
        sinks=[("Custom `ContentProvider.openFile` building paths from `uri.lastPathSegment`", "Other apps read app-private files via `..%2F`"),
               ("`FileProvider` paths with `<root-path>` or `path=\".\"`", "Exposes too much"),
               ("Copying shared files using `DISPLAY_NAME` as the filename", "Malicious apps overwrite private files (`../shared_prefs/x.xml`)"),
               ("`ACTION_SEND` handlers trusting `EXTRA_STREAM` URIs pointing at the app's own private files", "Confused-deputy file theft")],
        trace=["Trace URI path segments and display names into `File` constructors."],
        safe=["`FileProvider` with narrow paths; canonicalising and checking against the base directory; generated filenames for incoming files; rejecting `file://` URIs and URIs for the app's own authority."],
        misses=["URL-decoded segments (`%2F..%2F`) bypassing checks."],
        fix='''
val name = UUID.randomUUID().toString()             // never DISPLAY_NAME from another app
val dest = File(context.cacheDir, "incoming/$name")
val base = File(context.cacheDir, "incoming").canonicalFile
require(dest.canonicalFile.toPath().startsWith(base.toPath()))
context.contentResolver.openInputStream(uri)?.use { input -> dest.outputStream().use { input.copyTo(it) } }
''',
        test='''
@Test
fun providerRejectsTraversal() {
    val uri = Uri.parse("content://${BuildConfig.APPLICATION_ID}.files/..%2Fshared_prefs%2Fapp.xml")
    assertThrows(SecurityException::class.java) { context.contentResolver.openInputStream(uri) }
}
''',
    ),
    "sqli": dict(
        title="SQL injection in content providers and local databases", slug="content-provider-sql-injection",
        libs="`ContentProvider.query/update/delete`, `SQLiteDatabase.rawQuery/execSQL`, `SQLiteQueryBuilder`, Room `@RawQuery`, iOS SQLite (FMDB, GRDB, raw `sqlite3_*`)",
        grep=[r"rawQuery\(|execSQL\(", r"override fun (query|update|delete)\(|public Cursor query\(", r"SQLiteQueryBuilder|setStrict\(|setProjectionMap\(", r"@RawQuery|SimpleSQLiteQuery\(", r"executeQuery\(|executeUpdate\(|sqlite3_exec\(|String\(format:\s*\"(SELECT|INSERT|UPDATE|DELETE)"],
        sinks=[("Exported provider `query()` passing `selection`/`sortOrder`/`projection` into SQL", "Other apps inject SQL into the app's database"),
               ("`rawQuery(\"... '$x'\")`, `execSQL(\"... $x\")`", "Built SQL"),
               ("Room `@RawQuery` with `SimpleSQLiteQuery(built)`", "Built SQL"),
               ("iOS FMDB `executeQuery(String(format:...))`", "Built SQL")],
        trace=["For exported providers, treat `selection`, `selectionArgs`, `projection` and `sortOrder` as attacker input."],
        safe=["`SQLiteQueryBuilder` with `setStrict(true)`, `setStrictColumns(true)`, `setStrictGrammar(true)` and a projection map; bound `selectionArgs`; Room DAO methods with parameters; FMDB `executeQuery(_:withArgumentsIn:)`."],
        misses=["`sortOrder` from callers appended to SQL."],
        fix='''
val qb = SQLiteQueryBuilder().apply {
    tables = "notes"
    projectionMap = mapOf("_id" to "_id", "title" to "title")
    isStrict = true; isStrictColumns = true; isStrictGrammar = true
}
val c = qb.query(db, projection, "owner = ?", arrayOf(callerOwnerId), null, null, "title ASC")
''',
        test='''
@Test
fun providerRejectsInjectedSelection() {
    assertThrows(IllegalArgumentException::class.java) {
        resolver.query(NOTES_URI, null, "1=1) UNION SELECT password FROM users--", null, null)
    }
}
''',
    ),
}
