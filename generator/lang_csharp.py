LANG = dict(
    rulesets=['p/default', 'p/csharp', 'p/secrets'], maturity='GA', semgrep_langs=['csharp'],
    slug="csharp", folder="csharp-dotnet", name="C#/.NET", fence="csharp",
    scope="ASP.NET Core (MVC, Razor Pages, minimal APIs, Blazor), Entity Framework Core, Dapper, ADO.NET, WCF and worker services",
    manifests="`*.csproj`, `Directory.Packages.props`, `packages.lock.json` and `global.json`",
    entry_points="MVC/API controllers and actions, minimal API `MapGet/MapPost` handlers, Razor Pages handlers, Blazor components, SignalR hubs, gRPC services, Azure Functions, hosted/background services consuming queues, WCF services",
    sources="`[FromQuery]`, `[FromRoute]`, `[FromBody]`, `[FromForm]`, `[FromHeader]`, `HttpContext.Request.Query/Form/Headers/Cookies/Body`, model-bound parameters, `IFormFile`, SignalR hub method arguments, queue messages",
    tools="`semgrep --config p/csharp` (or Opengrep), CodeQL for C#, Roslyn security analyzers (`Microsoft.CodeAnalysis.NetAnalyzers` CA2100/CA3075/CA5350 etc., Security Code Scan), `dotnet list package --vulnerable`",
    test="xUnit or NUnit with `WebApplicationFactory<Program>`",
    glob="-g '*.{cs,cshtml,razor,config,json}' -g '!*Tests*/**' -g '!bin/**' -g '!obj/**'",
    skipped={"protopoll": "No prototypes in .NET. Review over-posting/mass assignment instead: binding request bodies directly to EF entities with privileged properties."},
)

ITEMS = {
    "sqli": dict(
        libs="ADO.NET (`SqlCommand`, `NpgsqlCommand`), EF Core, Dapper, LINQ to SQL, `System.Linq.Dynamic.Core`, MongoDB .NET driver",
        grep=[r"new (Sql|Npgsql|MySql|Sqlite|Oracle)Command\([^)]*(\+|\$\")", r"CommandText\s*=\s*(\$\"|.*\+)", r"FromSqlRaw\(|ExecuteSqlRaw(Async)?\(|SqlQueryRaw\(", r"\.(Query|Execute|QueryFirst|QuerySingle)(Async)?(<[^>]+>)?\(\s*(\$\"|[a-z]+\s*\+)", r"Dynamic\.Core|\.Where\(\s*\$?\"|OrderBy\(\s*[a-z]+\s*\)", r"BsonDocument\.Parse\(|\$where"],
        sinks=[("`new SqlCommand(\"...\" + x)`, `cmd.CommandText = $\"...{x}\"`", "Built SQL"),
               ("EF Core `FromSqlRaw($\"...{x}\")`, `ExecuteSqlRaw($\"...{x}\")`, `SqlQueryRaw`", "Interpolated string is *not* parameterised with the Raw APIs"),
               ("Dapper `conn.Query($\"... {x}\")`", "Built SQL"),
               ("`System.Linq.Dynamic.Core` `.Where(userString)` / `.OrderBy(userString)`", "Dynamic LINQ expression injection"),
               ("Mongo `BsonDocument.Parse(userJson)` as a filter, `$where`", "Operator injection")],
        trace=["Distinguish `FromSql`/`FromSqlInterpolated` (parameterised from the `FormattableString`) from `FromSqlRaw` with an interpolated `string` (not parameterised)."],
        safe=["`SqlParameter`/`cmd.Parameters.AddWithValue`; EF Core LINQ; `FromSql($\"... {x}\")`/`FromSqlInterpolated`; Dapper with an anonymous parameter object; sort columns from a `switch` or dictionary."],
        misses=["A `FormattableString` converted to `string` before reaching `FromSqlRaw`.",
                "Stored procedures that build dynamic SQL internally (`EXEC(@sql)`)."],
        fix='''
var users = await db.Users.FromSql($"SELECT * FROM Users WHERE Email = {email}").ToListAsync(); // parameterised
using var cmd = new SqlCommand("SELECT Id FROM Users WHERE Email = @e", conn);
cmd.Parameters.Add("@e", SqlDbType.NVarChar, 256).Value = email;
var rows = await conn.QueryAsync<User>("SELECT * FROM Users WHERE Email = @Email", new { Email = email });
var ordered = sort switch { "name" => q.OrderBy(u => u.Name), _ => q.OrderBy(u => u.CreatedAt) };
''',
        test='''
[Fact]
public async Task Search_TreatsInjectionAsData()
{
    var res = await _client.GetAsync("/users?email=" + Uri.EscapeDataString("' OR '1'='1"));
    var list = await res.Content.ReadFromJsonAsync<List<UserDto>>();
    Assert.Empty(list!);
}
''',
    ),
    "cmdi": dict(
        libs="`System.Diagnostics.Process`, `ProcessStartInfo`, CliWrap, PowerShell SDK (`System.Management.Automation`)",
        grep=[r"Process\.Start\(", r"new ProcessStartInfo\(", r"FileName\s*=\s*\"(cmd(\.exe)?|powershell(\.exe)?|pwsh|/bin/(ba)?sh)\"", r"Arguments\s*=\s*(\$\"|.*\+)", r"PowerShell\.Create\(\)|AddScript\("],
        sinks=[("`Process.Start(\"cmd.exe\", \"/c \" + x)`, `FileName = \"/bin/sh\", Arguments = \"-c \" + x`", "Shell parsing"),
               ("`ProcessStartInfo.Arguments = $\"... {x}\"`", "A single string is split by Windows rules; quotes and spaces in `x` inject arguments"),
               ("`PowerShell.Create().AddScript(user)`", "Script execution"),
               ("`Process.Start(userPath)` with `UseShellExecute = true`", "Opens arbitrary files/URLs with their handlers")],
        trace=["Check `UseShellExecute` and whether `Arguments` (string) or `ArgumentList` (collection) is used."],
        safe=["`ProcessStartInfo.ArgumentList.Add(x)` with a fixed `FileName`, `UseShellExecute = false`, and validated values; CliWrap with argument arrays."],
        misses=["`.bat`/`.cmd` targets (always parsed by `cmd.exe`).",
                "PowerShell `AddCommand` with user-controlled parameter *names*."],
        fix='''
if (!Regex.IsMatch(name, @"^[\\w.-]{1,64}$")) throw new ArgumentException("bad name");
var psi = new ProcessStartInfo("convert") { UseShellExecute = false, RedirectStandardOutput = true };
psi.ArgumentList.Add("--");
psi.ArgumentList.Add(Path.Combine("/srv/in", name));
psi.ArgumentList.Add("/srv/out/x.png");
using var p = Process.Start(psi)!;
await p.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token);
''',
        test='''
[Theory]
[InlineData("a.png & whoami")]
[InlineData("--help")]
public void Convert_Rejects(string name) => Assert.Throws<ArgumentException>(() => _svc.Convert(name));
''',
    ),
    "codei": dict(
        libs="Roslyn scripting (`CSharpScript`), RazorEngine/RazorLight, `System.Linq.Dynamic.Core`, `DataTable.Compute`, reflection, Scriban/Fluid/Handlebars.Net template engines",
        grep=[r"CSharpScript\.(EvaluateAsync|RunAsync|Create)", r"RazorEngine|RazorLight|CompileRenderStringAsync|Engine\.Razor", r"DataTable\(\)\.Compute\(|\.Compute\(", r"Type\.GetType\([a-z]|Activator\.CreateInstance\(|\.GetMethod\([a-z].*\.Invoke\(", r"Template\.Parse\(|FluidParser|Handlebars\.Compile\("],
        sinks=[("`CSharpScript.EvaluateAsync(user)`", "Executes C#"),
               ("RazorLight `CompileRenderStringAsync(key, userTemplate, model)`", "Razor template source from user → RCE"),
               ("`new DataTable().Compute(user, null)`", "Expression evaluation"),
               ("`Activator.CreateInstance(Type.GetType(user))`, `GetMethod(user).Invoke`", "Arbitrary type/method"),
               ("Scriban/Fluid/Handlebars templates from user text with powerful members exposed", "SSTI (risk depends on exposed members)")],
        trace=["Trace template and expression text to its origin; check what the model/context exposes."],
        safe=["Templates loaded from files with data models; Fluid/Scriban with restricted member access and user text only as data; allow-listed type maps."],
        misses=["CMS-style email templates editable by tenant admins."],
        fix='''
// Before: var result = await CSharpScript.EvaluateAsync<double>(expr);
var ops = new Dictionary<string, Func<double, double, double>> { ["add"] = (a, b) => a + b, ["mul"] = (a, b) => a * b };
if (!ops.TryGetValue(req.Op, out var f)) return Results.BadRequest();
return Results.Ok(f(req.A, req.B));
''',
        test='''
[Fact]
public async Task Calc_DoesNotEvaluateCode()
{
    var res = await _client.PostAsJsonAsync("/calc", new { op = "System.IO.File.Delete(\\"x\\")", a = 1, b = 2 });
    Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
}
''',
    ),
    "xss": dict(
        libs="Razor (MVC, Razor Pages), Blazor, `HtmlEncoder`, `HtmlSanitizer` (Ganss.Xss), Markdig",
        grep=[r"Html\.Raw\(|@Html\.Raw", r"new HtmlString\(|MarkupString|\(MarkupString\)", r"MvcHtmlString\.Create\(", r"Content\([^)]*\"text/html\"|ContentType\s*=\s*\"text/html\"", r"Response\.WriteAsync\(|Response\.Write\("],
        sinks=[("`@Html.Raw(x)`", "Unencoded Razor output"),
               ("`new HtmlString(x)`, Blazor `(MarkupString)x`", "Marks data as safe HTML"),
               ("`Content(x, \"text/html\")`, `Response.WriteAsync(x)` with HTML type", "Raw output"),
               ("Markdig rendering user Markdown without disabling HTML, then `Html.Raw`", "HTML injection"),
               ("`href=\"@userUrl\"`", "Razor encodes but doesn't block `javascript:`")],
        trace=["Trace values passed to `Html.Raw`/`MarkupString` and check URL attributes."],
        safe=["Razor default `@x` encoding; `HtmlSanitizer().Sanitize(x)` before `Html.Raw`; URL scheme allow-lists."],
        misses=["`<script>var data = @Html.Raw(Json.Serialize(model))</script>` without escaping `</script>` (use `JsonSerializer` with default `JavaScriptEncoder`).",
                "Error pages echoing query strings."],
        fix='''
@* Razor: default encoding *@
<p>@Model.Comment</p>

// Rich HTML
var sanitizer = new Ganss.Xss.HtmlSanitizer();
var safeHtml = sanitizer.Sanitize(userHtml);
// In the view: @Html.Raw(Model.SafeHtml)

static string SafeHref(string u) =>
    Uri.TryCreate(u, UriKind.Absolute, out var x) && (x.Scheme == "https" || x.Scheme == "http") ? x.ToString() : "#";
''',
        test='''
[Fact]
public async Task Comment_IsEncoded()
{
    var html = await _client.GetStringAsync("/comments/1");
    Assert.DoesNotContain("<script>alert(1)", html);
}
''',
    ),
    "path": dict(
        libs="`System.IO` (`File`, `Path`, `FileStream`, `Directory`), `PhysicalFile`/`PhysicalFileResult`, `System.IO.Compression`, SharpZipLib",
        grep=[r"Path\.Combine\(", r"File\.(ReadAll|WriteAll|Open|Delete|Copy|Move|Exists)|new FileStream\(", r"PhysicalFile\(|PhysicalFileResult|File\(\s*[a-z]+\s*,", r"ZipArchiveEntry|\.FullName|ExtractToFile\(|SharpZipLib"],
        sinks=[("`Path.Combine(base, user)`", "A rooted `user` (e.g. `C:\\x`, `/etc`) replaces `base`; `..` escapes"),
               ("`File.ReadAllBytes(user)`, `new FileStream(user, ...)`", "Arbitrary file access"),
               ("`PhysicalFile(Path.Combine(dir, user), ...)`", "Arbitrary download"),
               ("Manual extraction using `entry.FullName` + `ExtractToFile`", "Zip-slip")],
        trace=["Trace path parts from route/query values, `IFormFile.FileName` and archive entries."],
        safe=["`Path.GetFullPath(Path.Combine(base, user))` then `StartsWith(base + Path.DirectorySeparatorChar, StringComparison.Ordinal)`; `ZipFile.ExtractToDirectory` on .NET Core (validates entries); IDs mapped to paths."],
        misses=["Case-insensitive file systems with ordinal comparisons; alternate data streams (`file.txt::$DATA`) on Windows."],
        fix='''
var baseDir = Path.GetFullPath("/srv/data") + Path.DirectorySeparatorChar;
var full = Path.GetFullPath(Path.Combine(baseDir, name));
if (!full.StartsWith(baseDir, StringComparison.Ordinal)) return Results.BadRequest();
return Results.File(full, "application/octet-stream", Path.GetFileName(full));
''',
        test='''
[Theory]
[InlineData("../../etc/passwd")]
[InlineData("/etc/passwd")]
public async Task Download_RejectsTraversal(string n)
{
    var res = await _client.GetAsync("/files?name=" + Uri.EscapeDataString(n));
    Assert.NotEqual(HttpStatusCode.OK, res.StatusCode);
}
''',
    ),
    "ssrf": dict(
        libs="`HttpClient`/`IHttpClientFactory`, `WebRequest`/`WebClient` (obsolete), RestSharp, Refit, Flurl, PuppeteerSharp/Playwright",
        grep=[r"\.(GetAsync|PostAsync|SendAsync|GetStringAsync|GetStreamAsync)\(\s*[a-z]", r"new Uri\(\s*[a-z]|BaseAddress\s*=", r"WebRequest\.Create\(|new WebClient\(", r"new RestClient\(|\.WithUrl\(|FlurlClient", r"GoToAsync\(|GotoAsync\("],
        sinks=[("`httpClient.GetAsync(userUrl)`", "Attacker destination; follows redirects by default"),
               ("`new RestClient(userUrl)`, Flurl `userUrl.GetAsync()`", "Same"),
               ("`HttpClient` with `BaseAddress` and an absolute user path", "Absolute URI overrides the base"),
               ("Headless browsers `GoToAsync(user)`", "Internal access")],
        trace=["Trace URLs from requests and tenant-configured integrations."],
        safe=["Named `HttpClient` with fixed base and relative paths built with `Uri.EscapeDataString`; host allow-lists; `AllowAutoRedirect = false`; a `SocketsHttpHandler.ConnectCallback` that rejects private IPs."],
        misses=["DNS rebinding when checks use `Dns.GetHostAddresses` separately from the connection."],
        fix='''
var handler = new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    ConnectCallback = async (ctx, ct) =>
    {
        var addrs = await Dns.GetHostAddressesAsync(ctx.DnsEndPoint.Host, ct);
        var ip = addrs.First();
        if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || IsPrivate(ip)) throw new HttpRequestException("blocked");
        var s = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        await s.ConnectAsync(ip, ctx.DnsEndPoint.Port, ct);
        return new NetworkStream(s, ownsSocket: true);
    }
};
var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
''',
        test='''
[Theory]
[InlineData("http://127.0.0.1/")]
[InlineData("http://169.254.169.254/")]
public async Task Preview_BlocksInternal(string u) =>
    await Assert.ThrowsAsync<HttpRequestException>(() => _preview.FetchAsync(u));
''',
    ),
    "deser": dict(
        libs="`BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, Json.NET, `JavaScriptSerializer`, `DataContractSerializer`, `XmlSerializer`, MessagePack-CSharp",
        grep=[r"BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter", r"TypeNameHandling\.(All|Auto|Objects|Arrays)", r"JavaScriptSerializer\(\s*new SimpleTypeResolver", r"new XmlSerializer\(\s*Type\.GetType|new DataContractSerializer\(\s*Type\.GetType", r"MessagePackSerializer.*Typeless|EnableViewStateMac\s*=\s*\"?false"],
        sinks=[("`BinaryFormatter.Deserialize` (removed from .NET 9; still in .NET Framework apps)", "RCE gadgets"),
               ("Json.NET `TypeNameHandling` other than `None`", "Input chooses the type (`$type`)"),
               ("`JavaScriptSerializer(new SimpleTypeResolver())`", "Type from input"),
               ("`XmlSerializer`/`DataContractSerializer` with a type taken from input", "Arbitrary types"),
               ("MessagePack `Typeless`; ViewState without MAC", "Gadgets")],
        trace=["Trace serialized data sources: cookies, ViewState, queues, caches."],
        safe=["`System.Text.Json` into concrete types; Json.NET `TypeNameHandling.None` or a strict `ISerializationBinder`; polymorphism through `[JsonDerivedType]` discriminators."],
        misses=["Leaked `machineKey` values enabling ViewState attacks."],
        fix='''
var order = JsonSerializer.Deserialize<OrderRequest>(body, new JsonSerializerOptions { MaxDepth = 32 });
// Json.NET
var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
// Polymorphism with an allow-list
[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(Created), "created")]
public abstract record Event;
''',
        test='''
[Fact]
public void Decode_RejectsTypePayload()
{
    var json = "{\\"$type\\":\\"System.Windows.Data.ObjectDataProvider, PresentationFramework\\"}";
    Assert.ThrowsAny<Exception>(() => _codec.Decode(json));
}
''',
    ),
    "xxe": dict(
        libs="`XmlDocument`, `XmlReader`/`XmlReaderSettings`, `XmlTextReader`, `XPathDocument`, `XDocument`, `XslCompiledTransform`, SAML libraries",
        grep=[r"new XmlDocument\(|\.LoadXml\(|\.Load\(", r"XmlResolver\s*=\s*new XmlUrlResolver|XmlUrlResolver", r"DtdProcessing\s*=\s*DtdProcessing\.Parse|ProhibitDtd\s*=\s*false", r"new XmlTextReader\(", r"XslCompiledTransform|XsltSettings\.TrustedXslt"],
        sinks=[("`XmlDocument` with `XmlResolver = new XmlUrlResolver()`", "External entities resolved"),
               ("`XmlReaderSettings { DtdProcessing = Parse }` plus a resolver", "External entities"),
               ("`XmlTextReader` on .NET Framework < 4.5.2", "Vulnerable defaults"),
               ("`XslCompiledTransform` with `XsltSettings.TrustedXslt`", "Script and document() access")],
        trace=["Check the target framework version (`TargetFramework`) and every resolver/DtdProcessing setting."],
        safe=[".NET Core/.NET 5+ and .NET Framework 4.5.2+ defaults (`XmlResolver` null, DTD prohibited/ignored) without overrides; `XDocument.Parse` defaults."],
        misses=["Old .NET Framework targets in legacy services."],
        fix='''
var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersFromEntities = 1024 };
using var reader = XmlReader.Create(stream, settings);
var doc = new XmlDocument { XmlResolver = null };
doc.Load(reader);
''',
        test='''
[Fact]
public void Parser_RejectsDtd()
{
    var xml = "<?xml version=\\"1.0\\"?><!DOCTYPE r [<!ENTITY x SYSTEM \\"file:///etc/passwd\\">]><r>&x;</r>";
    Assert.Throws<XmlException>(() => _parser.Parse(xml));
}
''',
    ),
    "redirect": dict(
        libs="`Redirect`, `RedirectResult`, `LocalRedirect`, `Url.IsLocalUrl`, `Results.Redirect`, ASP.NET Core Identity `returnUrl`",
        grep=[r"\bRedirect\(\s*[a-z]|Results\.Redirect\(|new RedirectResult\(", r"returnUrl|ReturnUrl", r"IsLocalUrl|LocalRedirect"],
        sinks=[("`return Redirect(returnUrl)`", "Open redirect"),
               ("`Results.Redirect(user)`", "Open redirect"),
               ("`Response.Redirect(user)`", "Open redirect")],
        trace=["Trace `returnUrl` from query/form."],
        safe=["`LocalRedirect(returnUrl)` (throws for non-local URLs) or `Url.IsLocalUrl(returnUrl)` before `Redirect`."],
        misses=["Custom checks with `StartsWith(\"/\")` that accept `//evil.com` or `/\\evil.com`."],
        fix='''
if (!Url.IsLocalUrl(returnUrl)) returnUrl = "/";
return LocalRedirect(returnUrl);
''',
        test='''
[Theory]
[InlineData("//evil.com")]
[InlineData("/\\\\evil.com")]
[InlineData("https://evil.com")]
public async Task Login_ReturnUrlIsLocal(string u)
{
    var res = await _client.GetAsync("/account/done?returnUrl=" + Uri.EscapeDataString(u));
    Assert.Equal("/", res.Headers.Location?.OriginalString);
}
''',
    ),
    "upload": dict(
        libs="`IFormFile`, `[RequestSizeLimit]`, `FormOptions.MultipartBodyLengthLimit`, Kestrel `MaxRequestBodySize`, `FileExtensionContentTypeProvider`, ImageSharp, Azure Blob/S3 SDKs",
        grep=[r"IFormFile", r"\.FileName\b", r"CopyToAsync\(|SaveAs\(", r"RequestSizeLimit|DisableRequestSizeLimit|MultipartBodyLengthLimit|MaxRequestBodySize", r"wwwroot|UseStaticFiles\("],
        sinks=[("`Path.Combine(dir, file.FileName)`", "Client name/path"),
               ("`[DisableRequestSizeLimit]`", "Unbounded uploads"),
               ("`file.ContentType` for validation", "Client-controlled"),
               ("Saving under `wwwroot`", "Served by static files middleware")],
        trace=["Follow each upload to storage, processing and serving."],
        safe=["Generated names (`Path.GetRandomFileName()`), signature (magic-byte) checks, size limits, storage outside `wwwroot`, `Content-Disposition: attachment`."],
        misses=["ImageSharp/ImageMagick processing without size limits."],
        fix='''
[RequestSizeLimit(10 * 1024 * 1024)]
public async Task<IActionResult> Upload(IFormFile file)
{
    await using var s = file.OpenReadStream();
    var head = new byte[8]; await s.ReadExactlyAsync(head);
    var ext = head.AsSpan().StartsWith(new byte[] { 0x89, 0x50, 0x4E, 0x47 }) ? ".png"
            : head.AsSpan().StartsWith("%PDF"u8) ? ".pdf" : null;
    if (ext is null) return StatusCode(415);
    s.Position = 0;
    var path = Path.Combine(_storageRoot, Guid.NewGuid() + ext);
    await using var dst = System.IO.File.Create(path);
    await s.CopyToAsync(dst);
    return Ok();
}
''',
        test='''
[Fact]
public async Task Upload_RejectsHtml()
{
    using var content = new MultipartFormDataContent { { new ByteArrayContent("<script>"u8.ToArray()), "file", "x.png" } };
    var res = await _client.PostAsync("/upload", content);
    Assert.Equal((HttpStatusCode)415, res.StatusCode);
}
''',
    ),
    "crypto": dict(
        libs="`System.Security.Cryptography`, ASP.NET Core Identity `PasswordHasher`, Data Protection, `Microsoft.IdentityModel.Tokens`/`System.IdentityModel.Tokens.Jwt`, BouncyCastle",
        grep=[r"new Random\(|Random\.Shared", r"MD5\.Create|SHA1\.Create|MD5\.HashData|SHA1\.HashData|SHA256\.HashData\(.*[Pp]assword", r"TripleDES|DES\.Create|RC2|CipherMode\.ECB", r"ValidateIssuerSigningKey\s*=\s*false|ValidateLifetime\s*=\s*false|RequireSignedTokens\s*=\s*false|SignatureValidator\s*=", r"SequenceEqual\((sig|mac|hash|token)"],
        sinks=[("`new Random()` / `Random.Shared` for tokens", "Not a CSPRNG"),
               ("`MD5`/`SHA1`/`SHA256` of passwords", "Fast hash"),
               ("`TripleDES`, `DES`, `CipherMode.ECB`, static IVs", "Weak encryption"),
               ("`TokenValidationParameters` with validation flags off or a custom `SignatureValidator` that skips checks", "Forged tokens"),
               ("`SequenceEqual` on MACs", "Timing leak")],
        trace=["Determine each RNG/hash/cipher purpose."],
        safe=["`RandomNumberGenerator.GetBytes`; Identity `PasswordHasher<T>` or `Rfc2898DeriveBytes.Pbkdf2` with high iterations; `AesGcm`; JWT validation with all flags on and `ValidAlgorithms` set; `CryptographicOperations.FixedTimeEquals`."],
        misses=["Data Protection keys persisted to an unprotected shared folder."],
        fix='''
var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
var hasher = new PasswordHasher<User>(); var hash = hasher.HashPassword(user, password);
options.TokenValidationParameters = new TokenValidationParameters {
    ValidateIssuer = true, ValidateAudience = true, ValidateLifetime = true, ValidateIssuerSigningKey = true,
    ValidIssuer = "https://auth.example.com", ValidAudience = "api", ValidAlgorithms = new[] { "RS256" } };
var ok = CryptographicOperations.FixedTimeEquals(expected, actual);
''',
        test='''
[Fact]
public async Task Api_RejectsUnsignedToken()
{
    _client.DefaultRequestHeaders.Authorization = new("Bearer", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.");
    Assert.Equal(HttpStatusCode.Unauthorized, (await _client.GetAsync("/me")).StatusCode);
}
''',
    ),
    "tls": dict(
        libs="`HttpClientHandler`, `SocketsHttpHandler`, `ServicePointManager`, `SslStream`, SQL client connection strings",
        grep=[r"ServerCertificateCustomValidationCallback\s*=|DangerousAcceptAnyServerCertificateValidator", r"ServicePointManager\.ServerCertificateValidationCallback", r"RemoteCertificateValidationCallback|=>\s*true", r"TrustServerCertificate\s*=\s*(true|True)|Encrypt\s*=\s*(false|False)", r"SslProtocols\.(Tls|Tls11|Ssl3)\b"],
        sinks=[("`ServerCertificateCustomValidationCallback = (_, _, _, _) => true`", "Accepts any certificate"),
               ("`HttpClientHandler.DangerousAcceptAnyServerCertificateValidator`", "Same"),
               ("`ServicePointManager.ServerCertificateValidationCallback` returning true", "Process-wide"),
               ("SQL `TrustServerCertificate=True`, `Encrypt=False`", "DB MITM or cleartext"),
               ("Old `SslProtocols` values", "Downgrade")],
        trace=["Check environment gating (`IsDevelopment()`) and deployment config."],
        safe=["Custom callbacks that validate the chain against an internal CA and still check `SslPolicyErrors`; insecure code only in tests or behind `IsDevelopment()` that cannot be set in production."],
        misses=["`ASPNETCORE_ENVIRONMENT=Development` in production containers."],
        fix='''
var handler = new HttpClientHandler();
handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) =>
{
    if (errors == SslPolicyErrors.None) return true;
    chain!.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
    chain.ChainPolicy.CustomTrustStore.Add(_internalCa);
    return errors == SslPolicyErrors.RemoteCertificateChainErrors && chain.Build(cert!);
};
''',
        test='''
[Fact]
public async Task Client_RejectsSelfSigned() =>
    await Assert.ThrowsAsync<HttpRequestException>(() => _api.GetAsync("https://self-signed.badssl.com/"));
''',
    ),
    "secrets": dict(
        libs="`appsettings*.json`, User Secrets, Azure Key Vault, `IConfiguration`, connection strings, `web.config`",
        grep=[r"(?i)\"(password|secret|apikey|api_key|token|connectionstring)\"\s*:\s*\"[^\"]{6,}\"", r"(?i)(Password|Pwd)=[^;\"]{4,}", r"(?i)(password|secret|apiKey|token)\s*=\s*\"[^\"]{6,}\"", r"-----BEGIN (RSA |EC )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|sk_live_", r"<machineKey [^>]*validationKey="],
        sinks=[("`appsettings.json` / `appsettings.Production.json` with real passwords", "Committed secrets"),
               ("Connection strings with `Password=`", "Database access"),
               ("`machineKey` in `web.config`", "ViewState/auth cookie forgery"),
               ("Constants holding keys", "Key exposure")],
        tools="`gitleaks detect`, `trufflehog git file://.`, Security Code Scan SCS0015",
        trace=["Check scope, environment and history for each hit."],
        safe=["User Secrets in development; Key Vault/environment variables in production; placeholder values in committed config."],
        misses=["`launchSettings.json` and `docker-compose.override.yml` with secrets."],
        fix='''
builder.Configuration.AddAzureKeyVault(new Uri(vaultUri), new DefaultAzureCredential());
var cs = builder.Configuration.GetConnectionString("Main") ?? throw new InvalidOperationException("missing");
// Rotate exposed values first; then remove from code and history
''',
        test='''
[Fact]
public void CommittedSettings_HaveNoPasswords()
{
    var json = File.ReadAllText("appsettings.json");
    Assert.DoesNotMatch(@"Password=[^;""{]", json);
}
''',
    ),
    "logs": dict(
        libs="`ILogger`, Serilog, NLog, HTTP logging middleware (`AddHttpLogging`), Application Insights, developer exception page",
        grep=[r"Log(Information|Debug|Warning|Error|Trace|Critical)\(.*(password|token|secret|Request|Body|Header)", r"\{@[A-Za-z]+\}", r"AddHttpLogging|HttpLoggingFields\.(All|RequestBody|RequestHeaders)", r"UseDeveloperExceptionPage\(\)", r"\.ToString\(\)\s*\)|ex\.ToString\(\)|ex\.StackTrace"],
        sinks=[("`_logger.LogInformation(\"{@User}\", user)`", "Serilog destructuring logs every property"),
               ("`AddHttpLogging(o => o.LoggingFields = HttpLoggingFields.All)`", "Bodies and headers"),
               ("`UseDeveloperExceptionPage()` outside development", "Stack traces to users"),
               ("Returning `ex.ToString()`/`ex.Message` in responses", "Error disclosure")],
        trace=["List the properties of destructured objects; check environment gating."],
        safe=["Destructuring policies or `[NotLogged]`-style attributes; `ProblemDetails` without exception details; HTTP logging with `RequestHeaders` redaction."],
        misses=["`Authorization` header logged by custom middleware."],
        fix='''
builder.Services.AddHttpLogging(o =>
{
    o.LoggingFields = HttpLoggingFields.RequestPropertiesAndHeaders;
    o.RequestHeaders.Remove("Authorization"); o.RequestHeaders.Remove("Cookie");
});
if (!app.Environment.IsDevelopment()) app.UseExceptionHandler("/error");
_logger.LogInformation("Login for {UserId}", user.Id); // IDs, not objects
''',
        test='''
[Fact]
public async Task Login_DoesNotLogPassword()
{
    await _client.PostAsJsonAsync("/login", new { username = "a", password = "S3cret-Test-Value" });
    Assert.DoesNotContain(_logSink.Messages, m => m.Contains("S3cret-Test-Value"));
}
''',
    ),
    "dos": dict(
        libs="`System.Text.RegularExpressions`, Kestrel limits, `RateLimiter` middleware (.NET 7+), `GZipStream`, `System.Text.Json` limits, HotChocolate",
        grep=[r"new Regex\(|Regex\.(IsMatch|Match|Replace|Split)\(", r"new Regex\(\s*[a-z]", r"MatchTimeout|NonBacktracking|InfiniteMatchTimeout", r"GZipStream|DeflateStream|BrotliStream", r"\.Take\(\s*(req|limit|pageSize|size)", r"AddRateLimiter|EnableRateLimiting|MaxRequestBodySize"],
        sinks=[("`new Regex(user)`", "User-controlled pattern"),
               ("Backtracking patterns on user input without `MatchTimeout`", "ReDoS"),
               ("`Regex.InfiniteMatchTimeout`", "No limit"),
               ("`GZipStream` read without caps", "Decompression bomb"),
               ("`.Take(userSize)` uncapped", "Expensive queries"),
               ("No rate limiting on login/OTP", "Brute force, cost")],
        trace=["Check timeouts and caps before regex and decompression."],
        safe=["`RegexOptions.NonBacktracking` (.NET 7+) or a `MatchTimeout`; Kestrel `MaxRequestBodySize`; capped page sizes; `AddRateLimiter` on auth endpoints; HotChocolate cost/depth analysis."],
        misses=["`[GeneratedRegex]` patterns without timeout attributes run on user input."],
        fix='''
private static readonly Regex Email = new(@"^[^@\\s]{1,64}@[^@\\s]{1,255}$", RegexOptions.NonBacktracking);
var size = Math.Clamp(requested, 1, 100);
builder.Services.AddRateLimiter(o => o.AddFixedWindowLimiter("auth", l => { l.PermitLimit = 10; l.Window = TimeSpan.FromMinutes(1); }));
app.MapPost("/login", Login).RequireRateLimiting("auth");
''',
        test='''
[Fact(Timeout = 1000)]
public void EmailCheck_IsFast() => Assert.False(Validators.IsEmail(new string('a', 50_000) + "!"));
''',
    ),
}
