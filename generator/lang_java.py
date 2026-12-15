LANG = dict(
    rulesets=['p/default', 'p/java', 'p/kotlin', 'p/secrets'], maturity='GA', semgrep_langs=['java', 'kotlin'],
    slug="java", folder="java-kotlin", name="Java/Kotlin", fence="java",
    scope="Spring Boot, Spring MVC/WebFlux, Spring Security, Jakarta EE, Micronaut, Quarkus, Ktor, JPA/Hibernate, JDBC and MyBatis",
    manifests="`pom.xml`, `build.gradle(.kts)`, `gradle.lockfile` or `mvn dependency:tree` output",
    entry_points="`@RestController`/`@Controller` methods, `@RequestMapping` and friends, JAX-RS resources, servlets and filters, Ktor routes, `@KafkaListener`/`@RabbitListener`/`@JmsListener`, `@Scheduled` jobs, GraphQL resolvers, RMI/JMX endpoints",
    sources="`@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`, `HttpServletRequest.getParameter/getHeader/getInputStream`, JAX-RS `@QueryParam`/`@PathParam`, Ktor `call.parameters`/`call.receive`, message payloads, uploaded files",
    tools="`semgrep --config p/java --config p/kotlin` (or Opengrep), CodeQL for Java/Kotlin, SpotBugs with Find Security Bugs, PMD, OWASP Dependency-Check or `osv-scanner`",
    test="JUnit 5 with Spring `MockMvc`/`WebTestClient` or Ktor `testApplication`",
    glob="-g '*.{java,kt,kts,xml,properties,yml,yaml}' -g '!**/src/test/**'",
    skipped={"protopoll": "No prototypes in the JVM. Review mass assignment instead: `@RequestBody` binding into entities with privileged fields, and Spring `@InitBinder` allow-lists."},
)

ITEMS = {
    "sqli": dict(
        libs="JDBC, Spring `JdbcTemplate`/`NamedParameterJdbcTemplate`, JPA/Hibernate, Spring Data, MyBatis, jOOQ, Exposed (Kotlin), MongoDB drivers, Spring Data MongoDB",
        grep=[r"(createStatement|executeQuery|executeUpdate|execute)\(\s*\"[^\"]*\"\s*\+", r"createQuery\(\s*\"[^\"]*\"\s*\+|createNativeQuery\([^)]*\+", r"jdbcTemplate\.(query|update|execute|queryForObject|queryForList)\([^,)]*\+", r"\$\{[a-zA-Z_.]+\}", r"@Query\([^)]*\+|DSL\.(field|condition)\(\s*[a-z]", r"new BasicQuery\(|\$where"],
        sinks=[("`Statement.executeQuery(\"...\" + x)`", "Built SQL"),
               ("JPQL/HQL `em.createQuery(\"... \" + x)`, `createNativeQuery(built)`", "Built queries (HQL injection works too)"),
               ("`jdbcTemplate.query(\"...\" + x, ...)`", "Built SQL"),
               ("MyBatis `${param}` in mapper XML or annotations", "Text substitution, not binding (`#{}` binds)"),
               ("Spring Data `Sort.by(userField)` / `PageRequest.of(..., Sort.by(user))`, `JpaSort.unsafe(user)`", "Identifier injection"),
               ("jOOQ `DSL.field(user)`, `DSL.condition(user)` plain-SQL API", "Raw SQL"),
               ("Mongo `new BasicQuery(userJson)`, `$where`", "Operator injection")],
        trace=["In MyBatis XML, list every `${...}` and trace the parameter.",
               "For Spring Data, check sort/order parameters from `Pageable` resolution (Spring validates property names for derived queries, but not for `JpaSort.unsafe` or native queries)."],
        safe=["`PreparedStatement` with `?` and `setX`; `NamedParameterJdbcTemplate` with `:name`; JPQL with `:param` and `setParameter`; MyBatis `#{}`; Spring Data derived queries; jOOQ typed DSL."],
        misses=["`ORDER BY ${sort}` in MyBatis.",
                "Criteria API with `cb.literal(user)` or string-built paths.",
                "Native queries in `@Query(nativeQuery = true)` built with SpEL concatenation."],
        fix='''
PreparedStatement ps = conn.prepareStatement("SELECT id FROM users WHERE email = ?");
ps.setString(1, email);

TypedQuery<User> q = em.createQuery("SELECT u FROM User u WHERE u.email = :e", User.class)
    .setParameter("e", email);

// MyBatis: #{email}, never ${email}
// Sort allow-list
Map<String, String> cols = Map.of("name", "name", "created", "createdAt");
Sort sort = Sort.by(cols.getOrDefault(sortParam, "createdAt"));
''',
        test='''
@Test
void searchTreatsInjectionAsData() throws Exception {
    mockMvc.perform(get("/users").param("email", "' OR '1'='1"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.length()").value(0));
}
''',
    ),
    "cmdi": dict(
        libs="`Runtime.exec`, `ProcessBuilder`, Apache Commons Exec, Kotlin `ProcessBuilder` helpers",
        grep=[r"Runtime\.getRuntime\(\)\.exec\(", r"new ProcessBuilder\(", r"\"(sh|bash|/bin/sh|cmd(\.exe)?|powershell)\"\s*,\s*\"(-c|/c|/C)\"", r"CommandLine\.parse\("],
        sinks=[("`Runtime.exec(new String[]{\"sh\", \"-c\", x})`, `ProcessBuilder(\"bash\", \"-c\", x)`", "Shell parsing"),
               ("`Runtime.exec(String)`", "Tokenised on whitespace (no shell), but user tokens give argument injection"),
               ("`new ProcessBuilder(\"git\", userArg)`", "Argument injection"),
               ("Commons Exec `CommandLine.parse(userString)`", "String parsing into arguments")],
        trace=["Check which array elements are user-controlled and whether a shell is the binary."],
        safe=["`new ProcessBuilder(\"convert\", \"--\", in, out)` with validated values; no shell."],
        misses=["Windows `cmd.exe /c` wrappers; `.bat` files.",
                "Arguments built by `String.split(\" \")` from user strings."],
        fix='''
if (!name.matches("[\\\\w.-]{1,64}")) throw new IllegalArgumentException("bad name");
Process p = new ProcessBuilder("convert", "--", "/srv/in/" + name, "/srv/out/x.png")
    .redirectErrorStream(true)
    .start();
if (!p.waitFor(10, TimeUnit.SECONDS)) p.destroyForcibly();
''',
        test='''
@ParameterizedTest
@ValueSource(strings = {"a.png; id", "$(id).png", "--help"})
void convertRejects(String name) {
    assertThrows(IllegalArgumentException.class, () -> service.convert(name));
}
''',
    ),
    "codei": dict(
        libs="Spring Expression Language (SpEL), OGNL (Struts), MVEL, JEXL, Jakarta EL, Thymeleaf, FreeMarker, Velocity, Groovy, `javax.script` (Nashorn/GraalJS), reflection",
        grep=[r"parseExpression\(|SpelExpressionParser|StandardEvaluationContext", r"Ognl\.|MVEL\.|JexlEngine|ELProcessor|createValueExpression\(", r"new Template\(|Velocity\.evaluate\(|freemarker|StringTemplateLoader", r"GroovyShell|ScriptEngineManager|\.eval\(", r"Class\.forName\([a-z]|\.getMethod\([a-z].*\.invoke\(", r"return\s+\"[^\"]*\"\s*\+\s*[a-z]+\s*;\s*//?.*|return\s+[a-z]+\s*\+\s*\"::"],
        sinks=[("`parser.parseExpression(user).getValue(new StandardEvaluationContext())`", "SpEL with type access → RCE"),
               ("OGNL/MVEL/JEXL/EL evaluation of user strings", "Expression injection → RCE"),
               ("FreeMarker/Velocity templates built from user strings", "SSTI"),
               ("Thymeleaf view names from input (`return \"page::\" + param`)", "Fragment expression injection"),
               ("`GroovyShell.evaluate(user)`, `ScriptEngine.eval(user)`", "Code execution"),
               ("`Class.forName(user).getDeclaredConstructor().newInstance()`", "Arbitrary class instantiation")],
        trace=["Trace any controller return value that is a view name built from input.",
               "For SpEL, check which `EvaluationContext` is used."],
        safe=["SpEL with `SimpleEvaluationContext.forReadOnlyDataBinding()`; templates loaded from classpath with data models; reflection through allow-listed maps."],
        misses=["SpEL in `@Value`/`@PreAuthorize` built dynamically from config editable by users.",
                "Error pages or messages interpolating user data into EL (`ConstraintValidatorContext.buildConstraintViolationWithTemplate(user)`)."],
        fix='''
EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
Expression exp = parser.parseExpression("price * quantity"); // constant expression
Object v = exp.getValue(ctx, order);

// View names: fixed strings only
@GetMapping("/page") String page() { return "page"; }

// Bean validation: never pass user data as the message template
ctx.buildConstraintViolationWithTemplate("{invalid.name}").addConstraintViolation();
''',
        test='''
@Test
void viewNameNotInjectable() throws Exception {
    mockMvc.perform(get("/page").param("section", "__${T(java.lang.Runtime).getRuntime().exec('id')}__::x"))
        .andExpect(status().is4xxClientError());
}
''',
    ),
    "xss": dict(
        libs="Thymeleaf, JSP/JSTL, FreeMarker, Velocity, Spring MVC `@ResponseBody`, OWASP Java Encoder, OWASP Java HTML Sanitizer, Jsoup",
        grep=[r"th:utext|\[\(\$\{", r"<%=|\$\{[^}]+\}", r"escapeXml\s*=\s*\"false\"|\?no_esc|#noescape", r"getWriter\(\)\.(write|print)", r"produces\s*=\s*\"text/html\"|MediaType\.TEXT_HTML"],
        sinks=[("Thymeleaf `th:utext`, `[(${x})]`", "Unescaped output"),
               ("JSP `<%= x %>`, `${x}` outside `<c:out>`", "JSP EL output isn't escaped by default"),
               ("`<c:out escapeXml=\"false\">`, FreeMarker `?no_esc`", "Escaping disabled"),
               ("`response.getWriter().write(user)` with `text/html`", "Raw output"),
               ("`@ResponseBody String` returning HTML built with user data", "Raw HTML")],
        trace=["Trace model attributes into templates and check each output expression's escaping."],
        safe=["Thymeleaf `th:text`, `[[${x}]]`; JSTL `<c:out value=\"${x}\"/>`; OWASP Java Encoder `Encode.forHtml/forJavaScript/forUriComponent` matched to context; OWASP HTML Sanitizer policies."],
        misses=["`th:attr`/`th:href` with `javascript:` URLs (Thymeleaf escapes but doesn't block the scheme).",
                "JSON responses with `text/html` content type."],
        fix='''
<!-- Thymeleaf -->
<p th:text="${comment}"></p>
<a th:href="@{${safeUrl}}">link</a>  <!-- validate the scheme server-side -->

// Rich HTML
PolicyFactory policy = Sanitizers.FORMATTING.and(Sanitizers.LINKS);
String safe = policy.sanitize(userHtml);
''',
        test='''
@Test
void commentIsEscaped() throws Exception {
    mockMvc.perform(get("/comments/1"))
        .andExpect(content().string(not(containsString("<script>alert(1)"))));
}
''',
    ),
    "path": dict(
        libs="`java.io.File`, `java.nio.file`, Spring `ResourceLoader`/`Resource`, `ZipInputStream`, Apache Commons Compress, Servlet `getRealPath`",
        grep=[r"new File\([^)]*,|new File\([a-z]", r"Paths\.get\(|Path\.of\(|\.resolve\(", r"ZipEntry|getNextEntry\(|ArchiveEntry|getName\(\)", r"getResource\(|ResourceLoader|FileSystemResource\(", r"FileInputStream\(|FileOutputStream\(|Files\.(read|write|copy|delete|newInputStream)"],
        sinks=[("`new File(base, user)`, `Paths.get(base, user)`, `base.resolve(user)`", "Traversal; absolute `user` overrides `base` in `resolve`"),
               ("`ZipEntry.getName()` as an output path", "Zip-slip"),
               ("`resourceLoader.getResource(user)`", "`file:`/`classpath:` prefixes give arbitrary reads"),
               ("`new FileSystemResource(user)` returned from a controller", "Arbitrary download")],
        trace=["Trace path parts from request params, multipart filenames and archive entries."],
        safe=["`base.resolve(user).normalize()` followed by `startsWith(base)` on real paths; generated names; Spring static resource handlers."],
        misses=["`getCanonicalPath` checks with string `startsWith` lacking a separator.",
                "Symlinks (`toRealPath` resolves them; `normalize` doesn't)."],
        fix='''
Path base = Paths.get("/srv/data").toRealPath();
Path target = base.resolve(name).normalize();
if (!target.startsWith(base)) throw new SecurityException("bad path");

// Zip extraction
Path out = dest.resolve(entry.getName()).normalize();
if (!out.startsWith(dest)) throw new SecurityException("zip slip: " + entry.getName());
''',
        test='''
@ParameterizedTest
@ValueSource(strings = {"../../etc/passwd", "/etc/passwd"})
void downloadRejectsTraversal(String n) throws Exception {
    mockMvc.perform(get("/files").param("name", n)).andExpect(status().is4xxClientError());
}
''',
    ),
    "ssrf": dict(
        libs="`java.net.URL`, `HttpURLConnection`, `java.net.http.HttpClient`, Spring `RestTemplate`/`RestClient`/`WebClient`, OkHttp, Apache HttpClient, Feign, `ImageIO`",
        grep=[r"new URL\(|URI\.create\(|\.openConnection\(|\.openStream\(", r"restTemplate\.|RestClient\.|WebClient\.|webClient\.", r"HttpClient\.newHttpClient|HttpRequest\.newBuilder|OkHttpClient|HttpClients\.create", r"ImageIO\.read\(\s*new URL"],
        sinks=[("`new URL(user).openConnection()` / `.openStream()`", "Any scheme the JVM supports (`file:`, `jar:`)"),
               ("`restTemplate.getForObject(user, ...)`, `webClient.get().uri(user)`", "Attacker destinations"),
               ("`HttpClient.send(HttpRequest.newBuilder(URI.create(user)))`", "Same"),
               ("`ImageIO.read(new URL(user))`", "Fetch plus image parsing")],
        trace=["Trace URL strings and URI templates; note that `uri(\"/x/{id}\", id)` is safe for path variables but a full URL variable is not."],
        safe=["Fixed base URL with templated path variables; host allow-lists; redirects disabled; IP checks via a custom `DnsResolver`/`Dns` (OkHttp) that rejects private ranges."],
        misses=["Redirect following (`HttpURLConnection` follows same-protocol redirects by default).",
                "Feign clients with `@RequestLine` URLs from config editable by tenants."],
        fix='''
URI uri = URI.create(userUrl);
if (!"https".equals(uri.getScheme()) || !ALLOWED_HOSTS.contains(uri.getHost())) {
    throw new IllegalArgumentException("destination not allowed");
}
for (InetAddress a : InetAddress.getAllByName(uri.getHost())) {
    if (a.isLoopbackAddress() || a.isSiteLocalAddress() || a.isLinkLocalAddress() || a.isAnyLocalAddress())
        throw new IllegalArgumentException("blocked destination");
}
HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
    .connectTimeout(Duration.ofSeconds(5)).build();
''',
        test='''
@ParameterizedTest
@ValueSource(strings = {"http://127.0.0.1/", "http://169.254.169.254/", "file:///etc/passwd"})
void previewBlocksInternal(String u) {
    assertThrows(IllegalArgumentException.class, () -> previewService.fetch(u));
}
''',
    ),
    "deser": dict(
        libs="Java serialization, `XMLDecoder`, XStream, Jackson (default typing, `@JsonTypeInfo`), SnakeYAML, Kryo, Hessian, Fastjson, Spring Remoting/RMI/JMX",
        grep=[r"ObjectInputStream|readObject\(|readUnshared\(", r"XMLDecoder|XStream", r"enableDefaultTyping|activateDefaultTyping|JsonTypeInfo\.Id\.CLASS|@JsonTypeInfo\(use\s*=\s*Id\.CLASS", r"new Yaml\(|\.load\(|SafeConstructor", r"Kryo|Hessian|fastjson|JSON\.parseObject\("],
        sinks=[("`new ObjectInputStream(in).readObject()`", "Gadget chains (Commons Collections, Spring, etc.)"),
               ("`XMLDecoder.readObject()`", "Executes method calls in XML"),
               ("XStream without a strict allow-list (`allowTypes`)", "RCE on many versions"),
               ("Jackson `activateDefaultTyping` with a permissive validator, `@JsonTypeInfo(use = Id.CLASS)`", "Input chooses the class"),
               ("SnakeYAML `new Yaml().load(x)` before 2.0 or with permissive tag inspectors", "Arbitrary object construction"),
               ("Fastjson with `autoType` enabled; Kryo without registration; Hessian", "Polymorphic gadgets")],
        trace=["Trace byte sources: HTTP bodies, cookies, JMS/Kafka messages, caches, RMI endpoints."],
        safe=["`ObjectInputFilter` allow-lists (JEP 290) when Java serialization can't be removed; Jackson with concrete types or `@JsonTypeInfo(use = Id.NAME)` plus `@JsonSubTypes`; SnakeYAML `SafeConstructor`/`LoaderOptions` defaults in 2.x."],
        misses=["JMX/RMI ports exposed on internal networks.",
                "Spring Session or cache serializers using JDK serialization over shared Redis."],
        fix='''
// Prefer JSON into concrete types
OrderRequest req = objectMapper.readValue(body, OrderRequest.class);

// If Java serialization must stay: strict allow-list
ObjectInputFilter filter = ObjectInputFilter.Config.createFilter("com.example.dto.*;java.base/*;!*");
try (ObjectInputStream ois = new ObjectInputStream(in)) {
    ois.setObjectInputFilter(filter);
    Object o = ois.readObject();
}
// SnakeYAML
Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
''',
        test='''
@Test
void rejectsUnexpectedClass() {
    byte[] payload = serialize(new java.util.HashMap<>(Map.of("x", new java.net.URL("http://example.com"))));
    assertThrows(InvalidClassException.class, () -> codec.decode(payload));
}
''',
    ),
    "xxe": dict(
        libs="`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `XMLReader`, JAXB, dom4j, JDOM, Apache POI, OpenSAML",
        grep=[r"DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|XMLInputFactory\.(newInstance|newFactory)", r"TransformerFactory\.newInstance|SchemaFactory\.newInstance|XMLReaderFactory", r"new SAXReader\(|new SAXBuilder\(", r"Unmarshaller|JAXBContext", r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_(DTD|SCHEMA|STYLESHEET)"],
        sinks=[("`DocumentBuilderFactory`/`SAXParserFactory`/`XMLReader` with default settings", "External entities resolved by default"),
               ("`XMLInputFactory` (StAX) without `SUPPORT_DTD=false`", "DTD processing"),
               ("`TransformerFactory`/`SchemaFactory` defaults", "External DTD, schema and stylesheet access"),
               ("dom4j `SAXReader`, JDOM `SAXBuilder` defaults", "Vulnerable unless configured"),
               ("JAXB `unmarshal(InputStream)`", "Uses a default parser; unmarshal from a hardened `XMLStreamReader` instead")],
        trace=["For each factory, read every `setFeature`/`setAttribute`/`setProperty` call and check it happens before parsing."],
        safe=["`disallow-doctype-decl` true on DocumentBuilder/SAX; `XMLInputFactory.SUPPORT_DTD` false; `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA`/`ACCESS_EXTERNAL_STYLESHEET` set to `\"\"`."],
        misses=["One hardened factory, another (Transformer, Schema) left default.",
                "SVG processing (Batik) and Office parsing (POI) of user files on old versions."],
        fix='''
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);

XMLInputFactory xif = XMLInputFactory.newFactory();
xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);

TransformerFactory tf = TransformerFactory.newInstance();
tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
''',
        test='''
@Test
void xxeIsRejected() {
    String xml = "<?xml version=\\"1.0\\"?><!DOCTYPE r [<!ENTITY x SYSTEM \\"file:///etc/passwd\\">]><r>&x;</r>";
    assertThrows(Exception.class, () -> parser.parse(xml));
}
''',
    ),
    "redirect": dict(
        libs="`HttpServletResponse.sendRedirect`, Spring `redirect:` prefix, `RedirectView`, Spring Security `successHandler`/`SavedRequest`, Ktor `call.respondRedirect`",
        grep=[r"sendRedirect\(", r"\"redirect:\"\s*\+", r"new RedirectView\(|ResponseEntity\.status\(HttpStatus\.FOUND\)", r"respondRedirect\(", r"setDefaultTargetUrl|setTargetUrlParameter|alwaysUseDefaultTargetUrl"],
        sinks=[("`response.sendRedirect(user)`", "Open redirect"),
               ("`return \"redirect:\" + user;`", "Open redirect (and view-name issues)"),
               ("`new RedirectView(user)`", "Open redirect"),
               ("Spring Security `setTargetUrlParameter(\"next\")`", "Login redirect from a parameter")],
        trace=["Trace redirect targets from params and saved requests."],
        safe=["Relative path checks (starts with `/`, not `//` or `/\\evil.com`) plus `URI` host check; Spring Security default saved-request handling."],
        misses=["`url.startsWith(\"https://example.com\")`.",
                "OAuth2 client `redirect-uri` templates with user input."],
        fix='''
static String safeNext(String next) {
    if (next == null || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\\\")) return "/";
    URI u = URI.create(next);
    return (u.getScheme() == null && u.getHost() == null) ? u.toString() : "/";
}
return "redirect:" + safeNext(next);
''',
        test='''
@ParameterizedTest
@ValueSource(strings = {"//evil.com", "/\\\\evil.com", "https://evil.com"})
void nextIsSafe(String n) { assertEquals("/", Redirects.safeNext(n)); }
''',
    ),
    "upload": dict(
        libs="Spring `MultipartFile`, `spring.servlet.multipart.*`, Commons FileUpload, Apache Tika, ImageIO, AWS SDK pre-signed URLs",
        grep=[r"MultipartFile|@RequestPart|Part\b.*getSubmittedFileName", r"getOriginalFilename\(\)|getSubmittedFileName\(\)", r"transferTo\(", r"max-file-size|max-request-size|MultipartConfig", r"getContentType\(\)"],
        sinks=[("`file.transferTo(new File(dir, file.getOriginalFilename()))`", "Client name and path"),
               ("`file.getContentType()` used for validation", "Client-controlled"),
               ("Missing `spring.servlet.multipart.max-file-size`/`max-request-size`", "Default 1MB/10MB; check overrides like `-1`"),
               ("Files written under `src/main/resources/static` or a served directory", "Served from the app origin")],
        trace=["Follow each upload through storage, processing (ImageIO, POI, Tika) and download endpoints."],
        safe=["Generated names, Tika content detection against an allow-list, size limits, private storage, `Content-Disposition: attachment`."],
        misses=["Image/Office parsing of uploads with outdated libraries.",
                "Download endpoints without ownership checks."],
        fix='''
String type = new Tika().detect(file.getInputStream());
Map<String, String> allowed = Map.of("image/png", ".png", "image/jpeg", ".jpg", "application/pdf", ".pdf");
if (!allowed.containsKey(type)) throw new ResponseStatusException(HttpStatus.UNSUPPORTED_MEDIA_TYPE);
Path dest = storageRoot.resolve(UUID.randomUUID() + allowed.get(type));
Files.copy(file.getInputStream(), dest);
''',
        test='''
@Test
void rejectsHtmlUpload() throws Exception {
    var f = new MockMultipartFile("file", "x.png", "image/png", "<script>alert(1)</script>".getBytes());
    mockMvc.perform(multipart("/upload").file(f)).andExpect(status().isUnsupportedMediaType());
}
''',
    ),
    "crypto": dict(
        libs="JCA (`Cipher`, `MessageDigest`, `Mac`, `SecureRandom`, `KeyGenerator`), Bouncy Castle, Spring Security `PasswordEncoder`, JJWT, Nimbus JOSE, Auth0 java-jwt",
        grep=[r"new Random\(|Math\.random\(|ThreadLocalRandom", r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1|SHA-256)\"", r"Cipher\.getInstance\(\s*\"(AES|DES|DESede|RC4|AES/ECB[^\"]*|AES/CBC[^\"]*)\"", r"new IvParameterSpec\(\s*new byte|IvParameterSpec\(\s*\"", r"NoOpPasswordEncoder|StandardPasswordEncoder|Md5PasswordEncoder", r"parseClaimsJwt|setSigningKey\(\s*\"|\.equals\((signature|token|mac|hmac)"],
        sinks=[("`new Random()`, `Math.random()` for tokens", "Predictable"),
               ("`MessageDigest.getInstance(\"MD5\"/\"SHA-1\"/\"SHA-256\")` for passwords", "Fast hash"),
               ("`Cipher.getInstance(\"AES\")`", "Defaults to ECB"),
               ("Static IVs, `DES`, `RC4`, CBC without a MAC", "Weak encryption"),
               ("`NoOpPasswordEncoder`, `Md5PasswordEncoder`", "Plaintext or weak passwords"),
               ("JJWT `parseClaimsJwt` (unsigned) or weak string keys; `.equals` on MACs", "No verification / timing leak")],
        trace=["Determine the purpose of each RNG, hash and cipher."],
        safe=["`SecureRandom`; `BCryptPasswordEncoder`/`Argon2PasswordEncoder`/`DelegatingPasswordEncoder`; `AES/GCM/NoPadding` with a random 12-byte IV; JJWT `verifyWith(key)` and `parseSignedClaims`; `MessageDigest.isEqual`."],
        misses=["Kotlin `kotlin.random.Random` for tokens (not a CSPRNG).",
                "Keys from `\"secret\".getBytes()`."],
        fix='''
SecureRandom rng = new SecureRandom();
byte[] token = new byte[32]; rng.nextBytes(token);

PasswordEncoder enc = PasswordEncoderFactories.createDelegatingPasswordEncoder();

Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
byte[] iv = new byte[12]; rng.nextBytes(iv);
c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));

Claims claims = Jwts.parser().verifyWith(publicKey).requireIssuer("https://auth.example.com")
    .build().parseSignedClaims(jwt).getPayload();
''',
        test='''
@Test
void rejectsUnsignedJwt() {
    String forged = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.";
    assertThrows(JwtException.class, () -> tokens.verify(forged));
}
''',
    ),
    "tls": dict(
        libs="JSSE (`SSLContext`, `TrustManager`, `HostnameVerifier`), OkHttp, Apache HttpClient, Spring `RestTemplate`/`WebClient`, JDBC `sslmode`/`useSSL`",
        grep=[r"X509TrustManager|checkServerTrusted", r"HostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|hostnameVerifier\s*\{", r"TrustAllStrategy|TrustSelfSignedStrategy|InsecureTrustManagerFactory", r"useSSL=false|sslmode=disable|trustServerCertificate=true", r"\"http://"],
        sinks=[("`X509TrustManager` with an empty `checkServerTrusted`", "Trusts every certificate"),
               ("`HostnameVerifier` returning `true`, `NoopHostnameVerifier`", "No hostname check"),
               ("`TrustAllStrategy`, `TrustSelfSignedStrategy`, Netty `InsecureTrustManagerFactory`", "Disabled validation"),
               ("JDBC `trustServerCertificate=true`, `useSSL=false`, `sslmode=disable`", "DB MITM or cleartext"),
               ("`http://` service URLs", "Cleartext")],
        trace=["Check which profile (`application-*.yml`) or flag enables each insecure setting."],
        safe=["Trust stores containing an internal CA; insecure code only under `src/test`."],
        misses=["`@Profile(\"dev\")` beans activated in production via `SPRING_PROFILES_ACTIVE`."],
        fix='''
KeyStore ts = KeyStore.getInstance("PKCS12");
try (InputStream in = Files.newInputStream(Path.of("/etc/ssl/internal-ca.p12"))) { ts.load(in, pass); }
TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
tmf.init(ts);
SSLContext ctx = SSLContext.getInstance("TLS");
ctx.init(null, tmf.getTrustManagers(), null);
HttpClient client = HttpClient.newBuilder().sslContext(ctx).build(); // default hostname verification
''',
        test='''
@Test
void rejectsSelfSigned() {
    assertThrows(SSLHandshakeException.class, () -> apiClient.get("https://self-signed.badssl.com/"));
}
''',
    ),
    "secrets": dict(
        libs="`application.properties`/`application.yml`, Spring Cloud Config, Jasypt, Vault, cloud SDKs, Kotlin `BuildConfig`",
        grep=[r"(?i)(password|secret|api[._-]?key|token|private[._-]?key)\s*[:=]\s*[^\s$\{][^\s]{5,}", r"(?i)(password|secret|apiKey|token)\s*=\s*\"[^\"]{6,}\"", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", r"AKIA[0-9A-Z]{16}|sk_live_|ghp_[0-9A-Za-z]{30,}", r"\.(jks|p12|keystore)\b"],
        sinks=[("`spring.datasource.password=...` committed", "Database access"),
               ("`private static final String SECRET = \"...\"`", "Key in code"),
               ("Committed keystores (`.jks`, `.p12`) with default passwords", "Private keys"),
               ("Jasypt with the encryption password in the same repo", "Decryptable")],
        tools="`gitleaks detect`, `trufflehog git file://.`, Find Security Bugs HARD_CODE_PASSWORD/HARD_CODE_KEY",
        trace=["Check scope, environment and history for each hit."],
        safe=["`${ENV_VAR}` placeholders resolved at runtime; Spring Cloud Vault/secret managers."],
        misses=["`application-prod.yml` committed with real values; test resources reused in staging."],
        fix='''
spring:
  datasource:
    password: ${DB_PASSWORD}   # injected at runtime; rotate the old value first
''',
        test='''
@Test
void noLiteralSecretsInConfig() throws IOException {
    String yml = Files.readString(Path.of("src/main/resources/application.yml"));
    assertFalse(yml.matches("(?s).*password:\\\\s*[^$\\\\s].*"));
}
''',
    ),
    "logs": dict(
        libs="SLF4J/Logback/Log4j 2, Lombok `@ToString`/`@Data`, Spring Boot actuator, `logging.level.*`, Spring `CommonsRequestLoggingFilter`",
        grep=[r"log(ger)?\.(info|debug|warn|error|trace)\(.*(password|token|secret|request|body|header)", r"@Data\b|@ToString(\(|\s|$)", r"CommonsRequestLoggingFilter|setIncludePayload\(true\)|setIncludeHeaders\(true\)", r"logging\.level\.org\.springframework\.web=DEBUG|org\.apache\.http\.wire", r"log4j-core.*2\.(0|1[0-6])\.|printStackTrace\(\)"],
        sinks=[("`log.info(\"user {}\", user)` where `toString()` includes secrets", "Lombok `@Data`/`@ToString` print every field"),
               ("`CommonsRequestLoggingFilter` with payloads/headers", "Bodies and `Authorization`"),
               ("HTTP client wire logging (`org.apache.http.wire`, OkHttp `Level.BODY`)", "Tokens and bodies"),
               ("`server.error.include-stacktrace=always`, `e.printStackTrace()` to responses", "Error disclosure"),
               ("Log4j 2 versions before 2.17.1", "Log4Shell-class lookup injection (CVE-2021-44228 and follow-ups)")],
        trace=["List fields of logged objects; check production log levels and actuator exposure (`/actuator/env`, `/actuator/heapdump`)."],
        safe=["`@ToString.Exclude` on secret fields; Logback masking patterns; IDs only; `server.error.include-*` set to `never`."],
        misses=["Exposed actuator endpoints leaking env and heap dumps.",
                "Exception messages containing SQL with bound values."],
        fix='''
@Data
public class Credentials {
    private String username;
    @ToString.Exclude private String password;
}
// application.yml
// server.error.include-stacktrace: never
// management.endpoints.web.exposure.include: health,info
''',
        test='''
@Test
void loginDoesNotLogPassword(CapturedOutput output) throws Exception {
    mockMvc.perform(post("/login").param("username", "a").param("password", "S3cret-Test-Value"));
    assertFalse(output.getAll().contains("S3cret-Test-Value"));
}
''',
    ),
    "dos": dict(
        libs="`java.util.regex`, Spring multipart limits, Jackson limits (`StreamReadConstraints`), `GZIPInputStream`, ImageIO, Bucket4j/Resilience4j rate limiting, GraphQL Java instrumentation",
        grep=[r"Pattern\.compile\(|\.matches\(|\.replaceAll\(|\.split\(", r"Pattern\.compile\(\s*[a-z]", r"GZIPInputStream|InflaterInputStream|ZipInputStream", r"PageRequest\.of\(|setMaxResults\(|@RequestParam.*(limit|size)", r"StreamReadConstraints|max-file-size|max-request-size", r"Bucket4j|RateLimiter|MaxQueryDepthInstrumentation"],
        sinks=[("`Pattern.compile(user)`", "User-controlled pattern"),
               ("Nested/overlapping quantifiers in `matches`/`replaceAll`/`split` on user input", "Backtracking"),
               ("`GZIPInputStream` read without caps", "Decompression bomb"),
               ("`PageRequest.of(page, userSize)` uncapped", "Expensive queries (Spring Data caps at 2000 by default for web `Pageable`; check config)"),
               ("GraphQL without depth/complexity instrumentation", "Expensive queries"),
               ("Login/OTP endpoints without rate limits", "Brute force, cost")],
        trace=["Check caps before regex and before decompression/parsing."],
        safe=["Length caps; possessive quantifiers/atomic groups; RE2/J for user patterns; `BoundedInputStream`; Jackson `StreamReadConstraints`; Bucket4j on auth endpoints."],
        misses=["Thread-pool exhaustion from slow outbound calls without timeouts (`RestTemplate` defaults have no read timeout)."],
        fix='''
if (input.length() > 320) throw new IllegalArgumentException();
com.google.re2j.Pattern p = com.google.re2j.Pattern.compile("^[^@\\\\s]{1,64}@[^@\\\\s]{1,255}$");
int size = Math.min(Math.max(requestedSize, 1), 100);
try (InputStream in = new BoundedInputStream(new GZIPInputStream(body), 10L * 1024 * 1024)) { /* ... */ }
''',
        test='''
@Test
@Timeout(1)
void emailCheckIsFast() {
    assertThrows(IllegalArgumentException.class, () -> validator.email("a".repeat(50_000) + "!"));
}
''',
    ),
}
