LANG = dict(
    rulesets=['p/default', 'p/javascript', 'p/typescript', 'p/secrets'], maturity='GA', semgrep_langs=['javascript', 'typescript'],
    slug="js", folder="javascript-typescript", name="JavaScript/TypeScript", fence="ts",
    scope="Node.js, Express, Fastify, NestJS, Koa, Next.js, React, Vue, Angular and browser code",
    manifests="`package.json` and the lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`)",
    entry_points="Express/Fastify/Koa routes, NestJS controllers and resolvers, Next.js route handlers (`app/**/route.ts`), server actions (`'use server'`), API routes (`pages/api`), middleware, GraphQL resolvers, WebSocket handlers, queue workers, CLI scripts, and in the browser: URL, `postMessage`, storage and API responses",
    sources="`req.query`, `req.params`, `req.body`, `req.headers`, `req.cookies`, Next.js `searchParams`/`params`/`request.json()`/`formData()`/server action arguments, GraphQL `args`, WebSocket messages, and in the browser `location.*`, `document.referrer`, `postMessage` data, `localStorage`, API responses",
    tools="`semgrep --config p/javascript --config p/typescript --config p/nodejs` (or Opengrep), CodeQL for JavaScript/TypeScript, `eslint-plugin-security`, `njsscan`, `npm audit` / `osv-scanner`",
    test="Jest or Vitest with `supertest` for HTTP handlers",
    glob="-g '*.{js,jsx,ts,tsx,mjs,cjs}' -g '!*.test.*' -g '!*.spec.*' -g '!dist' -g '!.next'",
)

ITEMS = {
    "sqli": dict(
        libs="`pg`, `mysql2`, `sqlite3`/`better-sqlite3`, Sequelize, Knex, Prisma, TypeORM, Drizzle, MikroORM, `mongodb`, Mongoose",
        grep=[r"\.query\(\s*[`]|\.query\([^)]*\+", r"\$queryRawUnsafe|\$executeRawUnsafe", r"\b(knex|db)\.raw\(|whereRaw\(|orderByRaw\(", r"sequelize\.(query|literal)\(", r"createQueryBuilder|\.where\(\s*[`]", r"\$where|\$regex|find(One)?\(\s*req\.(body|query)"],
        sinks=[("`pool.query(\\`... ${x}\\`)` / `\"...\" + x`", "Built SQL text"),
               ("Prisma `$queryRawUnsafe`, `$executeRawUnsafe`", "No binding"),
               ("Knex `raw`, `whereRaw`, `orderByRaw` with interpolation", "Raw SQL"),
               ("Sequelize `sequelize.query(built)`, `Sequelize.literal(x)`", "Raw SQL"),
               ("TypeORM `.query(built)`, `.where(\\`id = ${x}\\`)`, `.orderBy(user)`", "Raw fragments"),
               ("Drizzle `sql.raw(x)`", "Raw SQL"),
               ("Mongo/Mongoose `find(req.body)`, filters from parsed query objects, `$where`, `$regex` from input", "Operator injection, server JS, ReDoS")],
        trace=["Check how `req.query` is parsed: Express's default `qs` parser turns `?a[$ne]=x` into an object.",
               "For each template literal passed to a query function, check whether it is a tagged template (safe for Prisma `$queryRaw`, Drizzle `sql`) or a plain string."],
        safe=["Placeholders: `pool.query('... WHERE id = $1', [id])`, `mysql2` `execute(sql, [v])`.",
              "Prisma client methods and tagged `$queryRaw\\`...${x}\\``; Drizzle `sql\\`...${x}\\``.",
              "Knex `.where({ email })`, `.whereRaw('a = ?', [x])`.",
              "Mongoose with `sanitizeFilter: true`, or values coerced with `String(x)` and schema validation (zod/joi) rejecting objects.",
              "Sort columns from an allow-list."],
        misses=["Template literals that *look* tagged but aren't (`prisma.$queryRawUnsafe(\\`...\\`)`).",
                "`orderBy`/`limit` from query strings in TypeORM/Knex builders.",
                "GraphQL resolvers passing `args.filter` objects straight to Mongo.",
                "Login with `User.findOne({ email, password })` where `password` can be an object."],
        fix='''
// node-postgres
await pool.query('SELECT id FROM users WHERE email = $1', [email]);
// Prisma (tagged template binds values)
await prisma.$queryRaw`SELECT id FROM users WHERE email = ${email}`;
// Mongoose
mongoose.set('sanitizeFilter', true);
const body = z.object({ email: z.string().email(), password: z.string() }).parse(req.body);
const user = await User.findOne({ email: body.email });
// Allow-listed sort
const sort = ({ name: 'name', created: 'created_at' } as const)[String(req.query.sort)] ?? 'created_at';
''',
        test='''
test('search treats injection as data', async () => {
  const res = await request(app).get('/users').query({ email: "' OR '1'='1" });
  expect(res.body).toHaveLength(0);
});
test('login rejects operator objects', async () => {
  const res = await request(app).post('/login').send({ email: 'a@b.c', password: { $ne: null } });
  expect(res.status).toBe(400);
});
''',
    ),
    "cmdi": dict(
        libs="`child_process`, `execa`, `shelljs`, `cross-spawn`, `simple-git`",
        grep=[r"child_process|from .node:child_process.", r"\bexec(Sync)?\(", r"spawn(Sync)?\([^)]*shell:\s*true", r"execa(Command|Sync)?\(|\$`", r"shell\.exec\("],
        sinks=[("`exec/execSync(string)`", "Runs through `/bin/sh` or `cmd.exe`"),
               ("`spawn/execFile(..., { shell: true })`", "Shell enabled"),
               ("`execaCommand(string)`, execa with `shell: true`, execa `$` with unescaped strings", "Shell or string parsing"),
               ("`shelljs.exec(string)`", "Shell"),
               ("`spawn('git', [userArg])`, `simple-git` with user refs/URLs", "Argument injection")],
        trace=["For each call, determine whether a shell is involved and which arguments are user-controlled."],
        safe=["`execFile`/`spawn` with a fixed binary, an argument array, `shell` unset, and user values validated and placed after `--`.",
              "execa with an argument array (execa escapes and doesn't use a shell by default)."],
        misses=["Windows: `spawn` of `.bat`/`.cmd` files implies `cmd.exe` parsing even without `shell: true` (patched behaviour now throws `EINVAL` unless `shell: true`; check Node version).",
                "`exec` inside build scripts or serverless functions handling user input.",
                "Prototype pollution gadgets that set `shell` or `env` on spawn options (see the prototype pollution skill)."],
        fix='''
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const run = promisify(execFile);

if (!/^[\\w.-]{1,64}$/.test(fileName)) throw new Error('bad name');
await run('convert', ['--', `/srv/in/${fileName}`, '/srv/out/x.png'], { timeout: 10_000 });
''',
        test='''
test.each(['a.png; id', '$(id).png', '--help'])('rejects %s', async (name) => {
  await expect(convert(name)).rejects.toThrow();
});
''',
    ),
    "codei": dict(
        libs="`vm`, `vm2` (abandoned), `isolated-vm`, EJS, Pug, Handlebars, Nunjucks, lodash `template`, `mathjs`, `expr-eval`",
        grep=[r"\beval\(|new Function\(", r"set(Timeout|Interval)\(\s*[\"`a-z]", r"vm\.(runIn|Script|compileFunction)|vm2", r"ejs\.(render|compile)\(|pug\.(render|compile)\(|Handlebars\.compile\(|nunjucks\.renderString\(|_\.template\(", r"require\(\s*[a-zA-Z_]|import\(\s*[a-zA-Z_]"],
        sinks=[("`eval(x)`, `new Function(x)`, `setTimeout(string)`", "Executes code"),
               ("`vm.runInNewContext(x)` / `vm2`", "Not a security boundary; escapes are known"),
               ("`ejs.render(userTemplate)`, `pug.compile(user)`, `Handlebars.compile(user)`, `nunjucks.renderString(user)`, `_.template(user)`", "Template source from user (SSTI)"),
               ("`require(user)` / `import(user)`", "Loads attacker-chosen module paths"),
               ("`mathjs.evaluate(user)` (older versions), `expr-eval` with functions exposed", "Expression evaluation")],
        trace=["For each sink, trace the code or template text, including templates stored in a database or CMS."],
        safe=["`res.render('view', data)` with templates from disk; `JSON.parse` for data; dispatch through an object map of allowed functions; `isolated-vm` with strict limits for truly necessary user scripts."],
        misses=["`ejs.render(str, data, opts)` where `opts` comes from the request (EJS option gadgets).",
                "Template strings composed with user input before `compile`.",
                "Excel/CSV exports of user data (formula injection: prefix `=`, `+`, `-`, `@` cells)."],
        fix='''
// Before: const result = eval(req.body.expr)
const ops = { add: (a: number, b: number) => a + b, mul: (a: number, b: number) => a * b } as const;
const { op, a, b } = z.object({ op: z.enum(['add', 'mul']), a: z.number(), b: z.number() }).parse(req.body);
const result = ops[op](a, b);

// Templates: source from disk only
res.render('welcome', { name });
''',
        test='''
test('expression endpoint does not evaluate code', async () => {
  const res = await request(app).post('/calc').send({ op: 'process.exit()', a: 1, b: 2 });
  expect(res.status).toBe(400);
});
''',
    ),
    "xss": dict(
        libs="React, Next.js, Vue, Angular, Svelte, jQuery, EJS/Pug/Handlebars, `marked`/`markdown-it`, DOMPurify, `sanitize-html`",
        grep=[r"dangerouslySetInnerHTML", r"\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\(|document\.write\(", r"v-html|bypassSecurityTrust|\{@html", r"\$\([^)]*\)\.html\(|\.append\(", r"(href|src)=\{[a-zA-Z_.]+\}", r"<%-|!\{|\{\{\{", r"res\.send\(.*req\.", r"location(\.href)?\s*=|window\.open\("],
        sinks=[("`dangerouslySetInnerHTML={{ __html: x }}`", "Raw HTML in React"),
               ("`el.innerHTML/outerHTML = x`, `insertAdjacentHTML`, `document.write`", "DOM XSS sinks"),
               ("Vue `v-html`, Angular `bypassSecurityTrust*`, Svelte `{@html}`", "Framework escape hatches"),
               ("jQuery `$(x)`, `.html(x)`, `.append(x)`", "HTML parsing of strings"),
               ("`<a href={user}>`, `location = user`, `window.open(user)`", "`javascript:` URLs"),
               ("EJS `<%- x %>`, Pug `!{x}`, Handlebars `{{{x}}}`", "Unescaped server templates"),
               ("`res.send(\\`<p>${req.query.q}</p>\\`)`", "Raw HTML response"),
               ("`marked(x)`/markdown-it with `html: true` rendered without sanitising", "HTML through Markdown")],
        trace=["For DOM sinks, trace from `location`, `postMessage`, storage and API responses.",
               "For SSR, check state serialisation into `<script>` (escape `<`, `>`, `&`, U+2028/2029).",
               "Check `postMessage` listeners for `event.origin` validation."],
        safe=["JSX text `{x}` and attribute values other than URLs.",
              "HTML sanitised with DOMPurify (current version) immediately before insertion.",
              "URL attributes validated with `new URL(x)` and a protocol allow-list (`http:`, `https:`, `mailto:`)."],
        misses=["React 18 and earlier still render `javascript:` URLs (with a dev warning); check the version.",
                "`dangerouslySetInnerHTML` fed by CMS/Markdown content editable by other users.",
                "Next.js `redirect()`/`router.push()` to user URLs (see the open redirect skill).",
                "Sanitise-then-modify: sanitized HTML later concatenated or passed through a different parser."],
        fix='''
import DOMPurify from 'dompurify';

// Text: let React escape
<p>{comment}</p>
// Rich HTML: sanitize right before insertion
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
// URLs: allow-list protocols
function safeHref(u: string) {
  try { const p = new URL(u, location.origin); return ['http:', 'https:', 'mailto:'].includes(p.protocol) ? p.href : '#'; }
  catch { return '#'; }
}
// postMessage
window.addEventListener('message', (e) => { if (e.origin !== 'https://app.example.com') return; /* ... */ });
''',
        test='''
test('comment renders script as text', () => {
  render(<Comment text={'<img src=x onerror=alert(1)>'} />);
  expect(document.querySelector('img')).toBeNull();
});
test('safeHref blocks javascript URLs', () => {
  expect(safeHref('javascript:alert(1)')).toBe('#');
});
''',
    ),
    "path": dict(
        libs="`fs`, `fs/promises`, `path`, Express `res.sendFile`/`res.download`/`express.static`, `adm-zip`, `unzipper`, `tar`, `yauzl`, multer",
        grep=[r"fs(\.promises)?\.(readFile|writeFile|createReadStream|createWriteStream|unlink|rm|readdir|stat|open)(Sync)?\(", r"path\.(join|resolve)\(", r"res\.(sendFile|download)\(", r"extractAllTo|\.extract\(|entry\.(path|fileName)|unzipper|yauzl"],
        sinks=[("`fs.readFile(path.join(dir, user))`", "`..` escapes `dir`"),
               ("`path.resolve(dir, user)`", "An absolute `user` replaces `dir`"),
               ("`res.sendFile(user)` without `root`, `res.download(user)`", "Arbitrary file read"),
               ("adm-zip `extractAllTo`, unzipper/yauzl/tar using `entry.path`", "Zip-slip (check library version and options)")],
        trace=["Trace path parts from `req.params`, `req.query`, upload `originalname`, archive entries and DB fields."],
        safe=["`res.sendFile(name, { root: dir })` and `express.static(dir)` (they reject traversal).",
              "`path.resolve(base, user)` followed by `target.startsWith(base + path.sep)`.",
              "IDs mapped to server-side paths."],
        misses=["Checks for `..` before `decodeURIComponent`.",
                "Next.js route handlers reading files with `params.slug.join('/')`.",
                "Symlinks in upload directories."],
        fix='''
import path from 'node:path';
const BASE = path.resolve('/srv/data');
function resolveSafe(name: string) {
  const target = path.resolve(BASE, name);
  if (!target.startsWith(BASE + path.sep)) throw new Error('bad path');
  return target;
}
res.sendFile(name, { root: BASE, dotfiles: 'deny' });
''',
        test='''
test.each(['../../etc/passwd', '/etc/passwd', '..%2f..%2fetc%2fpasswd'])('blocks %s', async (n) => {
  const res = await request(app).get('/files').query({ name: n });
  expect(res.status).not.toBe(200);
});
''',
    ),
    "ssrf": dict(
        libs="`fetch` (undici), `axios`, `got`, `node-fetch`, `needle`, `http(s).request`, Puppeteer/Playwright, `next/image`, `http-proxy`",
        grep=[r"\bfetch\(", r"axios(\.(get|post|request))?\(", r"\bgot(\.(get|post))?\(|needle\(|https?\.(get|request)\(", r"page\.goto\(|browser\.newPage", r"remotePatterns|createProxyServer|proxy\("],
        sinks=[("`fetch(userUrl)`, `axios.get(userUrl)`, `got(userUrl)`", "Server-side request to attacker destination"),
               ("Puppeteer/Playwright `page.goto(user)`, HTML-to-PDF of user HTML", "Headless browser reaches internal URLs and `file://`"),
               ("`http-proxy` / custom proxy routes with user target", "Open proxy"),
               ("`next.config.js` `images.remotePatterns` with `hostname: '**'`", "Image optimizer fetches arbitrary hosts"),
               ("Axios `baseURL` combined with absolute user paths", "An absolute URL in the path overrides `baseURL`")],
        trace=["Trace URL, host and port from request data and stored integrations/webhooks.",
               "Check redirect behaviour (`fetch` follows redirects by default; axios `maxRedirects`)."],
        safe=["Fixed origin with user data only in `encodeURIComponent`-escaped path segments.",
              "Exact host allow-list on `new URL(x)` with `redirect: 'manual'`.",
              "A custom `lookup`/dispatcher that rejects private IPs at connect time (e.g. `ssrf-req-filter`, undici `Agent` with `connect.lookup`)."],
        misses=["Axios: `axios.get(userPath, { baseURL })` where `userPath` is absolute.",
                "DNS rebinding between validation and request.",
                "`http://0`, decimal and IPv6-mapped addresses bypassing string checks."],
        fix='''
import { Agent } from 'undici';
import ipaddr from 'ipaddr.js';
import dns from 'node:dns';

const agent = new Agent({ connect: { lookup: (host, opts, cb) => dns.lookup(host, opts, (err, addr, fam) => {
  if (err) return cb(err, addr, fam);
  const range = ipaddr.process(String(addr)).range();
  if (range !== 'unicast') return cb(new Error('blocked destination'), addr, fam);
  cb(null, addr, fam);
}) } });

const u = new URL(userUrl);
if (u.protocol !== 'https:') throw new Error('https only');
await fetch(u, { dispatcher: agent, redirect: 'manual', signal: AbortSignal.timeout(5000) });
''',
        test='''
test.each(['http://127.0.0.1/', 'http://169.254.169.254/', 'http://[::1]/', 'http://2130706433/'])('blocks %s', async (u) => {
  await expect(fetchPreview(u)).rejects.toThrow();
});
''',
    ),
    "deser": dict(
        libs="`node-serialize`, `serialize-javascript`, `funcster`, `js-yaml`, `v8.deserialize`, class-transformer, custom JSON revivers",
        grep=[r"node-serialize|unserialize\(", r"serialize-javascript", r"yaml\.load\(|js-yaml", r"v8\.deserialize\(", r"plainToInstance|plainToClass|JSON\.parse\([^)]*,\s*\("],
        sinks=[("`require('node-serialize').unserialize(x)`", "Executes IIFE functions in payloads"),
               ("`eval(serialize-javascript output)` on untrusted data", "Code execution"),
               ("`js-yaml` < 4 `yaml.load` (non-safe schema) or custom types", "Function/regexp construction"),
               ("`v8.deserialize(untrusted)`", "Not designed for untrusted input"),
               ("Revivers or class-transformer creating classes chosen by input", "Type confusion / gadgets")],
        trace=["Find where serialized bytes originate (cookies, Redis, queues, uploads)."],
        safe=["`JSON.parse` plus schema validation (zod/ajv); `js-yaml` 4 `load` (safe by default) for data."],
        misses=["Session stores or caches writable by other services.",
                "JSON parsed then deep-merged (prototype pollution; see that skill)."],
        fix='''
const State = z.object({ step: z.number().int(), items: z.array(z.string()).max(100) });
const state = State.parse(JSON.parse(req.cookies.state ?? '{}'));
''',
        test='''
test('state cookie rejects function payloads', async () => {
  const evil = encodeURIComponent('{"rce":"_$$ND_FUNC$$_function(){return 1}()"}');
  const res = await request(app).get('/').set('Cookie', `state=${evil}`);
  expect(res.status).toBe(400);
});
''',
    ),
    "xxe": dict(
        libs="`libxmljs`/`libxmljs2`, `xml2js`, `fast-xml-parser`, `xmldom`, SAML libraries (`passport-saml`, `samlify`), SVG processors",
        grep=[r"libxmljs2?\.parseXml(String)?\(", r"noent\s*:\s*true|dtdload|nonet\s*:\s*false", r"xml2js|fast-xml-parser|xmldom|DOMParser", r"saml|svg"],
        sinks=[("`libxmljs.parseXml(x, { noent: true })` (or `dtdload`)", "External entities resolved"),
               ("SAML libraries on old versions using `xmldom`", "Signature-wrapping and parser issues"),
               ("`fast-xml-parser` with entity processing options enabled", "Entity expansion DoS")],
        trace=["Trace XML (request bodies, SAML responses, uploaded SVG/DOCX) into the parser and read its options."],
        safe=["`xml2js` and `fast-xml-parser` default configs (no external entities); `libxmljs` without `noent`/`dtdload`."],
        misses=["Old `xmldom` versions used by SAML libraries (known parsing bugs); check lockfile versions."],
        fix='''
import { XMLParser } from 'fast-xml-parser';
const parser = new XMLParser({ processEntities: false, allowBooleanAttributes: true });
const doc = parser.parse(xmlString);
// libxmljs: never pass { noent: true } or { dtdload: true } for untrusted XML
''',
        test='''
test('parser does not expand external entities', () => {
  const xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>';
  expect(JSON.stringify(parseXml(xml))).not.toContain('root:');
});
''',
    ),
    "redirect": dict(
        libs="Express `res.redirect`, Next.js `redirect`/`NextResponse.redirect`/`router.push`, Koa `ctx.redirect`, Fastify `reply.redirect`, OAuth libraries",
        grep=[r"res\.redirect\(|ctx\.redirect\(|reply\.redirect\(", r"NextResponse\.redirect\(|\bredirect\(|router\.(push|replace)\(", r"location(\.href)?\s*=|location\.(assign|replace)\(|window\.open\(", r"(next|returnTo|redirect|callbackUrl|return_url)"],
        sinks=[("`res.redirect(req.query.next)`", "Server open redirect"),
               ("Next.js `redirect(param)`, `NextResponse.redirect(new URL(param, req.url))`", "`new URL(absolute, base)` ignores the base"),
               ("`router.push(param)`, `location.href = param`", "Client redirect; `javascript:` gives XSS"),
               ("NextAuth/Auth.js `callbackUrl` handling customised in callbacks", "Check the `redirect` callback")],
        trace=["Trace `next`, `returnTo`, `callbackUrl` from query, body, cookies and storage."],
        safe=["Relative path check (starts with `/`, not `//` or `/\\evil.com`) then `new URL(p, origin).origin === origin`.",
              "Auth.js default `redirect` callback (same-origin only)."],
        misses=["`url.startsWith('https://app.example.com')` checks.",
                "`new URL(param, req.url)` assumed to stay on the same origin."],
        fix='''
function safeNext(next: unknown, origin: string): string {
  if (typeof next !== 'string' || !next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\\\')) return '/';
  const u = new URL(next, origin);
  return u.origin === origin ? u.pathname + u.search + u.hash : '/';
}
res.redirect(safeNext(req.query.next, 'https://app.example.com'));
''',
        test='''
test.each(['//evil.com', '/\\\\evil.com', 'https://evil.com', 'javascript:alert(1)'])('safeNext(%s)', (v) => {
  expect(safeNext(v, 'https://app.example.com')).toBe('/');
});
''',
    ),
    "upload": dict(
        libs="multer, busboy, formidable, `@fastify/multipart`, Next.js `request.formData()`, AWS SDK pre-signed URLs, `file-type`, sharp",
        grep=[r"multer\(|\.single\(|\.array\(", r"originalname|file\.name", r"formidable|busboy|formData\(\)", r"getSignedUrl|createPresignedPost|PutObjectCommand"],
        sinks=[("multer `diskStorage` `filename` using `file.originalname`", "Client name and path"),
               ("No `limits` / `fileFilter`", "Unbounded size and any type"),
               ("`file.mimetype` trusted", "Client-controlled"),
               ("Pre-signed PUT URLs without `ContentType`/`ContentLength` conditions, or with `ACL: public-read`", "Uncontrolled uploads"),
               ("`express.static(uploadsDir)` on the main origin", "Inline HTML/SVG XSS")],
        trace=["Follow each upload to storage, processing (sharp, unzip) and serving."],
        safe=["multer `limits`, a server-generated filename, magic-byte checks with `file-type`, storage in a private bucket, served with `Content-Disposition: attachment` and `nosniff` or from a separate domain."],
        misses=["`createPresignedPost` without `content-length-range` and `Content-Type` conditions.",
                "sharp/image processing without `limitInputPixels`."],
        fix='''
import { fileTypeFromBuffer } from 'file-type';
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } });
app.post('/upload', upload.single('file'), async (req, res) => {
  const type = await fileTypeFromBuffer(req.file!.buffer);
  if (!type || !['image/png', 'image/jpeg', 'application/pdf'].includes(type.mime)) return res.status(415).end();
  const key = `${crypto.randomUUID()}.${type.ext}`;
  await s3.send(new PutObjectCommand({ Bucket, Key: key, Body: req.file!.buffer, ContentType: type.mime }));
  res.json({ key });
});
''',
        test='''
test('rejects HTML disguised as PNG', async () => {
  const res = await request(app).post('/upload').attach('file', Buffer.from('<script>alert(1)</script>'), 'x.png');
  expect(res.status).toBe(415);
});
''',
    ),
    "crypto": dict(
        libs="`node:crypto`, Web Crypto, `bcrypt`/`bcryptjs`, `argon2`, `jsonwebtoken`, `jose`, `uuid`, `crypto-js`",
        grep=[r"Math\.random\(", r"createHash\(\s*.(md5|sha1).", r"createCipher\(|aes-\d+-ecb|des-|rc4", r"jwt\.(verify|decode)\(", r"===?\s*(token|signature|hmac|digest)|(token|signature|hmac|digest)\s*===?", r"crypto-js"],
        sinks=[("`Math.random()` for tokens, OTPs, IDs", "Predictable"),
               ("`createHash('md5'|'sha1'|'sha256').update(password)`", "Fast password hash"),
               ("`crypto.createCipher` (removed in Node 22), ECB modes, static IVs", "Weak encryption"),
               ("`jwt.verify(t, key)` without `algorithms`; `jwt.decode` used for auth", "Algorithm confusion / no verification"),
               ("`===` on HMACs or tokens", "Timing leak"),
               ("crypto-js AES with a passphrase string", "Weak KDF (MD5-based EVP_BytesToKey)")],
        trace=["Find what each random value or hash is used for."],
        safe=["`crypto.randomBytes`, `crypto.randomUUID`, `crypto.getRandomValues`.",
              "`argon2.hash` or `bcrypt.hash(pw, 12)`.",
              "AES-256-GCM via `createCipheriv` with a 12-byte random IV and auth tag checked.",
              "`jwt.verify(t, key, { algorithms: ['RS256'], audience, issuer })` or `jose.jwtVerify` with `algorithms`.",
              "`crypto.timingSafeEqual` on equal-length buffers."],
        misses=["`uuid` v1 used as a secret; short numeric OTPs without attempt limits.",
                "Browser code generating secrets with `Math.random`."],
        fix='''
const token = crypto.randomBytes(32).toString('base64url');
const hash = await argon2.hash(password, { type: argon2.argon2id });
const claims = jwt.verify(raw, publicKey, { algorithms: ['RS256'], audience: 'api', issuer: 'https://auth.example.com' });
const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
''',
        test='''
test('rejects alg none', () => {
  const forged = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.';
  expect(() => verifyToken(forged)).toThrow();
});
''',
    ),
    "tls": dict(
        libs="`https`, `tls`, undici, axios, got, database clients (`pg` `ssl`), `NODE_TLS_REJECT_UNAUTHORIZED`",
        grep=[r"rejectUnauthorized\s*:\s*false", r"NODE_TLS_REJECT_UNAUTHORIZED", r"checkServerIdentity\s*:", r"ssl\s*:\s*\{[^}]*rejectUnauthorized|sslmode=disable", r"\"http://"],
        sinks=[("`new https.Agent({ rejectUnauthorized: false })`, axios `httpsAgent`, `tls.connect({rejectUnauthorized:false})`", "No validation"),
               ("`process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'`", "Disables validation process-wide"),
               ("`checkServerIdentity: () => undefined`", "No hostname check"),
               ("`pg` `ssl: { rejectUnauthorized: false }`", "DB MITM"),
               ("`http://` API base URLs in config", "Cleartext")],
        trace=["Find which environments set these options (env files, Dockerfiles, deployment manifests)."],
        safe=["`ca: fs.readFileSync('internal-ca.pem')` with validation on; settings confined to tests."],
        misses=["`NODE_TLS_REJECT_UNAUTHORIZED=0` in Dockerfiles, `.env.production` or CI scripts."],
        fix='''
const agent = new https.Agent({ ca: fs.readFileSync('/etc/ssl/internal-ca.pem') }); // rejectUnauthorized defaults to true
const client = axios.create({ baseURL: 'https://api.internal', httpsAgent: agent, timeout: 10_000 });
''',
        test='''
test('client rejects self-signed certificates', async () => {
  await expect(client.get(selfSignedServerUrl)).rejects.toThrow(/self[- ]signed|certificate/i);
});
''',
    ),
    "secrets": dict(
        libs="`dotenv`, Next.js env (`NEXT_PUBLIC_*`), Vite env (`VITE_*`), cloud SDKs, Stripe/Twilio/SendGrid SDKs, Firebase config",
        grep=[r"(?i)(password|secret|api_?key|token|private_?key)\s*[:=]\s*[\"`][^\"`]{6,}", r"NEXT_PUBLIC_[A-Z_]*(SECRET|KEY|TOKEN)|VITE_[A-Z_]*(SECRET|KEY|TOKEN)", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", r"AKIA[0-9A-Z]{16}|sk_live_|ghp_[0-9A-Za-z]{30,}|xox[bap]-"],
        sinks=[("Secrets in source or committed `.env*`", "Repo exposure"),
               ("`NEXT_PUBLIC_*` / `VITE_*` variables holding secrets", "Inlined into the browser bundle"),
               ("JWT/session secrets as literals", "Token forgery"),
               ("Seed scripts creating default admin passwords", "Default credentials")],
        tools="`gitleaks detect`, `trufflehog git file://.`, GitHub secret scanning, Semgrep secrets rules",
        trace=["For each hit, determine scope, environment and whether it ships to browsers."],
        safe=["Server-only env vars read at runtime; Stripe `pk_` publishable keys; Firebase web config with locked-down security rules."],
        misses=["Source maps or built bundles (`.next/`, `dist/`) committed with secrets.",
                "Secrets in `next.config.js` `env` block (inlined at build)."],
        fix='''
// server-only module
import 'server-only';
const secret = process.env.JWT_SECRET;
if (!secret || secret.length < 32) throw new Error('JWT_SECRET missing');
// Rotate any exposed key first, then remove it from code and history
''',
        test='''
test('client bundle contains no secret values', async () => {
  const bundle = await readBuiltBundles();
  expect(bundle).not.toMatch(/sk_live_|-----BEGIN PRIVATE KEY-----/);
});
''',
    ),
    "logs": dict(
        libs="`console`, pino, winston, bunyan, morgan, Sentry, Datadog/OpenTelemetry, axios interceptors",
        grep=[r"console\.(log|info|debug|error)\(.*(req|body|headers|token|password|err\b)", r"logger\.(info|debug|error|warn)\(.*(req|body|headers|token|password)", r"morgan\(|pino\(|winston\.createLogger", r"sendDefaultPii|beforeSend", r"res\.(status\(5\d\d\)\.)?(send|json)\(\s*(err|error)"],
        sinks=[("`console.log(req.body)`, `logger.info({ req })`", "Passwords, tokens and PII"),
               ("`console.error(err)` for axios errors", "`err.config.headers` includes `Authorization`"),
               ("pino/winston without `redact`", "Secrets in structured logs"),
               ("Sentry `sendDefaultPii: true`, no `beforeSend` scrubbing", "PII to third party"),
               ("`res.status(500).json(err)` / `err.stack` in responses", "Error disclosure")],
        trace=["List the fields of each logged object (request, error, user)."],
        safe=["pino `redact` paths for headers and secret fields; logging IDs only; generic error responses with a correlation ID."],
        misses=["Tokens in URLs captured by morgan access logs.",
                "Next.js server action arguments logged in error handlers."],
        fix='''
const logger = pino({ redact: { paths: ['req.headers.authorization', 'req.headers.cookie', '*.password', '*.token', '*.cardNumber'], censor: '[REDACTED]' } });
app.use((err, req, res, _next) => {
  const id = crypto.randomUUID();
  logger.error({ err: { message: err.message, name: err.name }, id });
  res.status(500).json({ error: 'internal error', id });
});
''',
        test='''
test('login does not log password', async () => {
  const lines = captureLogs();
  await request(app).post('/login').send({ email: 'a@b.c', password: 'S3cret-Test-Value' });
  expect(lines.join('\\n')).not.toContain('S3cret-Test-Value');
});
''',
    ),
    "dos": dict(
        libs="`express.json`/body-parser limits, `RegExp`, `re2`, `zlib`, sharp, GraphQL servers (Apollo, Yoga), rate limiters (`express-rate-limit`, `@fastify/rate-limit`)",
        grep=[r"new RegExp\(", r"\/[^/]*(\([^)]*[+*]\)[+*]|\(\.\*[^)]*\)[*+])[^/]*\/", r"limit\s*:\s*.(\d+mb|Infinity)|bodyParser|express\.json\(", r"zlib\.(gunzip|inflate|createGunzip)", r"\.(limit|take)\(\s*(req|args|Number)", r"rateLimit|ApolloServer|createYoga"],
        sinks=[("`new RegExp(userInput)`", "User-controlled pattern"),
               ("Regex literals with nested quantifiers run on user input", "Catastrophic backtracking in V8"),
               ("`express.json({ limit: '50mb' })` or no limits on raw/text parsers", "Large bodies"),
               ("`zlib.gunzip` without `maxOutputLength`", "Decompression bomb"),
               ("`.take(Number(req.query.limit))`", "Unbounded pagination"),
               ("GraphQL without depth/complexity/alias limits", "Expensive queries"),
               ("Login/OTP routes without rate limiting", "Brute force, cost")],
        trace=["Check input length caps before regexes and limits before parsing and decompression."],
        safe=["`re2` for user-facing regexes, length caps before matching, `maxOutputLength` on zlib, capped pagination, GraphQL depth/cost plugins, rate limiting on auth/OTP."],
        misses=["Validator libraries with vulnerable regexes (check `validator`, `moment`, `ua-parser-js` versions).",
                "Event-loop blocking from synchronous crypto (`pbkdf2Sync`, `scryptSync`) on request paths."],
        fix='''
import RE2 from 're2';
const EMAIL = new RE2('^[^@\\\\s]{1,64}@[^@\\\\s]{1,255}$');
if (input.length > 320 || !EMAIL.test(input)) return res.status(400).end();

app.use(express.json({ limit: '100kb' }));
const limit = Math.min(Math.max(Number(req.query.limit) || 20, 1), 100);
zlib.gunzipSync(buf, { maxOutputLength: 10 * 1024 * 1024 });
app.use('/auth', rateLimit({ windowMs: 60_000, limit: 10 }));
''',
        test='''
test('email validation completes quickly on hostile input', () => {
  const t = performance.now();
  isValidEmail('a'.repeat(50_000) + '!');
  expect(performance.now() - t).toBeLessThan(50);
});
''',
    ),
    "protopoll": dict(
        libs="lodash (`merge`, `mergeWith`, `defaultsDeep`, `set`, `zipObjectDeep`), `deepmerge`, `hoek`, `dot-prop`, `object-path`, `set-value`, `mixin-deep`, `qs`, jQuery `extend`",
        grep=[r"_\.(merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\(", r"deepmerge|merge\(|extend\(\s*true", r"\[[a-zA-Z_]+\]\[[a-zA-Z_]+\]\s*=", r"__proto__|constructor\.prototype", r"allowPrototypes|qs\.parse"],
        sinks=[("`_.merge(target, req.body)`, `_.defaultsDeep`, custom recursive merges", "Global prototype write"),
               ("`_.set(obj, req.body.path, v)`, `obj[a][b] = c` with user keys", "Path-based pollution"),
               ("`qs.parse(x, { allowPrototypes: true })`", "Parser builds polluting objects"),
               ("`$.extend(true, {}, userObj)`", "Deep extend")],
        trace=["Trace user objects and keys into merges, clones and setters; then search for gadgets (spawn options, template options, `isAdmin`-style checks on plain objects)."],
        safe=["`Object.create(null)` or `Map` for user-keyed data; schema validation that strips unknown keys before merge; current lodash versions with the CVEs fixed (check the lockfile)."],
        misses=["Blocking `__proto__` but not `constructor.prototype`.",
                "Key checks only at the top level.",
                "Client-side query/hash parsers polluting front-end library config (DOM XSS)."],
        fix='''
const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);
export function safeMerge<T extends object>(target: T, source: unknown): T {
  if (!source || typeof source !== 'object') return target;
  for (const key of Object.keys(source)) {
    if (BLOCKED.has(key)) continue;
    const v = (source as Record<string, unknown>)[key];
    const t = target as Record<string, unknown>;
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      if (!Object.hasOwn(t, key) || typeof t[key] !== 'object') t[key] = Object.create(null);
      safeMerge(t[key] as object, v);
    } else t[key] = v;
  }
  return target;
}
''',
        test='''
test.each([
  '{"__proto__":{"polluted":1}}',
  '{"constructor":{"prototype":{"polluted":1}}}',
])('no global pollution for %s', (json) => {
  safeMerge({}, JSON.parse(json));
  expect(({} as any).polluted).toBeUndefined();
});
''',
    ),
}
