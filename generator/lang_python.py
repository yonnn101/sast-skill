LANG = dict(
    rulesets=['p/default', 'p/python', 'p/secrets'], maturity='GA', semgrep_langs=['python'],
    slug="python", folder="python", name="Python", fence="python",
    scope="Django, Flask, FastAPI, Starlette, SQLAlchemy, Celery and scripts",
    manifests="`pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock` or `Pipfile.lock`",
    entry_points="Django views and DRF viewsets/serializers, Flask routes and blueprints, FastAPI path operations and dependencies, GraphQL resolvers (Graphene, Strawberry), Celery/RQ tasks, management commands, CLI (`argparse`, `click`, `typer`), file and archive processors",
    sources="Django `request.GET/POST/body/FILES/headers/COOKIES`, DRF `request.data`/`query_params`, Flask `request.args/form/json/files/headers/cookies/values`, FastAPI path/query/body parameters and `Request`, Celery task arguments, environment variables an attacker can influence, files and archives",
    tools="`bandit -r .`, `semgrep --config p/python --config p/django --config p/flask`, CodeQL for Python, `pip-audit`",
    test="pytest with Django's test client, Flask's `test_client()` or FastAPI's `TestClient`",
    glob="-g '*.py' -g '!test_*.py' -g '!*_test.py' -g '!tests/**' -g '!migrations/**'",
)

ITEMS = {
    "sqli": dict(
        libs="DB-API drivers (`psycopg`, `psycopg2`, `pymysql`, `sqlite3`), Django ORM, SQLAlchemy, Peewee, Tortoise, PyMongo, Motor, MongoEngine",
        grep=[r"execute(many)?\(\s*f[\"']|execute(many)?\([^,)]*(%|\.format\(|\+)", r"\.raw\(|\.extra\(|RawSQL\(", r"text\(\s*f[\"']|text\([^)]*(\.format|%|\+)", r"order_by\(\s*(request|params|f[\"'])", r"\$where|\$regex|find(_one)?\(\s*request"],
        sinks=[("`cursor.execute(f\"... {x}\")`, `%` or `.format()` into SQL", "Built SQL"),
               ("Django `Model.objects.raw(built)`, `.extra(where=[built])`, `RawSQL(built, ...)`", "Raw SQL"),
               ("SQLAlchemy `text(f\"...\")`, `session.execute(built_str)`", "Raw SQL"),
               ("`order_by(text(user))` / `.order_by(user)` with arbitrary names", "Identifier injection"),
               ("PyMongo `find(request.json)`, `$where`, `$regex` from input", "Operator injection")],
        trace=["Note that `cursor.execute(sql % params)` is vulnerable while `cursor.execute(sql, params)` is safe; check for the comma.",
               "In DRF, check `filter_backends` / `ordering_fields` for unrestricted ordering."],
        safe=["`cursor.execute(\"... WHERE id = %s\", (id,))` (placeholder style depends on the driver).",
              "Django ORM lookups `filter(email=x)`; `raw(\"... %s\", [x])`.",
              "SQLAlchemy `select(User).where(User.email == x)`; `text(\"... :e\")` with bound params.",
              "DRF `OrderingFilter` with an explicit `ordering_fields` list."],
        misses=["`execute(\"...%s\" % x)`: looks parameterised but uses string formatting.",
                "Django `.extra()` and `RawSQL` in annotations.",
                "PyMongo filters from `request.get_json()` dicts with `$ne`/`$gt` keys."],
        fix='''
cur.execute("SELECT id FROM users WHERE email = %s", (email,))
User.objects.filter(email=email).first()
session.execute(text("SELECT id FROM users WHERE email = :e"), {"e": email})
SORT = {"name": User.name, "created": User.created_at}
q = select(User).order_by(SORT.get(sort, User.created_at))
# Mongo: force scalar
db.users.find_one({"email": str(payload["email"])})
''',
        test='''
def test_search_injection(client):
    r = client.get("/users", params={"email": "' OR '1'='1"})
    assert r.json() == []

def test_login_rejects_operator(client):
    r = client.post("/login", json={"email": "a@b.c", "password": {"$ne": None}})
    assert r.status_code in (400, 422)
''',
    ),
    "cmdi": dict(
        libs="`subprocess`, `os`, `shlex`, `pexpect`, `fabric`, `invoke`, `sh`, `plumbum`",
        grep=[r"shell\s*=\s*True", r"os\.(system|popen|exec[lv]p?e?)\(", r"subprocess\.(run|call|check_call|check_output|Popen)\(\s*f?[\"']", r"commands\.getoutput|pexpect\.spawn\(|\.run\(f[\"']"],
        sinks=[("`subprocess.*(..., shell=True)` with any non-constant string", "Shell parsing"),
               ("`os.system(x)`, `os.popen(x)`", "Shell"),
               ("`subprocess.run(f\"cmd {x}\".split())`", "Splitting user strings creates argument injection"),
               ("`subprocess.run([\"git\", user])`", "Argument injection"),
               ("Fabric/Invoke `c.run(f\"...{x}\")`", "Shell")],
        trace=["Check whether a list or a string is passed, and whether `shell=True` is set anywhere in the call chain."],
        safe=["`subprocess.run([\"convert\", \"--\", in_path, out_path], check=True)` (list, no shell) with validated values.",
              "`shlex.quote(x)` around each value when a shell is truly needed (still prefer lists)."],
        misses=["`shlex.quote` result placed inside a quoted string, or used on Windows (POSIX-only).",
                "Celery tasks that run shell commands with arguments from task payloads."],
        fix='''
import re, subprocess
if not re.fullmatch(r"[\\w.-]{1,64}", name):
    raise ValueError("bad name")
subprocess.run(["convert", "--", f"/srv/in/{name}", "/srv/out/x.png"], check=True, timeout=10)
''',
        test='''
import pytest
@pytest.mark.parametrize("name", ["a.png; id", "$(id).png", "--help"])
def test_convert_rejects(name):
    with pytest.raises(ValueError):
        convert(name)
''',
    ),
    "codei": dict(
        libs="Jinja2, Flask `render_template_string`, Mako, Django templates, `pickle` (see deserialization), `importlib`, `asteval`, `simpleeval`, `numexpr`",
        grep=[r"\beval\(|\bexec\(|\bcompile\(", r"render_template_string\(|Template\([^)]*\)\.render|Environment\([^)]*\)\.from_string", r"__import__\(|importlib\.import_module\(", r"getattr\([^,]+,\s*(request|params|data|name)", r"pd\.eval\(|DataFrame\.query\(|numexpr\.evaluate\("],
        sinks=[("`eval(x)`, `exec(x)`, `compile(x)`", "Code execution"),
               ("`render_template_string(user)` or `\"...\" + user` passed to it; `jinja2.Template(user)`, `env.from_string(user)`", "SSTI → RCE"),
               ("Mako `Template(user)`", "SSTI"),
               ("`importlib.import_module(user)`, `__import__(user)`", "Loads arbitrary modules"),
               ("`getattr(obj, user)()`", "Calls arbitrary methods"),
               ("pandas `df.query(user)`, `pd.eval(user)`", "Expression evaluation")],
        trace=["For each template render, find where the template *source* comes from (file, DB, request)."],
        safe=["`render_template(\"page.html\", name=user)`.",
              "`ast.literal_eval` for literals, `json.loads` for data.",
              "`getattr` dispatch only after checking `name in ALLOWED`."],
        misses=["`SandboxedEnvironment` treated as safe for user templates (escapes have existed).",
                "Email/notification templates edited by tenant admins."],
        fix='''
# Before: render_template_string("Hello " + name)
return render_template_string("Hello {{ name }}", name=name)

# Before: result = eval(expr)
import ast, operator
OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul}
def calc(expr: str) -> float:
    node = ast.parse(expr, mode="eval").body
    def ev(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)): return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in OPS: return OPS[type(n.op)](ev(n.left), ev(n.right))
        raise ValueError("unsupported")
    return ev(node)
''',
        test='''
def test_greeting_does_not_evaluate(client):
    r = client.get("/hello", query_string={"name": "{{7*7}}"})
    assert "49" not in r.get_data(as_text=True)
''',
    ),
    "xss": dict(
        libs="Django templates, Jinja2/Flask, FastAPI `HTMLResponse`, `markupsafe`, `bleach` (deprecated) / `nh3`, `markdown`/`mistune`",
        grep=[r"mark_safe\(|format_html\(|SafeString", r"\|\s*safe|autoescape\s+(off|false)", r"Markup\(", r"HTMLResponse\(|make_response\(\s*f[\"']|HttpResponse\(\s*f?[\"']", r"Environment\("],
        sinks=[("`mark_safe(x)`, `SafeString(x)`", "Disables Django escaping"),
               ("`{{ x|safe }}`, `{% autoescape off %}`", "Template escape hatches"),
               ("`Markup(x)`, `Markup(f\"...{x}\")`", "Disables Jinja2 escaping"),
               ("`HttpResponse(f\"<p>{x}</p>\")`, Flask `make_response(f\"...\")`, FastAPI `HTMLResponse(f\"...\")`", "Raw HTML"),
               ("`jinja2.Environment()` without `autoescape=select_autoescape()`", "Autoescape is off by default outside Flask"),
               ("Markdown rendered with raw HTML allowed and then marked safe", "HTML injection")],
        trace=["Trace values passed into `mark_safe`/`Markup` and into templates using `|safe`."],
        safe=["Default Django/Flask autoescaping; `format_html(\"<b>{}</b>\", x)` (escapes args); `nh3.clean(x)` before `mark_safe`."],
        misses=["`json_script` not used for data in `<script>` blocks (use `{{ data|json_script:\"id\" }}`).",
                "Admin `list_display` methods returning `mark_safe` strings with user data."],
        fix='''
from django.utils.html import format_html
def badge(user):
    return format_html('<span class="badge">{}</span>', user.display_name)
# Rich text
import nh3
safe_html = mark_safe(nh3.clean(user_html))
# Jinja2 outside Flask
env = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape())
''',
        test='''
def test_profile_escapes(client):
    r = client.get("/profile", {"name": "<script>alert(1)</script>"})
    assert "<script>alert(1)" not in r.content.decode()
''',
    ),
    "path": dict(
        libs="`open`, `pathlib`, `os.path`, `shutil`, Flask `send_file`/`send_from_directory`, Django `FileResponse`, `tarfile`, `zipfile`",
        grep=[r"\bopen\(|Path\([^)]*\)\s*/", r"os\.path\.join\(", r"send_file\(|FileResponse\(", r"extractall\(|unpack_archive\(", r"os\.(remove|unlink|rename)\(|shutil\.(rmtree|move|copy)"],
        sinks=[("`open(os.path.join(base, user))`", "An absolute `user` discards `base`"),
               ("`Path(base) / user` then `open`", "Same"),
               ("Flask `send_file(user)`, Django `FileResponse(open(user, \"rb\"))`", "Arbitrary read"),
               ("`tarfile.extractall()` without `filter=\"data\"`", "Tar-slip, symlinks, device files"),
               ("`shutil.unpack_archive(user_archive, dest)`", "Uses tarfile/zipfile underneath")],
        trace=["Trace path parts from request data, upload names and archive members."],
        safe=["Flask `send_from_directory(base, name)` (uses `safe_join`).",
              "`(base / name).resolve().is_relative_to(base.resolve())` before use.",
              "`zipfile.extractall` (strips `..` and absolute paths).",
              "`tar.extractall(dest, filter=\"data\")` (Python 3.12+, backported to security releases)."],
        misses=["`os.path.normpath` used without a containment check.",
                "`startswith(base)` string checks without a trailing separator."],
        fix='''
from pathlib import Path
BASE = Path("/srv/data").resolve()
def safe_path(name: str) -> Path:
    p = (BASE / name).resolve()
    if not p.is_relative_to(BASE):
        raise PermissionError("bad path")
    return p
with tarfile.open(upload) as tar:
    tar.extractall(dest, filter="data")
''',
        test='''
import pytest
@pytest.mark.parametrize("n", ["../../etc/passwd", "/etc/passwd"])
def test_safe_path(n):
    with pytest.raises(PermissionError):
        safe_path(n)
''',
    ),
    "ssrf": dict(
        libs="`requests`, `httpx`, `aiohttp`, `urllib`, `urllib3`, WeasyPrint, pdfkit/wkhtmltopdf, Pillow, Playwright/Selenium",
        grep=[r"requests\.(get|post|put|head|request)\(|httpx\.|aiohttp\.ClientSession", r"urlopen\(|urllib3\.|PoolManager", r"weasyprint|pdfkit|HTML\(string=|from_url\(", r"page\.goto\(|driver\.get\("],
        sinks=[("`requests.get(user_url)` / `httpx.get(user_url)`", "Attacker destination; follows redirects by default (requests)"),
               ("`urllib.request.urlopen(user)`", "Also supports `file://`"),
               ("WeasyPrint/pdfkit rendering user HTML", "Fetches `<img>`/`<link>` URLs inside it, including internal and `file://`"),
               ("Playwright/Selenium navigating to user URLs", "Internal access")],
        trace=["Trace the URL and any stored webhook/integration settings."],
        safe=["Allow-listed hosts checked on `urlparse`, `allow_redirects=False`, timeouts, plus IP checks after resolution (e.g. a custom transport or `advocate`-style adapter)."],
        misses=["DNS rebinding between `socket.gethostbyname` validation and the request.",
                "WeasyPrint without a custom `url_fetcher` that blocks non-allow-listed hosts."],
        fix='''
import ipaddress, socket
from urllib.parse import urlparse
def check_url(url: str) -> str:
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("https only")
    for info in socket.getaddrinfo(u.hostname, u.port or 443):
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValueError("blocked destination")
    return url
resp = requests.get(check_url(url), allow_redirects=False, timeout=5)
# For full rebinding protection, pin the resolved IP in a custom adapter
''',
        test='''
import pytest
@pytest.mark.parametrize("u", ["http://127.0.0.1/", "https://169.254.169.254/", "https://[::1]/", "file:///etc/passwd"])
def test_check_url_blocks(u):
    with pytest.raises(ValueError):
        check_url(u)
''',
    ),
    "deser": dict(
        libs="`pickle`, `dill`, `joblib`, `shelve`, PyYAML, `jsonpickle`, `numpy`, PyTorch, Django sessions (`PickleSerializer`), Celery serializers",
        grep=[r"pickle\.loads?\(|cPickle|dill\.loads?\(|shelve\.open\(", r"yaml\.(load|unsafe_load|full_load)\(", r"jsonpickle\.decode\(", r"joblib\.load\(|torch\.load\(|np\.load\([^)]*allow_pickle\s*=\s*True", r"PickleSerializer|accept_content|task_serializer"],
        sinks=[("`pickle.loads(x)` and friends on untrusted bytes", "Arbitrary code execution"),
               ("`yaml.load(x)` without `SafeLoader`, `yaml.unsafe_load`", "Object construction"),
               ("`jsonpickle.decode(x)`", "Object construction"),
               ("`torch.load(f, weights_only=False)`, `joblib.load`, `np.load(allow_pickle=True)` on user or downloaded files", "Pickle inside"),
               ("Django `PickleSerializer` sessions; Celery `accept_content=['pickle']`", "Pickle from cookies or queues")],
        trace=["Find where the bytes come from: cookies, caches, queues, uploads, model hubs."],
        safe=["`json.loads`, `yaml.safe_load`, `torch.load(..., weights_only=True)` (the default since PyTorch 2.6), `safetensors`."],
        misses=["Redis/memcached caches with pickled values writable by other services.",
                "ML pipelines loading models uploaded by users."],
        fix='''
data = json.loads(raw)
cfg = yaml.safe_load(text)
state = torch.load(path, weights_only=True)
# Celery
app.conf.update(task_serializer="json", accept_content=["json"], result_serializer="json")
''',
        test='''
def test_state_cookie_rejects_pickle(client):
    import base64, pickle
    evil = base64.b64encode(pickle.dumps({"x": 1})).decode()
    client.set_cookie("state", evil)
    assert client.get("/").status_code == 400
''',
    ),
    "xxe": dict(
        libs="`lxml`, `xml.etree.ElementTree`, `xml.dom.minidom`, `xml.sax`, `defusedxml`, `python3-saml`, `pysaml2`, `openpyxl`/`python-docx`",
        grep=[r"from lxml|etree\.(parse|fromstring|XML|XMLParser)\(", r"resolve_entities\s*=\s*True|load_dtd\s*=\s*True|no_network\s*=\s*False", r"xml\.(etree|dom|sax)", r"feature_external_ges|setFeature\("],
        sinks=[("`etree.XMLParser(resolve_entities=True)` / `load_dtd=True` / `no_network=False`", "External entities or network fetches"),
               ("`etree.fromstring(x)` on old lxml versions", "Version-dependent defaults"),
               ("`xml.sax` with `feature_external_ges` enabled", "External entities"),
               ("stdlib parsers on untrusted XML", "Entity-expansion DoS depending on expat version")],
        trace=["Trace XML from requests, SAML responses and uploaded Office/SVG files."],
        safe=["`defusedxml.ElementTree.fromstring(x)`; lxml `XMLParser(resolve_entities=False, no_network=True)`."],
        misses=["SAML libraries configured to allow DTDs."],
        fix='''
import defusedxml.ElementTree as ET
root = ET.fromstring(untrusted_xml)
# lxml
parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
root = etree.fromstring(untrusted_xml, parser)
''',
        test='''
def test_xxe_blocked():
    xml = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'
    with pytest.raises(Exception):
        parse_upload(xml)
''',
    ),
    "redirect": dict(
        libs="Django `redirect`/`HttpResponseRedirect`, `url_has_allowed_host_and_scheme`, Flask `redirect`, FastAPI `RedirectResponse`, OAuth libraries (Authlib)",
        grep=[r"redirect\(|HttpResponseRedirect\(|RedirectResponse\(", r"url_has_allowed_host_and_scheme|is_safe_url", r"request\.(GET|args|query_params)\.get\(.(next|return|redirect|url|continue)"],
        sinks=[("Flask `redirect(request.args[\"next\"])`", "Open redirect"),
               ("Django `HttpResponseRedirect(request.GET[\"next\"])`", "Open redirect"),
               ("FastAPI `RedirectResponse(url=user)`", "Open redirect")],
        trace=["Trace `next`/`return_to` from query, form, session."],
        safe=["Django `url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()}, require_https=True)`; Django's `LoginView` handling `next` itself."],
        misses=["Custom `startswith` checks; `urlparse(x).netloc == \"\"` checks that miss `/\\evil.com`."],
        fix='''
from django.utils.http import url_has_allowed_host_and_scheme
nxt = request.GET.get("next", "/")
if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
    nxt = "/"
return redirect(nxt)
''',
        test='''
@pytest.mark.parametrize("n", ["//evil.com", "/\\\\evil.com", "https://evil.com", "javascript:alert(1)"])
def test_next_is_safe(client, n):
    r = client.get("/login/done", {"next": n})
    assert r["Location"] == "/"
''',
    ),
    "upload": dict(
        libs="Django `FileField`/`ImageField`, `request.FILES`, Flask `request.files` + `secure_filename`, FastAPI `UploadFile`, `python-magic`, Pillow, boto3 pre-signed URLs",
        grep=[r"request\.(FILES|files)|UploadFile", r"\.save\(|\.filename|secure_filename", r"upload_to\s*=|MEDIA_(ROOT|URL)", r"generate_presigned_(url|post)"],
        sinks=[("Flask `f.save(os.path.join(UPLOAD, f.filename))`", "Client name and path"),
               ("FastAPI `UploadFile` read fully without size checks", "Memory exhaustion"),
               ("Django serving `MEDIA_ROOT` from the app domain", "Inline HTML/SVG XSS"),
               ("`generate_presigned_post` without `content-length-range`", "Unbounded uploads")],
        trace=["Follow each upload to storage, processing (Pillow, unzip) and serving."],
        safe=["Generated names, extension + `python-magic` checks, `DATA_UPLOAD_MAX_MEMORY_SIZE`/`MAX_CONTENT_LENGTH`, private storage with signed download URLs and `Content-Disposition: attachment`."],
        misses=["Pillow `Image.MAX_IMAGE_PIXELS = None` (disables bomb protection).",
                "`secure_filename` used but the original extension trusted."],
        fix='''
import magic, uuid
ALLOWED = {"image/png": ".png", "image/jpeg": ".jpg", "application/pdf": ".pdf"}
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
f = request.files["file"]
head = f.stream.read(2048); f.stream.seek(0)
mime = magic.from_buffer(head, mime=True)
if mime not in ALLOWED:
    abort(415)
dest = UPLOAD_DIR / f"{uuid.uuid4()}{ALLOWED[mime]}"
f.save(dest)
''',
        test='''
def test_upload_rejects_html(client):
    data = {"file": (io.BytesIO(b"<script>alert(1)</script>"), "x.png")}
    assert client.post("/upload", data=data, content_type="multipart/form-data").status_code == 415
''',
    ),
    "crypto": dict(
        libs="`secrets`, `hashlib`, `hmac`, `cryptography`, `argon2-cffi`, `bcrypt`, `passlib`, PyJWT, `python-jose`, `random`, PyCryptodome",
        grep=[r"\brandom\.(random|randint|choice|choices|randrange|getrandbits)\(", r"hashlib\.(md5|sha1|sha256)\(", r"MODE_ECB|DES\.|ARC4|from Crypto\.", r"jwt\.decode\(", r"verify_signature.\s*:\s*False|algorithms\s*=\s*None", r"==\s*(token|signature|digest|mac)\b"],
        sinks=[("`random.*` for tokens, OTPs, passwords", "Not a CSPRNG"),
               ("`hashlib.md5/sha1/sha256(password)`", "Fast password hash"),
               ("`AES.MODE_ECB`, DES, ARC4; PyCrypto (unmaintained)", "Weak encryption"),
               ("`jwt.decode(t, options={\"verify_signature\": False})` or without `algorithms`", "No verification / confusion"),
               ("`==` on HMACs or tokens", "Timing leak")],
        trace=["Find each random value's or hash's purpose."],
        safe=["`secrets.token_urlsafe`, `argon2.PasswordHasher`, `bcrypt.hashpw`, Django's default password hashers, `cryptography` `AESGCM`, `jwt.decode(t, key, algorithms=[\"RS256\"], audience=..., issuer=...)`, `hmac.compare_digest`."],
        misses=["Django `PASSWORD_HASHERS` reordered to put MD5/unsalted hashers first.",
                "`random.seed` with time for reset codes."],
        fix='''
token = secrets.token_urlsafe(32)
ph = argon2.PasswordHasher(); hashed = ph.hash(password)
claims = jwt.decode(raw, public_key, algorithms=["RS256"], audience="api", issuer="https://auth.example.com")
if not hmac.compare_digest(sig, expected):
    raise PermissionError
''',
        test='''
def test_jwt_rejects_none():
    forged = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9."
    with pytest.raises(Exception):
        verify_token(forged)
''',
    ),
    "tls": dict(
        libs="`requests`, `httpx`, `aiohttp`, `urllib3`, `ssl`, database drivers, `smtplib`",
        grep=[r"verify\s*=\s*False", r"_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False", r"disable_warnings\(", r"ssl\s*=\s*False|sslmode=disable", r"[\"']http://"],
        sinks=[("`requests.get(url, verify=False)`, `session.verify = False`", "No validation"),
               ("`ssl._create_unverified_context()`, `CERT_NONE`, `check_hostname = False`", "No validation"),
               ("`urllib3.disable_warnings()`", "Strong hint that verification is off somewhere"),
               ("aiohttp `ssl=False`", "No validation"),
               ("`http://` service URLs", "Cleartext")],
        trace=["Check which settings or env vars switch these on."],
        safe=["`verify=\"/path/internal-ca.pem\"`; insecure settings in tests only."],
        misses=["`REQUESTS_CA_BUNDLE` pointed at an empty or permissive bundle.",
                "SMTP without `starttls()`."],
        fix='''
session = requests.Session()
session.verify = "/etc/ssl/internal-ca.pem"
resp = session.get("https://api.internal/x", timeout=10)
''',
        test='''
def test_client_rejects_bad_cert():
    with pytest.raises(requests.exceptions.SSLError):
        make_client().get("https://self-signed.badssl.com/", timeout=5)
''',
    ),
    "secrets": dict(
        libs="`os.environ`, `python-decouple`, `pydantic-settings`, Django `settings.py`, cloud SDKs (boto3, google-cloud)",
        grep=[r"(?i)(password|secret|api_?key|token|private_?key)\s*=\s*[\"][^\"]{6,}", r"SECRET_KEY\s*=\s*[\"]", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", r"AKIA[0-9A-Z]{16}|sk_live_|ghp_[0-9A-Za-z]{30,}"],
        sinks=[("Django `SECRET_KEY = \"...\"` committed", "Session/CSRF/signing forgery; can enable pickle-based attacks with old serializers"),
               ("Literal API keys, DB passwords, AWS keys", "Account access"),
               ("Notebooks (`.ipynb`) with keys in cells or outputs", "Often forgotten"),
               ("Fixtures/seed commands creating admin users with fixed passwords", "Default credentials")],
        tools="`gitleaks detect`, `trufflehog git file://.`, `detect-secrets scan`, Bandit B105/B106/B107",
        trace=["Check scope, environment and history for each hit."],
        safe=["`os.environ[\"X\"]` / `pydantic-settings` reading from the environment or a secret manager; test-only dummy values."],
        misses=["`settings/local.py` or `.env` committed; secrets in `docker-compose.yml`."],
        fix='''
import os
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]  # fail fast if missing
# Rotate the exposed key first; then remove it from code and history
''',
        test='''
def test_settings_require_secret(monkeypatch):
    monkeypatch.delenv("DJANGO_SECRET_KEY", raising=False)
    with pytest.raises(KeyError):
        importlib.reload(settings)
''',
    ),
    "logs": dict(
        libs="`logging`, `structlog`, `loguru`, Django logging and `DEBUG`, Sentry SDK, `http.client` debug",
        grep=[r"(logger|logging|log)\.(debug|info|warning|error|exception)\(.*(password|token|secret|request\.(body|data|POST|headers))", r"print\(.*(password|token|request)", r"DEBUG\s*=\s*True", r"send_default_pii\s*=\s*True", r"debuglevel\s*=\s*1"],
        sinks=[("`logger.info(f\"login {user} {password}\")`", "Password in logs"),
               ("`logger.debug(request.data)` / `request.body`", "Bodies with secrets"),
               ("Django `DEBUG = True` in production", "Full tracebacks with settings to users"),
               ("Sentry `send_default_pii=True`", "PII to a third party"),
               ("`http.client.HTTPConnection.debuglevel = 1`", "Headers including Authorization")],
        trace=["Check which fields reach each logger call; check production settings."],
        safe=["Logging IDs; a `logging.Filter` that redacts known keys; Django `sensitive_variables`/`sensitive_post_parameters` decorators."],
        misses=["`logger.exception` with local variables captured by error reporters.",
                "Celery task arguments logged on failure."],
        fix='''
from django.views.decorators.debug import sensitive_post_parameters
@sensitive_post_parameters("password", "card_number")
def login_view(request): ...

class Redact(logging.Filter):
    KEYS = ("password", "token", "authorization", "card_number")
    def filter(self, record):
        msg = str(record.getMessage())
        for k in self.KEYS:
            msg = re.sub(rf"({k}[\\"']?\\s*[:=]\\s*)[^,\\s}}]+", r"\\1[REDACTED]", msg, flags=re.I)
        record.msg, record.args = msg, ()
        return True
''',
        test='''
def test_login_does_not_log_password(client, caplog):
    client.post("/login", {"username": "a", "password": "S3cret-Test-Value"})
    assert "S3cret-Test-Value" not in caplog.text
''',
    ),
    "dos": dict(
        libs="`re`, `regex`, `google-re2`, Pillow, `gzip`/`zlib`, Django/FastAPI request limits, DRF throttling, `slowapi`/`django-ratelimit`",
        grep=[r"re\.(compile|match|search|fullmatch|findall|sub)\(", r"re\.compile\(\s*(request|user|pattern)", r"MAX_IMAGE_PIXELS|Image\.open\(", r"gzip\.decompress|zlib\.decompress|\.read\(\)", r"(limit|page_size)\s*=\s*int\(", r"throttle|ratelimit|Limiter\("],
        sinks=[("`re.compile(user)`", "User-controlled pattern"),
               ("Patterns with nested/overlapping quantifiers on user input", "Catastrophic backtracking"),
               ("`gzip.decompress(body)`, `.read()` without size", "Decompression bomb, memory"),
               ("`Image.MAX_IMAGE_PIXELS = None`", "Pixel bombs"),
               ("`int(request.args[\"limit\"])` without a cap", "Expensive queries"),
               ("Login/OTP endpoints without throttling", "Brute force, cost")],
        trace=["Check length caps before regex and size caps before parsing."],
        safe=["Length caps before matching; `google-re2` for user-facing patterns; atomic groups/possessive quantifiers (Python 3.11+); `DATA_UPLOAD_MAX_MEMORY_SIZE`; DRF throttles."],
        misses=["Email/URL validators with vulnerable regexes in older library versions.",
                "Synchronous `bcrypt`/`argon2` in async FastAPI handlers blocking the event loop."],
        fix='''
import re2
EMAIL = re2.compile(r"^[^@\\s]{1,64}@[^@\\s]{1,255}$")
if len(value) > 320 or not EMAIL.match(value):
    raise ValueError("invalid email")
limit = max(1, min(int(request.args.get("limit", 20)), 100))
data = zlib.decompressobj().decompress(body, 10 * 1024 * 1024)  # max_length cap
''',
        test='''
import time
def test_email_check_fast():
    t = time.perf_counter()
    with pytest.raises(ValueError):
        validate_email("a" * 50_000 + "!")
    assert time.perf_counter() - t < 0.05
''',
    ),
    "protopoll": dict(
        title="Class pollution and mass assignment", slug="class-pollution",
        what="Python's analogue of prototype pollution: recursive `setattr`/`__dict__` updates driven by user-supplied keys reach dunder attributes such as `__class__`, `__init__` or `__globals__`, changing shared classes or module globals. The related, more common bug is mass assignment, where user input sets model fields such as `is_admin`.",
        libs="custom recursive `merge`/`update` helpers, `pydash.set_`, Django `Model(**request.data)`, DRF serializers with `fields = \"__all__\"`, Pydantic models with `extra=\"allow\"`",
        grep=[r"setattr\([^,]+,\s*(k|key|name)", r"__dict__\.update\(|vars\([^)]*\)\.update\(", r"pydash\.set_|\bset_\(", r"\(\*\*request\.(data|POST|json)|\(\*\*payload", r"fields\s*=\s*.__all__.|extra\s*=\s*.allow."],
        sinks=[("Recursive `setattr(obj, key, value)` over user dicts", "Reaches `__class__`, `__init__.__globals__`"),
               ("`obj.__dict__.update(user_dict)`", "Overwrites any attribute"),
               ("`Model(**request.data)`, `Model.objects.create(**data)`", "Mass assignment of privileged fields"),
               ("DRF `fields = \"__all__\"` without `read_only_fields`", "Mass assignment")],
        trace=["Trace user dict keys into setattr/update loops and model constructors."],
        safe=["Explicit field allow-lists (DRF `fields = [...]`, Pydantic models with `extra=\"forbid\"`), rejecting keys that start with `_`."],
        misses=["Nested updates where only top-level keys are checked."],
        exploit=["`{\"__class__\": {\"__init__\": {\"__globals__\": {\"SECRET\": \"x\"}}}}` against a recursive setattr merge.",
                 "`{\"is_staff\": true}` posted to a profile update that does `User(**data)`."],
        fix='''
ALLOWED = {"display_name", "bio"}
def update_profile(user, data: dict):
    for k, v in data.items():
        if k not in ALLOWED:
            raise ValueError(f"field not allowed: {k}")
        setattr(user, k, v)

class ProfileIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str
    bio: str = ""
''',
        test='''
@pytest.mark.parametrize("payload", [{"is_staff": True}, {"__class__": {}}])
def test_update_rejects(payload):
    with pytest.raises(ValueError):
        update_profile(make_user(), payload)
''',
    ),
}
