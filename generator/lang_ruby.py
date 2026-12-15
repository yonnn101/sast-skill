LANG = dict(
    rulesets=['p/default', 'p/ruby', 'p/secrets'], maturity='GA', semgrep_langs=['ruby'],
    slug="ruby", folder="ruby", name="Ruby", fence="ruby",
    scope="Ruby on Rails, Sinatra, Hanami, Grape, ActiveRecord, Sidekiq and Rake tasks",
    manifests="`Gemfile`, `Gemfile.lock` and `.ruby-version`",
    entry_points="Rails controllers and actions (`config/routes.rb`), Grape/Sinatra endpoints, GraphQL-Ruby resolvers, ActionCable channels, Sidekiq/ActiveJob jobs, Rake tasks, mailers receiving input",
    sources="`params` (including nested hashes), `request.headers`, `cookies`, `request.body`, `request.env`, uploaded files (`ActionDispatch::Http::UploadedFile`), job arguments, ActionCable data",
    tools="`brakeman`, `semgrep --config p/ruby --config p/rails` (or Opengrep), CodeQL for Ruby, `bundler-audit` / `bundle audit`",
    test="RSpec request specs or Minitest integration tests",
    glob="-g '*.{rb,erb,haml,slim,rake}' -g '!spec/**' -g '!test/**' -g '!vendor/**'",
    skipped={"protopoll": "Ruby has no prototypes. Review mass assignment (`permit!`, missing strong parameters) and `send`/`public_send` with user method names instead (covered in the code injection skill)."},
)

ITEMS = {
    "sqli": dict(
        libs="ActiveRecord, Sequel, `pg`, `mysql2`, Mongoid",
        grep=[r"\.(where|having|joins|group|order|reorder|pluck|select|from|lock)\(\s*\"[^\"]*#\{", r"find_by_sql\(|connection\.(execute|select_all|select_value|exec_query)\(", r"\.order\(\s*params|\.reorder\(\s*params|\.pluck\(\s*params", r"Arel\.sql\(|sanitize_sql", r"\.where\(\s*params\[[^\]]+\]\s*\)|Mongoid.*\$where"],
        sinks=[("`where(\"name = '#{x}'\")`, `having`, `joins`, `group`, `from` with interpolation", "Raw SQL fragments"),
               ("`order(params[:sort])`, `reorder`, `pluck(params[...])`", "Identifier injection (Rails restricts some, not all, forms)"),
               ("`find_by_sql(\"...#{x}\")`, `connection.execute(built)`", "Raw SQL"),
               ("`Arel.sql(user)`", "Marks input as trusted SQL"),
               ("`where(params[:filter])` with a hash/string from params", "String conditions or unexpected keys"),
               ("`exists?(params[:id])`, `calculate(params[:fn], ...)` (older Rails)", "Known risky APIs")],
        trace=["Trace interpolation `#{}` inside query strings to params, cookies and stored values."],
        safe=["Hash conditions `where(email: x)`; placeholders `where(\"email = ?\", x)`, `where(\"email = :e\", e: x)`; `sanitize_sql_like` for LIKE; `order(column => dir)` with allow-listed column and direction."],
        misses=["`order(\"#{params[:col]} #{params[:dir]}\")` hidden in scopes or concerns.",
                "Brakeman-ignored warnings (`config/brakeman.ignore`) that are still exploitable."],
        fix='''
User.where(email: params[:email])
User.where("created_at > ?", params[:since])
SORTS = { "name" => :name, "created" => :created_at }.freeze
dir = params[:dir] == "asc" ? :asc : :desc
User.order(SORTS.fetch(params[:sort], :created_at) => dir)
''',
        test='''
it "treats injection as data" do
  get "/users", params: { email: "' OR '1'='1" }
  expect(JSON.parse(response.body)).to eq([])
end
''',
    ),
    "cmdi": dict(
        libs="`Kernel#system`, backticks, `%x()`, `exec`, `spawn`, `Open3`, `IO.popen`, `Kernel#open`, `PTY.spawn`",
        grep=[r"\bsystem\(\s*\"[^\"]*#\{|\bsystem\(\s*[a-z_]+\s*\)", r"`[^`]*#\{[^`]*`|%x[\(\{\[]", r"Open3\.(capture[23e]?|popen[23e]?)\(\s*\"[^\"]*#\{", r"IO\.popen\(\s*\"|\bexec\(\s*\"[^\"]*#\{|\bspawn\(\s*\"[^\"]*#\{", r"\bopen\(\s*(params|[a-z_]+)\b|URI\.open\("],
        sinks=[("`system(\"convert #{x}\")`, backticks, `%x()`", "Shell"),
               ("`Open3.capture2(\"cmd #{x}\")`, `IO.popen(\"cmd #{x}\")`", "Shell with a single string"),
               ("`Kernel#open(user)`", "A leading `|` runs a command"),
               ("`system(\"git\", user)`", "Argument injection")],
        trace=["Single-string calls go through a shell when they contain metacharacters; multi-argument calls don't."],
        safe=["Multi-argument forms: `system(\"convert\", \"--\", in, out)`, `Open3.capture2(\"convert\", \"--\", in, out)`; `File.open` instead of `Kernel#open`."],
        misses=["`Kernel#open` on user-supplied filenames or URLs (also SSRF via open-uri)."],
        fix='''
raise ArgumentError, "bad name" unless name.match?(/\\A[\\w.-]{1,64}\\z/)
out, status = Open3.capture2e("convert", "--", "/srv/in/#{name}", "/srv/out/x.png")
''',
        test='''
["a.png; id", "$(id).png", "--help"].each do |n|
  it "rejects #{n}" do
    expect { Converter.call(n) }.to raise_error(ArgumentError)
  end
end
''',
    ),
    "codei": dict(
        libs="`eval`/`instance_eval`/`class_eval`, `send`/`public_send`, `constantize`, ERB, Liquid, `render inline:`",
        grep=[r"\b(eval|instance_eval|class_eval|module_eval|binding\.eval)\(", r"\.(send|public_send|__send__|try)\(\s*params", r"\.(constantize|safe_constantize)\b", r"ERB\.new\(|render\s+inline:", r"Liquid::Template\.parse\("],
        sinks=[("`eval(x)`, `instance_eval(x)`", "Code execution"),
               ("`obj.send(params[:method])`", "Arbitrary method call (`send(:system, ...)`)"),
               ("`params[:type].constantize`", "Arbitrary class (`Logger`, `File`...)"),
               ("`ERB.new(user).result`, `render inline: user`", "SSTI → RCE"),
               ("Liquid with custom filters/tags exposing dangerous methods", "SSTI (Liquid itself is designed to be safe)")],
        trace=["Trace method/class names and template text to params and stored data."],
        safe=["Allow-listed method/class maps; ERB templates from files; Liquid with default filters."],
        misses=["Polymorphic `*_type` columns constantized from params."],
        fix='''
ALLOWED = { "csv" => CsvExporter, "pdf" => PdfExporter }.freeze
exporter = ALLOWED.fetch(params[:format]) { raise ActionController::BadRequest }
exporter.new(records).call

ACTIONS = %w[archive publish].freeze
raise ActionController::BadRequest unless ACTIONS.include?(params[:op])
post.public_send(params[:op])
''',
        test='''
it "rejects unknown exporters" do
  get "/export", params: { format: "Kernel" }
  expect(response).to have_http_status(:bad_request)
end
''',
    ),
    "xss": dict(
        libs="ERB/Haml/Slim (Rails auto-escaping), `html_safe`, `raw`, `sanitize`, `content_tag`, `link_to`, Rails::Html::Sanitizer",
        grep=[r"\.html_safe\b", r"\braw\(|<%==", r"render\s+(html|inline):", r"link_to\([^)]*params|href=\"<%=\s*params", r"!=\s|==\s.*params"],
        sinks=[("`x.html_safe`, `raw(x)`, `<%== x %>`", "Disables escaping"),
               ("`render html: user.html_safe`, `render inline:`", "Raw output / SSTI"),
               ("`link_to \"x\", params[:url]`", "`javascript:` URLs"),
               ("Haml `!=`, Slim `==`", "Unescaped output"),
               ("`content_tag(:div, user.html_safe)`", "Escape bypass")],
        trace=["Trace values into `html_safe`/`raw` and URL helpers."],
        safe=["Default `<%= %>` escaping; `sanitize(x, tags: %w[b i a], attributes: %w[href])`; URL scheme allow-lists; `json_escape`/`to_json` in scripts (Rails escapes `<`, `>`, `&` in `to_json` by default)."],
        misses=["Helpers that build HTML strings with interpolation and call `.html_safe` at the end.",
                "Markdown (Redcarpet) with `escape_html: false` then `html_safe`."],
        fix='''
<%= comment.body %>
<%= sanitize(post.html, tags: %w[p b i a ul li], attributes: %w[href]) %>
def safe_url(u)
  uri = URI.parse(u) rescue nil
  %w[http https].include?(uri&.scheme) ? u : "#"
end
''',
        test='''
it "escapes comments" do
  get "/comments", params: { q: "<script>alert(1)</script>" }
  expect(response.body).not_to include("<script>alert(1)")
end
''',
    ),
    "path": dict(
        libs="`File`, `IO`, `Pathname`, `send_file`/`send_data`, `render file:`, ActiveStorage, `rubyzip`, `Gem::Package::TarReader`",
        grep=[r"File\.(read|open|write|delete|binread|readlines|join)\(\s*[^)]*params", r"send_file\(\s*[^)]*params|render\s+file:", r"Rails\.root\.join\([^)]*params", r"Zip::File|entry\.name|extract\(", r"Pathname\.new\([^)]*params"],
        sinks=[("`File.read(Rails.root.join(\"files\", params[:name]))`", "Traversal"),
               ("`send_file(params[:path])`", "Arbitrary download"),
               ("`render file: params[:template]`", "File inclusion"),
               ("rubyzip `entry.extract(File.join(dest, entry.name))`", "Zip-slip on older rubyzip versions")],
        trace=["Trace params into path construction; check archive library versions."],
        safe=["`File.basename(name)` within a fixed directory; `Pathname#expand_path` then `start_with?(base.to_s + File::SEPARATOR)`; ActiveStorage blobs by ID."],
        misses=["`File.join` with an absolute second argument (it doesn't reset like Python, but `..` still escapes)."],
        fix='''
BASE = Pathname.new("/srv/data").realpath
target = BASE.join(params[:name]).expand_path
raise ActionController::BadRequest unless target.to_s.start_with?(BASE.to_s + File::SEPARATOR)
send_file target, disposition: "attachment"
''',
        test='''
it "blocks traversal" do
  get "/download", params: { name: "../../etc/passwd" }
  expect(response).to have_http_status(:bad_request)
end
''',
    ),
    "ssrf": dict(
        libs="`Net::HTTP`, `open-uri` (`URI.open`), Faraday, HTTParty, RestClient, Typhoeus, `ssrf_filter` gem",
        grep=[r"Net::HTTP\.(get|get_response|post_form|start)\(|Net::HTTP\.new\(", r"URI\.open\(|\bopen\(\s*(params|url)", r"Faraday\.(new|get|post)\(|HTTParty\.(get|post)\(|RestClient\.(get|post)\(", r"Typhoeus::Request|Typhoeus\.get"],
        sinks=[("`Net::HTTP.get(URI(params[:url]))`", "Attacker destination"),
               ("`URI.open(params[:url])`", "Also `Kernel#open` command execution if not `URI.open`"),
               ("Faraday/HTTParty/RestClient with user URLs", "Attacker destination; redirect following varies by adapter/middleware")],
        trace=["Trace URLs from params and stored webhooks/integrations."],
        safe=["`ssrf_filter` gem (resolves and pins IPs, re-validates redirects); host allow-lists; redirects disabled."],
        misses=["Faraday `follow_redirects` middleware without re-validation."],
        fix='''
require "ssrf_filter"
response = SsrfFilter.get(params[:url], scheme_whitelist: %w[https], max_redirects: 0)
''',
        test='''
%w[http://127.0.0.1/ http://169.254.169.254/ http://[::1]/].each do |u|
  it "blocks #{u}" do
    expect { Preview.fetch(u) }.to raise_error(SsrfFilter::Error)
  end
end
''',
    ),
    "deser": dict(
        libs="`Marshal`, Psych/`YAML`, `Oj`, ActiveSupport `MessageVerifier`/`MessageEncryptor`, Rails cookie serializer, ActiveJob/Sidekiq serializers",
        grep=[r"Marshal\.load\(|Marshal\.restore\(", r"YAML\.(load|unsafe_load)\(|Psych\.(load|unsafe_load)\(", r"Oj\.(load|object_load)\(|mode:\s*:object", r"cookies_serializer\s*=\s*:(marshal|hybrid)", r"permitted_classes"],
        sinks=[("`Marshal.load(x)` on untrusted data", "RCE gadget chains"),
               ("`YAML.unsafe_load(x)`; `YAML.load` on Ruby < 3.1 / Psych < 4", "Object construction"),
               ("`Oj.load(x, mode: :object)`", "Object construction"),
               ("`Rails.application.config.action_dispatch.cookies_serializer = :marshal`", "Marshal from cookies (safe only while `secret_key_base` stays secret)")],
        trace=["Trace serialized data from cookies, caches (Redis), params and uploads; check Ruby/Psych versions."],
        safe=["`JSON.parse`; `YAML.safe_load(x, permitted_classes: [Date])`; Psych 4 `YAML.load` (safe by default); `:json` cookie serializer."],
        misses=["Leaked `secret_key_base` + `:marshal` cookies → RCE."],
        fix='''
data = JSON.parse(raw)
config = YAML.safe_load(text, permitted_classes: [Date, Symbol], aliases: false)
Rails.application.config.action_dispatch.cookies_serializer = :json
''',
        test='''
it "rejects marshalled cookies" do
  cookies[:prefs] = Base64.strict_encode64(Marshal.dump(Object.new))
  get "/"
  expect(response).to have_http_status(:bad_request)
end
''',
    ),
    "xxe": dict(
        libs="Nokogiri, REXML, Ox, LibXML-Ruby, `ruby-saml`",
        grep=[r"Nokogiri::XML\(|Nokogiri::XML::Document\.parse\(", r"\.noent\b|NOENT|DTDLOAD|DTDATTR|\.dtdload", r"REXML::Document\.new\(", r"LibXML::XML::(Parser|Document)", r"Ox\.(parse|load)\("],
        sinks=[("Nokogiri with `config.noent`/`NOENT`, `DTDLOAD`, `DTDATTR`", "External entities"),
               ("LibXML-Ruby with entity substitution", "External entities"),
               ("REXML on old Ruby versions", "Entity expansion DoS (CVE history)")],
        trace=["Check every parse options block (`|config| config.strict.noent`)."],
        safe=["Nokogiri default options (`NONET`, no `NOENT`); current REXML."],
        misses=["`ruby-saml` and Office/SVG processing on old versions."],
        fix='''
doc = Nokogiri::XML(xml) { |config| config.strict.nonet } # no .noent, no .dtdload
''',
        test='''
it "does not expand external entities" do
  xml = %(<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>)
  expect(XmlImport.parse(xml).to_s).not_to include("root:")
end
''',
    ),
    "redirect": dict(
        libs="`redirect_to`, `redirect_back`, `raise_on_open_redirects` (Rails 7+), `allow_other_host:`, Devise `stored_location_for`",
        grep=[r"redirect_to\s*\(?\s*params", r"allow_other_host:\s*true", r"raise_on_open_redirects", r"redirect_back\(|request\.referer"],
        sinks=[("`redirect_to params[:return_to]`", "Open redirect"),
               ("`redirect_to url, allow_other_host: true`", "Explicitly allows external hosts"),
               ("`redirect_to request.referer`", "Header-controlled redirect")],
        trace=["Check `config.action_controller.raise_on_open_redirects` (default true for new Rails 7 apps) and any `allow_other_host: true`."],
        safe=["Rails 7 defaults with `raise_on_open_redirects`; `url_from(params[:return_to])` (Rails 7, returns nil for other hosts); path-only redirects."],
        misses=["Upgraded apps that kept `raise_on_open_redirects = false` in `new_framework_defaults`."],
        fix='''
redirect_to url_from(params[:return_to]) || root_path
''',
        test='''
%w[//evil.com https://evil.com].each do |u|
  it "does not redirect to #{u}" do
    get "/done", params: { return_to: u }
    expect(response).to redirect_to(root_path)
  end
end
''',
    ),
    "upload": dict(
        libs="ActiveStorage, CarrierWave, Shrine, Paperclip (deprecated), `marcel`, MiniMagick/`image_processing`",
        grep=[r"has_one_attached|has_many_attached", r"original_filename|content_type", r"CarrierWave|Shrine|Paperclip", r"extension_allowlist|content_type_allowlist|validates.*content_type", r"public/uploads|service:\s*:local"],
        sinks=[("`File.write(Rails.root.join(\"public/uploads\", file.original_filename), ...)`", "Client name in a served directory"),
               ("`file.content_type` trusted", "Client-controlled (ActiveStorage re-identifies with Marcel; custom code may not)"),
               ("No content type/size validations on attachments", "Any type, any size"),
               ("Variants processed with ImageMagick from untrusted files", "Parser exploits, DoS")],
        trace=["Follow attachments to storage service, variants and serving (proxy vs redirect, inline vs attachment)."],
        safe=["ActiveStorage with content-type and size validations (e.g. `active_storage_validations`), private services, `disposition: :attachment` for non-images; CarrierWave `extension_allowlist`/`content_type_allowlist`."],
        misses=["SVG uploads served inline (ActiveStorage serves SVG as attachment by default; custom controllers may not)."],
        fix='''
class User < ApplicationRecord
  has_one_attached :avatar
  validates :avatar, content_type: %w[image/png image/jpeg], size: { less_than: 5.megabytes }
end
''',
        test='''
it "rejects html uploads" do
  file = Rack::Test::UploadedFile.new(StringIO.new("<script>alert(1)</script>"), "image/png", original_filename: "x.png")
  post "/avatar", params: { avatar: file }
  expect(response).to have_http_status(:unprocessable_entity)
end
''',
    ),
    "crypto": dict(
        libs="`SecureRandom`, `OpenSSL`, `bcrypt-ruby` (`has_secure_password`), `Digest`, `jwt` gem, ActiveSupport `MessageEncryptor`",
        grep=[r"\brand\(|Random\.(new|rand)", r"Digest::(MD5|SHA1|SHA256)\.(hexdigest|digest)\(\s*(password|pass|pw)", r"OpenSSL::Cipher\.new\(\s*[\"'](des|rc4|aes-\d+-ecb|bf)", r"JWT\.decode\([^)]*(false|nil)", r"==\s*(token|signature|digest)|(token|signature|digest)\s*=="],
        sinks=[("`rand`, `Random.new` for tokens", "Predictable"),
               ("`Digest::SHA256.hexdigest(password)`", "Fast hash"),
               ("`OpenSSL::Cipher.new(\"aes-128-ecb\")`, DES, RC4", "Weak encryption"),
               ("`JWT.decode(t, nil, false)` or without `algorithm:`", "No verification / confusion"),
               ("`==` on tokens", "Timing leak")],
        trace=["Check each token/hash purpose."],
        safe=["`SecureRandom.urlsafe_base64(32)`; `has_secure_password` (bcrypt); `OpenSSL::Cipher.new(\"aes-256-gcm\")` with random IVs; `JWT.decode(t, key, true, algorithm: \"RS256\", iss:, verify_iss: true)`; `ActiveSupport::SecurityUtils.secure_compare`."],
        misses=["`has_secure_token` is fine; custom token generators often aren't."],
        fix='''
token = SecureRandom.urlsafe_base64(32)
payload, = JWT.decode(raw, public_key, true, algorithm: "RS256", iss: "https://auth.example.com", verify_iss: true)
ActiveSupport::SecurityUtils.secure_compare(expected, provided)
''',
        test='''
it "rejects alg none" do
  get "/me", headers: { "Authorization" => "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9." }
  expect(response).to have_http_status(:unauthorized)
end
''',
    ),
    "tls": dict(
        libs="`Net::HTTP`, `OpenSSL::SSL`, Faraday (`ssl:`), HTTParty (`verify:`), RestClient (`verify_ssl:`), ActionMailer SMTP settings",
        grep=[r"VERIFY_NONE", r"verify_mode\s*=", r"ssl:\s*\{[^}]*verify:\s*false|verify:\s*false|verify_ssl:\s*(false|OpenSSL::SSL::VERIFY_NONE)", r"openssl_verify_mode:\s*[\"']?none", r"[\"']http://"],
        sinks=[("`http.verify_mode = OpenSSL::SSL::VERIFY_NONE`", "No validation"),
               ("Faraday `ssl: { verify: false }`, HTTParty `verify: false`, RestClient `verify_ssl: false`", "No validation"),
               ("ActionMailer `openssl_verify_mode: 'none'`", "SMTP MITM"),
               ("`http://` API URLs", "Cleartext")],
        trace=["Check environment gating in `config/environments/*.rb`."],
        safe=["`ca_file`/`cert_store` pointing at an internal CA with verification on."],
        misses=["`OpenSSL::SSL::VERIFY_PEER = OpenSSL::SSL::VERIFY_NONE` monkey patches in initializers."],
        fix='''
conn = Faraday.new("https://api.internal", ssl: { ca_file: "/etc/ssl/internal-ca.pem" })
''',
        test='''
it "rejects self-signed certificates" do
  expect { ApiClient.get("https://self-signed.badssl.com/") }.to raise_error(Faraday::SSLError)
end
''',
    ),
    "secrets": dict(
        libs="Rails credentials (`config/credentials.yml.enc` + `master.key`), `dotenv`, `config/secrets.yml`, Figaro",
        grep=[r"(?i)(password|secret|api_?key|token)\s*[:=]\s*[\"'][^\"']{6,}[\"']", r"secret_key_base:\s*[0-9a-f]{30,}", r"master\.key|credentials/.*\.key", r"-----BEGIN (RSA |EC )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|sk_live_"],
        sinks=[("Committed `config/master.key`", "Decrypts all Rails credentials"),
               ("`secret_key_base` in `secrets.yml`", "Cookie forgery; RCE with `:marshal` cookies"),
               ("Literal keys in initializers", "Key exposure"),
               ("`db/seeds.rb` creating admins with fixed passwords", "Default credentials")],
        tools="`gitleaks detect`, `trufflehog git file://.`, Brakeman (some checks)",
        trace=["Check scope, environment and history."],
        safe=["`Rails.application.credentials.x` with `master.key` provided out of band (`RAILS_MASTER_KEY`); `ENV.fetch(\"X\")`."],
        misses=["`.env` files committed alongside `dotenv-rails`."],
        fix='''
Stripe.api_key = Rails.application.credentials.dig(:stripe, :secret_key) || raise("missing")
# Rotate exposed keys; re-encrypt credentials with a new master key if master.key leaked
''',
        test='''
it "does not commit master.key" do
  expect(File).not_to exist(Rails.root.join("config/master.key")) if ENV["CI"]
end
''',
    ),
    "logs": dict(
        libs="`Rails.logger`, `filter_parameters`, Lograge, Sentry/Honeybadger, `config.consider_all_requests_local`",
        grep=[r"filter_parameters", r"Rails\.logger\.(info|debug|warn|error)\(.*(params|password|token)", r"params\.inspect|request\.body\.read", r"consider_all_requests_local\s*=\s*true", r"send_default_pii\s*=\s*true"],
        sinks=[("`config.filter_parameters` missing keys (`:otp`, `:pin`, `:card_number`, `:token`)", "Unfiltered params in logs"),
               ("`Rails.logger.info(params.inspect)`", "Bypasses parameter filtering"),
               ("`consider_all_requests_local = true` in production", "Detailed error pages"),
               ("Sentry `send_default_pii = true`", "PII to a third party")],
        trace=["Compare the filter list against sensitive fields used in forms and APIs."],
        safe=["Rails 7 default filter list (`:passw, :secret, :token, :_key, :crypt, :salt, :certificate, :otp, :ssn`) extended with app-specific fields; `filter_attributes` on models."],
        misses=["Custom JSON logging (Lograge) that logs raw params without the filter."],
        fix='''
Rails.application.config.filter_parameters += [:passw, :secret, :token, :otp, :pin, :card_number, :cvv, :national_id]
Rails.logger.info("login user_id=#{user.id}")
''',
        test='''
it "filters passwords" do
  expect(Rails.application.config.filter_parameters).to include(:passw)
end
''',
    ),
    "dos": dict(
        libs="Ruby `Regexp` (memoisation in 3.2+, `Regexp.timeout`), `rack-attack`, Rack body limits, `Zlib`, MiniMagick, GraphQL-Ruby complexity",
        grep=[r"Regexp\.new\(|%r\{|=~|\.match\?\(", r"Regexp\.new\(\s*params", r"Regexp\.timeout|timeout:", r"Zlib::(GzipReader|Inflate)", r"\.limit\(\s*params|per_page|\.page\(", r"Rack::Attack|max_complexity|max_depth"],
        sinks=[("`Regexp.new(params[:q])`", "User-controlled pattern"),
               ("Backtracking patterns on user input (Ruby < 3.2, or patterns memoisation can't help)", "ReDoS"),
               ("`Zlib::GzipReader` reads without caps", "Decompression bomb"),
               ("`.limit(params[:per_page])` uncapped", "Expensive queries"),
               ("Login/OTP without `rack-attack` throttles", "Brute force, cost")],
        trace=["Check Ruby version and caps before regex/decompression."],
        safe=["`Regexp.timeout = 1.0` (Ruby 3.2+); `Regexp.escape` for user substrings; capped pagination; `rack-attack` throttles; GraphQL `max_complexity`."],
        misses=["`\\A`/`\\z` vs `^`/`$` (multiline anchors also cause validation bypasses)."],
        fix='''
Regexp.timeout = 1.0
EMAIL = /\\A[^@\\s]{1,64}@[^@\\s]{1,255}\\z/
raise ArgumentError if email.length > 320 || !EMAIL.match?(email)
per = params.fetch(:per_page, 20).to_i.clamp(1, 100)
Rack::Attack.throttle("logins/ip", limit: 10, period: 60) { |req| req.ip if req.path == "/login" && req.post? }
''',
        test='''
it "validates hostile email quickly" do
  t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  expect { EmailValidator.call("a" * 50_000 + "!") }.to raise_error(ArgumentError)
  expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - t).to be < 0.05
end
''',
    ),
}
