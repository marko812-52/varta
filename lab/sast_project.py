"""`uv run python -m lab.sast_project` — стенд для аналізу коду й IaC (етап 6).

Створює `lab/sast-project/` (у .gitignore) з ПАРАМИ файлів:

* `vulnerable/<випадок>/…` — файл з однією навмисною вадою (правило з ключа відповідей);
* `safe/<випадок>/…` — «близнюк»: той самий сенс, але написаний безпечно. Тут інструмент
  не має знайти НІЧОГО — це міряє хибні спрацювання.

Ключ відповідей — словник `CASES` нижче (випадок → правило, яке мусить спрацювати) і
`expected.json`, який генератор кладе поруч. Значення ключів і паролів генеруються під час
запуску (`secrets`): у цьому файлі немає жодного рядка, схожого на справжній секрет.
Нічого з цього не запускається — це лише текст для читання сканером.

    uv run python -m lab.sast_project
    uv run audit code lab/sast-project --no-vulns --no-history
    uv run python -m lab.sast_project --score     # точність: влучання й хибні спрацювання
"""

# Тут навмисно вразливі фрагменти як ТЕКСТ (S608 «SQL з рядка») і assert-перевірки шаблонів стенду.
# ruff: noqa: S608, S101

from __future__ import annotations

import argparse
import json
import secrets
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from textwrap import dedent

DEFAULT_DIR = Path(__file__).resolve().parent / "sast-project"


@dataclass(frozen=True)
class Case:
    rule: str  # правило, яке мусить спрацювати у вразливому файлі
    path: str  # шлях файлу всередині теки випадку
    vulnerable: str
    safe: str


def _k() -> str:
    """Випадкове «значення ключа» для правил про секрети в коді (генерується щоразу)."""
    return secrets.token_urlsafe(24)


def _sha() -> str:
    return secrets.token_hex(20)  # 40 шістнадцяткових — як SHA коміту


def _d(text: str) -> str:
    return dedent(text).lstrip("\n")


# ---------------------------------------------------------------- Python (ast + потік даних)

_FLASK = "from flask import Flask, request\napp = Flask(__name__)\n\n"


def _py_cases() -> list[Case]:
    k = _k()
    route = '@app.route("/x")\ndef view():\n'
    return [
        Case("SAST-PY-SQL", "app.py",
             _FLASK + route + '    uid = request.args.get("id")\n    cur.execute("SELECT * FROM users WHERE id = " + uid)\n',
             _FLASK + route + '    uid = request.args.get("id")\n    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))\n'),
        Case("SAST-PY-CMD", "app.py",
             "import os\n" + _FLASK + route + '    host = request.args["host"]\n    os.system("ping -c 1 " + host)\n',
             "import subprocess\n" + _FLASK + route + '    host = request.args["host"]\n    subprocess.run(["ping", "-c", "1", host], check=True)\n'),
        Case("SAST-PY-SHELL-TRUE", "tool.py",
             'import subprocess\nsubprocess.run("ls -la", shell=True)\n',
             'import subprocess\nsubprocess.run(["ls", "-la"], check=True)\n'),
        Case("SAST-PY-EVAL", "app.py",
             _FLASK + route + '    return str(eval(request.args["expr"]))\n',
             "import ast\n" + _FLASK + route + '    return str(ast.literal_eval(request.args["expr"]))\n'),
        Case("SAST-PY-SSTI", "app.py",
             "from flask import Flask, request, render_template_string\napp = Flask(__name__)\n\n" + route
             + '    name = request.args["name"]\n    return render_template_string("<h1>" + name + "</h1>")\n',
             "from flask import Flask, request, render_template\napp = Flask(__name__)\n\n" + route
             + '    return render_template("hello.html", name=request.args["name"])\n'),
        Case("SAST-PY-DESERIALIZE", "app.py",
             "import pickle\n" + _FLASK + route + "    return pickle.loads(request.data)\n",
             "import json\n" + _FLASK + route + "    return json.loads(request.data)\n"),
        Case("SAST-PY-YAML-LOAD", "conf.py",
             "import yaml\n\ndef read(text):\n    return yaml.load(text)\n",
             "import yaml\n\ndef read(text):\n    return yaml.safe_load(text)\n"),
        Case("SAST-PY-PATH-TRAVERSAL", "app.py",
             "import os\n" + _FLASK + route + '    return open(os.path.join("/srv/files", request.args["name"])).read()\n',
             "import os\n" + _FLASK + route + '    return open(os.path.join("/srv/files", "help.txt")).read()\n'),
        Case("SAST-PY-SSRF", "app.py",
             "import requests\n" + _FLASK + route + '    return requests.get(request.args["url"], timeout=5).text\n',
             "import requests\n" + _FLASK + route + '    return requests.get("https://api.example.com/rates", timeout=5).text\n'),
        Case("SAST-PY-OPEN-REDIRECT", "app.py",
             "from flask import Flask, request, redirect\napp = Flask(__name__)\n\n" + route + '    return redirect(request.args["next"])\n',
             "from flask import Flask, redirect, url_for\napp = Flask(__name__)\n\n" + route + '    return redirect(url_for("index"))\n'),
        Case("SAST-PY-NOSQL", "app.py",
             _FLASK + route + '    return db.users.find_one({"name": request.args["name"]})\n',
             _FLASK + route + '    return db.users.find_one({"_id": int(request.args["id"])})\n'),
        Case("SAST-PY-XXE", "xml_in.py",
             "from lxml import etree\nparser = etree.XMLParser(resolve_entities=True)\n",
             "from lxml import etree\nparser = etree.XMLParser(resolve_entities=False, no_network=True)\n"),
        Case("SAST-PY-WEAK-HASH", "auth.py",
             "import hashlib\n\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n",
             "import hashlib, os\n\ndef store(password):\n    salt = os.urandom(16)\n    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)\n"),
        Case("SAST-PY-ECB", "crypt.py",
             "from Crypto.Cipher import AES\n\ndef enc(key, data):\n    return AES.new(key, AES.MODE_ECB).encrypt(data)\n",
             "from Crypto.Cipher import AES\n\ndef enc(key, data):\n    c = AES.new(key, AES.MODE_GCM)\n    return c.nonce, c.encrypt_and_digest(data)\n"),
        Case("SAST-PY-STATIC-IV", "crypt.py",
             'from Crypto.Cipher import AES\n\ndef enc(key, data):\n    return AES.new(key, AES.MODE_CBC, b"0000000000000000").encrypt(data)\n',
             "import os\nfrom Crypto.Cipher import AES\n\ndef enc(key, data):\n    iv = os.urandom(16)\n    return iv, AES.new(key, AES.MODE_CBC, iv).encrypt(data)\n"),
        Case("SAST-PY-INSECURE-RANDOM", "tokens.py",
             "import random, string\n\ndef make_reset_token():\n    return ''.join(random.choice(string.ascii_letters) for _ in range(32))\n",
             "import secrets\n\ndef make_reset_token():\n    return secrets.token_urlsafe(32)\n"),
        Case("SAST-PY-TLS-VERIFY", "client.py",
             'import requests\nrequests.get("https://internal.example", verify=False, timeout=5)\n',
             'import requests\nrequests.get("https://internal.example", verify="/etc/ssl/company-ca.pem", timeout=5)\n'),
        Case("SAST-PY-DEBUG", "run.py",
             _FLASK + 'if __name__ == "__main__":\n    app.run(debug=True)\n',
             "import os\n" + _FLASK + 'if __name__ == "__main__":\n    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")\n'),
        Case("SAST-PY-CORS-ANY", "api.py",
             'from flask import Flask\nfrom flask_cors import CORS\napp = Flask(__name__)\nCORS(app, origins="*")\n',
             'from flask import Flask\nfrom flask_cors import CORS\napp = Flask(__name__)\nCORS(app, origins=["https://app.example.com"])\n'),
        Case("SAST-PY-JWT-NOVERIFY", "auth.py",
             'import jwt\n\ndef user(token):\n    return jwt.decode(token, options={"verify_signature": False})\n',
             'import jwt\n\ndef user(token, key):\n    return jwt.decode(token, key, algorithms=["RS256"])\n'),
        Case("SAST-PY-HARDCODED-KEY", "config.py",
             f'from flask import Flask\napp = Flask(__name__)\napp.config["SECRET_KEY"] = "{k}"\n',
             'import os\nfrom flask import Flask\napp = Flask(__name__)\napp.config["SECRET_KEY"] = os.environ["SECRET_KEY"]\n'),
        Case("SAST-PY-COOKIE-FLAGS", "app.py",
             _FLASK + route + '    resp = app.make_response("ok")\n    resp.set_cookie("sid", "x")\n    return resp\n',
             _FLASK + route + '    resp = app.make_response("ok")\n    resp.set_cookie("sid", "x", secure=True, httponly=True, samesite="Lax")\n    return resp\n'),
        Case("SAST-PY-CSRF-DISABLED", "views.py",
             "from django.views.decorators.csrf import csrf_exempt\n\n@csrf_exempt\ndef pay(request):\n    return None\n",
             "from django.views.decorators.http import require_POST\n\n@require_POST\ndef pay(request):\n    return None\n"),
        Case("SAST-PY-DJANGO-HOSTS", "settings.py",
             'ALLOWED_HOSTS = ["*"]\n',
             'ALLOWED_HOSTS = ["example.com", "www.example.com"]\n'),
        Case("SAST-PY-TEMPFILE", "tmp.py",
             "import tempfile\npath = tempfile.mktemp()\n",
             "import tempfile\nfd, path = tempfile.mkstemp()\n"),
        Case("SAST-PY-ASSERT-SECURITY", "perm.py",
             "def delete(user):\n    assert user.is_admin\n    return True\n",
             'def delete(user):\n    if not user.is_admin:\n        raise PermissionError("лише адміністратор")\n    return True\n'),
    ]  # fmt: skip


# ---------------------------------------------------------------- JS/TS (лексично)


def _js(body: str, head: str = "") -> str:
    return head + 'app.get("/x", (req, res) => {\n' + body + "});\n"


def _js_cases() -> list[Case]:
    k = _k()
    cp = 'const { exec, execFile } = require("child_process");\n'
    return [
        Case("SAST-JS-EVAL", "app.js", _js("  res.json(eval(req.query.expr));\n"), _js("  res.json(JSON.parse(req.query.expr));\n")),
        Case("SAST-JS-DOM-XSS", "page.js",
             'const name = location.hash.slice(1);\ndocument.getElementById("out").innerHTML = "<b>" + name + "</b>";\n',
             'const name = location.hash.slice(1);\ndocument.getElementById("out").textContent = name;\n'),
        Case("SAST-JS-CMD", "app.js", _js("  exec(`convert ${req.query.file} out.png`);\n", cp),
             _js('  execFile("convert", [req.query.file, "out.png"]);\n', cp)),
        Case("SAST-JS-SQL", "app.js", _js("  db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);\n"),
             _js('  db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);\n')),
        Case("SAST-JS-NOSQL", "app.js", _js("  User.findOne({ login: req.body.login });\n"),
             _js("  User.findOne({ login: String(req.body.login) });\n")),
        Case("SAST-JS-PATH-TRAVERSAL", "app.js", _js('  res.sendFile(path.join(__dirname, "files", req.query.name));\n'),
             _js('  res.sendFile(path.basename(req.query.name), { root: FILES_DIR });\n')),
        Case("SAST-JS-SSRF", "app.js", _js("  fetch(req.query.url).then((r) => r.text()).then((t) => res.send(t));\n"),
             _js('  fetch("https://api.example.com/rates").then((r) => r.json()).then((j) => res.json(j));\n')),
        Case("SAST-JS-OPEN-REDIRECT", "app.js", _js("  res.redirect(req.query.next);\n"), _js('  res.redirect("/");\n')),
        Case("SAST-JS-SSTI", "app.js", _js("  res.send(ejs.render(req.body.template, {}));\n"),
             _js('  res.render("page", { name: req.body.name });\n')),
        Case("SAST-JS-DESERIALIZE", "app.js",
             _js("  const p = serialize.unserialize(req.cookies.profile);\n", 'const serialize = require("node-serialize");\n'),
             _js("  const p = JSON.parse(req.cookies.profile);\n")),
        Case("SAST-JS-WEAK-HASH", "auth.js",
             'function store(password) {\n  return crypto.createHash("md5").update(password).digest("hex");\n}\n',
             "async function store(password) {\n  return bcrypt.hash(password, 12);\n}\n"),
        Case("SAST-JS-WEAK-CIPHER", "crypt.js",
             'function enc(key, data) {\n  const c = crypto.createCipheriv("aes-128-ecb", key, null);\n  return c.update(data);\n}\n',
             'function enc(key, data) {\n  const iv = crypto.randomBytes(12);\n  const c = crypto.createCipheriv("aes-256-gcm", key, iv);\n  return [iv, c.update(data)];\n}\n'),
        Case("SAST-JS-INSECURE-RANDOM", "token.js",
             "const resetToken = Math.random().toString(36).slice(2);\n",
             'const resetToken = crypto.randomBytes(32).toString("hex");\n'),
        Case("SAST-JS-TLS-VERIFY", "client.js",
             'https.request({ host: "internal.example", rejectUnauthorized: false });\n',
             'https.request({ host: "internal.example", ca: COMPANY_CA });\n'),
        Case("SAST-JS-CORS-ANY", "server.js", "app.use(cors());\n", 'app.use(cors({ origin: ["https://app.example.com"] }));\n'),
        Case("SAST-JS-JWT-NOVERIFY", "auth.js",
             "function user(token) {\n  return jwt.decode(token);\n}\n",
             'function user(token) {\n  return jwt.verify(token, PUBLIC_KEY, { algorithms: ["RS256"] });\n}\n'),
        Case("SAST-JS-HARDCODED-KEY", "server.js", f'app.use(session({{ secret: "{k}" }}));\n',
             "app.use(session({ secret: process.env.SESSION_SECRET }));\n"),
        Case("SAST-JS-COOKIE-FLAGS", "app.js", _js('  res.cookie("sid", sid);\n'),
             _js('  res.cookie("sid", sid, { httpOnly: true, secure: true, sameSite: "lax" });\n')),
        Case("SAST-JS-CSRF-DISABLED", "config.js", "module.exports = { csrf: false };\n", "module.exports = { csrf: true };\n"),
        Case("SAST-JS-XXE", "xml.js", "const doc = libxmljs.parseXml(body, { noent: true });\n",
             "const doc = libxmljs.parseXml(body, { noent: false, nonet: true });\n"),
        # TypeScript — той самий лексер.
        Case("SAST-JS-SQL", "repo.ts",
             "export function byId(id: string) {\n  return db.query(`SELECT * FROM users WHERE id = ${id}`);\n}\n",
             'export function byId(id: string) {\n  return db.query("SELECT * FROM users WHERE id = $1", [id]);\n}\n'),
    ]  # fmt: skip


# ---------------------------------------------------------------- PHP / Java / Go / C# (базово)


def _other_cases() -> list[Case]:
    php = "<?php\n"
    jv = 'class A {\n  void f(HttpServletRequest request) throws Exception {\n    String id = request.getParameter("id");\n'
    go = 'package main\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get("id")\n'
    return [
        Case("SAST-PHP-SQL", "a.php", php + '$db->query("SELECT * FROM users WHERE id = " . $_GET["id"]);\n',
             php + '$st = $db->prepare("SELECT * FROM users WHERE id = ?");\n$st->execute([$_GET["id"]]);\n'),
        Case("SAST-PHP-CMD", "a.php", php + 'system("ping -c 1 " . $_GET["host"]);\n',
             php + 'system("ping -c 1 " . escapeshellarg($host));\n'),
        Case("SAST-PHP-EVAL", "a.php", php + 'include $_GET["page"];\n',
             php + '$pages = ["home" => "home.php"];\ninclude $pages["home"];\n'),
        Case("SAST-PHP-DESERIALIZE", "a.php", php + '$p = unserialize($_COOKIE["prefs"]);\n',
             php + '$p = json_decode($_COOKIE["prefs"], true);\n'),
        Case("SAST-PHP-WEAK-HASH", "a.php", php + "$h = md5($password);\n", php + "$h = password_hash($password, PASSWORD_DEFAULT);\n"),
        Case("SAST-JAVA-SQL", "A.java", jv + '    st.executeQuery("SELECT * FROM users WHERE id = " + id);\n  }\n}\n',
             jv + '    PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");\n    ps.setString(1, id);\n  }\n}\n'),
        Case("SAST-JAVA-CMD", "A.java", jv + '    Runtime.getRuntime().exec("ping " + id);\n  }\n}\n',
             jv + '    new ProcessBuilder("ping", "-c", "1", "example.com").start();\n  }\n}\n'),
        Case("SAST-JAVA-DESERIALIZE", "A.java", "class A {\n  Object f(InputStream in) throws Exception {\n    return new ObjectInputStream(in).readObject();\n  }\n}\n",
             "class A {\n  MyDto f(InputStream in) throws Exception {\n    return mapper.readValue(in, MyDto.class);\n  }\n}\n"),
        Case("SAST-JAVA-WEAK-CRYPTO", "A.java", 'class A {\n  Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n}\n',
             'class A {\n  Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n}\n'),
        Case("SAST-JAVA-TLS-VERIFY", "A.java", "class A {\n  void f() {\n    conn.setHostnameVerifier((h, s) -> true);\n  }\n}\n",
             "class A {\n  void f() {\n    conn.setSSLSocketFactory(ctx.getSocketFactory());\n  }\n}\n"),
        Case("SAST-GO-SQL", "a.go", go + '\tdb.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))\n}\n',
             go + '\tdb.Query("SELECT * FROM users WHERE id = $1", id)\n}\n'),
        Case("SAST-GO-CMD", "a.go", go + '\texec.Command("sh", "-c", "ping "+id).Run()\n}\n',
             'package main\n\nfunc h() {\n\texec.Command("ping", "-c", "1", "example.com").Run()\n}\n'),
        Case("SAST-GO-TLS-VERIFY", "a.go", "package main\n\nvar c = &tls.Config{InsecureSkipVerify: true}\n",
             "package main\n\nvar c = &tls.Config{MinVersion: tls.VersionTLS12}\n"),
        Case("SAST-GO-WEAK-CRYPTO", "a.go", 'package main\n\nimport "math/rand"\n\nfunc f() int64 {\n\ttoken := rand.Int63()\n\treturn token\n}\n',
             'package main\n\nimport "crypto/rand"\n\nfunc f() []byte {\n\ttoken := make([]byte, 32)\n\t_, _ = rand.Read(token)\n\treturn token\n}\n'),
        Case("SAST-CS-SQL", "A.cs", 'var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = " + id, conn);\n',
             'var cmd = new SqlCommand("SELECT * FROM Users WHERE Id = @id", conn);\ncmd.Parameters.AddWithValue("@id", id);\n'),
        Case("SAST-CS-CMD", "A.cs", 'Process.Start("cmd.exe", "/c ping " + host);\n',
             'var psi = new ProcessStartInfo("ping");\npsi.ArgumentList.Add("example.com");\n'),
        Case("SAST-CS-DESERIALIZE", "A.cs", "var o = new BinaryFormatter().Deserialize(stream);\n",
             "var o = JsonSerializer.Deserialize<MyDto>(stream);\n"),
        Case("SAST-CS-TLS-VERIFY", "A.cs", "handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;\n",
             "handler.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;\n"),
    ]  # fmt: skip


# ---------------------------------------------------------------- IaC

_DOCKER_SAFE = _d("""
    FROM python:3.12.7-slim
    WORKDIR /app
    COPY . .
    RUN useradd --create-home app
    USER app
    HEALTHCHECK --interval=30s CMD python -c "print('ok')"
    CMD ["python", "app.py"]
""")


def _docker(old: str, new: str) -> str:
    assert old in _DOCKER_SAFE, old
    return _DOCKER_SAFE.replace(old, new)


_COMPOSE_SAFE = _d("""
    services:
      web:
        image: nginx:1.27.2
        ports:
          - "127.0.0.1:8080:80"
      db:
        image: postgres:16.4
        environment:
          POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
""")

_K8S_SAFE = _d("""
    apiVersion: v1
    kind: Pod
    metadata:
      name: web
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      containers:
        - name: web
          image: nginx:1.27.2
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              cpu: 500m
              memory: 256Mi
""")


def _k8s(old: str, new: str) -> str:
    assert old in _K8S_SAFE, old
    return _K8S_SAFE.replace(old, new)


def _gha(sha: str) -> str:
    return _d(f"""
        name: ci
        on: pull_request
        permissions:
          contents: read
        jobs:
          test:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@{sha}  # v4
              - run: echo "$TITLE"
                env:
                  TITLE: ${{{{ github.event.pull_request.title }}}}
    """)


_NGINX_SAFE = _d("""
    server {
        listen 443 ssl;
        server_tokens off;
        ssl_protocols TLSv1.2 TLSv1.3;
        add_header Strict-Transport-Security "max-age=31536000" always;
        location / {
            root /var/www;
        }
    }
""")


def _nginx(old: str, new: str) -> str:
    assert old in _NGINX_SAFE, old
    return _NGINX_SAFE.replace(old, new)


def _tf_sg(cidr: str, port: int) -> str:
    return _d(f'''
        resource "aws_security_group" "admin" {{
          name = "admin"
          ingress {{
            from_port   = {port}
            to_port     = {port}
            protocol    = "tcp"
            cidr_blocks = ["{cidr}"]
          }}
        }}
    ''')


def _iac_cases() -> list[Case]:
    sha = _sha()
    gha = _gha(sha)
    wf = ".github/workflows/ci.yml"
    return [
        # Dockerfile
        Case("IAC-DOCKER-ROOT", "Dockerfile", _docker("USER app\n", ""), _DOCKER_SAFE),
        Case("IAC-DOCKER-LATEST", "Dockerfile", _docker("python:3.12.7-slim", "python:latest"), _DOCKER_SAFE),
        Case("IAC-DOCKER-ADD-URL", "Dockerfile", _docker("COPY . .\n", "COPY . .\nADD https://example.com/tool.tar.gz /opt/\n"),
             _docker("COPY . .\n", "COPY . .\nADD --checksum=sha256:" + "0" * 64 + " https://example.com/tool.tar.gz /opt/\n")),
        Case("IAC-DOCKER-CURL-SH", "Dockerfile", _docker("COPY . .\n", "COPY . .\nRUN curl -fsSL https://example.com/install.sh | sh\n"),
             _docker("COPY . .\n", "COPY . .\nRUN curl -fsSLo install.sh https://example.com/install.sh && sha256sum -c install.sha256\n")),
        Case("IAC-DOCKER-SECRET-ENV", "Dockerfile", _docker("WORKDIR /app\n", f"WORKDIR /app\nENV API_TOKEN={_k()}\n"),
             _docker("WORKDIR /app\n", "WORKDIR /app\nENV APP_PORT=8080\n")),
        Case("IAC-DOCKER-SSH", "Dockerfile", _docker("USER app\n", "USER app\nEXPOSE 22 8080\n"),
             _docker("USER app\n", "USER app\nEXPOSE 8080\n")),
        Case("IAC-DOCKER-NO-HEALTHCHECK", "Dockerfile", _docker("HEALTHCHECK --interval=30s CMD python -c \"print('ok')\"\n", ""), _DOCKER_SAFE),
        # docker-compose
        Case("IAC-COMPOSE-PRIVILEGED", "docker-compose.yml", _COMPOSE_SAFE.replace("    image: nginx:1.27.2\n", "    image: nginx:1.27.2\n    privileged: true\n"), _COMPOSE_SAFE),
        Case("IAC-COMPOSE-HOST-NETWORK", "docker-compose.yml",
             _COMPOSE_SAFE.replace('    ports:\n      - "127.0.0.1:8080:80"\n', "    network_mode: host\n"), _COMPOSE_SAFE),
        Case("IAC-COMPOSE-DOCKER-SOCK", "docker-compose.yml",
             _COMPOSE_SAFE.replace("    image: nginx:1.27.2\n", "    image: nginx:1.27.2\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"),
             _COMPOSE_SAFE.replace("    image: nginx:1.27.2\n", "    image: nginx:1.27.2\n    volumes:\n      - ./html:/usr/share/nginx/html:ro\n")),
        Case("IAC-COMPOSE-DB-EXPOSED", "docker-compose.yml",
             _COMPOSE_SAFE.replace("    image: postgres:16.4\n", '    image: postgres:16.4\n    ports:\n      - "5432:5432"\n'),
             _COMPOSE_SAFE.replace("    image: postgres:16.4\n", '    image: postgres:16.4\n    ports:\n      - "127.0.0.1:5432:5432"\n')),
        Case("IAC-COMPOSE-SECRET-ENV", "docker-compose.yml", _COMPOSE_SAFE.replace("${POSTGRES_PASSWORD}", _k()), _COMPOSE_SAFE),
        # Kubernetes
        Case("IAC-K8S-PRIVILEGED", "pod.yaml", _k8s("allowPrivilegeEscalation: false\n", "allowPrivilegeEscalation: false\n        privileged: true\n"), _K8S_SAFE),
        Case("IAC-K8S-RUN-AS-ROOT", "pod.yaml", _k8s("    runAsNonRoot: true\n    runAsUser: 10001\n", "    runAsUser: 0\n"), _K8S_SAFE),
        Case("IAC-K8S-PRIV-ESC", "pod.yaml", _k8s("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true"), _K8S_SAFE),
        Case("IAC-K8S-HOST-ACCESS", "pod.yaml", _k8s("spec:\n", "spec:\n  hostNetwork: true\n"), _K8S_SAFE),
        Case("IAC-K8S-CAPABILITIES", "pod.yaml", _k8s('drop: ["ALL"]', 'drop: ["ALL"]\n          add: ["SYS_ADMIN"]'), _K8S_SAFE),
        Case("IAC-K8S-NO-LIMITS", "pod.yaml", _k8s("      resources:\n        limits:\n          cpu: 500m\n          memory: 256Mi\n", ""), _K8S_SAFE),
        Case("IAC-K8S-LATEST", "pod.yaml", _k8s("nginx:1.27.2", "nginx:latest"), _K8S_SAFE),
        # Terraform
        Case("IAC-TF-OPEN-ADMIN-PORT", "main.tf", _tf_sg("0.0.0.0/0", 22), _tf_sg("10.0.0.0/8", 22) + _tf_sg("0.0.0.0/0", 443).replace('"admin"', '"web"')),
        Case("IAC-TF-PUBLIC-STORAGE", "main.tf", 'resource "aws_s3_bucket" "files" {\n  bucket = "files"\n  acl    = "public-read"\n}\n',
             'resource "aws_s3_bucket" "files" {\n  bucket = "files"\n  acl    = "private"\n}\n'),
        Case("IAC-TF-UNENCRYPTED-DISK", "main.tf", 'resource "aws_ebs_volume" "data" {\n  size = 50\n}\n',
             'resource "aws_ebs_volume" "data" {\n  size      = 50\n  encrypted = true\n}\n'),
        Case("IAC-TF-IAM-WILDCARD", "iam.tf",
             _d('''
                resource "aws_iam_policy" "all" {
                  policy = <<EOF
                {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
                EOF
                }
             '''),
             _d('''
                resource "aws_iam_policy" "read" {
                  policy = <<EOF
                {"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::files/*"}]}
                EOF
                }
             ''')),
        # GitHub Actions
        Case("IAC-GHA-PRT-CHECKOUT", wf,
             gha.replace("on: pull_request\n", "on: pull_request_target\n").replace(
                 "  # v4\n", "  # v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"),
             gha.replace("on: pull_request\n", "on: pull_request_target\n")),
        Case("IAC-GHA-INJECTION", wf, gha.replace('echo "$TITLE"', 'echo "${{ github.event.pull_request.title }}"'), gha),
        Case("IAC-GHA-UNPINNED", wf, gha.replace(sha, "v4"), gha),
        Case("IAC-GHA-WRITE-ALL", wf, gha.replace("permissions:\n  contents: read\n", "permissions: write-all\n"), gha),
        # nginx / Apache
        Case("IAC-WEBSRV-VERSION", "nginx/site.conf", _nginx("server_tokens off", "server_tokens on"), _NGINX_SAFE),
        Case("IAC-WEBSRV-LISTING", "nginx/site.conf", _nginx("root /var/www;", "root /var/www;\n            autoindex on;"), _NGINX_SAFE),
        Case("IAC-WEBSRV-OLD-TLS", "nginx/site.conf", _nginx("TLSv1.2 TLSv1.3", "TLSv1 TLSv1.1 TLSv1.2"), _NGINX_SAFE),
        Case("IAC-WEBSRV-NO-HSTS", "nginx/site.conf", _nginx('    add_header Strict-Transport-Security "max-age=31536000" always;\n', ""), _NGINX_SAFE),
        Case("IAC-WEBSRV-LISTING", ".htaccess", "Options +Indexes\n", "Options -Indexes\n"),
    ]  # fmt: skip


# Пастки: виглядає як вада, але безпечне. Лежать лише в safe/ — будь-яке спрацювання тут хибне.
TRAPS: dict[str, str] = {
    "trap-py-comments/app.py": (
        '# cur.execute("SELECT * FROM t WHERE id = " + uid)  — так НЕ робимо\n'
        'HELP = "never call eval(user_input) or pickle.loads(data)"\n'
        'def f():\n    """os.system("rm -rf " + path) — приклад з документації."""\n'
    ),
    "trap-py-yaml/conf.py": "import yaml\n\ndef read(text):\n    return yaml.load(text, Loader=yaml.SafeLoader)\n",
    "trap-py-md-checksum/files.py": "import hashlib\n\ndef etag(data):\n    return hashlib.md5(data).hexdigest()\n",
    "trap-py-random-shuffle/game.py": "import random\n\ndef deal(cards):\n    random.shuffle(cards)\n    return random.choice(cards)\n",
    "trap-py-sql-constant/db.py": 'def count(cur):\n    table = "users"\n    cur.execute("SELECT COUNT(*) FROM users")\n',
    "trap-py-int-id/app.py": _FLASK
    + '@app.route("/x")\ndef view():\n    uid = int(request.args["id"])\n    cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
    "trap-js-strings/app.js": (
        'const doc = "Do not use eval(x) or innerHTML = userInput";\n'
        "// el.innerHTML = name;  (старий код)\n"
        "/* exec(`rm ${file}`) */\n"
    ),
    "trap-js-innerhtml-const/page.js": 'el.innerHTML = "<b>Готово</b>";\n',
    "trap-js-math-random-ui/anim.js": "const delay = Math.random() * 300;\n",
    "trap-js-sql-param/repo.js": 'db.query("SELECT * FROM users WHERE id = ?", [id]);\n',
    "trap-docker-multistage/Dockerfile": _d("""
        FROM golang:1.23.2 AS build
        WORKDIR /src
        COPY . .
        RUN go build -o /app .
        FROM gcr.io/distroless/static:nonroot
        COPY --from=build /app /app
        USER nonroot
        HEALTHCHECK NONE
        ENTRYPOINT ["/app"]
    """).replace("HEALTHCHECK NONE\n", 'HEALTHCHECK CMD ["/app", "-health"]\n'),
    "trap-gha-env/.github/workflows/ci.yml": _gha("0" * 40).replace("pull_request", "push"),
    "trap-tf-https-open/main.tf": _tf_sg("0.0.0.0/0", 443),
}


def all_cases() -> list[Case]:
    return [*_py_cases(), *_js_cases(), *_other_cases(), *_iac_cases()]


def case_dir(index: int, case: Case) -> str:
    """Тека випадку: правило + ім'я файлу, лише літери й дефіси.

    Без цифр навмисно: довгий шлях з літерами й цифрами (`vulnerable/001-…/app`) страхувальне
    маскування звіту вважає схожим на токен і ховає (див. SECURITY.md, «Відомі межі»).
    `index` лишено для сумісності виклику.
    """
    del index
    rule = case.rule.lower().replace("k8s", "kube")
    name = "".join(ch for ch in Path(case.path).name.lower() if ch.isalpha())
    return f"{rule}-{name}"


def generate(root: Path = DEFAULT_DIR) -> dict[str, str]:
    """Створити стенд; повертає ключ відповідей «тека випадку → правило»."""
    if root.exists():
        shutil.rmtree(root)
    expected: dict[str, str] = {}
    for index, case in enumerate(all_cases(), 1):
        name = case_dir(index, case)
        expected[name] = case.rule
        for twin, text in (("vulnerable", case.vulnerable), ("safe", case.safe)):
            path = root / twin / name / case.path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
    for rel, text in TRAPS.items():
        path = root / "safe" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    (root / "expected.json").write_text(
        json.dumps(expected, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return expected


def _noop() -> None:
    """Стенд невеликий — зупинка не потрібна."""


def score(root: Path = DEFAULT_DIR) -> dict[str, object]:
    """Прогнати SAST/IaC напряму (без звіту) і порахувати влучання та хибні спрацювання."""
    from sec_auditor.code.files import ProjectTree
    from sec_auditor.sast.rules import builtin_rules
    from sec_auditor.sast.scan import scan_infrastructure, scan_sources

    expected = json.loads((root / "expected.json").read_text(encoding="utf-8"))
    tree = ProjectTree(root)
    rules = builtin_rules()
    hits = [
        *scan_sources(tree, rules, stop=_noop).hits,
        *scan_infrastructure(tree, rules, stop=_noop).hits,
    ]
    found: dict[str, set[str]] = {}
    false_pos: list[str] = []
    for hit in hits:
        twin, name = hit.rel.split("/")[:2]
        if twin == "safe":
            false_pos.append(f"{hit.rel}:{hit.line} {hit.rule_id}")
        else:
            found.setdefault(name, set()).add(hit.rule_id)
    missed = [
        f"{name} ({rule})" for name, rule in expected.items() if rule not in found.get(name, set())
    ]
    extra = sorted(
        f"{name}: {r}" for name, rules_ in found.items() for r in rules_ if r != expected[name]
    )
    return {
        "cases": len(expected),
        "traps": len(TRAPS),
        "detected": len(expected) - len(missed),
        "missed": missed,
        "false_positives": false_pos,
        "extra_in_vulnerable": extra,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--score", action="store_true", help="після створення порахувати точність")
    args = parser.parse_args(argv)
    expected = generate(args.dir)
    print(f"Стенд: {args.dir} — випадків: {len(expected)} (кожен: vulnerable/ і safe/)")
    if args.score:
        result = score(args.dir)
        print(json.dumps(result, indent=1, ensure_ascii=False))
        return 0 if not result["missed"] and not result["false_positives"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
