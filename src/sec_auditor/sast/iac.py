"""Інфраструктура як код: Dockerfile, docker-compose, Kubernetes, Terraform, GitHub Actions, nginx/Apache.

Тексти, CWE, OWASP і впевненість правил — у `sast/rules/iac.yaml`; тут — лише умови (код). Файли
лише читаються: YAML — безпечним завантажувачем без якорів і з межею глибини
(`code.safe_yaml.load_all_lines`), HCL — власним розбором без обчислення (`sast.hcl`).
Значення змінних оточення й аргументів у звіт не потрапляють — лише назва змінної і рядок.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from pathlib import PurePosixPath
from typing import Any

from sec_auditor.code import safe_yaml
from sec_auditor.code.safe_yaml import LineMap
from sec_auditor.sast import hcl
from sec_auditor.sast.common import Hit, snippet

SECRET_NAME = re.compile(
    r"(?i)(passw(?:or)?d|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential|auth[_-]?key)"
)
DB_PORTS = {
    3306: "MySQL",
    5432: "PostgreSQL",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    1433: "SQL Server",
    5984: "CouchDB",
    9042: "Cassandra",
}
WORKLOADS = frozenset(
    {
        "Pod",
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "ReplicaSet",
        "Job",
        "CronJob",
        "ReplicationController",
    }
)
SHA_REF = re.compile(r"^[0-9a-f]{40}$")
UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|comment\.body|review\.body|review_comment\.body|pages\.[\w*\[\]]{1,20}\.page_name|commits\.[\w*\[\]]{1,20}\.(?:message|author\.(?:email|name))"
    r"|head_commit\.(?:message|author\.(?:email|name))|discussion\.(?:title|body)|workflow_run\.(?:head_branch|head_commit\.message))"
    r"|github\.head_ref)\s*\}\}"
)
PR_HEAD = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/")
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_CIDRS = {"0.0.0.0/0", "::/0", "*", "Internet", "Any", "any", "internet"}


def _is_secret_literal(name: str, value: object) -> bool:
    if not SECRET_NAME.search(name) or value is None or isinstance(value, bool):
        return False
    text = str(value).strip()
    return (
        bool(text)
        and not text.startswith("$")
        and "{{" not in text
        and text.lower() not in ("changeme", "xxx", "")
    )


# --- визначення типу файлу ------------------------------------------------------------------------


def kind_of(rel: str, text_head: str = "") -> str | None:
    path = PurePosixPath(rel)
    name = path.name.lower()
    parts = [p.lower() for p in path.parts]
    if (
        name in ("dockerfile", "containerfile")
        or name.startswith("dockerfile.")
        or name.endswith((".dockerfile", ".containerfile"))
    ):
        return "dockerfile"
    if name.endswith(".tf"):
        return "terraform"
    if name.endswith((".yml", ".yaml")):
        if len(parts) >= 3 and parts[-3] == ".github" and parts[-2] == "workflows":
            return "github-actions"
        if re.match(r"^(docker-)?compose([.-][\w.-]+)?\.ya?ml$", name):
            return "compose"
        if re.search(r"^\s*apiVersion\s*:", text_head, re.M) and re.search(
            r"^\s*kind\s*:", text_head, re.M
        ):
            return "kubernetes"
        return None
    if name in ("nginx.conf",) or (
        name.endswith(".conf")
        and any(p in ("nginx", "sites-available", "sites-enabled", "conf.d") for p in parts[:-1])
    ):
        return (
            "nginx"
            if "nginx" in rel.lower() or re.search(r"^\s*server\s*\{", text_head, re.M)
            else _apache_or_none(text_head)
        )
    if name in (".htaccess", "httpd.conf", "apache2.conf") or (
        name.endswith(".conf") and any(p in ("apache", "apache2", "httpd") for p in parts[:-1])
    ):
        return "apache"
    return None


def _apache_or_none(head: str) -> str | None:
    return "apache" if re.search(r"<VirtualHost|ServerTokens|SSLProtocol", head) else None


class IacFile:
    def __init__(self, text: str, rel: str, kind: str, rule_ids: set[str]) -> None:
        self.text = text
        self.rel = rel
        self.kind = kind
        self.lines = text.splitlines()
        self.rule_ids = rule_ids
        self.hits: list[Hit] = []

    def add(self, rule_id: str, line: int, detail: str = "") -> None:
        if rule_id not in self.rule_ids:
            return
        raw = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        self.hits.append(
            Hit(rule_id=rule_id, rel=self.rel, line=line, code=snippet(raw), detail=detail)
        )

    def run(self) -> list[Hit]:
        handler: Callable[[], None] = getattr(self, f"_{self.kind.replace('-', '_')}")
        handler()
        unique = {(h.rule_id, h.line, h.detail): h for h in self.hits}
        return sorted(unique.values(), key=lambda h: (h.line, h.rule_id))

    # --- Dockerfile -------------------------------------------------------------------------------

    def _instructions(self) -> Iterator[tuple[int, str, str]]:
        """(рядок, ІНСТРУКЦІЯ, аргументи) з урахуванням перенесень `\\`."""
        buf, start = "", 0
        for number, raw in enumerate(self.lines, start=1):
            stripped = raw.strip()
            if not buf and (not stripped or stripped.startswith("#")):
                continue
            if not buf:
                start = number
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
                continue
            buf += stripped
            word, _, rest = buf.partition(" ")
            yield start, word.upper(), rest.strip()
            buf = ""
        if buf:
            word, _, rest = buf.partition(" ")
            yield start, word.upper(), rest.strip()

    def _dockerfile(self) -> None:
        stages: list[str] = []
        user: tuple[int, str] | None = None
        last_from = 0
        healthcheck = False
        for line, instr, args in self._instructions():
            if instr == "FROM":
                parts = [p for p in args.split() if not p.startswith("--")]
                image = parts[0] if parts else ""
                if len(parts) >= 3 and parts[1].lower() == "as":
                    stages.append(parts[2].lower())
                last_from, user = line, None
                low = image.lower()
                if (
                    low != "scratch"
                    and low not in stages
                    and "$" not in image
                    and "@sha256:" not in low
                ):
                    tag = image.rsplit("/", 1)[-1]
                    if ":" not in tag or tag.endswith(":latest"):
                        self.add("IAC-DOCKER-LATEST", line, image.split("@")[0])
            elif instr == "USER":
                user = (line, args.split(":")[0].strip().lower())
            elif (
                instr == "ADD"
                and re.search(r"(?i)(^|\s)https?://", args)
                and not re.search(r"(?i)--checksum=", args)
            ):
                # ADD --checksum=sha256:… перевіряє цілісність (BuildKit) — це вже безпечний варіант.
                self.add("IAC-DOCKER-ADD-URL", line)
            elif instr == "RUN" and re.search(
                r"(?i)\b(?:curl|wget)\b[^|;&]{0,400}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", args
            ):
                self.add("IAC-DOCKER-CURL-SH", line)
            elif instr in ("ENV", "ARG"):
                for name, value in _env_pairs(args, arg=instr == "ARG"):
                    if _is_secret_literal(name, value):
                        self.add("IAC-DOCKER-SECRET-ENV", line, name)
            elif instr == "EXPOSE" and re.search(r"(?:^|\s)22(?:/tcp)?(?:\s|$)", args):
                self.add("IAC-DOCKER-SSH", line)
            elif instr == "HEALTHCHECK" and not args.upper().startswith("NONE"):
                healthcheck = True
        if last_from:
            if user is None:
                self.add("IAC-DOCKER-ROOT", last_from, "немає USER")
            elif user[1] in ("root", "0"):
                self.add("IAC-DOCKER-ROOT", user[0], "USER root")
            if not healthcheck:
                self.add("IAC-DOCKER-NO-HEALTHCHECK", last_from)

    # --- docker-compose ---------------------------------------------------------------------------

    def _yaml_docs(self) -> list[Any]:
        return [d for d in safe_yaml.load_all_lines(self.text) if d is not None]

    def _compose(self) -> None:
        for doc in self._yaml_docs():
            services = doc.get("services") if isinstance(doc, dict) else None
            if not isinstance(services, dict):
                continue
            for name, svc in services.items():
                if not isinstance(svc, LineMap):
                    continue
                if svc.get("privileged") is True:
                    self.add("IAC-COMPOSE-PRIVILEGED", svc.line_of("privileged"), str(name))
                if str(svc.get("network_mode", "")).lower() == "host":
                    self.add("IAC-COMPOSE-HOST-NETWORK", svc.line_of("network_mode"), str(name))
                for vol in svc.get("volumes") or []:
                    source = vol.get("source", "") if isinstance(vol, dict) else str(vol)
                    if "docker.sock" in str(source):
                        self.add("IAC-COMPOSE-DOCKER-SOCK", svc.line_of("volumes"), str(name))
                for port in svc.get("ports") or []:
                    found = _exposed_db_port(port)
                    if found:
                        self.add("IAC-COMPOSE-DB-EXPOSED", svc.line_of("ports"), found)
                env = svc.get("environment")
                pairs: list[tuple[str, object]] = []
                if isinstance(env, dict):
                    pairs = [(str(k), v) for k, v in env.items()]
                elif isinstance(env, list):
                    pairs = [
                        (str(e).partition("=")[0], str(e).partition("=")[2] or None) for e in env
                    ]
                for key, value in pairs:
                    if _is_secret_literal(key, value):
                        self.add(
                            "IAC-COMPOSE-SECRET-ENV",
                            _find_line(self.lines, key, svc.line_of("environment")),
                            key,
                        )

    # --- Kubernetes -------------------------------------------------------------------------------

    def _kubernetes(self) -> None:
        for doc in self._yaml_docs():
            if not isinstance(doc, LineMap) or doc.get("kind") not in WORKLOADS:
                continue
            spec = doc.get("spec") or {}
            if doc.get("kind") == "CronJob":
                spec = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template", {}).get(
                    "spec"
                ) or {}
            elif doc.get("kind") != "Pod":
                spec = (spec.get("template") or {}).get("spec") or {}
            if not isinstance(spec, LineMap):
                continue
            self._pod(spec, str((doc.get("metadata") or {}).get("name", "?")))

    def _pod(self, spec: LineMap, workload: str) -> None:
        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(flag) is True:
                self.add("IAC-K8S-HOST-ACCESS", spec.line_of(flag), f"{workload}: {flag}")
        for vol in spec.get("volumes") or []:
            if isinstance(vol, LineMap) and "hostPath" in vol:
                self.add("IAC-K8S-HOST-ACCESS", vol.line_of("hostPath"), f"{workload}: hostPath")
        pod_sc = spec.get("securityContext") or {}
        pod_nonroot = isinstance(pod_sc, dict) and pod_sc.get("runAsNonRoot") is True
        pod_root = isinstance(pod_sc, dict) and pod_sc.get("runAsUser") == 0
        containers = [*(spec.get("containers") or []), *(spec.get("initContainers") or [])]
        for c in containers:
            if not isinstance(c, LineMap):
                continue
            cname = f"{workload}/{c.get('name', '?')}"
            raw_sc = c.get("securityContext")
            sc: LineMap = raw_sc if isinstance(raw_sc, LineMap) else LineMap()
            where = sc.line or c.line
            if sc.get("privileged") is True:
                self.add("IAC-K8S-PRIVILEGED", sc.line_of("privileged"), cname)
            root = sc.get("runAsUser") == 0 or (pod_root and "runAsUser" not in sc)
            nonroot = sc.get("runAsNonRoot") is True or (
                pod_nonroot and sc.get("runAsNonRoot") is not False
            )
            if root or not nonroot:
                self.add("IAC-K8S-RUN-AS-ROOT", sc.line_of("runAsUser") if root else where, cname)
            if sc.get("allowPrivilegeEscalation") is not False:
                self.add(
                    "IAC-K8S-PRIV-ESC",
                    sc.line_of("allowPrivilegeEscalation")
                    if "allowPrivilegeEscalation" in sc
                    else where,
                    cname,
                )
            caps = (
                (sc.get("capabilities") or {}).get("add")
                if isinstance(sc.get("capabilities"), dict)
                else None
            )
            extra = [str(x) for x in caps or [] if str(x).upper() not in ("NET_BIND_SERVICE",)]
            if extra:
                self.add(
                    "IAC-K8S-CAPABILITIES",
                    sc.line_of("capabilities"),
                    f"{cname}: {', '.join(extra)[:80]}",
                )
            limits = (
                (c.get("resources") or {}).get("limits")
                if isinstance(c.get("resources"), dict)
                else None
            )
            if not limits or not ({"cpu", "memory"} & set(limits)):
                self.add(
                    "IAC-K8S-NO-LIMITS",
                    c.line_of("resources") if "resources" in c else c.line,
                    cname,
                )
            image = str(c.get("image", ""))
            if image and "@sha256:" not in image:
                tag = image.rsplit("/", 1)[-1]
                if ":" not in tag or tag.endswith(":latest"):
                    self.add("IAC-K8S-LATEST", c.line_of("image"), image[:100])

    # --- GitHub Actions ---------------------------------------------------------------------------

    def _github_actions(self) -> None:
        for doc in self._yaml_docs():
            if not isinstance(doc, LineMap):
                continue
            triggers = doc.get("on", doc.get(True))
            names = set(triggers) if isinstance(triggers, (dict, list)) else {triggers}
            prt = "pull_request_target" in {str(n) for n in names}
            if str(doc.get("permissions", "")).lower() == "write-all":
                self.add("IAC-GHA-WRITE-ALL", doc.line_of("permissions"), "workflow")
            for job_name, job in (doc.get("jobs") or {}).items():
                if not isinstance(job, LineMap):
                    continue
                if str(job.get("permissions", "")).lower() == "write-all":
                    self.add("IAC-GHA-WRITE-ALL", job.line_of("permissions"), str(job_name))
                reusable = job.get("uses")
                if isinstance(reusable, str):
                    self._uses(reusable, job.line_of("uses"))
                for step in job.get("steps") or []:
                    if not isinstance(step, LineMap):
                        continue
                    uses = step.get("uses")
                    if isinstance(uses, str):
                        self._uses(uses, step.line_of("uses"))
                        ref = (
                            str((step.get("with") or {}).get("ref", ""))
                            if isinstance(step.get("with"), dict)
                            else ""
                        )
                        if (
                            prt
                            and uses.lower().startswith("actions/checkout")
                            and PR_HEAD.search(ref)
                        ):
                            self.add("IAC-GHA-PRT-CHECKOUT", step.line_of("with"), str(job_name))
                    script = step.get("run")
                    if not isinstance(script, str) and isinstance(step.get("with"), dict):
                        script = step["with"].get("script")
                    if isinstance(script, str):
                        for m in UNTRUSTED_EXPR.finditer(script):
                            line = _find_line(self.lines, m.group(0), step.line)
                            self.add("IAC-GHA-INJECTION", line, m.group(0)[3:-2].strip())

    def _uses(self, uses: str, line: int) -> None:
        if uses.startswith("./") or uses.startswith("docker://"):
            if uses.startswith("docker://") and "@sha256:" not in uses:
                self.add("IAC-GHA-UNPINNED", line, uses[:100])
            return
        _, _, ref = uses.partition("@")
        if not SHA_REF.match(ref):
            self.add("IAC-GHA-UNPINNED", line, uses[:100])

    # --- Terraform --------------------------------------------------------------------------------

    def _terraform(self) -> None:
        root = hcl.parse(self.text)
        for block in root.blocks:
            if block.type == "resource" and len(block.labels) >= 2:
                self._tf_resource(block.labels[0], block)
            elif block.type == "data" and block.labels[:1] == ["aws_iam_policy_document"]:
                for st in block.children("statement"):
                    effect = st.get("effect")
                    if (effect is None or str(effect).lower() == "allow") and "*" in (
                        st.attrs["actions"].strings if "actions" in st.attrs else []
                    ):
                        self.add("IAC-TF-IAM-WILDCARD", st.attrs["actions"].line, block.labels[-1])

    def _tf_resource(self, rtype: str, b: hcl.Block) -> None:
        name = f"{rtype}.{b.labels[1]}"
        if rtype == "aws_security_group":
            for rule in b.children("ingress"):
                self._tf_open_port(rule, name)
        elif rtype == "aws_security_group_rule" and str(b.get("type")).lower() == "ingress":
            self._tf_open_port(b, name)
        elif rtype == "aws_vpc_security_group_ingress_rule":
            cidr = {b.get("cidr_ipv4"), b.get("cidr_ipv6")}
            if cidr & OPEN_CIDRS:
                port = _covers_admin(b.get("from_port"), b.get("to_port"), b.get("ip_protocol"))
                if port:
                    self.add("IAC-TF-OPEN-ADMIN-PORT", b.line, f"{name}: {port}")
        elif rtype == "azurerm_network_security_rule":
            if (
                str(b.get("direction")).lower() == "inbound"
                and str(b.get("access")).lower() == "allow"
            ):
                prefixes = {str(b.get("source_address_prefix"))} | set(
                    b.attrs["source_address_prefixes"].strings
                    if "source_address_prefixes" in b.attrs
                    else []
                )
                ranges = [str(b.get("destination_port_range") or "")] + (
                    b.attrs["destination_port_ranges"].strings
                    if "destination_port_ranges" in b.attrs
                    else []
                )
                port = next((p for r in ranges for p in _range_admin(r)), None)
                if prefixes & OPEN_CIDRS and port:
                    self.add("IAC-TF-OPEN-ADMIN-PORT", b.line, f"{name}: {port}")
        elif rtype == "google_compute_firewall":
            ranges = b.attrs["source_ranges"].strings if "source_ranges" in b.attrs else []
            if (
                str(b.get("direction") or "INGRESS").upper() == "INGRESS"
                and set(ranges) & OPEN_CIDRS
            ):
                for allow in b.children("allow"):
                    ports = allow.attrs["ports"].strings if "ports" in allow.attrs else ["0-65535"]
                    port = next((p for r in ports for p in _range_admin(r)), None)
                    if port:
                        self.add("IAC-TF-OPEN-ADMIN-PORT", allow.line, f"{name}: {port}")
        elif rtype in ("aws_s3_bucket", "aws_s3_bucket_acl"):
            acl = str(b.get("acl") or "")
            if acl in ("public-read", "public-read-write", "authenticated-read"):
                self.add("IAC-TF-PUBLIC-STORAGE", b.attrs["acl"].line, f"{name}: acl = {acl}")
        elif rtype == "aws_s3_bucket_public_access_block":
            off = [
                k
                for k in (
                    "block_public_acls",
                    "block_public_policy",
                    "ignore_public_acls",
                    "restrict_public_buckets",
                )
                if b.get(k) is False
            ]
            if off:
                self.add(
                    "IAC-TF-PUBLIC-STORAGE",
                    b.attrs[off[0]].line,
                    f"{name}: {', '.join(off)} = false",
                )
        elif rtype in (
            "google_storage_bucket_iam_member",
            "google_storage_bucket_iam_binding",
            "google_storage_bucket_access_control",
        ):
            members = [str(b.get("member") or b.get("entity") or "")] + (
                b.attrs["members"].strings if "members" in b.attrs else []
            )
            if any(m in ("allUsers", "allAuthenticatedUsers") for m in members):
                self.add("IAC-TF-PUBLIC-STORAGE", b.line, f"{name}: allUsers")
        elif rtype == "azurerm_storage_container" and str(b.get("container_access_type")) in (
            "blob",
            "container",
        ):
            self.add(
                "IAC-TF-PUBLIC-STORAGE",
                b.attrs["container_access_type"].line,
                f"{name}: {b.get('container_access_type')}",
            )
        elif rtype == "azurerm_storage_account":
            for key in ("allow_nested_items_to_be_public", "allow_blob_public_access"):
                if b.get(key) is True:
                    self.add("IAC-TF-PUBLIC-STORAGE", b.attrs[key].line, f"{name}: {key} = true")
        elif rtype == "aws_ebs_volume" and b.get("encrypted") is not True:
            self.add(
                "IAC-TF-UNENCRYPTED-DISK",
                b.attrs["encrypted"].line if "encrypted" in b.attrs else b.line,
                name,
            )
        elif (
            rtype
            in ("aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster", "aws_neptune_cluster")
            and b.get("storage_encrypted") is not True
        ):
            self.add(
                "IAC-TF-UNENCRYPTED-DISK",
                b.attrs["storage_encrypted"].line if "storage_encrypted" in b.attrs else b.line,
                name,
            )
        elif rtype in ("aws_instance", "aws_launch_template", "aws_launch_configuration"):
            for dev in [
                *b.children("root_block_device"),
                *b.children("ebs_block_device"),
                *(e for m in b.children("block_device_mappings") for e in m.children("ebs")),
            ]:
                if dev.get("encrypted") is False:
                    self.add(
                        "IAC-TF-UNENCRYPTED-DISK",
                        dev.attrs["encrypted"].line,
                        f"{name}: {dev.type}",
                    )
        elif (
            rtype
            in (
                "aws_iam_policy",
                "aws_iam_role_policy",
                "aws_iam_user_policy",
                "aws_iam_group_policy",
            )
            and "policy" in b.attrs
        ):
            raw = b.attrs["policy"].raw
            if re.search(r'"?Action"?\s*[:=]\s*\[?\s*"\*"', raw) and not re.search(
                r'"?Effect"?\s*[:=]\s*"Deny"', raw
            ):
                self.add("IAC-TF-IAM-WILDCARD", b.attrs["policy"].line, name)

    def _tf_open_port(self, rule: hcl.Block, name: str) -> None:
        cidrs = set()
        for key in ("cidr_blocks", "ipv6_cidr_blocks"):
            if key in rule.attrs:
                cidrs |= set(rule.attrs[key].strings)
        if not cidrs & OPEN_CIDRS:
            return
        port = _covers_admin(rule.get("from_port"), rule.get("to_port"), rule.get("protocol"))
        if port:
            line = rule.attrs["cidr_blocks"].line if "cidr_blocks" in rule.attrs else rule.line
            self.add("IAC-TF-OPEN-ADMIN-PORT", line, f"{name}: {port}")

    # --- nginx / Apache: ті самі поради, що й для перевірки сайту --------------------------------

    def _nginx(self) -> None:
        has_hsts = (
            re.search(r"(?im)^\s*add_header\s+Strict-Transport-Security\b", self.text) is not None
        )
        for number, raw in enumerate(self.lines, start=1):
            line = raw.split("#", 1)[0]
            if re.search(r"^\s*server_tokens\s+on\s*;", line):
                self.add("IAC-WEBSRV-VERSION", number, "server_tokens on")
            if re.search(r"^\s*autoindex\s+on\s*;", line):
                self.add("IAC-WEBSRV-LISTING", number, "autoindex on")
            m = re.search(r"^\s*ssl_protocols\s+([^;]{1,200});", line)
            if m and re.search(r"\b(?:SSLv3|TLSv1|TLSv1\.1)\b(?!\.[23])", m.group(1)):
                self.add("IAC-WEBSRV-OLD-TLS", number, m.group(1).strip())
            if not has_hsts and re.search(
                r"^\s*listen\s+[^;]{0,100}\b443\b[^;]{0,60}\bssl\b", line
            ):
                self.add("IAC-WEBSRV-NO-HSTS", number)

    def _apache(self) -> None:
        has_hsts = (
            re.search(
                r"(?im)^\s*Header\s+(?:always\s+)?set\s+Strict-Transport-Security\b", self.text
            )
            is not None
        )
        for number, raw in enumerate(self.lines, start=1):
            line = raw.split("#", 1)[0]
            if re.search(
                r"(?i)^\s*ServerTokens\s+(?:Full|OS|Minor|Major|Min(?:imal)?)\b", line
            ) or re.search(r"(?i)^\s*ServerSignature\s+On\b", line):
                self.add("IAC-WEBSRV-VERSION", number, line.strip()[:60])
            if re.search(r"(?i)^\s*Options\s+(?:[^#\n]{0,100}\s)?\+?Indexes\b", line):
                self.add("IAC-WEBSRV-LISTING", number, "Options Indexes")
            m = re.search(r"(?i)^\s*SSLProtocol\s+([^\n]{1,200})", line)
            if m:
                value = m.group(1)
                old = re.search(r"(?i)(?<![-\w.])\+?(?:SSLv3|TLSv1|TLSv1\.1)\b(?!\.[23])", value)
                all_without = re.search(r"(?i)\ball\b", value) and not re.search(
                    r"(?i)-TLSv1(?!\.)", value
                )
                if old or all_without:
                    self.add("IAC-WEBSRV-OLD-TLS", number, value.strip()[:60])
            if not has_hsts and re.search(r"(?i)^\s*SSLEngine\s+on\b", line):
                self.add("IAC-WEBSRV-NO-HSTS", number)


# --- допоміжне --------------------------------------------------------------------------------------


def _env_pairs(args: str, *, arg: bool) -> list[tuple[str, str | None]]:
    """ENV K=V K2="V 2" | ENV K V | ARG K=V | ARG K."""
    if "=" not in args.split(" ", 1)[0] and not arg:
        name, _, value = args.partition(" ")
        return [(name, value.strip() or None)]
    pairs = []
    for m in re.finditer(
        r'([A-Za-z_][\w.-]{0,100})(?:=("(?:[^"\\]|\\.){0,500}"|\'[^\']{0,500}\'|\S{0,500}))?', args
    ):
        value = m.group(2)
        pairs.append((m.group(1), value.strip("\"'") if value else None))
    return pairs


def _find_line(lines: list[str], needle: str, default: int) -> int:
    for number in range(max(default, 1), len(lines) + 1):
        if needle in lines[number - 1]:
            return number
    return default


def _exposed_db_port(port: object) -> str | None:
    if isinstance(port, dict):
        target, host_ip = port.get("target"), str(port.get("host_ip", ""))
        if isinstance(target, int) and target in DB_PORTS and host_ip in ("", "0.0.0.0", "::"):  # noqa: S104 — порівняння рядка, не прослуховування
            return f"{DB_PORTS[target]} ({target})"
        return None
    text = str(port).split("/")[0]
    parts = text.rsplit(":", 2) if text.count(":") <= 2 else [text]
    try:
        container = int(parts[-1].split("-")[0])
    except ValueError:
        return None
    if container not in DB_PORTS:
        return None
    host_ip = parts[0] if len(parts) == 3 else ""
    if host_ip in ("", "0.0.0.0", "::", "[::]"):  # noqa: S104 — порівняння рядка
        return f"{DB_PORTS[container]} ({container})"
    return None


def _covers_admin(start: object, end: object, protocol: object) -> str | None:
    if str(protocol) in ("-1", "all"):
        return "усі порти, зокрема SSH (22) і RDP (3389)"
    try:
        lo, hi = int(str(start)), int(str(end))
    except ValueError:
        return None
    for port, label in ADMIN_PORTS.items():
        if lo <= port <= hi:
            return f"{label} ({port})"
    return None


def _range_admin(text: str) -> list[str]:
    text = text.strip()
    if text in ("*", ""):
        return ["усі порти"] if text == "*" else []
    lo, _, hi = text.partition("-")
    try:
        a, b = int(lo), int(hi or lo)
    except ValueError:
        return []
    return [f"{label} ({p})" for p, label in ADMIN_PORTS.items() if a <= p <= b]


def scan_iac(text: str, rel: str, kind: str, rule_ids: set[str]) -> list[Hit]:
    return IacFile(text, rel, kind, rule_ids).run()
