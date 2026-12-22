


from apps.cpiscan.services import run_scan   # use your dotted path

if bit_bucket_call_status == 200:
    logger.debug("File Downloaded")
    response_content = response.content

    # security scan of the downloaded iFlow zip
    try:
        scan = run_scan(
            name=f"{iflow_id}.zip",        # your iFlow / artifact id variable
            data=response_content,         # raw zip bytes
            env=environment,               # "dev" | "qa" | "prod"
            iflow_id=iflow_id,             # optional: omit to read it from the zip manifest
        )
        logger.debug("CPI scan %s: %s %s", scan.pk, scan.worst, scan.counts)
    except Exception:
        logger.exception("cpiscan failed")  # a scan failure must not break your existing flow

    z = zipfile.ZipFile(io.BytesIO(response_content))
    # ... your existing code continues unchanged


#!/usr/bin/env python3
"""
cpi_password_scanner.py - SAP CPI iFlow security scanner (static, offline).

Checks (mapped to the security assessment notice):
  1. Cross-Environment Connections (D,Q,P)   -> hosts/aliases/params pointing to another environment
  2. Hard-Coded Credentials                  -> passwords, API keys, tokens, Basic headers, keys in package
  3. API Security (Authentication Tiers)     -> Tier 0 none / 1 API key / 2 API key+allowlist / 3 OAuth
  4. CI/CD Pipeline Compliance               -> pipeline files, bypass flags, unpinned/outdated templates

Usage:
  python cpi_password_scanner.py iflow.zip --env dev
  python cpi_password_scanner.py ./exports --env prod --policy policy.json \
         --inventory inventory.csv --assessment assessment.csv --owner "Amit Kumar"
  python cpi_password_scanner.py iflow.zip --json out.json --verbose --show-secrets --fail-on HIGH

policy.json (optional, for check 4):
  {"approved_pipelines": [{"name": "piper-lib-os", "min_version": "1.380.0"}]}

Reads zips in memory only (nested zips to depth 3). Secrets masked unless --show-secrets.
Extra: --html r.html --sarif r.sarif --min-severity MEDIUM --ignore-rules R1,R2
       --write-baseline base.json (accept current findings) / --baseline base.json (hide them)
Also scans extracted iFlow folders and loose files (.iflw, .groovy, parameters.prop).
Exit code 2 if any finding >= --fail-on (default HIGH).
Static scan limits: tenant-level settings (service keys, API Management, IP allowlists,
CI/CD server config) are not in the zip -> flagged as "verify" where relevant.
"""
import argparse, base64, binascii, csv, hashlib, html, io, json, re, sys, zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, asdict
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import urlparse

SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
TARGET_DAYS = {"CRITICAL": 7, "HIGH": 14, "MEDIUM": 30, "LOW": 60, "INFO": 90}
MAX_ENTRY = 25 * 1024 * 1024
MAX_DEPTH = 3
MAX_FILES = 20000
MAX_TOTAL = 500 * 1024 * 1024
MAX_RATIO = 200

CATS = {
    "1": "1. Cross-Environment Connections (D,Q,P)",
    "2": "2. Hard-Coded Credentials",
    "3": "3. API Security (Authentication Tiers)",
    "4": "4. CI/CD Pipeline Compliance",
}
RULE_CAT = {
    "CROSS_ENV_CONNECTION": "1",
    "NON_TLS_ENDPOINT": "3", "TLS_VALIDATION_DISABLED": "3",
    "BASIC_AUTH_WITHOUT_CREDENTIAL_ALIAS": "3",
    "API_TIER_0_NO_AUTH": "3", "API_TIER_1_API_KEY_ONLY": "3", "API_TIER_2_API_KEY_ALLOWLIST": "3",
    "API_TIER_3_OAUTH": "3", "API_TIER_UNDETERMINED": "3", "API_BASIC_AUTH": "3",
    "PIPELINE_SECURITY_BYPASS": "4", "PIPELINE_UNPINNED_VERSION": "4", "PIPELINE_OUTDATED": "4",
    "NON_STANDARD_PIPELINE": "4", "PIPELINE_NO_SECURITY_STAGE": "4", "NO_PIPELINE_DEFINITION": "4",
    "PIPELINE_REFERENCE": "4", "AUTH_HEADER_BUILT_IN_SCRIPT": "3",
}

REMEDY = ("Treat as EXPOSED: revoke/rotate immediately, remove the literal, and migrate to an approved "
          "store (SAP Credential Store / CPI Secure Parameter or User Credentials alias / SAP Destination Service).")

SECRET_WORDS = (r"(?:password|passwd|pwd|passphrase|secret|api[_\-]?key|apikey|access[_\-]?token|"
                r"auth[_\-]?token|client[_\-]?secret|private[_\-]?key|subscription[_\-]?key|functions[_\-]?key|token)")
SAFE_SUFFIX = re.compile(r"(alias|name|type|url|uri|path|enabled|required|expiry|expires|scope|header|location|file|id)$", re.I)
PLACEHOLDER = re.compile(r"^\{\{[^}]+\}\}$")
WEAK = {"password", "pass", "changeme", "admin", "test", "secret", "123456", "welcome",
        "passw0rd", "default", "letmein", "qwerty", "password1", "abc123", "root"}

CODE_EXT = {".groovy", ".gsh", ".js", ".java"}
XML_EXT = {".iflw", ".xml", ".xsl", ".xslt", ".mmap", ".wsdl", ".xsd", ".edmx", ".propdef"}
KEYFILE_EXT = {".jks", ".p12", ".pfx", ".pem", ".key", ".keystore", ".jceks", ".p8", ".pkcs12",
               ".asc", ".gpg", ".pgp", ".kdbx", ".crt", ".cer"}
KEYFILE_NAMES = re.compile(r"(^|/)(\.env|id_rsa|id_dsa|credentials[^/]*|secrets?[^/]*|userstore[^/]*|\.netrc)$", re.I)
PIPELINE_FILE = re.compile(
    r"(^|/)(Jenkinsfile[^/]*|\.gitlab-ci\.ya?ml|azure-pipelines\.ya?ml|bitbucket-pipelines\.ya?ml|\.travis\.ya?ml|"
    r"cloudbuild\.ya?ml|buildspec\.ya?ml|\.circleci/config\.ya?ml|\.pipeline/[^/]+\.ya?ml|\.github/workflows/[^/]+\.ya?ml)$", re.I)

ASSIGN_CODE = re.compile(r"""["']?([\w.\-]*%s[\w.\-]*)["']?\s*(?:=|:|,)\s*["']([^"'\r\n]{3,})["']""" % SECRET_WORDS, re.I)
ASSIGN_PROP = re.compile(r"^\s*([\w.\-]*%s[\w.\-]*)\s*[=:]\s*(.+?)\s*$" % SECRET_WORDS, re.I)
KV = re.compile(r"^\s*([\w.\-]+)\s*[=:]\s*(.+?)\s*$")
BASIC = re.compile(r"\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})")
QUERY_SECRET = re.compile(r"(?:[?&]|&amp;)(api[_\-]?key|apikey|access[_\-]?token|auth[_\-]?token|token|key|secret|password|pwd)=([^&\s\"'<>]+)", re.I)
URL_RX = re.compile(r"https?://[^\s\"'<>)\\]+")
API_SIGNAL = re.compile(r"(?i)x-api-key|api[-_]?key|apikey|subscription[-_]key|x-functions-key")
ALLOW_SIGNAL = re.compile(r"(?i)allow[-_ ]?list|whitelist|x-forwarded-for|getRemoteAddr|CamelHttpRemoteAddr|remote[_-]?addr|ipRange|cidr")
ADDRESS_KEY = re.compile(r"(address|url|uri|host|server|endpoint|jdbc)", re.I)
ALIAS_KEY = re.compile(r"(credentialname|alias|destination|locationid)", re.I)
QUERY_LIKE = re.compile(r"^[\w.\-\[\]]+=[^&]*(?:&[\w.\-\[\]]+=[^&]*)*$")
JDBC_SECRET = re.compile(r"(?i)(?<!&amp);(password|pwd|passwd)=([^;&\s\"'<>]+)")
XML_SECRET_NAME = re.compile(r"(?i)(user)?(password|passwd|pwd|passphrase|secret|client[_\-]?secret|api[_\-]?key|(access|auth|bearer|id)?token)")
HOSTLIKE = re.compile(r"^[\w.\-]+\.[a-z]{2,}(:\d+)?(/|$)", re.I)

ENV_TOKENS = {
    "prod": re.compile(r"(?<![A-Za-z0-9])(?:prod|prd|production)(?![A-Za-z0-9])", re.I),
    "qa": re.compile(r"(?<![A-Za-z0-9])(?:qa|qas|qat|uat|tst|test|stg|stage|staging|qual)(?![A-Za-z0-9])", re.I),
    "dev": re.compile(r"(?<![A-Za-z0-9])(?:dev|development|sbx|sandbox)(?![A-Za-z0-9])", re.I),
}
API_ADAPTERS = {"HTTP", "HTTPS", "SOAP", "ODATAV2", "ODATAV4", "ODATA", "REST"}

SECRET_PATTERNS = [
    ("PEM_PRIVATE_KEY", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
     "Private key embedded in artifact. " + REMEDY),
    ("AWS_ACCESS_KEY", "CRITICAL", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Cloud key in artifact. " + REMEDY),
    ("JWT_TOKEN", "HIGH", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
     "Hardcoded JWT. Revoke it; fetch tokens dynamically via OAuth credential."),
    ("BEARER_TOKEN", "HIGH", re.compile(r"\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)"),
     "Hardcoded bearer token. Revoke it; use OAuth2 credential alias."),
]

CODE_RULES = [
    ("TLS_VALIDATION_DISABLED", "HIGH",
     re.compile(r"X509TrustManager|TrustAllStrategy|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustSelfSignedStrategy|checkServerTrusted\s*\([^)]*\)\s*\{\s*\}"),
     "Cert validation disabled -> credentials exposed to MITM."),
    ("SECRET_LOGGED", "HIGH",
     re.compile(r"(?i)\b(?:log|logger|messageLog|println|print|addCustomHeaderProperty|setStringProperty)\w*\s*[.(][^\n]*(?:password|passwd|pwd|secret|token|authorization)"),
     "Secret may be written to logs/MPL. Never log credentials; rotate if already logged."),
    ("ALL_HEADERS_DUMPED", "MEDIUM",
     re.compile(r"addAttachmentAsString\s*\([^\n]*(?:getHeaders|getProperties)|(?:getHeaders|getProperties)\s*\(\)\s*\.(?:toString|each)"),
     "Dumping all headers/properties can leak Authorization/password."),
    ("WEAK_HASH", "MEDIUM", re.compile(r"MessageDigest\.getInstance\(\s*[\"'](?:MD5|SHA-?1)[\"']"),
     "MD5/SHA-1 unsuitable for password protection."),
    ("BASE64_AS_PROTECTION", "MEDIUM",
     re.compile(r"(?i)(?:encodeBase64|Base64\S*\.(?:getEncoder|encode)|\.bytes\.encodeBase64)[^\n]*(?:pass|pwd|secret)|(?:pass|pwd|secret)[^\n]*(?:encodeBase64|getEncoder)"),
     "Base64 is encoding, not encryption."),
    ("AUTH_HEADER_BUILT_IN_SCRIPT", "MEDIUM",
     re.compile(r"(?i)[\"']Authorization[\"'][^\n]*[\"'](?:Basic|Bearer)\s"),
     "Authorization header assembled in script. Prefer credential alias/OAuth2 on the channel; if unavoidable read from SecureStoreService and never log."),
    ("SECURE_STORE_USED", "INFO", re.compile(r"SecureStoreService|getUserCredential"),
     "Good: Secure Store used. Verify alias exists and is not logged."),
]

PIPE_BYPASS = [
    ("HIGH", re.compile(r"(?i)skip[-_ ]?(security|sast|dast|scan|audit|sonar|snyk|trivy|checkmarx|whitesource|mend|fortify|codeql|gitleaks|secret|credential)\w*"), "security step skipped"),
    ("HIGH", re.compile(r"(?i)\b(sast|dast|security|sonar|snyk|trivy|whitesource|mend|checkmarx|fortify|codeql|gitleaks|secrets?)[\w\-]*\s*:\s*['\"]?(false|disabled?|off|skip|no)\b"), "security stage disabled"),
    ("HIGH", re.compile(r"(?i)(sonar|dependency-check|checkstyle|spotbugs|owasp)[\w.\-]*\.skip\s*=\s*true"), "scanner skipped via property"),
    ("HIGH", re.compile(r"--no-verify"), "git hooks bypassed (--no-verify)"),
    ("HIGH", re.compile(r"(?i)GIT_SSL_NO_VERIFY|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*[\"']?0|curl\b[^\n]*\s(-k|--insecure)\b|--no-check-certificate|strict-ssl\s*[=:]?\s*false|sslVerify\s*=?\s*false|maven\.wagon\.http\.ssl\.insecure=true"), "TLS verification disabled in pipeline"),
    ("MEDIUM", re.compile(r"(?i)continue-on-error\s*:\s*true|allow_failure\s*:\s*true"), "failures ignored (may hide security gate failure)"),
    ("MEDIUM", re.compile(r"\|\|\s*true\b|\bset \+e\b"), "command failure swallowed"),
    ("MEDIUM", re.compile(r"(?i)-DskipTests?|--skip-tests|skipTests\s*[:=]\s*true|-DskipITs"), "tests skipped"),
    ("MEDIUM", re.compile(r"(?i)\bwhen\s*:\s*never\b|\bif\s*:\s*false\b"), "stage/step permanently disabled"),
]
SECURITY_STEP = re.compile(r"(?i)sast|codeql|sonar|snyk|trivy|whitesource|mend\b|checkmarx|fortify|detect-secrets|gitleaks|trufflehog|dependency-check|npm audit|secret[-_ ]?scan|security[-_ ]?scan|credential[-_ ]?(scan|digger)|piper|executeSecurity")
REF_PATTERNS = [
    ("library", re.compile(r"(?i)\blib(?:rary|raries)?\b[^\n]*?['\"]([\w.\-/]+)@([\w.\-/]+)['\"]")),
    ("library", re.compile(r"@Library\(\s*\[?\s*['\"]([^'\"@]+)['\"]")),
    ("action", re.compile(r"\buses:\s*['\"]?([\w.\-/]+)@([\w.\-/]+)")),
    ("template", re.compile(r"\btemplate:\s*['\"]?([\w.\-/]+)@([\w.\-/]+)")),
    ("image", re.compile(r"\bimage:\s*['\"]?([\w.\-/]+)(?::([\w.\-]+))?['\"]?\s*$")),
]
UNPINNED = {None, "", "latest", "master", "main", "head", "develop", "dev", "trunk", "*"}
LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0")


def env_of(s):
    s = re.sub(r"(?i)pre-?prod", "qa-env", s or "")
    return {e for e, rx in ENV_TOKENS.items() if rx.search(s)}


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))[:4]


@dataclass
class Finding:
    severity: str
    rule: str
    category: str
    file: str
    line: int
    context: str
    evidence: str
    fix: str
    id: str = ""


class Scanner:
    def __init__(self, show_secrets=False, declared_env=None, policy=None):
        self.findings, self._seen = [], set()
        self.show, self.files = show_secrets, 0
        self.nfiles, self.total = 0, 0
        self.declared_env, self.policy = declared_env, policy or {}
        self.refs, self.pending, self.inventory = [], [], []
        self.signals, self.params, self.pipes = {}, {}, {}

    def mask(self, v):
        v = str(v)
        if self.show:
            return v
        return "****" if len(v) <= 8 else v[0] + "********" + v[-1]

    def add(self, sev, rule, file, line, ctx, ev, fix):
        key = (rule, file, line, ev)
        if key in self._seen:
            return
        if rule == "API_KEY_IN_URL" and any(f.rule == "CREDENTIALS_IN_QUERY_STRING" and f.file == file and f.line == line for f in self.findings):
            return
        if rule == "CREDENTIALS_IN_QUERY_STRING":
            self.findings = [f for f in self.findings if not (f.rule == "API_KEY_IN_URL" and f.file == file and f.line == line)]
        self._seen.add(key)
        fid = hashlib.sha1(f"{rule}|{file.split('!', 1)[-1]}|{line}|{ctx}|{ev}".encode()).hexdigest()[:16]
        self.findings.append(Finding(sev, rule, CATS[RULE_CAT.get(rule, "2")], file, line, ctx, ev, fix, fid))

    # ---------- helpers ----------
    @staticmethod
    def classify(v):
        v = (v or "").strip().strip("'\"")
        if not v:
            return "empty"
        if PLACEHOLDER.match(v) or re.search(r"\$\{\{\s*(secrets|vars)\.", v) or re.search(r"(?i)credentials\(|getenv|environ|process\.env", v):
            return "externalized"
        if "${" in v or v.startswith(("header.", "property.")):
            return "dynamic"
        return "hardcoded"

    def judge_value(self, sev_ok, file, line, ctx, key, val):
        c = self.classify(val)
        if c == "hardcoded":
            weak = val.strip().lower() in WEAK
            self.add("CRITICAL", "WEAK_DEFAULT_PASSWORD" if weak else "HARDCODED_PASSWORD", file, line, ctx,
                     f"{key} = {self.mask(val)}", REMEDY)
        elif c == "externalized":
            self.add("INFO" if sev_ok else "LOW", "EXTERNALIZED_SECRET_PARAM", file, line, ctx, f"{key} = {val.strip()}",
                     "Externalized param. Verify its value in parameters.prop is not a plaintext secret; prefer credential alias.")
        elif c == "dynamic":
            self.add("LOW", "SECRET_FROM_DYNAMIC_SOURCE", file, line, ctx, f"{key} = {val.strip()[:60]}",
                     "Secret comes from header/property: ensure it is not passed from an untrusted sender or logged.")

    def note_env(self, root, file, line, ctx, key, val, alias=False):
        val = (val or "").strip()
        if not val or val.startswith("{{"):
            return
        if alias:
            target = val
        else:
            try:
                target = urlparse(val).hostname if "://" in val else val.split("/")[0].split(":")[0]
            except ValueError:
                return
        envs = env_of(target or "")
        if envs:
            self.refs.append((root, envs, file, line, ctx, f"{key} = {val[:80]}"))

    def scan_query(self, file, line, ctx, text):
        """Detect credentials passed as key=value&key=value (HTTP Query field, CamelHttpQuery, URL query)."""
        t = (text or "").strip().lstrip("?").replace("&amp;", "&")
        if "=" not in t or not QUERY_LIKE.match(t):
            return False
        pairs = [x.partition("=") for x in t.split("&")]
        user = next((v for k, _, v in pairs if re.fullmatch(r"(?i)user[_\-]?(id|name)?|login|uid", k)), "")
        found = False
        for k, _, v in pairs:
            if re.search(SECRET_WORDS, k, re.I) and not SAFE_SUFFIX.search(k):
                c = self.classify(v)
                if c == "empty":
                    continue
                found = True
                ev = (f"user={user} " if user else "") + f"{k}=" + (self.mask(v) if c == "hardcoded" else v.strip()[:60])
                if c == "hardcoded":
                    self.add("CRITICAL", "CREDENTIALS_IN_QUERY_STRING", file, line, ctx, ev,
                             "Credentials in the query string leak via proxy/access logs, CPI traces and monitoring. " + REMEDY +
                             " Send via Authorization header (credential alias / OAuth2) or request body from Secure Store.")
                else:
                    self.add("MEDIUM", "QUERY_STRING_SECRET_FROM_PARAM", file, line, ctx, ev,
                             "Secret still travels in the URL query. Move to Authorization header or request body.")
        return found

    # ---------- generic text scan ----------
    def scan_text(self, name, text, ext, root):
        sig = self.signals.setdefault(root, {"apikey": False, "allowlist": False})
        sig["apikey"] |= bool(API_SIGNAL.search(text))
        sig["allowlist"] |= bool(ALLOW_SIGNAL.search(text))
        is_xml = ext in XML_EXT
        for i, line in enumerate(text.splitlines(), 1):
            for rule, sev, rx, fix in SECRET_PATTERNS:
                m = rx.search(line)
                if m:
                    self.add(sev, rule, name, i, "", m.group(0)[:12] + "…", fix)
            for m in re.finditer(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@'\"<>]+:([^/\s@'\"<>]+)@", line):
                if self.classify(m.group(1)) == "hardcoded":
                    self.add("CRITICAL", "URL_EMBEDDED_CREDENTIALS", name, i, "",
                             re.sub(r":[^:@/]+@", ":****@", m.group(0)), "Credentials in URL. " + REMEDY)
            for m in (QUERY_SECRET.finditer(line) if ext != ".iflw" else []):
                if self.classify(m.group(2)) == "hardcoded":
                    self.add("CRITICAL", "API_KEY_IN_URL", name, i, "", f"{m.group(1)}={self.mask(m.group(2))}",
                             "Secret in query string (also lands in logs/proxies). " + REMEDY)
            for m in JDBC_SECRET.finditer(line):
                if self.classify(m.group(2)) == "hardcoded":
                    self.add("CRITICAL", "JDBC_PASSWORD_IN_URL", name, i, "", f"{m.group(1)}={self.mask(m.group(2))}",
                             "Password inside connection string. " + REMEDY)
            for m in BASIC.finditer(line):
                try:
                    pad = m.group(1) + "=" * (-len(m.group(1)) % 4)
                    dec = base64.b64decode(pad, validate=True).decode("ascii")
                except (binascii.Error, UnicodeDecodeError, ValueError):
                    continue
                if ":" in dec and dec.isprintable():
                    u, _, p = dec.partition(":")
                    self.add("CRITICAL", "HARDCODED_BASIC_AUTH_HEADER", name, i, "",
                             f"Basic {u}:{self.mask(p)}", "Base64 is reversible. " + REMEDY)
            if is_xml:
                continue
            if ext in CODE_EXT:
                for m in ASSIGN_CODE.finditer(line):
                    k, v = m.group(1), m.group(2)
                    if not SAFE_SUFFIX.search(k):
                        self.judge_value(False, name, i, "script", k, v)
                for rule, sev, rx, fix in CODE_RULES:
                    if rx.search(line):
                        self.add(sev, rule, name, i, "script", line.strip()[:100], fix)
                for m in URL_RX.finditer(line):
                    self.note_env(root, name, i, "script", "url", m.group(0))
                for m in re.finditer(r"[\"']([\w.\-]+=[^&\"'\s]*(?:&[\w.\-]+=[^&\"'\s]*)*)[\"']", line):
                    self.scan_query(name, i, "script", m.group(1))
            else:
                if line.strip().startswith(("#", "//", "!")):
                    continue
                m = ASSIGN_PROP.match(line)
                if m and not SAFE_SUFFIX.search(m.group(1)):
                    self.judge_value(True, name, i, "properties", m.group(1), m.group(2))
                kv = KV.match(line)
                if kv:
                    k, v = kv.groups()
                    if ALIAS_KEY.search(k):
                        self.note_env(root, name, i, "properties", k, v, alias=True)
                    self.scan_query(name, i, "properties", v)
                for m in URL_RX.finditer(line):
                    self.note_env(root, name, i, "properties", "url", m.group(0))

    # ---------- structured iFlow scan ----------
    def scan_iflw(self, name, data, root):
        if self.has_entities(name, data):
            return
        try:
            tree_root = ET.fromstring(data)
        except ET.ParseError as e:
            self.add("LOW", "IFLW_PARSE_ERROR", name, 0, "", str(e), "Structured checks skipped; text checks still ran.")
            return
        loc = lambda t: t.rsplit("}", 1)[-1] if isinstance(t, str) else ""
        parent = {c: p for p in tree_root.iter() for c in p}
        groups = {}
        for el in tree_root.iter():
            if loc(el.tag) != "property":
                continue
            k = v = None
            for c in el:
                n = loc(c.tag)
                if n == "key":
                    k = (c.text or "").strip()
                elif n == "value":
                    v = c.text or ""
            if not k:
                continue
            owner = parent.get(parent.get(el))
            ctx = f"{loc(owner.tag)} '{owner.get('name') or owner.get('id')}'" if owner is not None else "iflow"
            groups.setdefault(id(owner), (ctx, {}))[1][k] = v or ""
            val = v or ""
            if re.search(SECRET_WORDS, k, re.I) and not SAFE_SUFFIX.search(k):
                self.judge_value(True, name, 0, ctx, k, val)
                ph = val.strip()
                if PLACEHOLDER.match(ph):  # resolve {{param}} -> parameters.prop value
                    pk = ph[2:-2]
                    pv = self.params.get(root, {}).get(pk, "")
                    if not re.search(SECRET_WORDS, pk, re.I) and self.classify(pv) == "hardcoded":
                        self.judge_value(False, name, 0, ctx, f"{ph} -> parameters.prop", pv)
            if "<row>" not in val:
                qpart = val.split("?", 1)[1] if ("://" in val and "?" in val) else val
                if self.scan_query(name, 0, ctx, qpart):
                    groups[id(owner)][1]["__query_secret"] = "1"
            if "<row>" in val:
                for row in re.findall(r"<row>(.*?)</row>", val, re.S):
                    cell = lambda cid: (re.search(r"<cell id='%s'>(.*?)</cell>" % cid, row, re.S) or [None, ""])[1]
                    n, cv, typ = cell("Name"), cell("Value"), cell("Type")
                    if typ.lower() == "constant":
                        self.scan_query(name, 0, ctx + " (content modifier)", cv)
                    if typ.lower() == "constant" and re.search(SECRET_WORDS + "|authorization", n, re.I):
                        self.judge_value(False, name, 0, ctx + " (content modifier)", n, cv)
            if ADDRESS_KEY.search(k) and not re.search(r"(namespace|schema)", k, re.I) and \
                    ("://" in val or HOSTLIKE.match(val.strip())):
                self.note_env(root, name, 0, ctx, k, val)
            if ALIAS_KEY.search(k) and "<row>" not in val:
                self.note_env(root, name, 0, ctx, k, val, alias=True)
            if k.lower() in ("address", "httpaddresswithoutquery", "url") and val.lower().startswith("http://") \
                    and not any(h in val for h in LOCAL_HOSTS):
                self.add("MEDIUM", "NON_TLS_ENDPOINT", name, 0, ctx, val[:80], "Credentials/data over plain HTTP. Use HTTPS.")
        for ctx, p in groups.values():
            at = (p.get("authenticationType") or p.get("authentication") or "").strip().lower()
            if at == "basic" and not (p.get("credentialName") or "").strip():
                self.add("HIGH", "BASIC_AUTH_WITHOUT_CREDENTIAL_ALIAS", name, 0, ctx,
                         "authenticationType=Basic, credentialName empty", "Configure a Deployed User Credential alias.")
            if "direction" in p or "ComponentType" in p:
                self.pending.append({"root": root, "file": name, "ctx": ctx, "props": p})

    # ---------- pipelines (check 4) ----------
    def scan_pipeline(self, name, text, root):
        self.pipes.setdefault(root, []).append(name)
        if not SECURITY_STEP.search(text):
            self.add("HIGH", "PIPELINE_NO_SECURITY_STAGE", name, 0, "", "no SAST/secret/dependency scan step found",
                     "Pipeline may bypass mandatory security checks. Migrate to the approved standard pipeline template.")
        for i, line in enumerate(text.splitlines(), 1):
            if line.strip().startswith("#"):
                continue
            for sev, rx, why in PIPE_BYPASS:
                if rx.search(line):
                    self.add(sev, "PIPELINE_SECURITY_BYPASS", name, i, why, f"{why}: {line.strip()[:90]}",
                             "Mandatory security checks must not be bypassed. Remove the flag.")
            if "@sha256:" in line:
                continue
            for kind, rx in REF_PATTERNS:
                m = rx.search(line)
                if m:
                    ver = m.group(2) if m.lastindex and m.lastindex >= 2 else None
                    self.check_ref(kind, m.group(1), ver, name, i)

    def check_ref(self, kind, nm, ver, path, line):
        ev = f"{kind}: {nm}@{ver or '(none)'}"
        if (ver or "").lower() in UNPINNED:
            self.add("HIGH", "PIPELINE_UNPINNED_VERSION", path, line, "", ev,
                     "Unpinned template/image can change or drop security checks. Pin to the latest approved version.")
        pol = next((a for a in self.policy.get("approved_pipelines", []) if a["name"].lower() in nm.lower()), None)
        if pol:
            mv = pol.get("min_version")
            if mv and vtuple(ver) and vtuple(ver) < vtuple(mv):
                self.add("HIGH", "PIPELINE_OUTDATED", path, line, "", f"{ev} (min approved {mv})",
                         f"Upgrade to >= {mv} (latest approved pipeline template).")
            else:
                self.add("INFO", "PIPELINE_REFERENCE", path, line, "", ev + " (approved)", "")
        elif self.policy and kind in ("library", "template"):
            self.add("MEDIUM", "NON_STANDARD_PIPELINE", path, line, "", ev,
                     "Not in approved pipeline list. Migrate to the standard CI/CD template.")
        else:
            self.add("INFO", "PIPELINE_REFERENCE", path, line, "", ev, "Verify name/version against the approved pipeline list (--policy).")

    # ---------- container walking ----------
    def scan_zip(self, label, data, root=None, depth=0):
        root = root or label
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            self.add("LOW", "BAD_ZIP", label, 0, "", "not a valid zip", "")
            return
        infos = [i for i in zf.infolist() if not i.is_dir() and i.file_size <= MAX_ENTRY]
        for info in infos:  # collect parameters first (used to resolve {{param}} in inventory)
            if info.filename.lower().endswith("parameters.prop"):
                for ln in zf.read(info).decode("utf-8", "ignore").splitlines():
                    if "=" in ln and not ln.lstrip().startswith("#"):
                        k, _, v = ln.partition("=")
                        self.params.setdefault(root, {})[k.strip()] = v.strip()
        for info in infos:
            if self.nfiles >= MAX_FILES or self.total >= MAX_TOTAL:
                self.add("LOW", "SCAN_LIMIT_REACHED", label, 0, "", "file/size budget exhausted", "Remaining entries skipped.")
                break
            if info.compress_size and info.file_size > 1024 * 1024 and info.file_size / info.compress_size > MAX_RATIO:
                self.add("LOW", "ZIP_BOMB_SKIPPED", f"{label}!{info.filename}", 0, "", f"compression ratio > {MAX_RATIO}",
                         "Skipped suspicious entry.")
                continue
            raw = zf.read(info)
            self.nfiles += 1
            self.total += len(raw)
            self.scan_entry(f"{label}!{info.filename}", info.filename, raw, root, depth)

    def has_entities(self, name, data):
        if b"<!ENTITY" in data:
            self.add("MEDIUM", "XML_ENTITY_DECLARATION", name, 0, "", "DTD entity declaration found",
                     "Possible XXE/entity-expansion payload. Structured checks skipped; review the file.")
            return True
        return False

    def scan_entry(self, path, fname, raw, root, depth=0):
        ext = Path(fname).suffix.lower()
        if ext in KEYFILE_EXT or KEYFILE_NAMES.search(fname):
            self.add("HIGH", "KEY_OR_CREDENTIAL_FILE_IN_PACKAGE", path, 0, "", fname,
                     "Key/keystore/credential file bundled in artifact. Move to CPI Keystore / Security Material; rotate if it was shared.")
        if ext == ".zip" and depth < MAX_DEPTH:
            self.scan_zip(path, raw, root, depth + 1)
            return
        if b"\0" in raw[:2048]:
            return
        self.files += 1
        text = raw.decode("utf-8", errors="ignore")
        if re.search(r"(^|/)Jenkinsfile", fname):
            ext = ".groovy"
        self.scan_text(path, text, ext, root)
        if ext == ".iflw":
            self.scan_iflw(path, raw, root)
        elif ext in XML_EXT:
            self.scan_xml_secrets(path, raw)
        if PIPELINE_FILE.search(fname):
            self.scan_pipeline(path, text, root)

    def scan_xml_secrets(self, name, data):
        """Literal secrets in XSLT/XML/WSDL/mapping files: <Password>x</Password>, password="x", xsl:variable."""
        if self.has_entities(name, data):
            return
        try:
            tr = ET.fromstring(data)
        except ET.ParseError:
            return
        for el in tr.iter():
            ln = el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else ""
            txt = (el.text or "").strip()
            if ln and XML_SECRET_NAME.fullmatch(ln) and txt and not txt.startswith("<"):
                self.judge_value(False, name, 0, f"xml <{ln}>", ln, txt)
            for ak, av in el.attrib.items():
                ak = ak.rsplit("}", 1)[-1]
                if XML_SECRET_NAME.fullmatch(ak) and av.strip():
                    self.judge_value(False, name, 0, f"xml @{ak}", ak, av)
            nm, sel = el.attrib.get("name", ""), el.attrib.get("select", "").strip()
            m = re.fullmatch(r"'([^']{3,})'", sel)
            if nm and m and XML_SECRET_NAME.fullmatch(nm):
                self.judge_value(False, name, 0, f"xsl variable '{nm}'", nm, m.group(1))

    # ---------- finalize per root zip ----------
    def finalize(self, root):
        self.finalize_env(root)
        self.finalize_api(root)
        if not self.pipes.get(root):
            self.add("LOW", "NO_PIPELINE_DEFINITION", root, 0, "", "no CI/CD pipeline file in package",
                     "Normal for CPI exports. Verify pipeline name & version in your CI/CD system and record it in the assessment.")

    def finalize_env(self, root):
        refs = [r for r in self.refs if r[0] == root]
        envs = Counter(e for r in refs for e in r[1])
        if self.declared_env:
            base, note = self.declared_env, ""
        elif len(envs) > 1:
            base, note = envs.most_common(1)[0][0], f" (baseline inferred as '{envs.most_common(1)[0][0]}'; pass --env)"
        else:
            return
        for _, es, file, line, ctx, ev in refs:
            for e in es:
                if e == base:
                    continue
                sev = "CRITICAL" if (e == "prod" and base != "prod") else ("HIGH" if base == "prod" else "MEDIUM")
                self.add(sev, "CROSS_ENV_CONNECTION", file, line, ctx, f"{base} -> {e}: {ev}",
                         "Cross-environment connection" + note + ". Register it with business justification or remove it; keep D/Q/P isolated.")

    def finalize_api(self, root):
        sig = self.signals.get(root, {})
        params = self.params.get(root, {})
        res = lambda v: re.sub(r"\{\{([^}]+)\}\}", lambda m: params.get(m.group(1), m.group(0)), v)
        for e in [x for x in self.pending if x["root"] == root]:
            p, ctx, file = e["props"], e["ctx"], e["file"]
            direction = p.get("direction", "")
            comp = p.get("ComponentType", "")
            at = (p.get("authenticationType") or p.get("senderAuthType") or p.get("authentication") or "").strip()
            a = at.lower()
            addr = ""
            for k, v in p.items():
                if ADDRESS_KEY.search(k) and not re.search(r"(namespace|schema)", k, re.I) and v.strip() and \
                        ("://" in v or "{{" in v or HOSTLIKE.match(v.strip())):
                    addr = res(v.strip())
                    break
            api = comp.upper() in API_ADAPTERS or (not comp and bool(at))
            has_key, has_allow = sig.get("apikey", False), sig.get("allowlist", False)
            note = ""
            if not api:
                tier = "n/a"
            elif "oauth" in a:
                tier = "3"
            elif a in ("clientcertificate", "principalpropagation"):
                tier, note = "3*", "certificate/propagation based; confirm policy accepts as Tier 3"
            elif a == "basic":
                tier = "1~"
            elif a in ("none", "") and p.get("__query_secret"):
                tier, note = "1~", "credentials passed in query string (shared secret, no real auth config)"
            elif a in ("none", "") and has_key:
                tier = "2" if has_allow else "1"
                note = "API key signal found in package" + ("; allowlist signal found" if has_allow else "")
            elif a == "none":
                tier = "0"
            else:
                tier, note = "?", f"auth='{at or 'not set'}' (role-based/tenant-level): verify callers use OAuth client credentials"
            env_set = env_of(urlparse(addr).hostname or addr if addr else "") | env_of(p.get("credentialName", ""))
            self.inventory.append({
                "Source": file, "Channel": ctx, "Direction": direction, "Adapter": comp, "Address": addr,
                "Env": "/".join(sorted(env_set)), "Auth": at, "CredentialAlias": p.get("credentialName", ""),
                "Tier": tier, "Note": note})
            snd = direction.lower() == "sender"
            ev = f"{direction or '?'} {comp or ''} auth={at or 'n/a'}"
            if tier == "0":
                self.add("CRITICAL" if snd else "MEDIUM", "API_TIER_0_NO_AUTH", file, 0, ctx, ev,
                         "Tier 0 (no authentication) is NOT allowed for protected data/functionality. Migrate to OAuth (Tier 3).")
            elif tier == "1":
                self.add("HIGH" if snd else "MEDIUM", "API_TIER_1_API_KEY_ONLY", file, 0, ctx, ev + " | " + note,
                         "Tier 1 (API key only) not recommended. Migrate to OAuth with scopes (Tier 3).")
            elif tier == "2":
                self.add("LOW", "API_TIER_2_API_KEY_ALLOWLIST", file, 0, ctx, ev + " | " + note,
                         "Tier 2 subject to security assessment. Document it and prioritise migration to OAuth.")
            elif tier == "1~":
                self.add("MEDIUM", "API_BASIC_AUTH", file, 0, ctx, ev + (" | " + note if note else ""),
                         "Basic auth = shared secret (Tier 1 equivalent). Migrate to OAuth where target supports it.")
            elif tier == "?":
                self.add("LOW", "API_TIER_UNDETERMINED", file, 0, ctx, ev + " | " + note,
                         "Confirm the effective tier outside the iFlow (service key / API Management) and document it.")
            elif tier in ("3", "3*"):
                self.add("INFO", "API_TIER_3_OAUTH", file, 0, ctx, ev, "Recommended tier. " + note)

    def scan_path(self, p):
        p = Path(p)
        if p.is_file() and p.suffix.lower() == ".zip":
            targets = [p]
        elif p.is_dir() and any(p.rglob("*.zip")):
            targets = sorted(p.rglob("*.zip"))
        else:
            return self.scan_loose(p)
        for t in targets:
            self.scan_zip(t.name, t.read_bytes())
            self.finalize(t.name)

    def scan_loose(self, p):
        """Extracted iFlow folder or a single file (.iflw, .groovy, parameters.prop ...)."""
        root = p.name or str(p)
        files = [p] if p.is_file() else sorted(f for f in p.rglob("*") if f.is_file() and ".git" not in f.parts)
        base = p.parent if p.is_file() else p
        for f in files:
            if f.name.lower() == "parameters.prop":
                for ln in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if "=" in ln and not ln.lstrip().startswith("#"):
                        k, _, v = ln.partition("=")
                        self.params.setdefault(root, {})[k.strip()] = v.strip()
        for f in files:
            if f.stat().st_size > MAX_ENTRY or self.nfiles >= MAX_FILES:
                continue
            rel = f.relative_to(base).as_posix()
            self.nfiles += 1
            self.scan_entry(f"{root}/{rel}" if p.is_dir() else root, rel, f.read_bytes(), root)
        self.finalize(root)

    def apply_filters(self, ignore, baseline):
        self.findings = [f for f in self.findings if f.rule not in ignore and f.id not in baseline]

# ---------- reporting ----------
def cat_status(fs):
    worst = max((SEV[f.severity] for f in fs), default=-1)
    if worst >= SEV["MEDIUM"]:
        return "NON-COMPLIANT"
    if worst >= SEV["LOW"]:
        return "NEEDS REVIEW"
    return "NO ISSUES FOUND (static scan)"


def report(sc, verbose, min_sev="LOW"):
    fs = sorted(sc.findings, key=lambda f: (f.category, -SEV[f.severity], f.file, f.line))
    cur = None
    for f in fs:
        if SEV[f.severity] < (0 if verbose else SEV[min_sev]):
            continue
        if f.category != cur:
            cur = f.category
            print("\n" + "#" * 64 + f"\n# {cur}\n" + "#" * 64)
        loc = f.file + (f":{f.line}" if f.line else "")
        print(f"[{f.severity}] {f.rule}\n  at   {loc}" + (f"\n  ctx  {f.context}" if f.context else "") +
              f"\n  seen {f.evidence}\n  fix  {f.fix}\n")
    print("=" * 64 + f"\nSELF-ASSESSMENT SUMMARY  (files scanned: {sc.files})")
    for key, nm in CATS.items():
        cf = [f for f in sc.findings if f.category == nm]
        c = Counter(f.severity for f in cf)
        print(f"  {nm}\n     {cat_status(cf)} | " + ", ".join(f"{s} {c.get(s, 0)}" for s in SEV if s != "INFO"))
    return Counter(f.severity for f in sc.findings)


def write_assessment(sc, path, owner):
    today = date.today()
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["Category", "Status", "Severity", "Rule", "Location", "Finding",
                    "Proposed corrective action", "Owner", "Target completion date"])
        for nm in CATS.values():
            cf = sorted([f for f in sc.findings if f.category == nm and f.severity != "INFO"],
                        key=lambda f: -SEV[f.severity])
            st = cat_status(cf)
            if not cf:
                w.writerow([nm, st, "-", "-", "-", "No findings in static scan (verify tenant/runtime settings manually)", "-", owner, "-"])
            for f in cf:
                due = today + timedelta(days=TARGET_DAYS[f.severity])
                w.writerow([nm, st, f.severity, f.rule, f.file + (f":{f.line}" if f.line else ""),
                            f"{f.context} {f.evidence}".strip(), f.fix, owner, due.isoformat()])


def write_html(sc, path):
    esc = html.escape
    col = {"CRITICAL": "#b00020", "HIGH": "#d9480f", "MEDIUM": "#b08900", "LOW": "#1c7ed6", "INFO": "#6c757d"}
    fs = sorted([f for f in sc.findings if f.severity != "INFO"], key=lambda f: (-SEV[f.severity], f.category, f.file))
    summ = "".join("<tr><td>%s</td><td>%s</td><td>%d</td></tr>" % (
        esc(nm), esc(cat_status([f for f in sc.findings if f.category == nm])), sum(1 for f in fs if f.category == nm))
        for nm in CATS.values())
    rows = "".join("<tr><td><b style='color:%s'>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s<br><code>%s</code></td><td>%s</td></tr>" % (
        col[f.severity], f.severity, esc(f.category), esc(f.rule), esc(f.file + (":%d" % f.line if f.line else "")),
        esc(f.context), esc(f.evidence), esc(f.fix)) for f in fs)
    css = ("body{font:14px system-ui;margin:24px;color-scheme:light dark}table{border-collapse:collapse;width:100%;margin-bottom:24px}"
           "td,th{border:1px solid #8885;padding:6px 8px;vertical-align:top;text-align:left}code{word-break:break-all}")
    doc = ("<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
           "<title>CPI iFlow security scan</title><style>@@CSS@@</style></head><body><h1>CPI iFlow security scan</h1>"
           "<p>Files scanned: @@FILES@@ | @@DATE@@</p><h2>Summary</h2><table><tr><th>Category</th><th>Status</th><th>Findings</th></tr>@@SUMM@@</table>"
           "<h2>Findings</h2><table><tr><th>Sev</th><th>Category</th><th>Rule</th><th>Location</th><th>Detail</th><th>Fix</th></tr>@@ROWS@@</table></body></html>")
    for k, v in (("@@CSS@@", css), ("@@FILES@@", str(sc.files)), ("@@DATE@@", date.today().isoformat()), ("@@SUMM@@", summ), ("@@ROWS@@", rows)):
        doc = doc.replace(k, v)
    Path(path).write_text(doc, encoding="utf-8")


def write_sarif(sc, path):
    lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    fs = [f for f in sc.findings if f.severity != "INFO"]
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "cpi_password_scanner", "rules": [{"id": r} for r in sorted({f.rule for f in fs})]}},
                     "results": [{"ruleId": f.rule, "level": lvl[f.severity], "message": {"text": f"{f.evidence} - {f.fix}"},
                                  "partialFingerprints": {"id": f.id},
                                  "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                                      "region": {"startLine": max(f.line, 1)}}}]} for f in fs]}]}
    Path(path).write_text(json.dumps(doc, indent=1), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description="SAP CPI iFlow security scanner")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--env", choices=["dev", "qa", "prod"], help="environment this package/tenant belongs to (check 1)")
    ap.add_argument("--policy", help="JSON with approved pipelines (check 4)")
    ap.add_argument("--inventory", help="CSV: all channels with env + auth tier (register connections / API tiers)")
    ap.add_argument("--assessment", help="CSV: self-assessment with corrective actions + target dates")
    ap.add_argument("--owner", default="", help="owner name for the assessment")
    ap.add_argument("--json"), ap.add_argument("--csv")
    ap.add_argument("--verbose", action="store_true", help="include INFO findings")
    ap.add_argument("--show-secrets", action="store_true", help="do not mask values")
    ap.add_argument("--fail-on", default="HIGH", choices=list(SEV))
    ap.add_argument("--min-severity", default="LOW", choices=list(SEV), help="console display threshold")
    ap.add_argument("--html"), ap.add_argument("--sarif")
    ap.add_argument("--ignore-rules", default="", help="comma-separated rule names to suppress")
    ap.add_argument("--baseline", help="JSON of finding ids to suppress (accepted risk / known false positives)")
    ap.add_argument("--write-baseline", help="write ids of current findings to this file")
    a = ap.parse_args()

    policy = json.loads(Path(a.policy).read_text(encoding="utf-8")) if a.policy else {}
    sc = Scanner(a.show_secrets, a.env, policy)
    for p in a.paths:
        if not Path(p).exists():
            sys.exit(f"Not found: {p}")
        sc.scan_path(p)
    ignore = {r.strip() for r in a.ignore_rules.split(",") if r.strip()}
    baseline = set(json.loads(Path(a.baseline).read_text(encoding="utf-8"))) if a.baseline else set()
    if a.write_baseline:
        Path(a.write_baseline).write_text(json.dumps(sorted({f.id for f in sc.findings if f.severity != "INFO"}), indent=1), encoding="utf-8")
    sc.apply_filters(ignore, baseline)
    counts = report(sc, a.verbose, a.min_severity)

    rows = [asdict(f) for f in sorted(sc.findings, key=lambda f: -SEV[f.severity])]
    if a.json:
        Path(a.json).write_text(json.dumps(rows, indent=2), encoding="utf-8")
    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=list(Finding.__dataclass_fields__))
            w.writeheader()
            w.writerows(rows)
    if a.inventory:
        cols = ["Source", "Channel", "Direction", "Adapter", "Address", "Env", "Auth", "CredentialAlias", "Tier", "Note"]
        with open(a.inventory, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(sc.inventory)
    if a.assessment:
        write_assessment(sc, a.assessment, a.owner)
    if a.html:
        write_html(sc, a.html)
    if a.sarif:
        write_sarif(sc, a.sarif)
    sys.exit(2 if any(counts[s] for s in SEV if SEV[s] >= SEV[a.fail_on]) else 0)


if __name__ == "__main__":
    main()