#!/usr/bin/env python3
"""
cpi_password_scanner.py - static password/secret scanner for SAP CPI iFlow exports.

Usage:
  python cpi_password_scanner.py iflow.zip
  python cpi_password_scanner.py ./exports --json out.json --csv out.csv
  python cpi_password_scanner.py iflow.zip --verbose --show-secrets --fail-on HIGH

Handles: .zip (nested zips up to depth 3) and directories of zips.
Reads in memory only (nothing extracted to disk). Secrets are masked unless --show-secrets.
Exit code 2 if any finding >= --fail-on (default HIGH) -> usable in CI.
"""
import argparse, base64, binascii, csv, io, json, re, sys, zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, asdict
from pathlib import Path

SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
MAX_ENTRY = 25 * 1024 * 1024
MAX_DEPTH = 3

SECRET_WORDS = (r"(?:password|passwd|pwd|passphrase|secret|api[_\-]?key|access[_\-]?token|"
                r"auth[_\-]?token|client[_\-]?secret|private[_\-]?key|token)")
SAFE_SUFFIX = re.compile(r"(alias|name|type|url|uri|path|enabled|required|expiry|expires|scope|header|location|file|id)$", re.I)
PLACEHOLDER = re.compile(r"^\{\{[^}]+\}\}$")
WEAK = {"password", "pass", "changeme", "admin", "test", "secret", "123456", "welcome",
        "passw0rd", "default", "letmein", "qwerty", "password1", "abc123", "root"}

CODE_EXT = {".groovy", ".gsh", ".js", ".java"}
PROP_EXT = {".prop", ".properties", ".mf", ".txt", ".cfg", ".conf", ".ini", ".env", ".json", ".yaml", ".yml", ".project"}
XML_EXT = {".iflw", ".xml", ".xsl", ".xslt", ".mmap", ".wsdl", ".xsd", ".edmx", ".propdef"}
KEYFILE_EXT = {".jks", ".p12", ".pfx", ".pem", ".key", ".keystore", ".jceks", ".p8", ".pkcs12",
               ".asc", ".gpg", ".pgp", ".kdbx", ".crt", ".cer"}
KEYFILE_NAMES = re.compile(r"(^|/)(\.env|id_rsa|id_dsa|credentials[^/]*|secrets?[^/]*|userstore[^/]*|\.netrc)$", re.I)

ASSIGN_CODE = re.compile(r"""["']?([\w.\-]*%s[\w.\-]*)["']?\s*(?:=|:|,)\s*["']([^"'\r\n]{3,})["']""" % SECRET_WORDS, re.I)
ASSIGN_PROP = re.compile(r"^\s*([\w.\-]*%s[\w.\-]*)\s*[=:]\s*(.+?)\s*$" % SECRET_WORDS, re.I)
BASIC = re.compile(r"\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})")

SECRET_PATTERNS = [
    ("PEM_PRIVATE_KEY", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
     "Private key embedded in artifact. Remove; store in CPI Keystore."),
    ("AWS_ACCESS_KEY", "CRITICAL", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Cloud key in artifact. Rotate and move to Security Material."),
    ("JWT_TOKEN", "HIGH", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
     "Hardcoded JWT. Fetch dynamically via OAuth credential."),
    ("BEARER_TOKEN", "HIGH", re.compile(r"\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)"),
     "Hardcoded bearer token. Use OAuth2 credential alias."),
]

CODE_RULES = [
    ("TLS_VALIDATION_DISABLED", "HIGH",
     re.compile(r"X509TrustManager|TrustAllStrategy|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustSelfSignedStrategy|checkServerTrusted\s*\([^)]*\)\s*\{\s*\}"),
     "Cert validation disabled -> credentials exposed to MITM."),
    ("SECRET_LOGGED", "HIGH",
     re.compile(r"(?i)\b(?:log|logger|messageLog|println|print|addCustomHeaderProperty|setStringProperty)\w*\s*[.(][^\n]*(?:password|passwd|pwd|secret|token|authorization)"),
     "Secret may be written to logs/MPL. Never log credentials."),
    ("ALL_HEADERS_DUMPED", "MEDIUM",
     re.compile(r"addAttachmentAsString\s*\([^\n]*(?:getHeaders|getProperties)|(?:getHeaders|getProperties)\s*\(\)\s*\.(?:toString|each)"),
     "Dumping all headers/properties can leak Authorization/password."),
    ("WEAK_HASH", "MEDIUM", re.compile(r"MessageDigest\.getInstance\(\s*[\"'](?:MD5|SHA-?1)[\"']"),
     "MD5/SHA-1 unsuitable for password protection."),
    ("BASE64_AS_PROTECTION", "MEDIUM",
     re.compile(r"(?i)(?:encodeBase64|Base64\S*\.(?:getEncoder|encode)|\.bytes\.encodeBase64)[^\n]*(?:pass|pwd|secret)|(?:pass|pwd|secret)[^\n]*(?:encodeBase64|getEncoder)"),
     "Base64 is encoding, not encryption."),
    ("SECURE_STORE_USED", "INFO", re.compile(r"SecureStoreService|getUserCredential"),
     "Good: Secure Store used. Verify alias exists and is not logged."),
]

LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0")


@dataclass
class Finding:
    severity: str
    rule: str
    file: str
    line: int
    context: str
    evidence: str
    fix: str


class Scanner:
    def __init__(self, show_secrets=False):
        self.findings, self._seen = [], set()
        self.show = show_secrets
        self.files = 0

    def mask(self, v):
        v = str(v)
        if self.show:
            return v
        return "****" if len(v) <= 6 else v[:2] + "*" * (len(v) - 4) + v[-2:]

    def add(self, sev, rule, file, line, ctx, ev, fix):
        key = (rule, file, line, ev)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(sev, rule, file, line, ctx, ev, fix))

    # ---------- helpers ----------
    @staticmethod
    def classify(v):
        v = (v or "").strip().strip("'\"")
        if not v:
            return "empty"
        if PLACEHOLDER.match(v):
            return "externalized"
        if "${" in v or v.startswith(("header.", "property.")):
            return "dynamic"
        return "hardcoded"

    def judge_value(self, sev_ok, file, line, ctx, key, val):
        c = self.classify(val)
        if c == "hardcoded":
            weak = val.strip().lower() in WEAK
            self.add("CRITICAL", "HARDCODED_PASSWORD" if not weak else "WEAK_DEFAULT_PASSWORD", file, line, ctx,
                     f"{key} = {self.mask(val)}",
                     "Remove literal. Use Secure Parameter / User Credentials alias; never store in iFlow, parameters.prop or scripts.")
        elif c == "externalized":
            self.add("INFO" if sev_ok else "LOW", "EXTERNALIZED_SECRET_PARAM", file, line, ctx, f"{key} = {val.strip()}",
                     "Externalized param. Verify its value in parameters.prop is not a plaintext secret; prefer credential alias.")
        elif c == "dynamic":
            self.add("LOW", "SECRET_FROM_DYNAMIC_SOURCE", file, line, ctx, f"{key} = {val.strip()[:60]}",
                     "Secret comes from header/property: ensure it is not passed from an untrusted sender or logged.")

    # ---------- generic text scan ----------
    def scan_text(self, name, text, ext):
        lines = text.splitlines()
        is_xml = ext in XML_EXT
        for i, line in enumerate(lines, 1):
            for rule, sev, rx, fix in SECRET_PATTERNS:
                if rx.search(line):
                    self.add(sev, rule, name, i, "", rx.search(line).group(0)[:12] + "…", fix)
            for m in re.finditer(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@'\"<>]+:([^/\s@'\"<>]+)@", line):
                if self.classify(m.group(1)) == "hardcoded":
                    self.add("CRITICAL", "URL_EMBEDDED_CREDENTIALS", name, i, "",
                             re.sub(r":[^:@/]+@", ":****@", m.group(0)),
                             "Credentials in URL. Use credential alias on the channel.")
            for m in BASIC.finditer(line):
                try:
                    pad = m.group(1) + "=" * (-len(m.group(1)) % 4)
                    dec = base64.b64decode(pad, validate=True).decode("ascii")
                except (binascii.Error, UnicodeDecodeError, ValueError):
                    continue
                if ":" in dec and dec.isprintable():
                    u, _, p = dec.partition(":")
                    self.add("CRITICAL", "HARDCODED_BASIC_AUTH_HEADER", name, i, "",
                             f"Basic {u}:{self.mask(p)}", "Base64 is reversible. Remove header; use Basic credential alias.")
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
            else:
                s = line.strip()
                if s.startswith(("#", "//", "!")):
                    continue
                m = ASSIGN_PROP.match(line)
                if m and not SAFE_SUFFIX.search(m.group(1)):
                    self.judge_value(True, name, i, "properties", m.group(1), m.group(2))

    # ---------- structured iFlow scan ----------
    def scan_iflw(self, name, data):
        try:
            root = ET.fromstring(data)
        except ET.ParseError as e:
            self.add("LOW", "IFLW_PARSE_ERROR", name, 0, "", str(e), "Structured checks skipped; text checks still ran.")
            return
        loc = lambda t: t.rsplit("}", 1)[-1] if isinstance(t, str) else ""
        parent = {c: p for p in root.iter() for c in p}
        groups = {}
        for el in root.iter():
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
            # sensitive property key
            if re.search(SECRET_WORDS, k, re.I) and not SAFE_SUFFIX.search(k):
                self.judge_value(True, name, 0, ctx, k, v or "")
            # content modifier tables (headers / properties)
            if "<row>" in (v or ""):
                for row in re.findall(r"<row>(.*?)</row>", v, re.S):
                    cell = lambda cid: (re.search(r"<cell id='%s'>(.*?)</cell>" % cid, row, re.S) or [None, ""])[1]
                    n, val, typ = cell("Name"), cell("Value"), cell("Type")
                    if typ.lower() == "constant" and re.search(SECRET_WORDS + "|authorization", n, re.I):
                        self.judge_value(False, name, 0, ctx + " (content modifier)", n, val)
            # plain http endpoints
            if k.lower() in ("address", "httpaddresswithoutquery", "url") and (v or "").lower().startswith("http://"):
                if not any(h in v for h in LOCAL_HOSTS):
                    self.add("MEDIUM", "NON_TLS_ENDPOINT", name, 0, ctx, v[:80],
                             "Credentials/data over plain HTTP. Use HTTPS.")
        for ctx, p in groups.values():
            at = (p.get("authenticationType") or p.get("authentication") or "").strip()
            cred = (p.get("credentialName") or "").strip()
            direction = p.get("direction", "")
            if at.lower() == "basic" and not cred:
                self.add("HIGH", "BASIC_AUTH_WITHOUT_CREDENTIAL_ALIAS", name, 0, ctx, "authenticationType=Basic, credentialName empty",
                         "Configure a Deployed User Credential alias.")
            elif at.lower() == "basic":
                self.add("INFO", "BASIC_AUTH_ALIAS", name, 0, ctx, f"credentialName={cred}",
                         "Alias used. Prefer OAuth/client cert where target supports it.")
            elif at.lower() == "none" and direction.lower() == "sender":
                self.add("MEDIUM", "SENDER_NO_AUTHENTICATION", name, 0, ctx, "sender authenticationType=None",
                         "Unauthenticated inbound endpoint. Confirm intended.")
            elif at.lower() == "none" and direction.lower() == "receiver":
                self.add("LOW", "RECEIVER_NO_AUTHENTICATION", name, 0, ctx, "receiver authenticationType=None",
                         "Receiver without auth. Confirm target is public/intended.")

    # ---------- container walking ----------
    def scan_zip(self, label, data, depth=0):
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            self.add("LOW", "BAD_ZIP", label, 0, "", "not a valid zip", "")
            return
        for info in zf.infolist():
            if info.is_dir() or info.file_size > MAX_ENTRY:
                continue
            path = f"{label}!{info.filename}"
            ext = Path(info.filename).suffix.lower()
            if ext in KEYFILE_EXT or KEYFILE_NAMES.search(info.filename):
                self.add("HIGH", "KEY_OR_CREDENTIAL_FILE_IN_PACKAGE", path, 0, "", info.filename,
                         "Key/keystore/credential file bundled in artifact. Move to CPI Keystore / Security Material.")
            data_b = zf.read(info)
            if ext == ".zip" and depth < MAX_DEPTH:
                self.scan_zip(path, data_b, depth + 1)
                continue
            if b"\0" in data_b[:2048]:
                continue
            self.files += 1
            text = data_b.decode("utf-8", errors="ignore")
            self.scan_text(path, text, ext)
            if ext == ".iflw":
                self.scan_iflw(path, data_b)

    def scan_path(self, p):
        p = Path(p)
        targets = [p] if p.is_file() else sorted(p.rglob("*.zip"))
        for t in targets:
            self.scan_zip(t.name, t.read_bytes())


def report(sc, verbose):
    fs = sorted(sc.findings, key=lambda f: (-SEV[f.severity], f.file, f.line))
    if not verbose:
        fs = [f for f in fs if f.severity != "INFO"]
    for f in fs:
        loc = f"{f.file}" + (f":{f.line}" if f.line else "")
        print(f"[{f.severity}] {f.rule}\n  at   {loc}" + (f"\n  ctx  {f.context}" if f.context else "") +
              f"\n  seen {f.evidence}\n  fix  {f.fix}\n")
    counts = {s: sum(1 for f in sc.findings if f.severity == s) for s in SEV}
    print("=" * 60)
    print(f"Files scanned: {sc.files} | " + " | ".join(f"{s}: {n}" for s, n in counts.items()))
    return counts


def main():
    ap = argparse.ArgumentParser(description="SAP CPI iFlow password/secret scanner")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--json"), ap.add_argument("--csv")
    ap.add_argument("--verbose", action="store_true", help="include INFO findings")
    ap.add_argument("--show-secrets", action="store_true", help="do not mask values")
    ap.add_argument("--fail-on", default="HIGH", choices=list(SEV))
    a = ap.parse_args()

    sc = Scanner(a.show_secrets)
    for p in a.paths:
        if not Path(p).exists():
            sys.exit(f"Not found: {p}")
        sc.scan_path(p)
    counts = report(sc, a.verbose)

    rows = [asdict(f) for f in sorted(sc.findings, key=lambda f: -SEV[f.severity])]
    if a.json:
        Path(a.json).write_text(json.dumps(rows, indent=2), encoding="utf-8")
    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(Finding.__dataclass_fields__))
            w.writeheader()
            w.writerows(rows)
    sys.exit(2 if any(counts[s] for s in SEV if SEV[s] >= SEV[a.fail_on]) else 0)


if __name__ == "__main__":
    main()
