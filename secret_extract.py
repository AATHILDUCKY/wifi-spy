"""Extract logins, JWTs, cookies, sessions and API keys from plaintext HTTP.

Used by both capture engines for HTTP requests and responses. Findings are
de-duplicated by the caller (db.add_cred) so repeated requests show once with
a hit counter and first/last seen timestamps.

All extraction is passive: it only reads HTTP headers/bodies that were already
captured in cleartext. No tokens are verified against any server and no
network requests are made.
"""
import base64
import json
import math
import re
import time
import urllib.parse
from collections import Counter

MAX_SCAN = 200_000  # cap per-request scan work

# --- patterns -------------------------------------------------------------- #
JWT_FIND_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
JWT_FULL_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*$")

# Provider-specific keys first (more specific patterns before generic ones).
KEY_PATTERNS = [
    ("Anthropic API Key", re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b")),
    ("Stripe Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{16,})\b")),
    ("Stripe Test Key", re.compile(r"\b(sk_test_[0-9a-zA-Z]{16,})\b")),
    ("GitHub Token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b")),
    ("GitLab Token", re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b")),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("OpenAI API Key", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,})\b")),
    ("Twilio API Key", re.compile(r"\b(SK[0-9a-fA-F]{32})\b")),
    ("SendGrid API Key", re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b")),
    ("Mailgun API Key", re.compile(r"\b(key-[0-9a-zA-Z]{32})\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
]

USER_KEYS = re.compile(r"user(name)?|login|email|account|log-in|mail", re.I)
PASS_KEYS = re.compile(r"pass(word)?|passwd|pwd", re.I)
LOGIN_HINT = re.compile(r"login|log-in|signin|sign-in|auth|session|account|submit|password|passwd", re.I)
API_KEY_NAME_RE = re.compile(
    r"(?i)(api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|"
    r"private[_-]?key|subscription[_-]?key|auth[_-]?key|master[_-]?key)")
TOKEN_NAME_RE = re.compile(r"(?i)(token|jwt|bearer|credential)")
SECRET_NAME_RE = re.compile(r"(?i)(secret|signature|private)")
SESSION_NAME_RE = re.compile(
    r"(?i)(session[_-]?id|sessionid|sessid|phpsessid|jsessionid|connect\.sid|^sid$|"
    r"session[_-]?key|session[_-]?token)")
SESSION_COOKIE_RE = re.compile(
    r"(?i)(session|sess|sid|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid)")
AUTH_COOKIE_RE = re.compile(r"(?i)(token|jwt|auth|access|refresh|remember)")
COOKIE_API_RE = re.compile(r"(?i)(api[_-]?key|apikey|key|secret)")
HEADER_SECRET_RE = re.compile(
    r"(?i)^(x-api-key|api-key|x-auth-token|x-access-token|x-session-token|"
    r"x-csrf-token|x-xsrf-token|x-amz-security-token|x-goog-api-key|"
    r"private-token|x-token|x-session-id)$")
PLACEHOLDERS = {
    "", "true", "false", "null", "none", "undefined", "nan", "example",
    "changeme", "password", "test", "admin", "123456", "bearer", "basic",
    "application/json", "text/plain",
}


def _looks_jwt(value):
    return bool(JWT_FULL_RE.match(str(value or "").strip()))


def _shannon(value):
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_secret(value, min_len=16):
    v = str(value or "").strip()
    if len(v) < min_len or v.lower() in PLACEHOLDERS:
        return False
    if v.startswith("http://") or v.startswith("https://"):
        return False
    if " " in v and len(v) < 40:
        return False
    return _shannon(v) >= 3.0


def _b64url_decode(part):
    pad = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part + pad)


def _jwt_info(token):
    parts = str(token).split(".")
    info = {"alg": "", "typ": "", "claims": {}, "expired": None,
            "alg_none": False, "no_exp": False, "long_lived": False, "exp": None}
    if len(parts) < 2:
        return info
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", "replace"))
    except Exception:
        header = {}
    try:
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", "replace"))
    except Exception:
        payload = {}
    if not isinstance(header, dict):
        header = {}
    if not isinstance(payload, dict):
        payload = {}
    alg = str(header.get("alg") or "")
    info["alg"] = alg
    info["typ"] = str(header.get("typ") or "")
    info["alg_none"] = alg.lower() == "none"
    info["claims"] = payload
    exp = payload.get("exp")
    iat = payload.get("iat")
    if isinstance(exp, (int, float)):
        info["exp"] = float(exp)
        info["expired"] = float(exp) < time.time()
        if isinstance(iat, (int, float)) and float(exp) - float(iat) > 30 * 86400:
            info["long_lived"] = True
    else:
        info["no_exp"] = True
    return info


def _jwt_details(token, info, location=""):
    lines = []
    if location:
        lines.append(f"Location: {location}")
    lines.append(f"JWT header: alg={info['alg'] or '?'} typ={info['typ'] or '?'}")
    claims = info.get("claims") or {}
    if claims:
        order = ["sub", "email", "preferred_username", "username", "name", "iss", "aud",
                 "azp", "client_id", "scope", "scp", "role", "roles", "admin",
                 "is_admin", "exp", "iat", "nbf", "jti"]
        shown = {k: claims.get(k) for k in order if k in claims}
        if info.get("exp"):
            shown["exp_human"] = time.strftime("%Y-%m-%d %H:%M:%S UTC",
                                               time.gmtime(info["exp"]))
        lines.append("Claims: " + json.dumps(shown, ensure_ascii=False, default=str)[:1800])
        rest = {k: v for k, v in claims.items() if k not in shown}
        if rest:
            lines.append("Other claims: " +
                         json.dumps(rest, ensure_ascii=False, default=str)[:1200])
    if info.get("expired") is True:
        lines.append("Status: EXPIRED")
    elif info.get("expired") is False:
        lines.append("Status: not expired")
    elif info.get("no_exp"):
        lines.append("Status: no exp claim")
    if info.get("alg_none"):
        lines.append("WARNING: alg=none (unsigned token)")
    return "\n".join(lines)


def _jwt_flags(info):
    flags = []
    if info.get("expired") is True:
        flags.append("jwt_expired")
    if info.get("no_exp"):
        flags.append("jwt_no_exp")
    if info.get("alg_none"):
        flags.append("jwt_alg_none")
    if info.get("long_lived"):
        flags.append("jwt_long_lived")
    return flags


def _cookie_kind(name, value, is_jwt=False):
    if is_jwt or _looks_jwt(value):
        return "JWT"
    nl = str(name or "").lower()
    if SESSION_COOKIE_RE.search(nl):
        return "Session Cookie"
    if AUTH_COOKIE_RE.search(nl):
        return "Auth Cookie"
    if COOKIE_API_RE.search(nl) and _looks_secret(value, 8):
        return "API Key"
    return "Cookie"


def _iter_headers(headers_text):
    for line in (headers_text or "").splitlines():
        line = line.strip("\r")
        if not line or line[0] in " \t" or ":" not in line:
            continue
        if line.startswith(("HTTP/", "GET ", "POST ", "PUT ", "DELETE ", "PATCH ",
                            "HEAD ", "OPTIONS ")):
            continue
        name, value = line.split(":", 1)
        name = name.strip()
        if name and re.match(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$", name):
            yield name, value.strip()


def _parse_cookie_header(value):
    for part in (value or "").split(";"):
        if "=" in part:
            name, val = part.split("=", 1)
            name = name.strip()
            val = val.strip().strip('"')
            if name:
                yield name, val


def _parse_set_cookie(value):
    parts = [p.strip() for p in (value or "").split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name, val = parts[0].split("=", 1)
    attrs = parts[1:]
    low = [a.lower() for a in attrs]
    flags = set()
    if "secure" not in low:
        flags.add("cookie_no_secure")
    if "httponly" not in low:
        flags.add("cookie_no_httponly")
    samesite = next((a.split("=", 1)[1].strip().lower() for a in attrs
                     if a.lower().startswith("samesite=")), "")
    if not samesite:
        flags.add("cookie_no_samesite")
    elif samesite == "none":
        flags.add("samesite_none")
    return name.strip(), val.strip().strip('"'), attrs, flags


def _flatten_json(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            yield from _flatten_json(v, key)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            key = f"{prefix}.{i}" if prefix else str(i)
            yield from _flatten_json(v, key)
    else:
        yield prefix, "" if obj is None else str(obj)


def _body_pairs(body_text, content_type):
    """Return [(key, value)] from JSON, urlencoded or multipart bodies."""
    body = (body_text or "")[:MAX_SCAN]
    ct = (content_type or "").lower()
    if not body:
        return []
    stripped = body.lstrip()
    looks_json = "application/json" in ct or stripped.startswith(("{", "["))
    if looks_json:
        try:
            return list(_flatten_json(json.loads(body)))
        except Exception:
            # Truncated JSON (Content-Length cap or binary preview): recover
            # top-level "key": "value" pairs with a bounded regex.
            pairs = re.findall(r'"([^"\\]{1,80})"\s*:\s*"([^"\\]{0,4096})"', body[:MAX_SCAN])
            if pairs:
                return pairs
    if "multipart/form-data" in ct:
        pairs = []
        for m in re.finditer(r'name="([^"]+)"[^\r\n]*\r\n\r\n(.*?)\r\n', body, re.S):
            pairs.append((m.group(1), m.group(2)))
        if pairs:
            return pairs
    if not looks_json and ("application/x-www-form-urlencoded" in ct
                           or ("=" in body and "\n" not in body.strip())):
        try:
            return urllib.parse.parse_qsl(body, keep_blank_values=True)
        except Exception:
            pass
    return []


def _classify_key(name, value):
    """Return (kind, provider) for a sensitive key/value pair, or None."""
    v = str(value or "").strip()
    n = str(name or "").strip()
    if not v or not n:
        return None
    leaf = n.split(".")[-1].split("[")[0]
    if _looks_jwt(v):
        return "JWT", None
    for provider, rx in KEY_PATTERNS:
        if rx.search(v):
            return "API Key", provider
    if PASS_KEYS.search(leaf):
        return "Password", None
    if API_KEY_NAME_RE.search(leaf):
        if _looks_secret(v, 8):
            return "API Key", None
        return None
    if TOKEN_NAME_RE.search(leaf):
        if _looks_secret(v, 12) or len(v) >= 16:
            return "Token", None
        return None
    if SESSION_NAME_RE.search(leaf):
        return "Session ID", None
    if SECRET_NAME_RE.search(leaf) and _looks_secret(v, 8):
        return "Secret", None
    return None


def _add(findings, seen, finding):
    kind = finding.get("kind") or ""
    value = finding.get("value") or ""
    if kind in ("JWT", "API Key", "Bearer Token", "Token", "Secret"):
        key = (kind, value)
    else:
        key = (kind, finding.get("name") or "",
               value or finding.get("password") or finding.get("form_fields") or "")
    if key in seen:
        return
    seen.add(key)
    findings.append(finding)


def _scan_text_for_keys(text, findings, seen, exposure, location, base_name="body"):
    """Regex-scan free text for JWTs and known API key formats."""
    if not text or text.startswith("[binary payload"):
        return
    text = text[:MAX_SCAN]
    for m in JWT_FIND_RE.finditer(text):
        token = m.group(0)
        info = _jwt_info(token)
        flags = _jwt_flags(info)
        _add(findings, seen, {
            "kind": "JWT", "name": base_name, "value": token,
            "exposure": exposure, "flags": ",".join(flags),
            "location": location,
            "details": _jwt_details(token, info, location),
        })
    for provider, rx in KEY_PATTERNS:
        for m in rx.finditer(text):
            value = m.group(0)
            _add(findings, seen, {
                "kind": "API Key", "name": provider, "value": value,
                "exposure": exposure, "flags": "known_provider",
                "location": location,
                "details": f"Recognised {provider} format in {location}",
            })


def _handle_pair(name, value, findings, seen, exposure, location, flags_extra=""):
    kind_provider = _classify_key(name, value)
    if not kind_provider:
        return False
    kind, provider = kind_provider
    value = str(value or "").strip()
    name = str(name or "").strip()
    flags = []
    if flags_extra:
        flags.extend(flags_extra.split(","))
    if kind == "JWT":
        info = _jwt_info(value)
        flags.extend(_jwt_flags(info))
        details = _jwt_details(value, info, location)
    else:
        details = ""
        if provider:
            details = f"Recognised {provider} format in {location}"
            flags.append("known_provider")
        if _looks_secret(value, 8):
            flags.append("high_entropy")
    _add(findings, seen, {
        "kind": kind, "name": name, "value": value,
        "exposure": exposure, "flags": ",".join(dict.fromkeys(flags)),
        "location": location, "details": details,
    })
    return True


def _extract_headers(headers_text, findings, seen, is_response):
    for name, value in _iter_headers(headers_text):
        lname = name.lower()
        if lname == "cookie" and not is_response:
            for cname, cval in _parse_cookie_header(value):
                is_jwt = _looks_jwt(cval) or bool(JWT_FULL_RE.match(urllib.parse.unquote(cval)))
                if is_jwt and not _looks_jwt(cval):
                    cval = urllib.parse.unquote(cval)
                kind = _cookie_kind(cname, cval, is_jwt)
                flags = []
                details = "Sent in Cookie header"
                if kind == "JWT":
                    info = _jwt_info(cval)
                    flags.extend(_jwt_flags(info))
                    details = _jwt_details(cval, info, "Cookie header")
                elif _looks_secret(cval, 8):
                    flags.append("high_entropy")
                _add(findings, seen, {
                    "kind": kind, "name": cname, "value": cval,
                    "exposure": "Cookie header over cleartext HTTP",
                    "flags": ",".join(dict.fromkeys(flags)),
                    "location": "request Cookie header", "details": details,
                })
            continue
        if lname == "set-cookie" and is_response:
            parsed = _parse_set_cookie(value)
            if not parsed:
                continue
            cname, cval, attrs, cflags = parsed
            is_jwt = _looks_jwt(cval) or bool(JWT_FULL_RE.match(urllib.parse.unquote(cval)))
            if is_jwt and not _looks_jwt(cval):
                cval = urllib.parse.unquote(cval)
            kind = _cookie_kind(cname, cval, is_jwt)
            flags = set(cflags)
            details = "Set-Cookie attributes: " + ("; ".join(attrs) if attrs else "(none)")
            if kind == "JWT":
                info = _jwt_info(cval)
                flags.update(_jwt_flags(info))
                details += "\n" + _jwt_details(cval, info, "Set-Cookie")
            elif _looks_secret(cval, 8):
                flags.add("high_entropy")
            _add(findings, seen, {
                "kind": kind, "name": cname, "value": cval,
                "exposure": "Set-Cookie over cleartext HTTP",
                "flags": ",".join(sorted(flags)),
                "location": "response Set-Cookie", "details": details,
            })
            continue
        if lname in ("authorization", "proxy-authorization") and not is_response:
            parts = value.split(None, 1)
            scheme = parts[0].lower() if parts else ""
            token = parts[1].strip() if len(parts) > 1 else ""
            if scheme == "basic" and token:
                try:
                    decoded = base64.b64decode(token).decode("utf-8", "replace")
                    if ":" in decoded:
                        u, p = decoded.split(":", 1)
                        _add(findings, seen, {
                            "kind": "Basic Auth", "name": name,
                            "username": u, "password": p, "value": token,
                            "exposure": "Authorization header over cleartext HTTP",
                            "flags": "authorization_header",
                            "location": "request header",
                            "details": f"HTTP Basic Auth in {name}",
                        })
                except Exception:
                    pass
            elif scheme == "bearer" and token:
                if _looks_jwt(token):
                    info = _jwt_info(token)
                    _add(findings, seen, {
                        "kind": "JWT", "name": name, "value": token,
                        "exposure": "Authorization header over cleartext HTTP",
                        "flags": ",".join(["authorization_header"] + _jwt_flags(info)),
                        "location": f"request header {name}",
                        "details": _jwt_details(token, info, f"{name}: Bearer"),
                    })
                else:
                    _add(findings, seen, {
                        "kind": "Bearer Token", "name": name, "value": token,
                        "exposure": "Authorization header over cleartext HTTP",
                        "flags": "authorization_header,high_entropy",
                        "location": f"request header {name}",
                        "details": f"Bearer token in {name}",
                    })
            elif token:
                _add(findings, seen, {
                    "kind": "Auth Token", "name": name, "value": token,
                    "exposure": "Authorization header over cleartext HTTP",
                    "flags": "authorization_header",
                    "location": f"request header {name}",
                    "details": f"Authorization scheme: {parts[0] if parts else ''}",
                })
            continue
        if HEADER_SECRET_RE.match(name) and not is_response:
            if _looks_jwt(value):
                info = _jwt_info(value)
                _add(findings, seen, {
                    "kind": "JWT", "name": name, "value": value,
                    "exposure": "Custom header over cleartext HTTP",
                    "flags": ",".join(_jwt_flags(info)),
                    "location": f"request header {name}",
                    "details": _jwt_details(value, info, f"header {name}"),
                })
            elif value:
                kind = "API Key" if "key" in lname else (
                    "Session ID" if "session" in lname else "Token")
                _add(findings, seen, {
                    "kind": kind, "name": name, "value": value,
                    "exposure": "Custom header over cleartext HTTP",
                    "flags": "high_entropy" if _looks_secret(value, 8) else "",
                    "location": f"request header {name}",
                    "details": f"Captured from header {name}",
                })


def extract_request(method, host, url, headers_text="", body_text="", content_type=""):
    """Extract all findings from one HTTP request."""
    findings, seen = [], set()
    method = str(method or "").upper()
    headers_text = (headers_text or "")[:MAX_SCAN]
    body_text = (body_text or "")[:MAX_SCAN]
    _extract_headers(headers_text, findings, seen, is_response=False)

    parsed = urllib.parse.urlsplit(url or "")
    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    for k, v in query_pairs:
        _handle_pair(k, v, findings, seen,
                     "URL query over cleartext HTTP (leaks in logs/referrer)",
                     "url query", "url_query")
    # Free-text scan of the URL path/query for JWTs or known key formats.
    _scan_text_for_keys(parsed.path + "?" + parsed.query, findings, seen,
                        "URL query over cleartext HTTP (leaks in logs/referrer)",
                        "url", "url")

    body_pairs = _body_pairs(body_text, content_type)
    form_fields = "&".join(f"{k}={v}" for k, v in body_pairs[:60])

    # Login detection (username/password pairs in the request body or query).
    user = pwd = None
    login_source = ""
    for source, pairs in (("request body", body_pairs), ("url query", query_pairs)):
        for k, v in pairs:
            leaf = str(k).split(".")[-1]
            if user is None and USER_KEYS.search(leaf) and not PASS_KEYS.search(leaf):
                user = str(v)
                login_source = source
            elif pwd is None and PASS_KEYS.search(leaf):
                pwd = str(v)
                login_source = source
    if user is not None or pwd is not None:
        _add(findings, seen, {
            "kind": "Login", "name": "", "username": user or "", "password": pwd or "",
            "value": "", "form_fields": form_fields,
            "exposure": ("URL query over cleartext HTTP (leaks in logs/referrer)"
                         if login_source == "url query" else
                         "Request body over cleartext HTTP"),
            "flags": "url_query" if login_source == "url query" else "",
            "location": login_source or "request body",
            "details": "Username/password submitted in cleartext",
        })

    # Other sensitive fields in the request body.
    other = False
    for k, v in body_pairs:
        leaf = str(k).split(".")[-1]
        if PASS_KEYS.search(leaf):
            continue  # already part of Login above
        if _handle_pair(k, v, findings, seen, "Request body over cleartext HTTP",
                        "request body"):
            other = True
    _scan_text_for_keys(body_text, findings, seen, "Request body over cleartext HTTP",
                        "request body")

    # Preserve the old behaviour: non-login form submissions are still visible.
    if body_pairs and not any(f.get("kind") == "Login" for f in findings) and not other:
        _add(findings, seen, {
            "kind": "Form Data", "name": "", "value": "", "form_fields": form_fields,
            "exposure": "Request body over cleartext HTTP", "flags": "",
            "location": "request body", "details": "Non-login form fields",
        })
    # Empty login attempt (form inputs without names / empty body).
    if (not findings and method in ("POST", "PUT", "PATCH")
            and LOGIN_HINT.search((host or "") + (parsed.path or ""))):
        _add(findings, seen, {
            "kind": "Login", "name": "", "username": "", "password": "",
            "value": "", "form_fields": "(empty form body)",
            "exposure": "Request over cleartext HTTP", "flags": "",
            "location": "request body", "details": "Empty login attempt",
        })
    return findings


def extract_response(host, url, headers_text="", body_text="", content_type=""):
    """Extract cookies/tokens/API keys from one HTTP response."""
    findings, seen = [], set()
    headers_text = (headers_text or "")[:MAX_SCAN]
    body_text = (body_text or "")[:MAX_SCAN]
    _extract_headers(headers_text, findings, seen, is_response=True)

    body_pairs = _body_pairs(body_text, content_type)
    for k, v in body_pairs:
        _handle_pair(k, v, findings, seen, "Response body over cleartext HTTP",
                     "response body")
    _scan_text_for_keys(body_text, findings, seen, "Response body over cleartext HTTP",
                        "response body")
    return findings


def save_findings(findings, src_mac, src_ip, host, url):
    """Persist findings with de-duplication (one row per unique secret)."""
    if not findings:
        return
    import db
    for f in findings:
        db.add_cred(src_mac, src_ip, host, url,
                    f.get("username", ""), f.get("password", ""),
                    f.get("form_fields", ""),
                    kind=f.get("kind", "Login"), name=f.get("name", ""),
                    value=f.get("value", ""), exposure=f.get("exposure", ""),
                    flags=f.get("flags", ""), location=f.get("location", ""),
                    details=f.get("details", ""))
