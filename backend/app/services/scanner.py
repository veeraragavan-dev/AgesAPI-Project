import base64
import ipaddress
import json
import re
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
import yaml

from app.config import get_settings
from app.services.zap_client import ZapClient

SEVERITY_SCORE = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}

REQUIRED_SECURITY_HEADERS = [
    (
        "strict-transport-security",
        "Missing HSTS Header",
        "medium",
        "CWE-319",
        "API2:2023 / API8:2023",
        "Strict-Transport-Security is missing, leaving clients vulnerable to protocol downgrade attacks.",
        "Return `Strict-Transport-Security: max-age=31536000; includeSubDomains` over HTTPS responses.",
    ),
    (
        "x-content-type-options",
        "Missing X-Content-Type-Options Header",
        "low",
        "CWE-16",
        "API8:2023 Security Misconfiguration",
        "Responses omit `X-Content-Type-Options: nosniff`, allowing MIME-type sniffing in browsers.",
        "Set `X-Content-Type-Options: nosniff` on all API responses.",
    ),
    (
        "content-security-policy",
        "Missing Content-Security-Policy Header",
        "low",
        "CWE-693",
        "API8:2023 Security Misconfiguration",
        "No Content-Security-Policy header was returned. Strict CSP adds defense-in-depth if responses are rendered.",
        "Add a restrictive policy such as `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` for JSON APIs.",
    ),
    (
        "x-frame-options",
        "Missing X-Frame-Options Header",
        "low",
        "CWE-1021",
        "API8:2023 Security Misconfiguration",
        "Response does not prevent framing via `X-Frame-Options`.",
        "Set `X-Frame-Options: DENY` or use CSP `frame-ancestors 'none'`.",
    ),
    (
        "referrer-policy",
        "Missing Referrer-Policy Header",
        "info",
        "CWE-200",
        "API8:2023 Security Misconfiguration",
        "No Referrer-Policy header is configured to limit referrer leakage.",
        "Set `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`.",
    ),
]

SENSITIVE_JWT_CLAIM_KEYS = {
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "ssn",
    "credit_card",
    "card_number",
    "private_key",
}

ERROR_SIGNATURE_PATTERNS = [
    (r"traceback \(most recent call last\)", "Python Stack Trace Disclosure"),
    (r"(sql syntax|ora-\d{5}|pg_query|mysql_fetch|sqlite3\.operationalerror|unclosed quotation mark)", "Database Error Banner Disclosure"),
    (r"(at org\.springframework|java\.lang\.nullpointerexception|system\.data\.sqlclient)", "Framework/Runtime Exception Disclosure"),
]

ID_PATH_PARAM_RE = re.compile(r"\{[^}]*(id|uuid|key|user|account|order|doc|file|record)[^}]*\}", re.IGNORECASE)
RISKY_HTTP_METHODS = {"TRACE", "TRACK"}


def validate_target_url(raw_url: str, allow_local: Optional[bool] = None) -> Tuple[bool, str]:
    """Validate URL format and apply SSRF protections."""
    settings = get_settings()
    local_allowed = settings.allow_local_targets if allow_local is None else allow_local

    try:
        parsed = urlparse(raw_url)
    except Exception:
        return False, "Invalid URL syntax."

    if parsed.scheme not in ("http", "https"):
        return False, "Only http:// and https:// URLs are permitted."
    if not parsed.hostname:
        return False, "URL must include a valid hostname."

    hostname = parsed.hostname.lower().strip("[]")
    if hostname in ("metadata.google.internal", "metadata.goog"):
        return False, "Cloud metadata endpoints are blocked."

    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        resolved_ips = {info[4][0] for info in infos}
    except socket.gaierror:
        # Unresolvable hosts will be reported cleanly as a connection error during scanning
        return True, ""

    for ip_str in resolved_ips:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if ip.is_link_local:
            return False, "Link-local and cloud metadata IP ranges are blocked."
        if ip.is_multicast or ip.is_unspecified:
            return False, "Multicast or unspecified IP targets are blocked."
        if (ip.is_private or ip.is_loopback) and not local_allowed:
            return (
                False,
                "Private or loopback targets are disabled by server policy. "
                "Set ALLOW_LOCAL_TARGETS=true in backend .env only for authorized local testing.",
            )
    return True, ""


def parse_openapi_spec(content: bytes, filename: str = "") -> Dict[str, Any]:
    """Parse JSON or YAML OpenAPI/Swagger spec and extract metadata and endpoints."""
    text = content.decode("utf-8", errors="replace")
    try:
        if filename.lower().endswith((".yaml", ".yml")):
            spec = yaml.safe_load(text)
        else:
            try:
                spec = json.loads(text)
            except json.JSONDecodeError:
                spec = yaml.safe_load(text)
    except Exception as exc:
        raise ValueError(f"Failed to parse OpenAPI/Swagger document: {exc}")

    if not isinstance(spec, dict) or not (spec.get("openapi") or spec.get("swagger")):
        raise ValueError("Document must be a valid OpenAPI 3.x or Swagger 2.0 specification.")

    info = spec.get("info") or {}
    version = spec.get("openapi") or spec.get("swagger")
    servers = spec.get("servers") or []
    base_url = ""
    if servers and isinstance(servers, list) and isinstance(servers[0], dict):
        base_url = str(servers[0].get("url", "")).strip()
    elif spec.get("host"):
        schemes = spec.get("schemes") or ["https"]
        base_path = spec.get("basePath", "")
        base_url = f"{schemes[0]}://{spec['host']}{base_path}"

    global_security = spec.get("security")
    security_schemes = (
        (spec.get("components") or {}).get("securitySchemes")
        or spec.get("securityDefinitions")
        or {}
    )

    endpoints: List[Dict[str, Any]] = []
    paths = spec.get("paths") or {}
    http_methods = {"get", "post", "put", "patch", "delete", "head", "options"}

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") or []
        for method, operation in path_item.items():
            if method.lower() not in http_methods or not isinstance(operation, dict):
                continue
            combined_params = path_params + (operation.get("parameters") or [])
            op_security = operation.get("security", global_security)
            has_security = bool(op_security and len(op_security) > 0)
            responses = list((operation.get("responses") or {}).keys())
            endpoints.append(
                {
                    "path": path,
                    "method": method.upper(),
                    "summary": str(operation.get("summary") or operation.get("operationId") or "")[:140],
                    "has_security": has_security,
                    "parameters": [
                        {
                            "name": p.get("name", ""),
                            "in": p.get("in", ""),
                            "required": bool(p.get("required", False)),
                            "type": (p.get("schema") or {}).get("type", p.get("type", "string")),
                        }
                        for p in combined_params
                        if isinstance(p, dict)
                    ],
                    "responses": [str(r) for r in responses],
                    "has_request_body": bool(operation.get("requestBody")),
                }
            )

    return {
        "spec_version": str(version),
        "title": str(info.get("title", "Uploaded API"))[:120],
        "description": str(info.get("description", ""))[:600],
        "base_url": base_url,
        "security_schemes": list(security_schemes.keys()),
        "endpoint_count": len(endpoints),
        "endpoints": endpoints[:100],
    }


def _b64url_decode(segment: str) -> Dict[str, Any]:
    padding = "=" * (-len(segment) % 4)
    decoded = base64.urlsafe_b64decode(segment + padding)
    return json.loads(decoded.decode("utf-8"))


def audit_jwt_token(token: str, endpoint: str, method: str) -> List[Dict[str, Any]]:
    """Locally inspect a JWT token's structure and claims without cracking or bypassing auth."""
    findings: List[Dict[str, Any]] = []
    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()

    parts = raw.split(".")
    if len(parts) != 3:
        findings.append(
            {
                "title": "Malformed JWT Token Format",
                "category": "jwt",
                "severity": "medium",
                "owasp_category": "API2:2023 Broken Authentication",
                "cwe": "CWE-345",
                "endpoint": endpoint,
                "method": method,
                "description": "The provided token does not follow the 3-part JWS compact serialization format (header.payload.signature).",
                "evidence": f"Segment count: {len(parts)}",
                "remediation": "Ensure authentication issues standard signed JWTs (RFC 7519) or clearly scoped opaque tokens.",
                "source": "aegis_jwt_audit",
            }
        )
        return findings

    try:
        header = _b64url_decode(parts[0])
        payload = _b64url_decode(parts[1])
    except Exception:
        findings.append(
            {
                "title": "Unreadable JWT Header or Payload",
                "category": "jwt",
                "severity": "low",
                "owasp_category": "API2:2023 Broken Authentication",
                "cwe": "CWE-345",
                "endpoint": endpoint,
                "method": method,
                "description": "The provided token could not be base64url-decoded as JSON.",
                "evidence": "Invalid base64url JSON encoding",
                "remediation": "Verify that the supplied value is a standard JWT rather than an encrypted JWE or opaque session token.",
                "source": "aegis_jwt_audit",
            }
        )
        return findings

    alg = str(header.get("alg", "")).lower()
    sig = parts[2].strip()

    if alg == "none" or not sig:
        findings.append(
            {
                "title": "Unsigned JWT Detected (alg=none or Empty Signature)",
                "category": "jwt",
                "severity": "critical",
                "owasp_category": "API2:2023 Broken Authentication",
                "cwe": "CWE-347",
                "endpoint": endpoint,
                "method": method,
                "description": "The JWT uses `alg: none` or lacks a signature, allowing arbitrary claim tampering if accepted by the API.",
                "evidence": f"header.alg={header.get('alg')!r}, signature_present={bool(sig)}",
                "remediation": "Reject unsigned tokens strictly, pin an explicit allow-list of signing algorithms (e.g., RS256/ES256 or HS256 with strong keys), and verify signatures on every request.",
                "source": "aegis_jwt_audit",
            }
        )
    elif alg.startswith("hs"):
        findings.append(
            {
                "title": "Symmetric JWT Signing Algorithm Used",
                "category": "jwt",
                "severity": "info",
                "owasp_category": "API2:2023 Broken Authentication",
                "cwe": "CWE-327",
                "endpoint": endpoint,
                "method": method,
                "description": f"Token uses symmetric algorithm `{header.get('alg')}`. All verifiers must hold the same signing secret.",
                "evidence": f"header.alg={header.get('alg')}",
                "remediation": "Ensure at least 256 bits of cryptographic entropy for the HMAC secret, or migrate to asymmetric RS256/ES256 keys for multi-service architectures.",
                "source": "aegis_jwt_audit",
            }
        )

    if "exp" not in payload:
        findings.append(
            {
                "title": "JWT Missing Expiration Claim (`exp`)",
                "category": "jwt",
                "severity": "high",
                "owasp_category": "API2:2023 Broken Authentication",
                "cwe": "CWE-613",
                "endpoint": endpoint,
                "method": method,
                "description": "The JWT lacks an `exp` claim, so stolen tokens may remain valid indefinitely.",
                "evidence": f"Claims present: {sorted(payload.keys())}",
                "remediation": "Always set short-lived `exp` claims (e.g., 15–60 minutes for access tokens) and enforce expiration validation server-side.",
                "source": "aegis_jwt_audit",
            }
        )
    elif isinstance(payload.get("exp"), (int, float)):
        iat = payload.get("iat")
        now_ts = int(time.time())
        if isinstance(iat, (int, float)) and (payload["exp"] - iat) > 86400 * 7:
            lifetime_days = round((payload["exp"] - iat) / 86400, 1)
            findings.append(
                {
                    "title": "Excessively Long JWT Lifetime",
                    "category": "jwt",
                    "severity": "medium",
                    "owasp_category": "API2:2023 Broken Authentication",
                    "cwe": "CWE-613",
                    "endpoint": endpoint,
                    "method": method,
                    "description": f"Access token lifetime is approximately {lifetime_days} days, increasing risk if compromised.",
                    "evidence": f"iat={iat}, exp={payload['exp']}",
                    "remediation": "Shorten access token expiry to minutes/hours and use rotated refresh tokens with revocation support.",
                    "source": "aegis_jwt_audit",
                }
            )
        elif payload["exp"] < now_ts:
            findings.append(
                {
                    "title": "Sample JWT Is Already Expired",
                    "category": "jwt",
                    "severity": "info",
                    "owasp_category": "API2:2023 Broken Authentication",
                    "cwe": "CWE-613",
                    "endpoint": endpoint,
                    "method": method,
                    "description": "The supplied sample token's `exp` timestamp is in the past.",
                    "evidence": f"exp={payload['exp']}, checked_at={now_ts}",
                    "remediation": "Confirm the API rejects this expired token with HTTP 401 Unauthorized.",
                    "source": "aegis_jwt_audit",
                }
            )

    missing_std = [claim for claim in ("iss", "aud") if claim not in payload]
    if missing_std:
        findings.append(
            {
                "title": f"JWT Missing Standard Validation Claims ({', '.join(missing_std)})",
                "category": "jwt",
                "severity": "low",
                "owasp_category": "API2:2023 Broken Authentication",
                "cwe": "CWE-345",
                "endpoint": endpoint,
                "method": method,
                "description": "Tokens without `iss` (issuer) or `aud` (audience) can be susceptible to cross-service token confusion.",
                "evidence": f"Missing: {', '.join(missing_std)}",
                "remediation": "Include and strictly verify `iss` and `aud` claims on all protected endpoints.",
                "source": "aegis_jwt_audit",
            }
        )

    sensitive_keys = [k for k in payload.keys() if k.lower() in SENSITIVE_JWT_CLAIM_KEYS]
    if sensitive_keys:
        findings.append(
            {
                "title": "Potentially Sensitive Data in JWT Payload",
                "category": "jwt",
                "severity": "high",
                "owasp_category": "API3:2023 Broken Object Property Level Authorization",
                "cwe": "CWE-312",
                "endpoint": endpoint,
                "method": method,
                "description": "Signed JWT payloads are Base64URL-encoded, not encrypted. Anyone holding the token can decode its claims.",
                "evidence": f"Sensitive claim keys found: {', '.join(sensitive_keys)}",
                "remediation": "Remove secrets, credentials, and PII from JWT claims. Store sensitive data server-side or use encrypted tokens (JWE).",
                "source": "aegis_jwt_audit",
            }
        )

    return findings


def audit_openapi_spec(openapi_data: Dict[str, Any], base_url: str, checks: List[str]) -> List[Dict[str, Any]]:
    """Static non-destructive security audit of uploaded OpenAPI/Swagger specification."""
    findings: List[Dict[str, Any]] = []
    endpoints = openapi_data.get("endpoints") or []
    if not endpoints:
        return findings

    if "auth" in checks:
        unsecured = [e for e in endpoints if not e.get("has_security")]
        if unsecured:
            sample = ", ".join(f"{e['method']} {e['path']}" for e in unsecured[:5])
            findings.append(
                {
                    "title": f"OpenAPI Endpoints Missing Security Definition ({len(unsecured)})",
                    "category": "auth",
                    "severity": "high" if any(e["method"] in ("POST", "PUT", "PATCH", "DELETE") for e in unsecured) else "medium",
                    "owasp_category": "API2:2023 Broken Authentication",
                    "cwe": "CWE-306",
                    "endpoint": base_url,
                    "method": "SPEC",
                    "description": f"{len(unsecured)} documented endpoint(s) declare no authentication requirement in the OpenAPI specification.",
                    "evidence": f"Examples: {sample}",
                    "remediation": "Define global or per-operation `security` schemes for all non-public endpoints and verify enforcement in middleware.",
                    "source": "openapi_static_audit",
                }
            )

    if "bola" in checks:
        bola_candidates = [e for e in endpoints if ID_PATH_PARAM_RE.search(e.get("path", ""))]
        if bola_candidates:
            missing_403 = [e for e in bola_candidates if "403" not in (e.get("responses") or [])]
            if missing_403:
                sample = ", ".join(f"{e['method']} {e['path']}" for e in missing_403[:5])
                findings.append(
                    {
                        "title": f"Potential BOLA Review Needed on {len(missing_403)} Identifier Endpoint(s)",
                        "category": "bola",
                        "severity": "medium",
                        "owasp_category": "API1:2023 Broken Object Level Authorization",
                        "cwe": "CWE-639",
                        "endpoint": base_url,
                        "method": "SPEC",
                        "description": "Endpoints accepting object IDs in the URL path do not document 403 Forbidden ownership checks.",
                        "evidence": f"Review targets: {sample}",
                        "remediation": "Enforce server-side object ownership checks comparing the authenticated user/tenant ID against the requested resource owner, and use non-sequential UUIDs where appropriate.",
                        "source": "openapi_static_audit",
                    }
                )

    if "sqli" in checks:
        param_ops = [
            e for e in endpoints
            if any(p.get("in") in ("query", "path") and p.get("type") == "string" for p in (e.get("parameters") or []))
            or e.get("has_request_body")
        ]
        if param_ops:
            sample = ", ".join(f"{e['method']} {e['path']}" for e in param_ops[:5])
            findings.append(
                {
                    "title": f"SQL Injection Input-Validation Review ({len(param_ops)} Endpoint(s))",
                    "category": "sqli",
                    "severity": "info",
                    "owasp_category": "API8:2023 / Injection Prevention",
                    "cwe": "CWE-89",
                    "endpoint": base_url,
                    "method": "SPEC",
                    "description": "These operations accept user-supplied string parameters or request bodies. Ensure strict schema validation and parameterized database queries.",
                    "evidence": f"Endpoints with user input: {sample}",
                    "remediation": "Use ORM query builders or prepared statements with bound parameters everywhere. Reject unexpected input types/lengths via Pydantic/JSON Schema validation.",
                    "source": "openapi_static_audit",
                }
            )

    if "xss" in checks:
        string_ops = [e for e in endpoints if e.get("parameters") or e.get("has_request_body")]
        if string_ops:
            findings.append(
                {
                    "title": "Output Encoding & Content-Type Review for User-Supplied Fields",
                    "category": "xss",
                    "severity": "info",
                    "owasp_category": "API8:2023 / Cross-Site Scripting Prevention",
                    "cwe": "CWE-79",
                    "endpoint": base_url,
                    "method": "SPEC",
                    "description": "Input-accepting API endpoints should never reflect unescaped user input in HTML contexts.",
                    "evidence": f"{len(string_ops)} endpoint(s) accept parameters or request bodies.",
                    "remediation": "Serve API data strictly as `application/json`, include `X-Content-Type-Options: nosniff`, and escape/sanitize any values rendered in browser UIs.",
                    "source": "openapi_static_audit",
                }
            )

    if "rate_limit" in checks:
        no_429 = [e for e in endpoints if "429" not in (e.get("responses") or [])]
        if no_429:
            findings.append(
                {
                    "title": f"Rate Limit Response (429) Not Documented on {len(no_429)} Endpoint(s)",
                    "category": "rate_limit",
                    "severity": "low",
                    "owasp_category": "API4:2023 Unrestricted Resource Consumption",
                    "cwe": "CWE-770",
                    "endpoint": base_url,
                    "method": "SPEC",
                    "description": "The OpenAPI spec does not define HTTP 429 Too Many Requests responses or throttling contracts.",
                    "evidence": f"{len(no_429)} of {len(endpoints)} operations lack a 429 response definition.",
                    "remediation": "Implement per-IP and per-user rate limiting at the API gateway or middleware and expose `RateLimit-*` / `Retry-After` headers.",
                    "source": "openapi_static_audit",
                }
            )

    return findings


def _build_auth_headers(auth_type: str, header_name: str, secret: Optional[str]) -> Dict[str, str]:
    if not secret or auth_type == "none":
        return {}
    if auth_type == "bearer":
        value = secret if secret.lower().startswith("bearer ") else f"Bearer {secret}"
        return {"Authorization": value}
    if auth_type == "api_key":
        return {header_name or "X-API-Key": secret}
    if auth_type == "basic":
        encoded = base64.b64encode(secret.encode("utf-8")).decode("utf-8")
        return {"Authorization": f"Basic {encoded}"}
    return {}


async def run_security_scan(
    api_doc: Dict[str, Any],
    checks: List[str],
    use_zap: bool = False,
    decrypted_secret: Optional[str] = None,
    sample_jwt: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute safe, non-destructive API security auditing checks."""
    settings = get_settings()
    url = str(api_doc["url"])
    method = str(api_doc.get("method", "GET")).upper()
    auth_cfg = api_doc.get("auth") or {}
    auth_type = auth_cfg.get("type", "none")
    header_name = auth_cfg.get("header_name", "Authorization")

    allowed, reason = validate_target_url(url)
    if not allowed:
        raise ValueError(reason)

    findings: List[Dict[str, Any]] = []
    checks_executed: List[str] = []
    probe_summary: Dict[str, Any] = {
        "target_url": url,
        "http_status": None,
        "response_time_ms": None,
        "https_enabled": url.lower().startswith("https://"),
        "zap_status": "skipped",
    }

    parsed = urlparse(url)

    # 1. Transport security check
    if "misconfig" in checks and parsed.scheme != "https":
        findings.append(
            {
                "title": "Unencrypted HTTP Transport Detected",
                "category": "misconfig",
                "severity": "high",
                "owasp_category": "API8:2023 Security Misconfiguration",
                "cwe": "CWE-319",
                "endpoint": url,
                "method": method,
                "description": "The API endpoint is configured over plaintext HTTP instead of HTTPS, exposing headers, credentials, and payloads to interception.",
                "evidence": f"Scheme: {parsed.scheme}",
                "remediation": "Enforce TLS 1.2+/1.3 for all API endpoints and redirect HTTP requests to HTTPS.",
                "source": "aegis_httpx_audit",
            }
        )

    # 2. HTTP Basic over HTTP
    if "auth" in checks and auth_type == "basic" and parsed.scheme != "https":
        findings.append(
            {
                "title": "HTTP Basic Authentication Over Plaintext HTTP",
                "category": "auth",
                "severity": "critical",
                "owasp_category": "API2:2023 Broken Authentication",
                "cwe": "CWE-523",
                "endpoint": url,
                "method": method,
                "description": "Basic credentials are only Base64-encoded and must never traverse unencrypted HTTP.",
                "evidence": "auth.type=basic with scheme=http",
                "remediation": "Enable HTTPS immediately and consider migrating to OAuth 2.0 / short-lived JWT tokens.",
                "source": "aegis_httpx_audit",
            }
        )

    # 3. Safe HTTPX Inspection (GET/HEAD/OPTIONS only for safety)
    timeout = httpx.Timeout(settings.scan_timeout_seconds)
    auth_headers = _build_auth_headers(auth_type, header_name, decrypted_secret)
    safe_headers = {"User-Agent": "AegisAPI-Security-Auditor/1.0 (Authorized-NonDestructive)"}

    unauth_resp: Optional[httpx.Response] = None
    auth_resp: Optional[httpx.Response] = None
    options_resp: Optional[httpx.Response] = None

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, verify=True) as client:
        start_t = time.monotonic()
        try:
            unauth_resp = await client.get(url, headers=safe_headers)
            probe_summary["response_time_ms"] = round((time.monotonic() - start_t) * 1000, 1)
            probe_summary["http_status"] = unauth_resp.status_code
        except httpx.ConnectError as exc:
            probe_summary["connection_error"] = f"Connection failed: {str(exc)[:180]}"
        except httpx.TimeoutException:
            probe_summary["connection_error"] = "Target request timed out."
        except httpx.HTTPError as exc:
            probe_summary["connection_error"] = f"HTTP error: {str(exc)[:180]}"

        if auth_headers and not probe_summary.get("connection_error"):
            try:
                auth_resp = await client.get(url, headers={**safe_headers, **auth_headers})
                probe_summary["auth_http_status"] = auth_resp.status_code
            except httpx.HTTPError:
                pass

        if "access_control" in checks and not probe_summary.get("connection_error"):
            try:
                options_resp = await client.options(
                    url,
                    headers={
                        **safe_headers,
                        "Origin": "https://aegis-cors-check.invalid",
                        "Access-Control-Request-Method": "GET",
                    },
                )
            except httpx.HTTPError:
                pass

    primary_resp = auth_resp or unauth_resp

    if primary_resp is not None:
        resp_headers = {k.lower(): v for k, v in primary_resp.headers.items()}
        body_preview = ""
        content_type = resp_headers.get("content-type", "")
        if "text" in content_type or "json" in content_type or "xml" in content_type or "html" in content_type:
            body_preview = primary_resp.text[:4000]

        # Security misconfiguration headers
        if "misconfig" in checks:
            checks_executed.append("misconfig")
            for h_name, title, sev, cwe, owasp, desc, rem in REQUIRED_SECURITY_HEADERS:
                if h_name == "strict-transport-security" and parsed.scheme != "https":
                    continue
                if h_name not in resp_headers:
                    findings.append(
                        {
                            "title": title,
                            "category": "misconfig",
                            "severity": sev,
                            "owasp_category": owasp,
                            "cwe": cwe,
                            "endpoint": url,
                            "method": "GET",
                            "description": desc,
                            "evidence": f"Header `{h_name}` absent in HTTP {primary_resp.status_code} response.",
                            "remediation": rem,
                            "source": "aegis_httpx_audit",
                        }
                    )

            for leak_header in ("server", "x-powered-by", "x-aspnet-version", "x-runtime"):
                val = resp_headers.get(leak_header)
                if val and any(ch.isdigit() for ch in val):
                    findings.append(
                        {
                            "title": f"Server Technology Version Disclosure ({leak_header})",
                            "category": "misconfig",
                            "severity": "low",
                            "owasp_category": "API8:2023 Security Misconfiguration",
                            "cwe": "CWE-200",
                            "endpoint": url,
                            "method": "GET",
                            "description": f"The `{leak_header}` header reveals implementation and version details that help attackers target known CVEs.",
                            "evidence": f"{leak_header}: {val[:120]}",
                            "remediation": f"Strip or obfuscate the `{leak_header}` header at your reverse proxy or application server.",
                            "source": "aegis_httpx_audit",
                        }
                    )

            # Insecure Set-Cookie flags
            set_cookies = primary_resp.headers.get_list("set-cookie")
            for cookie in set_cookies[:5]:
                c_low = cookie.lower()
                c_name = cookie.split("=", 1)[0].strip()
                missing_flags = []
                if parsed.scheme == "https" and "secure" not in c_low:
                    missing_flags.append("Secure")
                if "httponly" not in c_low:
                    missing_flags.append("HttpOnly")
                if "samesite" not in c_low:
                    missing_flags.append("SameSite")
                if missing_flags:
                    findings.append(
                        {
                            "title": f"Cookie Missing Security Attribute(s): {c_name}",
                            "category": "misconfig",
                            "severity": "medium",
                            "owasp_category": "API8:2023 Security Misconfiguration",
                            "cwe": "CWE-614",
                            "endpoint": url,
                            "method": "GET",
                            "description": f"Cookie `{c_name}` lacks recommended protection flags: {', '.join(missing_flags)}.",
                            "evidence": f"Missing: {', '.join(missing_flags)}",
                            "remediation": "Set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`) on all session/auth cookies.",
                            "source": "aegis_httpx_audit",
                        }
                    )

        # Authentication check
        if "auth" in checks:
            checks_executed.append("auth")
            if unauth_resp is not None and auth_type != "none" and 200 <= unauth_resp.status_code < 300:
                findings.append(
                    {
                        "title": "Configured-Auth Endpoint Accessible Without Credentials",
                        "category": "auth",
                        "severity": "high",
                        "owasp_category": "API2:2023 Broken Authentication",
                        "cwe": "CWE-306",
                        "endpoint": url,
                        "method": "GET",
                        "description": f"This API is configured with `{auth_type}` authentication, yet an unauthenticated GET returned HTTP {unauth_resp.status_code}.",
                        "evidence": f"Unauthenticated status: HTTP {unauth_resp.status_code}",
                        "remediation": "Confirm whether this route is intentionally public; otherwise enforce authentication middleware and return HTTP 401.",
                        "source": "aegis_httpx_audit",
                    }
                )
            elif unauth_resp is not None and unauth_resp.status_code == 401 and "www-authenticate" not in {k.lower() for k in unauth_resp.headers}:
                findings.append(
                    {
                        "title": "HTTP 401 Response Missing WWW-Authenticate Header",
                        "category": "auth",
                        "severity": "info",
                        "owasp_category": "API2:2023 Broken Authentication",
                        "cwe": "CWE-287",
                        "endpoint": url,
                        "method": "GET",
                        "description": "Per RFC 9110, 401 responses should include a `WWW-Authenticate` challenge header specifying the expected auth scheme.",
                        "evidence": "HTTP 401 without WWW-Authenticate",
                        "remediation": "Return `WWW-Authenticate: Bearer` (or the appropriate scheme) on 401 responses.",
                        "source": "aegis_httpx_audit",
                    }
                )

        # Access control & CORS
        if "access_control" in checks:
            checks_executed.append("access_control")
            acao = resp_headers.get("access-control-allow-origin", "")
            acac = resp_headers.get("access-control-allow-credentials", "").lower()
            opt_headers = {k.lower(): v for k, v in options_resp.headers.items()} if options_resp else {}
            opt_acao = opt_headers.get("access-control-allow-origin", acao)
            opt_acac = opt_headers.get("access-control-allow-credentials", acac).lower()

            if opt_acao == "*" and opt_acac == "true":
                findings.append(
                    {
                        "title": "Dangerous CORS Configuration (Wildcard Origin + Credentials)",
                        "category": "access_control",
                        "severity": "high",
                        "owasp_category": "API8:2023 Security Misconfiguration",
                        "cwe": "CWE-942",
                        "endpoint": url,
                        "method": "OPTIONS",
                        "description": "API responds with wildcard `Access-Control-Allow-Origin: *` alongside `Access-Control-Allow-Credentials: true`.",
                        "evidence": f"ACAO={opt_acao}, ACAC={opt_acac}",
                        "remediation": "Replace wildcard origin with an explicit allow-list of trusted frontend origins.",
                        "source": "aegis_httpx_audit",
                    }
                )
            elif opt_acao == "https://aegis-cors-check.invalid":
                findings.append(
                    {
                        "title": "Permissive CORS Origin Reflection Detected",
                        "category": "access_control",
                        "severity": "high" if opt_acac == "true" else "medium",
                        "owasp_category": "API8:2023 Security Misconfiguration",
                        "cwe": "CWE-942",
                        "endpoint": url,
                        "method": "OPTIONS",
                        "description": "The API reflected an arbitrary Origin header back in `Access-Control-Allow-Origin`, allowing cross-origin requests from untrusted sites.",
                        "evidence": f"Reflected Origin: {opt_acao} (credentials={opt_acac or 'false'})",
                        "remediation": "Validate incoming Origin headers strictly against an explicit server-side allow-list.",
                        "source": "aegis_httpx_audit",
                    }
                )
            elif acao == "*":
                findings.append(
                    {
                        "title": "Overly Broad CORS Policy (Access-Control-Allow-Origin: *)",
                        "category": "access_control",
                        "severity": "low",
                        "owasp_category": "API8:2023 Security Misconfiguration",
                        "cwe": "CWE-942",
                        "endpoint": url,
                        "method": "GET",
                        "description": "All web origins are permitted to read responses from this endpoint.",
                        "evidence": "Access-Control-Allow-Origin: *",
                        "remediation": "Restrict CORS origins to known client applications unless this API is intentionally public.",
                        "source": "aegis_httpx_audit",
                    }
                )

            allow_hdr = opt_headers.get("allow", "") or resp_headers.get("allow", "")
            if allow_hdr:
                enabled_methods = {m.strip().upper() for m in allow_hdr.split(",")}
                risky = enabled_methods.intersection(RISKY_HTTP_METHODS)
                if risky:
                    findings.append(
                        {
                            "title": f"Risky HTTP Method(s) Advertised: {', '.join(sorted(risky))}",
                            "category": "access_control",
                            "severity": "medium",
                            "owasp_category": "API8:2023 Security Misconfiguration",
                            "cwe": "CWE-749",
                            "endpoint": url,
                            "method": "OPTIONS",
                            "description": "TRACE/TRACK methods can enable cross-site tracing or debugging exposure.",
                            "evidence": f"Allow: {allow_hdr}",
                            "remediation": "Disable TRACE/TRACK methods at the web server or gateway.",
                            "source": "aegis_httpx_audit",
                        }
                    )

        # Rate limiting check (non-destructive header inspection)
        if "rate_limit" in checks:
            checks_executed.append("rate_limit")
            rl_headers = [
                k for k in resp_headers
                if "ratelimit" in k or k == "retry-after" or "rate-limit" in k
            ]
            if not rl_headers:
                findings.append(
                    {
                        "title": "No Rate-Limiting Headers Detected",
                        "category": "rate_limit",
                        "severity": "medium",
                        "owasp_category": "API4:2023 Unrestricted Resource Consumption",
                        "cwe": "CWE-770",
                        "endpoint": url,
                        "method": "GET",
                        "description": "Standard rate-limiting headers (`RateLimit-*`, `X-RateLimit-*`, or `Retry-After`) were absent. No flood test was performed.",
                        "evidence": f"Checked response headers from HTTP {primary_resp.status_code}",
                        "remediation": "Enforce server-side rate limits (per IP/user/token) and emit standard RateLimit headers with HTTP 429 on threshold breach.",
                        "source": "aegis_httpx_audit",
                    }
                )

        # Safe error/stack trace disclosure check (passive SQLi hygiene)
        if "sqli" in checks:
            checks_executed.append("sqli")
            if body_preview:
                for pattern, err_title in ERROR_SIGNATURE_PATTERNS:
                    if re.search(pattern, body_preview, re.IGNORECASE):
                        findings.append(
                            {
                                "title": err_title,
                                "category": "sqli",
                                "severity": "high",
                                "owasp_category": "API8:2023 Security Misconfiguration",
                                "cwe": "CWE-209",
                                "endpoint": url,
                                "method": "GET",
                                "description": "Response body appears to leak internal runtime or database error messages, which assists injection discovery.",
                                "evidence": "Matched known error/traceback signature in response body.",
                                "remediation": "Disable debug mode in production, return generic error payloads, and log detailed errors server-side only.",
                                "source": "aegis_httpx_audit",
                            }
                        )
                        break

        # Safe XSS MIME-type hygiene check
        if "xss" in checks:
            checks_executed.append("xss")
            if "text/html" in content_type.lower() and "x-content-type-options" not in resp_headers:
                findings.append(
                    {
                        "title": "HTML Response Returned Without Anti-Sniffing or CSP Protection",
                        "category": "xss",
                        "severity": "medium",
                        "owasp_category": "API8:2023 / Cross-Site Scripting",
                        "cwe": "CWE-79",
                        "endpoint": url,
                        "method": "GET",
                        "description": "The endpoint returns `text/html` without `X-Content-Type-Options: nosniff` or Content-Security-Policy.",
                        "evidence": f"Content-Type: {content_type[:100]}",
                        "remediation": "Return `application/json` for API responses or enforce strict CSP and HTML output escaping.",
                        "source": "aegis_httpx_audit",
                    }
                )

    # 4. JWT security checks (sample token or configured bearer token)
    if "jwt" in checks:
        jwt_candidate = sample_jwt or (
            decrypted_secret if auth_type == "bearer" and decrypted_secret and decrypted_secret.count(".") == 2 else None
        )
        if jwt_candidate:
            checks_executed.append("jwt")
            findings.extend(audit_jwt_token(jwt_candidate, url, method))

    # 5. OpenAPI static security audit
    openapi_data = api_doc.get("openapi")
    if openapi_data and isinstance(openapi_data, dict):
        if "bola" in checks and "bola" not in checks_executed:
            checks_executed.append("bola")
        findings.extend(audit_openapi_spec(openapi_data, url, checks))
    elif "bola" in checks and ID_PATH_PARAM_RE.search(url):
        checks_executed.append("bola")
        findings.append(
            {
                "title": "Identifier-Based URL Pattern — Manual BOLA Verification Recommended",
                "category": "bola",
                "severity": "info",
                "owasp_category": "API1:2023 Broken Object Level Authorization",
                "cwe": "CWE-639",
                "endpoint": url,
                "method": method,
                "description": "The target URL appears to reference an object identifier. Automated non-destructive checks cannot prove tenant ownership enforcement without dual test accounts.",
                "evidence": f"URL pattern: {url}",
                "remediation": "Verify in integration tests that User A receives HTTP 403/404 when requesting User B's resource IDs.",
                "source": "aegis_static_audit",
            }
        )

    # 6. Optional OWASP ZAP passive scan integration
    if use_zap:
        zap_client = ZapClient()
        zap_result = await zap_client.passive_scan_and_collect_alerts(url)
        probe_summary["zap_status"] = zap_result["status"]
        probe_summary["zap_message"] = zap_result["message"]
        if zap_result["findings"]:
            findings.extend(zap_result["findings"])
            checks_executed.append("owasp_zap")

    # Compute severity counts & risk score (0–100)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    raw_score = 0
    for f in findings:
        sev = f.get("severity", "info")
        if sev not in counts:
            sev = "info"
            f["severity"] = "info"
        counts[sev] += 1
        raw_score += SEVERITY_SCORE.get(sev, 0)

    risk_score = min(100, raw_score)
    if counts["critical"] > 0:
        security_grade = "F"
    elif counts["high"] >= 2 or risk_score >= 50:
        security_grade = "D"
    elif counts["high"] == 1 or risk_score >= 25:
        security_grade = "C"
    elif counts["medium"] >= 1:
        security_grade = "B"
    else:
        security_grade = "A"

    return {
        "completed_at": datetime.now(timezone.utc),
        "checks_executed": sorted(set(checks_executed)),
        "probe_summary": probe_summary,
        "findings": findings,
        "severity_counts": counts,
        "total_findings": len(findings),
        "risk_score": risk_score,
        "security_grade": security_grade,
    }
