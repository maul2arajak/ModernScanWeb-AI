"""Pemeriksaan keamanan API modern: GraphQL introspection/batching, OpenAPI/Swagger terbuka, dan analisis JWT pasif."""

import base64
import json
import re
import time
from urllib.parse import urljoin

from engine.http_client import fetch_url, mk, result

M_API_SEC = "API Security (JWT/GraphQL/OpenAPI)"

_GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql")
_OPENAPI_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/swagger-ui.html",
    "/docs",
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b")
_SENSITIVE_CLAIMS = {"password", "passwd", "pwd", "secret", "private_key", "api_key", "credit_card", "ssn"}


def _b64url_json(part: str) -> dict | None:
    try:
        padded = part + "=" * (-len(part) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def analyze_jwt(token: str, source: str = "header") -> list[dict]:
    """Analisis pasif satu token JWT tanpa memverifikasi signature ke server."""
    parts = token.split(".")
    if len(parts) != 3:
        return []
    header = _b64url_json(parts[0])
    payload = _b64url_json(parts[1])
    if not header or not payload:
        return []

    findings = []
    alg = str(header.get("alg", "")).strip()
    if alg.lower() == "none" or not parts[2]:
        findings.append(mk(
            "CRITICAL",
            M_API_SEC,
            f"JWT menggunakan algoritma tanpa tanda tangan (alg={alg or 'kosong'}) pada {source} [CWE-345]",
            "Tolak tegas alg='none' di server dan wajibkan algoritma asimetris (RS256/ES256) atau HS256 dengan secret kuat.",
        ))

    if "exp" not in payload:
        findings.append(mk(
            "MEDIUM",
            M_API_SEC,
            f"JWT pada {source} tidak memiliki klaim kedaluwarsa (exp) [CWE-613]",
            "Selalu tetapkan klaim exp singkat (mis. 15–60 menit) dan gunakan refresh token terpisah.",
        ))

    leaked = sorted(k for k in payload.keys() if str(k).lower() in _SENSITIVE_CLAIMS)
    if leaked:
        findings.append(mk(
            "HIGH",
            M_API_SEC,
            f"JWT pada {source} mengandung klaim sensitif ({', '.join(leaked)}) yang mudah didekode Base64 [CWE-200]",
            "Jangan simpan rahasia/password/data sensitif di payload JWT; simpan hanya identifier non-sensitif.",
        ))

    return findings


def _check_graphql(base_url: str, timeout: int, custom_headers: dict | None) -> tuple[list[str], list[dict]]:
    lines = ["[GraphQL Security Check]"]
    findings = []
    found_any = False

    introspection_body = json.dumps({"query": "{ __schema { queryType { name } } }"}).encode("utf-8")
    batch_body = json.dumps([
        {"query": "{ __typename }"},
        {"query": "{ __typename }"},
    ]).encode("utf-8")

    for path in _GRAPHQL_PATHS:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        headers = {**(custom_headers or {}), "Content-Type": "application/json", "Accept": "application/json"}
        try:
            resp = fetch_url(url, timeout=timeout, headers=headers, method="POST", data=introspection_body)
        except Exception:
            continue

        if resp.status == 200 and '"__schema"' in resp.body:
            found_any = True
            lines.append(f"  [WARN] GraphQL Introspection aktif di {path}")
            findings.append(mk(
                "MEDIUM",
                M_API_SEC,
                f"GraphQL Introspection terbuka di {path} [CWE-200]",
                "Nonaktifkan GraphQL introspection di lingkungan produksi agar skema API internal tidak mudah dipetakan.",
            ))

            # Cek query batching pada endpoint yang sama
            try:
                batch_resp = fetch_url(url, timeout=timeout, headers=headers, method="POST", data=batch_body)
                if batch_resp.status == 200 and batch_resp.body.lstrip().startswith("[") and "__typename" in batch_resp.body:
                    lines.append(f"  [INFO] GraphQL Query Batching diterima di {path}")
                    findings.append(mk(
                        "LOW",
                        M_API_SEC,
                        f"GraphQL menerima array query batching di {path} (rawan brute-force/DoS jika tanpa batas) [CWE-770]",
                        "Batasi jumlah query per batch, terapkan depth/complexity limit, dan rate limiting per operasi.",
                    ))
            except Exception:
                pass
            break

    if not found_any:
        lines.append("  [OK]   Tidak ditemukan endpoint GraphQL dengan introspection terbuka.")
    return lines, findings


def _check_openapi(base_url: str, timeout: int, custom_headers: dict | None) -> tuple[list[str], list[dict]]:
    lines = ["", "[OpenAPI / Swagger Exposure Check]"]
    findings = []
    exposed = []

    for path in _OPENAPI_PATHS:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            resp = fetch_url(url, timeout=timeout, headers=custom_headers, follow_redirects=False)
        except Exception:
            continue

        if resp.status != 200:
            continue
        body_low = resp.body[:4000].lower()
        is_spec = ('"openapi"' in body_low or '"swagger"' in body_low) and '"paths"' in body_low
        is_ui = "swagger-ui" in body_low or "redoc" in body_low or "fastapi" in body_low and "openapi.json" in body_low
        if is_spec or is_ui:
            exposed.append(path)
            lines.append(f"  [INFO] Dokumentasi API terbuka di {path}")

    if exposed:
        findings.append(mk(
            "LOW",
            M_API_SEC,
            f"Dokumentasi OpenAPI/Swagger dapat diakses publik: {', '.join(exposed[:4])} [CWE-200]",
            "Batasi akses dokumentasi API hanya untuk jaringan internal atau nonaktifkan di produksi jika tidak diperlukan.",
        ))
    else:
        lines.append("  [OK]   Tidak ada spesifikasi OpenAPI/Swagger publik yang terdeteksi.")
    return lines, findings


def _check_jwt_passive(base_url: str, timeout: int, custom_headers: dict | None) -> tuple[list[str], list[dict]]:
    lines = ["", "[JWT Security Check (Pasif)]"]
    findings = []
    seen = set()

    # 1. Periksa JWT pada custom_headers yang diberikan pengguna (authenticated scan)
    for k, v in (custom_headers or {}).items():
        for tok in _JWT_RE.findall(str(v)):
            if tok not in seen:
                seen.add(tok)
                findings.extend(analyze_jwt(tok, source=f"request header {k}"))

    # 2. Periksa JWT pada header Set-Cookie / respons halaman utama
    try:
        resp = fetch_url(base_url, timeout=timeout, headers=custom_headers)
        set_cookies = resp.headers.get_all("Set-Cookie") if hasattr(resp.headers, "get_all") else []
        for sc in set_cookies or []:
            for tok in _JWT_RE.findall(sc):
                if tok not in seen:
                    seen.add(tok)
                    findings.extend(analyze_jwt(tok, source="Set-Cookie"))
    except Exception:
        pass

    if not seen:
        lines.append("  [INFO] Tidak ada token JWT yang teramati secara pasif.")
    elif not findings:
        lines.append(f"  [OK]   {len(seen)} token JWT diperiksa tanpa kelemahan dasar (alg/exp/klaim sensitif).")
    else:
        lines.append(f"  [WARN] Ditemukan {len(findings)} isu keamanan pada {len(seen)} token JWT.")
    return lines, findings


def check_api_security(base_url: str, timeout: int = 8, custom_headers=None):
    """Jalankan pemeriksaan keamanan API bawaan: GraphQL, OpenAPI/Swagger, dan JWT pasif."""
    t0 = time.time()
    try:
        lines, findings = [], []
        for fn in (_check_graphql, _check_openapi, _check_jwt_passive):
            part_lines, part_findings = fn(base_url, timeout, custom_headers)
            lines.extend(part_lines)
            findings.extend(part_findings)
        return result(M_API_SEC, "OK", t0, "\n".join(lines), findings)
    except Exception as exc:
        return result(M_API_SEC, "ERROR", t0, f"[API Security] Error: {exc}")
