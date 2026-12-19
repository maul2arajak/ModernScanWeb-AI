"""Fase 1: modul pemeriksaan bawaan (tanpa tool eksternal)."""

from engine.checks import (
    check_api_security,
    check_cloaking_googlebot,
    check_compliance_indicators,
    check_cors_methods,
    check_crawler,
    check_dnssec_caa,
    check_email_dns,
    check_error_handling,
    check_external_content,
    check_forms_mixed_ratelimit,
    check_google_dork_exposure,
    check_http_basics,
    check_js_secrets,
    check_policy_hygiene,
    check_search_exposure,
    check_sensitive_paths,
    check_software_versions,
    check_ssl_tls,
)
from engine.laporan import Color


def _siapkan_login(args):
    """Data login crawler bila lengkap dan diizinkan, selain itu None dengan peringatan yang jelas."""
    if args.login_url and args.login_user and args.login_pass:
        if args.authorized:
            return {"url": args.login_url, "username": args.login_user, "password": args.login_pass}
        print(f"{Color.YELLOW}[!] Login terautentikasi dilewati: tambahkan --authorized untuk mengonfirmasi akun & target milik Anda.{Color.RESET}")
    elif args.login_url:
        print(f"{Color.YELLOW}[!] --login-url butuh --login-user dan --login-pass (atau env MODERNSCAN_LOGIN_USER/PASS).{Color.RESET}")
    return None


def build_builtin_tasks(args, host, base_url, scheme, port, custom_headers, awal=()):
    t = args.timeout
    tasks = [
        ("headers", lambda: check_http_basics(host, base_url, timeout=t, custom_headers=custom_headers)),
        ("ssl", lambda: check_ssl_tls(host, port, scheme, timeout=t)),
        ("cors", lambda: check_cors_methods(base_url, timeout=t, custom_headers=custom_headers)),
        ("paths", lambda: check_sensitive_paths(base_url, timeout=min(t, 8), custom_headers=custom_headers)),
        ("api_security", lambda: check_api_security(base_url, timeout=min(t, 8), custom_headers=custom_headers)),
        ("js_secrets", lambda: check_js_secrets(base_url, timeout=min(t, 8), custom_headers=custom_headers)),
        ("policy_hygiene", lambda: check_policy_hygiene(host, base_url, timeout=min(t, 8), custom_headers=custom_headers, check_dns=not args.no_dns)),
        ("software", lambda: check_software_versions(host, base_url, timeout=t, custom_headers=custom_headers)),
        ("external", lambda: check_external_content(host, base_url, timeout=t, custom_headers=custom_headers)),
        ("forms", lambda: check_forms_mixed_ratelimit(base_url, timeout=t, custom_headers=custom_headers)),
        ("errors", lambda: check_error_handling(base_url, timeout=t, custom_headers=custom_headers)),
        ("compliance", lambda: check_compliance_indicators(base_url, scheme, timeout=t, custom_headers=custom_headers)),
        ("cloaking", lambda: check_cloaking_googlebot(base_url, timeout=t, custom_headers=custom_headers)),
        ("seo", lambda: check_search_exposure(base_url, timeout=t, custom_headers=custom_headers)),
        ("dork", lambda: check_google_dork_exposure(host, base_url, timeout=min(t, 8), custom_headers=custom_headers)),
    ]
    if not args.no_crawl:
        login = _siapkan_login(args)
        tasks.append(("crawler", lambda: check_crawler(host, base_url, timeout=min(t, 8), custom_headers=custom_headers,
                                                       max_pages=args.crawl_pages, max_depth=args.crawl_depth, login=login,
                                                       awal=awal, batas_detik=args.crawl_time)))
    if not args.no_dns:
        tasks.append(("dns", lambda: check_email_dns(host)))
        tasks.append(("dnssec", lambda: check_dnssec_caa(host)))
    return tasks
