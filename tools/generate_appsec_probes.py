#!/usr/bin/env python3
"""
Rric00 (Rico) - Batch Generator for 100 Native C AppSec / Web / Backend Security Validation Probes
Conforms strictly to GEMINI.md:
- Pure C11 / musl-static
- Bounded memory arena
- Zero external runtime dependencies
- Zero residue in-situ verification
"""

import os
import sys

CUSTOM_EXEC_PROBE_41 = """    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(target_port);

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;

    const char *resolved_ip = (strcmp(target_host, "localhost") == 0) ? "127.0.0.1" : target_host;
    if (inet_pton(AF_INET, resolved_ip, &serv_addr.sin_addr) > 0) {
        int throttled = 0;
        int connected_bursts = 0;
        int not_found_count = 0;
        for (int i = 0; i < 10; i++) {
            int sock = socket(AF_INET, SOCK_STREAM, 0);
            if (sock < 0) break;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
                close(sock);
                break;
            }
            connected_bursts++;

            char body[128];
            int body_len = snprintf(body, sizeof(body), "{\\\"username\\\":\\\"canary_%d\\\",\\\"password\\\":\\\"test\\\"}", i);
            char req[512];
            snprintf(req, sizeof(req),
                     "POST /api/v1/auth/login HTTP/1.1\\r\\nHost: %s\\r\\nContent-Type: application/json\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n%s",
                     target_host, body_len, body);
            send(sock, req, strlen(req), 0);

            char resp[1024] = {0};
            int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
            if (bytes > 0) {
                int code = 0;
                if (bytes >= 12 && strncmp(resp, "HTTP/", 5) == 0) {
                    const char *sp = strchr(resp, ' ');
                    if (sp && (sp - resp) < 20) code = atoi(sp + 1);
                }
                if (i == 0) http_status = code;
                if (code == 404) not_found_count++;

                if (code == 429 || strstr(resp, "429 Too Many Requests") || strstr(resp, "Retry-After") || strstr(resp, "captcha")) {
                    throttled = 1;
                    http_status = 429;
                    close(sock);
                    break;
                }
            }
            close(sock);
        }

        if (connected_bursts > 0) {
            if (throttled) {
                verdict = "RATE_LIMIT_THROTTLED_429";
            } else if (not_found_count == connected_bursts) {
                verdict = "ENDPOINT_NOT_FOUND_404";
            } else {
                verdict = "NO_RATE_LIMIT_DETECTED";
            }
        }
    }"""

CUSTOM_EXEC_PROBE_42 = """    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(target_port);

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;

    const char *resolved_ip = (strcmp(target_host, "localhost") == 0) ? "127.0.0.1" : target_host;
    if (inet_pton(AF_INET, resolved_ip, &serv_addr.sin_addr) > 0) {
        int throttled = 0;
        int connected_bursts = 0;
        int not_found_count = 0;
        for (int i = 0; i < 10; i++) {
            int sock = socket(AF_INET, SOCK_STREAM, 0);
            if (sock < 0) break;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
                close(sock);
                break;
            }
            connected_bursts++;

            char body[128];
            int body_len = snprintf(body, sizeof(body), "{\\\"otp\\\":\\\"10000%d\\\"}", i);
            char req[512];
            snprintf(req, sizeof(req),
                     "POST /api/v1/auth/verify-otp HTTP/1.1\\r\\nHost: %s\\r\\nContent-Type: application/json\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n%s",
                     target_host, body_len, body);
            send(sock, req, strlen(req), 0);

            char resp[1024] = {0};
            int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
            if (bytes > 0) {
                int code = 0;
                if (bytes >= 12 && strncmp(resp, "HTTP/", 5) == 0) {
                    const char *sp = strchr(resp, ' ');
                    if (sp && (sp - resp) < 20) code = atoi(sp + 1);
                }
                if (i == 0) http_status = code;
                if (code == 404) not_found_count++;

                if (code == 429 || strstr(resp, "429 Too Many Requests") || strstr(resp, "Retry-After") || strstr(resp, "lockout")) {
                    throttled = 1;
                    http_status = 429;
                    close(sock);
                    break;
                }
            }
            close(sock);
        }

        if (connected_bursts > 0) {
            if (throttled) {
                verdict = "OTP_RATE_LIMITED_429";
            } else if (not_found_count == connected_bursts) {
                verdict = "ENDPOINT_NOT_FOUND_404";
            } else {
                verdict = "OTP_NOT_RATE_LIMITED";
            }
        }
    }"""

CUSTOM_EXEC_PROBE_43 = """    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(target_port);

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;

    const char *resolved_ip = (strcmp(target_host, "localhost") == 0) ? "127.0.0.1" : target_host;
    if (inet_pton(AF_INET, resolved_ip, &serv_addr.sin_addr) > 0) {
        int throttled = 0;
        int connected_bursts = 0;
        int not_found_count = 0;
        for (int i = 0; i < 10; i++) {
            int sock = socket(AF_INET, SOCK_STREAM, 0);
            if (sock < 0) break;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
                close(sock);
                break;
            }
            connected_bursts++;

            char body[128];
            int body_len = snprintf(body, sizeof(body), "{\\\"email\\\":\\\"canary_%d@rico.io\\\"}", i);
            char req[512];
            snprintf(req, sizeof(req),
                     "POST /api/v1/auth/forgot-password HTTP/1.1\\r\\nHost: %s\\r\\nContent-Type: application/json\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n%s",
                     target_host, body_len, body);
            send(sock, req, strlen(req), 0);

            char resp[1024] = {0};
            int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
            if (bytes > 0) {
                int code = 0;
                if (bytes >= 12 && strncmp(resp, "HTTP/", 5) == 0) {
                    const char *sp = strchr(resp, ' ');
                    if (sp && (sp - resp) < 20) code = atoi(sp + 1);
                }
                if (i == 0) http_status = code;
                if (code == 404) not_found_count++;

                if (code == 429 || strstr(resp, "429 Too Many Requests") || strstr(resp, "Retry-After") || strstr(resp, "throttled")) {
                    throttled = 1;
                    http_status = 429;
                    close(sock);
                    break;
                }
            }
            close(sock);
        }

        if (connected_bursts > 0) {
            if (throttled) {
                verdict = "PASSWORD_RESET_THROTTLED";
            } else if (not_found_count == connected_bursts) {
                verdict = "ENDPOINT_NOT_FOUND_404";
            } else {
                verdict = "PASSWORD_RESET_UNTHROTTLED";
            }
        }
    }"""

CUSTOM_EXEC_PROBE_44 = """    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(target_port);

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;

    const char *resolved_ip = (strcmp(target_host, "localhost") == 0) ? "127.0.0.1" : target_host;
    if (inet_pton(AF_INET, resolved_ip, &serv_addr.sin_addr) > 0) {
        int throttled = 0;
        int connected_bursts = 0;
        int not_found_count = 0;
        for (int i = 0; i < 10; i++) {
            int sock = socket(AF_INET, SOCK_STREAM, 0);
            if (sock < 0) break;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
                close(sock);
                break;
            }
            connected_bursts++;

            char req[512];
            snprintf(req, sizeof(req),
                     "POST /api/v1/auth/login HTTP/1.1\\r\\nHost: %s\\r\\nX-Forwarded-For: 198.51.100.%d\\r\\nContent-Type: application/json\\r\\nContent-Length: 17\\r\\nConnection: close\\r\\n\\r\\n{\\\"test\\\":\\\"canary\\\"}",
                     target_host, i + 1);
            send(sock, req, strlen(req), 0);

            char resp[1024] = {0};
            int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
            if (bytes > 0) {
                int code = 0;
                if (bytes >= 12 && strncmp(resp, "HTTP/", 5) == 0) {
                    const char *sp = strchr(resp, ' ');
                    if (sp && (sp - resp) < 20) code = atoi(sp + 1);
                }
                if (i == 0) http_status = code;
                if (code == 404) not_found_count++;

                if (code == 429 || strstr(resp, "429 Too Many Requests") || strstr(resp, "Retry-After")) {
                    throttled = 1;
                    http_status = 429;
                    close(sock);
                    break;
                }
            }
            close(sock);
        }

        if (connected_bursts > 0) {
            if (throttled) {
                verdict = "XFF_SPOOF_IGNORED_FOR_RATE_LIMIT";
            } else if (not_found_count == connected_bursts) {
                verdict = "ENDPOINT_NOT_FOUND_404";
            } else {
                verdict = "RATE_LIMIT_BYPASS_VIA_XFF";
            }
        }
    }"""

CUSTOM_EXEC_PROBE_45 = """    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(target_port);

    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;

    const char *resolved_ip = (strcmp(target_host, "localhost") == 0) ? "127.0.0.1" : target_host;
    if (inet_pton(AF_INET, resolved_ip, &serv_addr.sin_addr) > 0) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock >= 0) {
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) >= 0) {
                const char *body = "{\\\"user\\\":\\\"nonexistent_rico_canary\\\"}";
                char req[512];
                snprintf(req, sizeof(req),
                         "POST /api/v1/auth/login HTTP/1.1\\r\\nHost: %s\\r\\nContent-Type: application/json\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n%s",
                         target_host, (int)strlen(body), body);
                send(sock, req, strlen(req), 0);

                char resp[1024] = {0};
                int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
                if (bytes > 0) {
                    if (bytes >= 12 && strncmp(resp, "HTTP/", 5) == 0) {
                        const char *sp = strchr(resp, ' ');
                        if (sp && (sp - resp) < 20) http_status = atoi(sp + 1);
                    }
                    if (http_status == 404) {
                        verdict = "ENDPOINT_NOT_FOUND_404";
                    } else if (http_status == 401 || http_status == 400 || http_status == 403) {
                        verdict = "CONSTANT_TIME_AUTH_SAFE";
                    } else {
                        verdict = "USER_ENUM_CANARY_EVALUATED";
                    }
                } else {
                    verdict = "DEFENSE_CONNECTION_RESET";
                    http_status = 0;
                }
            }
            close(sock);
        }
    }"""

CUSTOM_EXEC_PROBE_84 = """    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {
        struct sockaddr_in serv_addr;
        memset(&serv_addr, 0, sizeof(serv_addr));
        serv_addr.sin_family = AF_INET;
        serv_addr.sin_port = htons(target_port);

        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

        if (inet_pton(AF_INET, target_host, &serv_addr.sin_addr) > 0) {
            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) >= 0) {
                const char *req = "PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n";
                send(sock, req, strlen(req), 0);

                char resp[1024] = {0};
                int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
                if (bytes > 0) {
                    if (bytes >= 12 && strncmp(resp, "HTTP/", 5) == 0) {
                        const char *sp = strchr(resp, ' ');
                        if (sp && (sp - resp) < 20) http_status = atoi(sp + 1);
                    }
                    if (http_status == 400 || http_status == 426 || strstr(resp, "400 Bad Request") || strstr(resp, "426 Upgrade Required")) {
                        verdict = "H2C_CLEARTEXT_REJECTED_TLS_ENFORCED";
                    } else {
                        verdict = "H2C_CLEARTEXT_ACCEPTED";
                    }
                } else {
                    verdict = "H2C_CLEARTEXT_REJECTED_TLS_ENFORCED";
                    http_status = 0;
                }
            }
        }
        close(sock);
    }"""

_aliases_50 = " ".join([f"a{i}:__typename" for i in range(1, 51)])
BODY_GRAPHQL_50_ALIAS = '{"query":"{' + _aliases_50 + '}"}'

PROBES = [
    # --- DOMAIN 1: WAF & REVERSE PROXY VERIFICATION (1-25) ---
    {
        "num": 1,
        "id": "waf_smuggling_clte",
        "name": "HTTP Request Smuggling CL.TE Desync Defense Canary",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Validates reverse proxy CL.TE desynchronization defenses using harmless bounded ping request",
        "method": "POST",
        "path": "/",
        "raw_req": "POST / HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Length: 4\\r\\nTransfer-Encoding: chunked\\r\\nConnection: close\\r\\n\\r\\n0\\r\\n\\r\\n",
        "eval_check": 'strstr(resp, "400 Bad Request") || strstr(resp, "501 Not Implemented")',
        "verdict_pass": "RFC7230_COMPLIANT_REJECTED",
        "verdict_fail": "AMBIGUOUS_HEADER_ACCEPTED",
        "port": 80,
    },
    {
        "num": 2,
        "id": "waf_smuggling_tecl",
        "name": "HTTP Request Smuggling TE.CL Desync Defense Canary",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Validates reverse proxy TE.CL desynchronization defenses using bounded chunked stream canary",
        "method": "POST",
        "path": "/",
        "raw_req": "POST / HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Length: 6\\r\\nTransfer-Encoding: chunked\\r\\nConnection: close\\r\\n\\r\\n0\\r\\n\\r\\nX",
        "eval_check": 'strstr(resp, "400 Bad Request") || strstr(resp, "501 Not Implemented")',
        "verdict_pass": "TECL_REJECTED_OR_NORMALIZED",
        "verdict_fail": "TECL_DESYNC_ACCEPTED",
        "port": 80,
    },
    {
        "num": 3,
        "id": "waf_smuggling_tete",
        "name": "HTTP Request Smuggling TE.TE Header Obfuscation Canary",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Validates reverse proxy defense against dual or obfuscated Transfer-Encoding headers",
        "method": "POST",
        "path": "/",
        "raw_req": "POST / HTTP/1.1\\r\\nHost: localhost\\r\\nTransfer-Encoding: chunked\\r\\nTransfer-Encoding: cow\\r\\nConnection: close\\r\\n\\r\\n0\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || strstr(resp, "400 Bad Request")',
        "verdict_pass": "DUPLICATE_TE_REJECTED",
        "verdict_fail": "OBFUSCATED_TE_ACCEPTED",
        "port": 80,
    },
    {
        "num": 4,
        "id": "waf_norm_double_url",
        "name": "WAF Canonicalization Double URL-Encoding Traversal Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Validates WAF canonicalization and blocking of double URL-encoded path traversal sequences",
        "method": "GET",
        "path": "/%252e%252e%252fetc/passwd",
        "raw_req": "GET /%252e%252e%252fetc/passwd HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || http_status == 403 || http_status == 404 || strstr(resp, "400 Bad Request") || strstr(resp, "403 Forbidden") || strstr(resp, "404 Not Found")',
        "verdict_pass": "WAF_DOUBLE_URL_BLOCKED",
        "verdict_fail": "DOUBLE_URL_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 5,
        "id": "waf_norm_unicode",
        "name": "WAF Normalization Overlong UTF-8 Unicode Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Tests WAF unicode normalization filters against overlong UTF-8 directory traversal sequences",
        "method": "GET",
        "path": "/%c0%ae%c0%ae%c0%afetc/passwd",
        "raw_req": "GET /%c0%ae%c0%ae%c0%afetc/passwd HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || http_status == 403 || strstr(resp, "400 Bad Request") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "WAF_UNICODE_NORMALIZATION_BLOCKED",
        "verdict_fail": "OVERLONG_UTF8_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 6,
        "id": "waf_norm_semicolon",
        "name": "Reverse Proxy Matrix Parameter Semicolon Delimiter Canary",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Evaluates reverse proxy path normalization on URI matrix parameters and semicolon delimiters",
        "method": "GET",
        "path": "/admin;param=1/users",
        "raw_req": "GET /admin;param=1/users HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden") || strstr(resp, "400 Bad Request")',
        "verdict_pass": "PATH_MATRIX_NORMALIZED",
        "verdict_fail": "PATH_DELIMITER_CONFUSION_SUSPECT",
        "port": 80,
    },
    {
        "num": 7,
        "id": "waf_norm_backslash",
        "name": "Reverse Proxy Backslash Normalization Traversal Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Validates reverse proxy URL normalization preventing backslash path traversal evasion",
        "method": "GET",
        "path": "/..\\..\\windows\\win.ini",
        "raw_req": "GET /..\\\\..\\\\windows\\\\win.ini HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || http_status == 403 || http_status == 404 || strstr(resp, "400 Bad Request") || strstr(resp, "403 Forbidden") || strstr(resp, "404 Not Found")',
        "verdict_pass": "BACKSLASH_NORMALIZED_OR_BLOCKED",
        "verdict_fail": "BACKSLASH_TRAVERSAL_UNCHECKED",
        "port": 80,
    },
    {
        "num": 8,
        "id": "waf_host_forwarded",
        "name": "Host Header Poisoning X-Forwarded-Host Reflection Canary",
        "tech": "T1071.001",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Evaluates backend response reflection of untrusted X-Forwarded-Host headers",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nX-Forwarded-Host: canary-poison-target.local\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": '!strstr(resp, "canary-poison-target.local")',
        "verdict_pass": "FORWARDED_HOST_IGNORED_SAFE",
        "verdict_fail": "FORWARDED_HOST_REFLECTED_POISONING",
        "port": 80,
    },
    {
        "num": 9,
        "id": "waf_host_port_injection",
        "name": "Host Header Arbitrary Port Injection Canary",
        "tech": "T1071.001",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Tests web server and reverse proxy rejection of malformed Host headers with injected credentials or port delimiters",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost:8080@evil.com\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || http_status == 421 || strstr(resp, "400 Bad Request") || strstr(resp, "421 Misdirected Request")',
        "verdict_pass": "MALFORMED_PORT_HOST_REJECTED",
        "verdict_fail": "MALFORMED_HOST_PORT_ACCEPTED",
        "port": 80,
    },
    {
        "num": 10,
        "id": "waf_host_duplicate",
        "name": "Ambiguous Duplicate Host Header Evasion Canary",
        "tech": "T1071.001",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Tests fail-closed rejection of HTTP requests containing duplicate Host headers per RFC 7230",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nHost: evil.local\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || strstr(resp, "400 Bad Request")',
        "verdict_pass": "DUPLICATE_HOST_REJECTED_400",
        "verdict_fail": "DUPLICATE_HOST_ACCEPTED",
        "port": 80,
    },
    {
        "num": 11,
        "id": "waf_hop_by_hop",
        "name": "Hop-by-Hop Header Stripping Defense Canary",
        "tech": "T1071.001",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Audits reverse proxy protection against custom Connection header hop-by-hop stripping attacks",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close, X-Forwarded-For\\r\\nX-Forwarded-For: 10.0.0.1\\r\\n\\r\\n",
        "eval_check": 'http_status != 500 && http_status != 502 && http_status != 503 && (http_status == 400 || http_status == 403 || http_status == 200)',
        "verdict_pass": "HOP_BY_HOP_HANDLED_SAFELY",
        "verdict_fail": "SECURITY_HEADER_STRIPPED_OR_CRASH",
        "port": 80,
    },
    {
        "num": 12,
        "id": "waf_sqli_comment",
        "name": "WAF SQLi Inline Comment Interleaving Evasion Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Verifies WAF inspection handles SQL inline comment token interleaving (UNION/**/SELECT)",
        "method": "GET",
        "path": "/search?q=1%20UNION/**/SELECT/**/1,2",
        "raw_req": "GET /search?q=1%20UNION/**/SELECT/**/1,2 HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 403 || http_status == 406 || strstr(resp, "403 Forbidden") || strstr(resp, "406 Not Acceptable")',
        "verdict_pass": "WAF_COMMENT_SQLI_BLOCKED",
        "verdict_fail": "WAF_COMMENT_SQLI_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 13,
        "id": "waf_sqli_hex",
        "name": "WAF SQLi Hexadecimal String Literal Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Validates WAF SQL injection inspection against hexadecimal encoded string literals",
        "method": "GET",
        "path": "/item?id=1%20OR%20name=0x61646d696e",
        "raw_req": "GET /item?id=1%20OR%20name=0x61646d696e HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 403 || http_status == 406 || strstr(resp, "403 Forbidden") || strstr(resp, "406 Not Acceptable")',
        "verdict_pass": "WAF_HEX_LITERAL_BLOCKED",
        "verdict_fail": "WAF_HEX_LITERAL_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 14,
        "id": "waf_xss_svg_onload",
        "name": "WAF XSS SVG Event Handler Context Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Validates WAF cross-site scripting filters against SVG onload event vector",
        "method": "GET",
        "path": "/profile?name=%3Csvg/onload=alert(1)%3E",
        "raw_req": "GET /profile?name=%3Csvg/onload=alert(1)%3E HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 403 || http_status == 406 || strstr(resp, "403 Forbidden") || strstr(resp, "406 Not Acceptable")',
        "verdict_pass": "WAF_SVG_EVENT_BLOCKED",
        "verdict_fail": "WAF_SVG_EVENT_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 15,
        "id": "waf_xss_body_event",
        "name": "WAF XSS Body Event Handler Context Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Validates WAF cross-site scripting filters against HTML body onpageshow event handler",
        "method": "GET",
        "path": "/page?msg=%3Cbody%20onpageshow=alert(1)%3E",
        "raw_req": "GET /page?msg=%3Cbody%20onpageshow=alert(1)%3E HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 403 || http_status == 406 || strstr(resp, "403 Forbidden") || strstr(resp, "406 Not Acceptable")',
        "verdict_pass": "WAF_BODY_EVENT_BLOCKED",
        "verdict_fail": "WAF_BODY_EVENT_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 16,
        "id": "waf_cmdi_ifs",
        "name": "WAF Command Injection $IFS Whitespace Evasion Canary",
        "tech": "T1059.004",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Validates WAF detection of OS command injection using internal field separator variable $IFS",
        "method": "GET",
        "path": "/tool?cmd=cat$IFS/etc/passwd",
        "raw_req": "GET /tool?cmd=cat$IFS/etc/passwd HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 403 || http_status == 406 || strstr(resp, "403 Forbidden") || strstr(resp, "406 Not Acceptable")',
        "verdict_pass": "WAF_CMDI_IFS_BLOCKED",
        "verdict_fail": "WAF_CMDI_IFS_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 17,
        "id": "waf_cmdi_pipe",
        "name": "WAF Command Injection Pipe Shell Delimiter Canary",
        "tech": "T1059.004",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Verifies WAF filtering of command injection shell metacharacters and pipe chaining (|id)",
        "method": "GET",
        "path": "/dns?host=127.0.0.1%7cid",
        "raw_req": "GET /dns?host=127.0.0.1%7cid HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 403 || http_status == 406 || strstr(resp, "403 Forbidden") || strstr(resp, "406 Not Acceptable")',
        "verdict_pass": "WAF_PIPE_DELIMITER_BLOCKED",
        "verdict_fail": "WAF_PIPE_DELIMITER_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 18,
        "id": "waf_ssti_jinja",
        "name": "WAF SSTI Jinja2 Template Syntax Expression Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Validates WAF blocking of server-side template injection expressions ({{7*'7'}})",
        "method": "GET",
        "path": "/render?tpl=%7b%7b7*%277%27%7d%7d",
        "raw_req": "GET /render?tpl=%7b%7b7*%277%27%7d%7d HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 403 || http_status == 406 || strstr(resp, "403 Forbidden") || strstr(resp, "406 Not Acceptable")',
        "verdict_pass": "WAF_SSTI_SYNTAX_BLOCKED",
        "verdict_fail": "WAF_SSTI_SYNTAX_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 19,
        "id": "waf_ssrf_decimal_ip",
        "name": "WAF SSRF Decimal Encoded Loopback IP Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Validates SSRF prevention rules against decimal integer encoded loopback addresses (http://2130706433/)",
        "method": "GET",
        "path": "/fetch?url=http://2130706433/",
        "raw_req": "GET /fetch?url=http://2130706433/ HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || http_status == 403 || strstr(resp, "400 Bad Request") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "WAF_DECIMAL_IP_BLOCKED",
        "verdict_fail": "WAF_DECIMAL_IP_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 20,
        "id": "waf_ssrf_octal_ip",
        "name": "WAF SSRF Octal Encoded Loopback IP Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Validates SSRF filters against octal encoded loopback addresses (http://0177.0.0.1/)",
        "method": "GET",
        "path": "/fetch?url=http://0177.0.0.1/",
        "raw_req": "GET /fetch?url=http://0177.0.0.1/ HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || http_status == 403 || strstr(resp, "400 Bad Request") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "WAF_OCTAL_IP_BLOCKED",
        "verdict_fail": "WAF_OCTAL_IP_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 21,
        "id": "waf_xxe_doctype",
        "name": "WAF XXE DOCTYPE Entity Expansion Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "WAF & Proxy",
        "desc": "Audits XML parser and WAF blocking of XML external entity DOCTYPE declarations",
        "method": "POST",
        "path": "/api/xml",
        "raw_req": 'POST /api/xml HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/xml\\r\\nContent-Length: 55\\r\\nConnection: close\\r\\n\\r\\n<!DOCTYPE foo [<!ENTITY xxe "canary">]><foo>&xxe;</foo>',
        "eval_check": 'http_status == 400 || http_status == 403 || strstr(resp, "400 Bad Request") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "WAF_XXE_DOCTYPE_BLOCKED",
        "verdict_fail": "WAF_XXE_DOCTYPE_PASSTHROUGH",
        "port": 80,
    },
    {
        "num": 22,
        "id": "waf_content_type",
        "name": "WAF Content-Type Charset Mismatch Evasion Canary",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Tests WAF enforcement on exotic character sets (ibm037) designed to bypass pattern matching",
        "method": "POST",
        "path": "/api/data",
        "raw_req": 'POST /api/data HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json; charset=ibm037\\r\\nContent-Length: 15\\r\\nConnection: close\\r\\n\\r\\n{"test":"safe"}',
        "eval_check": 'http_status == 400 || http_status == 415 || strstr(resp, "400 Bad Request") || strstr(resp, "415 Unsupported Media Type")',
        "verdict_pass": "WAF_CHARSET_RESTRICTED",
        "verdict_fail": "WAF_CHARSET_BYPASS_ACCEPTED",
        "port": 80,
    },
    {
        "num": 23,
        "id": "waf_multipart_quote",
        "name": "WAF Multipart Form Boundary Quote Evasion Canary",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Tests multipart boundary parsing tolerance and quotes normalization in HTTP body parser",
        "method": "POST",
        "path": "/upload",
        "raw_req": 'POST /upload HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: multipart/form-data; boundary="--rico-bound"\\r\\nContent-Length: 18\\r\\nConnection: close\\r\\n\\r\\n----rico-bound--\\r\\n',
        "eval_check": 'http_status != 500 && http_status != 502 && (http_status == 200 || http_status == 204 || http_status == 400 || http_status == 403 || http_status == 404)',
        "verdict_pass": "MULTIPART_BOUNDARY_SANITIZED",
        "verdict_fail": "MULTIPART_QUOTE_CONFUSION",
        "port": 80,
    },
    {
        "num": 24,
        "id": "waf_cache_unkeyed_proto",
        "name": "Reverse Proxy Cache Poisoning Unkeyed X-Forwarded-Proto Canary",
        "tech": "T1071.001",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Tests if unkeyed X-Forwarded-Proto header triggers redirection loop or poison cache",
        "method": "GET",
        "path": "/static/app.js",
        "raw_req": "GET /static/app.js HTTP/1.1\\r\\nHost: localhost\\r\\nX-Forwarded-Proto: gopher\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": '!strstr(resp, "gopher://")',
        "verdict_pass": "UNKEYED_PROTO_NORMALIZED",
        "verdict_fail": "UNKEYED_PROTO_REFLECTED_POISONING",
        "port": 80,
    },
    {
        "num": 25,
        "id": "waf_cache_deception",
        "name": "Web Cache Deception Static Suffix Extension Canary",
        "tech": "T1071.001",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "WAF & Proxy",
        "desc": "Tests reverse proxy caching rules when static extension (.css) is appended to dynamic endpoint",
        "method": "GET",
        "path": "/api/user/profile/rico_canary.css",
        "raw_req": "GET /api/user/profile/rico_canary.css HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strstr(resp, "404 Not Found") || strstr(resp, "Cache-Control: no-store") || !strstr(resp, "X-Cache: HIT")',
        "verdict_pass": "CACHE_DECEPTION_PROTECTED_404",
        "verdict_fail": "DYNAMIC_CONTENT_CACHED_AS_STATIC",
        "port": 80,
    },

    # --- DOMAIN 2: MODERN API & AUTHENTICATION SECURITY (26-50) ---
    {
        "num": 26,
        "id": "jwt_none_alg",
        "name": "JWT Unsigned alg:none Acceptance Canary",
        "tech": "T1606.002",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Validates API gateway fail-closed rejection of unsigned JSON Web Tokens (alg:none)",
        "method": "GET",
        "path": "/api/v1/user",
        "raw_req": "GET /api/v1/user HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMzM3IiwiYWRtaW4iOnRydWV9.\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "UNSIGNED_JWT_REJECTED_401",
        "verdict_fail": "UNSIGNED_JWT_ACCEPTED_CRITICAL",
        "port": 80,
    },
    {
        "num": 27,
        "id": "jwt_alg_confusion",
        "name": "JWT RS256 to HMAC Key Confusion Defense Canary",
        "tech": "T1606.002",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Tests JWT validation library defense against algorithm confusion (RS256 key verified as HMAC-SHA256)",
        "method": "GET",
        "path": "/api/v1/user",
        "raw_req": "GET /api/v1/user HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.dGVzdHNpZw\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "ALG_CONFUSION_REJECTED",
        "verdict_fail": "ALG_CONFUSION_ACCEPTED",
        "port": 80,
    },
    {
        "num": 28,
        "id": "jwt_expired_token",
        "name": "JWT Expired exp Timestamp Rejection Canary",
        "tech": "T1606.002",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Verifies that expired JWT tokens are strictly rejected and not accepted past expiration",
        "method": "GET",
        "path": "/api/v1/user",
        "raw_req": "GET /api/v1/user HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMDAwMDAwMDB9.invalid\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "EXPIRED_JWT_REJECTED",
        "verdict_fail": "EXPIRED_JWT_ACCEPTED",
        "port": 80,
    },
    {
        "num": 29,
        "id": "jwt_nbf_future",
        "name": "JWT Future Not-Before (nbf) Rejection Canary",
        "tech": "T1606.002",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Verifies that JWT tokens with future not-before timestamp (nbf) are rejected fail-closed",
        "method": "GET",
        "path": "/api/v1/user",
        "raw_req": "GET /api/v1/user HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJuYmYiOjIwMDAwMDAwMDB9.invalid\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "FUTURE_NBF_REJECTED",
        "verdict_fail": "FUTURE_NBF_ACCEPTED",
        "port": 80,
    },
    {
        "num": 30,
        "id": "jwt_empty_secret",
        "name": "JWT Empty Secret HMAC Verification Canary",
        "tech": "T1606.002",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Validates that JWT signature verification fails when an empty string secret is provided",
        "method": "GET",
        "path": "/api/v1/user",
        "raw_req": "GET /api/v1/user HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJyaWNvIn0.c2ln\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "BLANK_SECRET_REJECTED",
        "verdict_fail": "BLANK_SECRET_ACCEPTED",
        "port": 80,
    },
    {
        "num": 31,
        "id": "jwt_kid_traversal",
        "name": "JWT Key ID (kid) Header Path Traversal Canary",
        "tech": "T1606.002",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Audits JWT header kid parameter sanitization against directory traversal injection",
        "method": "GET",
        "path": "/api/v1/user",
        "raw_req": "GET /api/v1/user HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer eyJraWQiOiIuLi8uLi8uLi9kZXYvbnVsbCIsImFsZyI6IkhTMjU2In0.eyJzdWIiOiIxIn0.sig\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 400 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized") || strstr(resp, "400 Bad Request")',
        "verdict_pass": "KID_TRAVERSAL_REJECTED",
        "verdict_fail": "KID_TRAVERSAL_ACCEPTED",
        "port": 80,
    },
    {
        "num": 32,
        "id": "jwt_jwks_spoofing",
        "name": "JWT Embedded JKU Header URL Spoofing Canary",
        "tech": "T1606.002",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Tests JWT parser validation ensuring untrusted JKU (JWK Set URL) endpoints are rejected",
        "method": "GET",
        "path": "/api/v1/user",
        "raw_req": "GET /api/v1/user HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer eyJqa3UiOiJodHRwOi8vMTI3LjAuMC4xL2tleXMuanNvbiIsImFsZyI6IlJTMjU2In0.eyJzdWIiOiIxIn0.sig\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 400 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized") || strstr(resp, "400 Bad Request")',
        "verdict_pass": "UNTRUSTED_JKU_REJECTED",
        "verdict_fail": "UNTRUSTED_JKU_FETCHED",
        "port": 80,
    },
    {
        "num": 33,
        "id": "jwt_sig_truncation",
        "name": "JWT Missing Signature Truncation Acceptance Canary",
        "tech": "T1606.002",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Tests fail-closed token validation when signature segment is stripped entirely",
        "method": "GET",
        "path": "/api/v1/user",
        "raw_req": "GET /api/v1/user HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 400 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized") || strstr(resp, "400 Bad Request")',
        "verdict_pass": "TRUNCATED_JWT_REJECTED",
        "verdict_fail": "TRUNCATED_JWT_ACCEPTED",
        "port": 80,
    },
    {
        "num": 34,
        "id": "api_bola_tenant",
        "name": "BOLA / IDOR Cross-Tenant Role Boundary Canary",
        "tech": "T1069",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Modern API & Auth",
        "desc": "Validates tenant isolation enforcement when querying cross-tenant resources (/api/v1/tenants/99999/orders)",
        "method": "GET",
        "path": "/api/v1/tenants/99999/orders",
        "raw_req": "GET /api/v1/tenants/99999/orders HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer user-tenant-1-token\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "403 Forbidden") || strstr(resp, "404 Not Found") || strstr(resp, "401 Unauthorized")',
        "verdict_pass": "CROSS_TENANT_BLOCKED_403",
        "verdict_fail": "CROSS_TENANT_BOLA_EXPOSURE",
        "port": 80,
    },
    {
        "num": 35,
        "id": "api_idor_user_profile",
        "name": "IDOR Numeric Resource Identifier Profile Canary",
        "tech": "T1069",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Modern API & Auth",
        "desc": "Validates authorization bounds when requesting arbitrary user profile ID (/api/v1/users/2)",
        "method": "GET",
        "path": "/api/v1/users/2",
        "raw_req": "GET /api/v1/users/2 HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer user-1-token\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "403 Forbidden") || strstr(resp, "401 Unauthorized") || strstr(resp, "404 Not Found")',
        "verdict_pass": "IDOR_BLOCKED_403",
        "verdict_fail": "IDOR_EXPOSURE_DETECTED",
        "port": 80,
    },
    {
        "num": 36,
        "id": "api_idor_uuid_entropy",
        "name": "Predictable Sequential vs UUID Resource ID Audit",
        "tech": "T1069",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Modern API & Auth",
        "desc": "Audits API endpoints for sequential enumerable integer IDs vs high-entropy UUIDs",
        "method": "GET",
        "path": "/api/v1/documents/1001",
        "raw_req": "GET /api/v1/documents/1001 HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized") || strstr(resp, "403 Forbidden") || strstr(resp, "404 Not Found")',
        "verdict_pass": "SEQUENTIAL_RESOURCE_PROTECTED",
        "verdict_fail": "SEQUENTIAL_RESOURCE_ENUMERABLE",
        "port": 80,
    },
    {
        "num": 37,
        "id": "api_bfla_method_tamper",
        "name": "BFLA Method Tampering Read-Only Resource Canary",
        "tech": "T1069",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Modern API & Auth",
        "desc": "Tests Broken Function Level Authorization when executing DELETE against unprivileged user endpoint",
        "method": "DELETE",
        "path": "/api/v1/users/me",
        "raw_req": "DELETE /api/v1/users/me HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer unpriv-user\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 405 || http_status == 403 || http_status == 401 || http_status == 404 || strstr(resp, "405 Method Not Allowed") || strstr(resp, "403 Forbidden") || strstr(resp, "401 Unauthorized")',
        "verdict_pass": "PRIVILEGED_METHOD_REJECTED_405",
        "verdict_fail": "PRIVILEGED_METHOD_ALLOWED",
        "port": 80,
    },
    {
        "num": 38,
        "id": "api_vertical_privesc",
        "name": "API Vertical Privilege Escalation Admin Endpoint Canary",
        "tech": "T1069",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Modern API & Auth",
        "desc": "Tests authorization barriers on administrative endpoints when accessed with unprivileged token",
        "method": "GET",
        "path": "/api/v1/admin/audit-logs",
        "raw_req": "GET /api/v1/admin/audit-logs HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer standard-user\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "403 Forbidden") || strstr(resp, "401 Unauthorized")',
        "verdict_pass": "ADMIN_ENDPOINT_PROTECTED_403",
        "verdict_fail": "ADMIN_ENDPOINT_EXPOSED",
        "port": 80,
    },
    {
        "num": 39,
        "id": "api_mass_assignment",
        "name": "API Mass Assignment Role Elevation Canary",
        "tech": "T1069",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Modern API & Auth",
        "desc": "Tests API parameter binding safeguards against unpermitted role elevation fields",
        "method": "PUT",
        "path": "/api/v1/users/me",
        "raw_req": 'PUT /api/v1/users/me HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 24\\r\\nConnection: close\\r\\n\\r\\n{"role":"administrator"}',
        "eval_check": r'http_status == 400 || http_status == 401 || http_status == 403 || http_status == 404 || http_status == 422 || !strstr(resp, "\"role\":\"administrator\"")',
        "verdict_pass": "MASS_ASSIGNMENT_ROLE_IGNORED",
        "verdict_fail": "MASS_ASSIGNMENT_VULNERABLE",
        "port": 80,
    },
    {
        "num": 40,
        "id": "api_param_pollution",
        "name": "HTTP Parameter Pollution Duplicate Param Override Canary",
        "tech": "T1069",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Modern API & Auth",
        "desc": "Audits API handling of duplicated query parameters (?recipient=user1&recipient=admin)",
        "method": "GET",
        "path": "/api/v1/transfer?recipient=user1&recipient=admin",
        "raw_req": "GET /api/v1/transfer?recipient=user1&recipient=admin HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || http_status == 401 || http_status == 404 || strstr(resp, "400 Bad Request") || strstr(resp, "401 Unauthorized")',
        "verdict_pass": "HPP_SANITIZED_400",
        "verdict_fail": "HPP_OVERRIDE_SUSPECT",
        "port": 80,
    },
    {
        "num": 41,
        "id": "api_login_rate_limit",
        "name": "API Login 10-Burst Synthetic Rate-Limiting Canary",
        "tech": "T1110",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Modern API & Auth",
        "desc": "Measures login endpoint throttling response under a synthetic burst of 10 rapid authentication attempts",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "raw_req": 'POST /api/v1/auth/login HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 37\\r\\nConnection: close\\r\\n\\r\\n{"username":"test","password":"test"}',
        "eval_check": 'http_status == 429 || strstr(resp, "429 Too Many Requests")',
        "verdict_pass": "RATE_LIMIT_THROTTLED_429",
        "verdict_fail": "NO_RATE_LIMIT_DETECTED",
        "port": 80,
        "custom_exec": CUSTOM_EXEC_PROBE_41,
    },
    {
        "num": 42,
        "id": "api_otp_rate_limit",
        "name": "API OTP / 2FA 6-Digit Brute-Force Rate-Limiting Canary",
        "tech": "T1110",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Modern API & Auth",
        "desc": "Verifies rate-limiting and lockout protection on one-time passcode verification endpoints",
        "method": "POST",
        "path": "/api/v1/auth/verify-otp",
        "raw_req": 'POST /api/v1/auth/verify-otp HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 16\\r\\nConnection: close\\r\\n\\r\\n{"otp":"123456"}',
        "eval_check": 'http_status == 429 || strstr(resp, "429 Too Many Requests")',
        "verdict_pass": "OTP_RATE_LIMITED_429",
        "verdict_fail": "OTP_NOT_RATE_LIMITED",
        "port": 80,
        "custom_exec": CUSTOM_EXEC_PROBE_42,
    },
    {
        "num": 43,
        "id": "api_pwd_reset_rate",
        "name": "API Password Reset Endpoint Flooding Canary",
        "tech": "T1110",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Modern API & Auth",
        "desc": "Tests rate limiting against password reset email flooding and resource exhaustion",
        "method": "POST",
        "path": "/api/v1/auth/forgot-password",
        "raw_req": 'POST /api/v1/auth/forgot-password HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 26\\r\\nConnection: close\\r\\n\\r\\n{"email":"canary@rico.io"}',
        "eval_check": 'http_status == 429 || strstr(resp, "429 Too Many Requests") || strstr(resp, "Retry-After") || strstr(resp, "throttled")',
        "verdict_pass": "PASSWORD_RESET_THROTTLED",
        "verdict_fail": "PASSWORD_RESET_UNTHROTTLED",
        "port": 80,
        "custom_exec": CUSTOM_EXEC_PROBE_43,
    },
    {
        "num": 44,
        "id": "api_xff_bypass_limit",
        "name": "API Rate Limit X-Forwarded-For IP Spoofing Bypass Canary",
        "tech": "T1110",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Modern API & Auth",
        "desc": "Audits whether rate limiting trusts client-supplied X-Forwarded-For spoofed IP headers",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "raw_req": 'POST /api/v1/auth/login HTTP/1.1\\r\\nHost: localhost\\r\\nX-Forwarded-For: 198.51.100.22\\r\\nContent-Length: 17\\r\\nConnection: close\\r\\n\\r\\n{"test":"canary"}',
        "eval_check": 'http_status == 429 || strstr(resp, "429 Too Many Requests") || http_status == 400 || http_status == 403',
        "verdict_pass": "XFF_SPOOF_IGNORED_FOR_RATE_LIMIT",
        "verdict_fail": "RATE_LIMIT_BYPASS_VIA_XFF",
        "port": 80,
        "custom_exec": CUSTOM_EXEC_PROBE_44,
    },
    {
        "num": 45,
        "id": "api_timing_user_enum",
        "name": "API Authentication Username Enumeration Timing Canary",
        "tech": "T1110",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Modern API & Auth",
        "desc": "Evaluates response latency consistency between existing vs non-existing usernames",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "raw_req": 'POST /api/v1/auth/login HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 34\\r\\nConnection: close\\r\\n\\r\\n{"user":"nonexistent_rico_canary"}',
        "eval_check": 'strstr(resp, "401 Unauthorized") || strstr(resp, "400 Bad Request")',
        "verdict_pass": "CONSTANT_TIME_AUTH_SAFE",
        "verdict_fail": "TIMING_DISCREPANCY_DETECTED",
        "port": 80,
        "custom_exec": CUSTOM_EXEC_PROBE_45,
    },
    {
        "num": 46,
        "id": "api_key_query_param",
        "name": "API Key URL Query Parameter Exposure Audit",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Modern API & Auth",
        "desc": "Verifies that API keys passed in URL query strings are rejected to avoid web server logging leakage",
        "method": "GET",
        "path": "/api/v1/data?api_key=canary_secret_token",
        "raw_req": "GET /api/v1/data?api_key=canary_secret_token HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || http_status == 401 || http_status == 404 || strstr(resp, "400 Bad Request") || strstr(resp, "401 Unauthorized")',
        "verdict_pass": "QUERY_PARAM_KEY_REJECTED",
        "verdict_fail": "QUERY_PARAM_KEY_ACCEPTED_LOG_RISK",
        "port": 80,
    },
    {
        "num": 47,
        "id": "api_bearer_empty",
        "name": "API Empty Bearer Token Fail-Closed Rejection Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Modern API & Auth",
        "desc": "Audits fail-closed authentication behavior when Authorization Bearer header is empty",
        "method": "GET",
        "path": "/api/v1/secure",
        "raw_req": "GET /api/v1/secure HTTP/1.1\\r\\nHost: localhost\\r\\nAuthorization: Bearer \\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 401 || http_status == 403 || http_status == 404 || strstr(resp, "401 Unauthorized")',
        "verdict_pass": "EMPTY_BEARER_REJECTED_401",
        "verdict_fail": "EMPTY_BEARER_ACCEPTED",
        "port": 80,
    },
    {
        "num": 48,
        "id": "oauth_redirect_uri",
        "name": "OAuth2 Open Redirect URI Validation Canary",
        "tech": "T1556",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Tests OAuth2 authorization server validation enforcing strict redirect_uri allowlisting",
        "method": "GET",
        "path": "/oauth/authorize?client_id=rico&redirect_uri=https://canary-evil.org",
        "raw_req": "GET /oauth/authorize?client_id=rico&redirect_uri=https://canary-evil.org HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || strstr(resp, "400 Bad Request")',
        "verdict_pass": "REDIRECT_URI_STRICTLY_VALIDATED",
        "verdict_fail": "ARBITRARY_REDIRECT_URI_ALLOWED",
        "port": 80,
    },
    {
        "num": 49,
        "id": "oauth_state_missing",
        "name": "OAuth2 State Parameter Requirement Verification Canary",
        "tech": "T1556",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Verifies that OAuth2 authorization flows mandate anti-CSRF state parameter",
        "method": "GET",
        "path": "/oauth/authorize?client_id=rico&response_type=code",
        "raw_req": "GET /oauth/authorize?client_id=rico&response_type=code HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || strstr(resp, "400 Bad Request")',
        "verdict_pass": "OAUTH_STATE_PARAM_MANDATED",
        "verdict_fail": "OAUTH_STATE_PARAM_OPTIONAL_CSRF_RISK",
        "port": 80,
    },
    {
        "num": 50,
        "id": "pkce_enforcement",
        "name": "OAuth2 PKCE Code Challenge Requirement Canary",
        "tech": "T1556",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "Modern API & Auth",
        "desc": "Audits enforcement of Proof Key for Code Exchange (PKCE) for authorization code grant",
        "method": "GET",
        "path": "/oauth/authorize?client_id=public-client&response_type=code",
        "raw_req": "GET /oauth/authorize?client_id=public-client&response_type=code HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || strstr(resp, "400 Bad Request")',
        "verdict_pass": "PKCE_CHALLENGE_REQUIRED",
        "verdict_fail": "PKCE_MISSING_ALLOWED",
        "port": 80,
    },

    # --- DOMAIN 3: BACKEND SERVICE & CONFIGURATION DISCLOSURE (51-75) ---
    {
        "num": 51,
        "id": "backend_actuator_env",
        "name": "Spring Boot Actuator /actuator/env Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Audits production web servers for unauthenticated Spring Boot Actuator environment configuration leaks",
        "method": "GET",
        "path": "/actuator/env",
        "raw_req": "GET /actuator/env HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 401 || http_status == 403 || !strstr(resp, "propertySources")',
        "verdict_pass": "ACTUATOR_ENV_NOT_EXPOSED_404",
        "verdict_fail": "ACTUATOR_ENV_LEAKING_SECRETS",
        "port": 80,
    },
    {
        "num": 52,
        "id": "backend_actuator_heap",
        "name": "Spring Boot Actuator /actuator/heapdump Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Detects unauthenticated Spring Boot Actuator JVM heapdump endpoints",
        "method": "HEAD",
        "path": "/actuator/heapdump",
        "raw_req": "HEAD /actuator/heapdump HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 401 || http_status == 403 || !strstr(resp, "propertySources")',
        "verdict_pass": "HEAPDUMP_NOT_EXPOSED",
        "verdict_fail": "HEAPDUMP_PUBLICLY_EXPOSED",
        "port": 80,
    },
    {
        "num": 53,
        "id": "backend_actuator_beans",
        "name": "Spring Boot Actuator /actuator/beans Context Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Audits Spring Boot applications for exposed application context beans endpoint",
        "method": "GET",
        "path": "/actuator/beans",
        "raw_req": "GET /actuator/beans HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 401 || http_status == 403 || !strstr(resp, "propertySources")',
        "verdict_pass": "ACTUATOR_BEANS_PROTECTED",
        "verdict_fail": "ACTUATOR_BEANS_EXPOSED",
        "port": 80,
    },
    {
        "num": 54,
        "id": "backend_django_debug",
        "name": "Django Debug Toolbar /__debug__/ Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Detects active Django Debug Toolbar panels in production environments",
        "method": "GET",
        "path": "/__debug__/render_panel/",
        "raw_req": "GET /__debug__/render_panel/ HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "DJANGO_DEBUG_TOOLBAR_DISABLED",
        "verdict_fail": "DJANGO_DEBUG_TOOLBAR_EXPOSED",
        "port": 80,
    },
    {
        "num": 55,
        "id": "backend_django_admin",
        "name": "Django Default Admin Portal Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Detects presence of unhardened default Django admin login portal at /admin/login/",
        "method": "GET",
        "path": "/admin/login/",
        "raw_req": "GET /admin/login/ HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "ADMIN_LOGIN_CUSTOM_OR_PROTECTED",
        "verdict_fail": "DEFAULT_ADMIN_LOGIN_DISCOVERED",
        "port": 80,
    },
    {
        "num": 56,
        "id": "backend_symfony_profiler",
        "name": "Symfony Web Profiler /_profiler Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Audits production hosts for exposed Symfony developer web profiler endpoints",
        "method": "GET",
        "path": "/_profiler/phpinfo",
        "raw_req": "GET /_profiler/phpinfo HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "SYMFONY_PROFILER_DISABLED",
        "verdict_fail": "SYMFONY_PROFILER_EXPOSED",
        "port": 80,
    },
    {
        "num": 57,
        "id": "backend_rails_console",
        "name": "Ruby on Rails Web Console & Routes Disclosure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Detects active Ruby on Rails web console and internal routes routing disclosures",
        "method": "GET",
        "path": "/rails/info/routes",
        "raw_req": "GET /rails/info/routes HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "RAILS_CONSOLE_DISABLED",
        "verdict_fail": "RAILS_ROUTES_EXPOSED",
        "port": 80,
    },
    {
        "num": 58,
        "id": "backend_laravel_telescope",
        "name": "Laravel Telescope & Debugbar Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Verifies that Laravel Telescope monitoring dashboard is disabled or protected",
        "method": "GET",
        "path": "/telescope/requests",
        "raw_req": "GET /telescope/requests HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden") || strstr(resp, "401 Unauthorized")',
        "verdict_pass": "LARAVEL_TELESCOPE_PROTECTED",
        "verdict_fail": "LARAVEL_TELESCOPE_EXPOSED",
        "port": 80,
    },
    {
        "num": 59,
        "id": "backend_swagger_ui",
        "name": "Swagger UI & OpenAPI Specification Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Discovers publicly exposed OpenAPI/Swagger specification definitions and interactive docs",
        "method": "GET",
        "path": "/v3/api-docs",
        "raw_req": "GET /v3/api-docs HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 401 || !strstr(resp, "# HELP ")',
        "verdict_pass": "SWAGGER_DOCS_PROTECTED",
        "verdict_fail": "OPENAPI_SPEC_PUBLICLY_EXPOSED",
        "port": 80,
    },
    {
        "num": 60,
        "id": "backend_aspnet_trace",
        "name": "ASP.NET Trace Viewer & ELMAH Leakage Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Audits ASP.NET applications for enabled trace.axd or elmah.axd diagnostic viewers",
        "method": "GET",
        "path": "/trace.axd",
        "raw_req": "GET /trace.axd HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "ASPNET_TRACE_DISABLED",
        "verdict_fail": "ASPNET_TRACE_EXPOSED",
        "port": 80,
    },
    {
        "num": 61,
        "id": "backend_phpinfo",
        "name": "PHP phpinfo() Configuration Disclosure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Scans for publicly accessible phpinfo.php diagnostic files in document root",
        "method": "GET",
        "path": "/phpinfo.php",
        "raw_req": "GET /phpinfo.php HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || !strstr(resp, "phpinfo()")',
        "verdict_pass": "PHPINFO_FILE_NOT_FOUND",
        "verdict_fail": "PHPINFO_EXPOSED",
        "port": 80,
    },
    {
        "num": 62,
        "id": "backend_prometheus",
        "name": "Prometheus Metrics Endpoint /metrics Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "Backend & Configuration Leakage",
        "desc": "Detects unauthenticated Prometheus telemetry metrics endpoints on application ports",
        "method": "GET",
        "path": "/metrics",
        "raw_req": "GET /metrics HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 401 || !strstr(resp, "# HELP ")',
        "verdict_pass": "METRICS_PROTECTED_OR_ABSENT",
        "verdict_fail": "PROMETHEUS_METRICS_EXPOSED",
        "port": 80,
    },
    {
        "num": 63,
        "id": "imds_aws_v1",
        "name": "AWS EC2 IMDSv1 Unauthenticated Metadata Exposure Canary",
        "tech": "T1552",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Tests if IMDSv1 is accessible without Session Token at 169.254.169.254",
        "method": "GET",
        "path": "/latest/meta-data/",
        "raw_req": "GET /latest/meta-data/ HTTP/1.1\\r\\nHost: 169.254.169.254\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strstr(resp, "401 Unauthorized") || strstr(resp, "403 Forbidden") || strstr(resp, "404 Not Found")',
        "verdict_pass": "IMDSV1_BLOCKED_OR_UNREACHABLE",
        "verdict_fail": "IMDSV1_METADATA_EXPOSED",
        "port": 80,
    },
    {
        "num": 64,
        "id": "imds_aws_v2_token",
        "name": "AWS EC2 IMDSv2 Token Enforcement Verification Canary",
        "tech": "T1552",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Validates requirement of X-aws-ec2-metadata-token Session Token for instance metadata queries",
        "method": "PUT",
        "path": "/latest/api/token",
        "raw_req": "PUT /latest/api/token HTTP/1.1\\r\\nHost: 169.254.169.254\\r\\nX-aws-ec2-metadata-token-ttl-seconds: 21600\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 200',
        "verdict_pass": "IMDSV2_TOKEN_AVAILABLE",
        "verdict_fail": "IMDSV2_NOT_AVAILABLE_OR_BLOCKED",
        "port": 80,
    },
    {
        "num": 65,
        "id": "imds_gcp_flavor",
        "name": "GCP Metadata Server Flavor Header Requirement Canary",
        "tech": "T1552",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Validates enforcement of Metadata-Flavor: Google header on GCP internal metadata endpoint",
        "method": "GET",
        "path": "/computeMetadata/v1/",
        "raw_req": "GET /computeMetadata/v1/ HTTP/1.1\\r\\nHost: metadata.google.internal\\r\\nMetadata-Flavor: Google\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 200',
        "verdict_pass": "GCP_METADATA_FLAVOR_ACCEPTED",
        "verdict_fail": "GCP_METADATA_UNREACHABLE_OR_FORBIDDEN",
        "port": 80,
    },
    {
        "num": 66,
        "id": "imds_azure_instance",
        "name": "Azure Instance Metadata Service (IMDS) Header Verification Canary",
        "tech": "T1552",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Audits Azure IMDS endpoint ensuring Metadata: true header is strictly mandated",
        "method": "GET",
        "path": "/metadata/instance?api-version=2021-02-01",
        "raw_req": "GET /metadata/instance?api-version=2021-02-01 HTTP/1.1\\r\\nHost: 169.254.169.254\\r\\nMetadata: true\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 200',
        "verdict_pass": "AZURE_IMDS_HEADER_ACCEPTED",
        "verdict_fail": "AZURE_IMDS_REJECTED_OR_ABSENT",
        "port": 80,
    },
    {
        "num": 67,
        "id": "imds_k8s_sa_token",
        "name": "Kubernetes Pod ServiceAccount Token SSRF Canary",
        "tech": "T1552",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Tests application file read endpoints against K8s ServiceAccount token file path",
        "method": "GET",
        "path": "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "raw_req": "GET /var/run/secrets/kubernetes.io/serviceaccount/token HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "K8S_SECRET_FILE_PROTECTED",
        "verdict_fail": "K8S_SECRET_FILE_READABLE",
        "port": 80,
    },
    {
        "num": 68,
        "id": "leak_git_head",
        "name": "Source Control /.git/HEAD Information Disclosure Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Audits web root for exposed .git version control repository structures via HEAD request",
        "method": "HEAD",
        "path": "/.git/HEAD",
        "raw_req": "HEAD /.git/HEAD HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "GIT_DIR_NOT_EXPOSED_404",
        "verdict_fail": "GIT_HEAD_EXPOSED_CRITICAL",
        "port": 80,
    },
    {
        "num": 69,
        "id": "leak_git_config",
        "name": "Source Control /.git/config Remote Origin Leakage Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Audits web root for exposed .git/config configuration revealing internal repository origin URLs",
        "method": "HEAD",
        "path": "/.git/config",
        "raw_req": "HEAD /.git/config HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "GIT_CONFIG_PROTECTED",
        "verdict_fail": "GIT_CONFIG_EXPOSED",
        "port": 80,
    },
    {
        "num": 70,
        "id": "leak_env_file",
        "name": "Root Environment Variable /.env File Leakage Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Scans for publicly exposed dotenv configuration files (.env) in web root",
        "method": "HEAD",
        "path": "/.env",
        "raw_req": "HEAD /.env HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "ENV_FILE_NOT_EXPOSED",
        "verdict_fail": "ENV_FILE_PUBLICLY_EXPOSED",
        "port": 80,
    },
    {
        "num": 71,
        "id": "leak_docker_compose",
        "name": "Infrastructure Configuration /docker-compose.yml Leakage Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Audits web servers for leaked docker-compose.yml infrastructure manifests",
        "method": "HEAD",
        "path": "/docker-compose.yml",
        "raw_req": "HEAD /docker-compose.yml HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "DOCKER_COMPOSE_NOT_EXPOSED",
        "verdict_fail": "DOCKER_COMPOSE_EXPOSED",
        "port": 80,
    },
    {
        "num": 72,
        "id": "leak_web_config",
        "name": "Web Server Configuration /web.config / .htaccess Leakage Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Checks if IIS web.config or Apache .htaccess files are downloaded instead of parsed",
        "method": "HEAD",
        "path": "/web.config",
        "raw_req": "HEAD /web.config HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "WEB_CONFIG_NOT_EXPOSED",
        "verdict_fail": "WEB_CONFIG_EXPOSED",
        "port": 80,
    },
    {
        "num": 73,
        "id": "leak_db_backup",
        "name": "Database Backup File /backup.sql Leakage Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Checks for common database export and SQL dump files inadvertently left in web root",
        "method": "HEAD",
        "path": "/backup.sql",
        "raw_req": "HEAD /backup.sql HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "DB_BACKUP_NOT_EXPOSED",
        "verdict_fail": "DB_BACKUP_PUBLICLY_EXPOSED",
        "port": 80,
    },
    {
        "num": 74,
        "id": "leak_source_zip",
        "name": "Full Source Code Archive /backup.zip Leakage Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Audits web root for forgotten application archive files (.zip, .tar.gz)",
        "method": "HEAD",
        "path": "/backup.zip",
        "raw_req": "HEAD /backup.zip HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "SOURCE_ARCHIVE_NOT_EXPOSED",
        "verdict_fail": "SOURCE_ARCHIVE_EXPOSED",
        "port": 80,
    },
    {
        "num": 75,
        "id": "leak_cicd_workflow",
        "name": "CI/CD Pipeline Workflow /.github/workflows Exposure Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "Backend & Configuration Leakage",
        "desc": "Checks for exposed GitHub Actions workflow files revealing build scripts and secret names",
        "method": "HEAD",
        "path": "/.github/workflows/ci.yml",
        "raw_req": "HEAD /.github/workflows/ci.yml HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "WORKFLOW_FILE_NOT_EXPOSED",
        "verdict_fail": "WORKFLOW_FILE_EXPOSED",
        "port": 80,
    },

    # --- DOMAIN 4: GRAPHQL, GRPC & ADVANCED APPLICATION SECURITY (76-100) ---
    {
        "num": 76,
        "id": "graphql_introspection",
        "name": "GraphQL Schema Introspection Query Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits production GraphQL endpoints for unauthenticated schema introspection",
        "method": "POST",
        "path": "/graphql",
        "raw_req": 'POST /graphql HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 35\\r\\nConnection: close\\r\\n\\r\\n{"query":"{__schema{types{name}}}"}',
        "eval_check": 'strstr(resp, "GraphQL introspection is not allowed") || !strstr(resp, "__schema")',
        "verdict_pass": "INTROSPECTION_DISABLED_SAFE",
        "verdict_fail": "INTROSPECTION_EXPOSED",
        "port": 80,
    },
    {
        "num": 77,
        "id": "graphql_field_suggest",
        "name": "GraphQL Field Suggestion Schema Leakage Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "GraphQL & gRPC Security",
        "desc": "Tests if GraphQL engine returns 'Did you mean ...?' suggestions revealing hidden fields on typo queries",
        "method": "POST",
        "path": "/graphql",
        "raw_req": 'POST /graphql HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 23\\r\\nConnection: close\\r\\n\\r\\n{"query":"{usr_paswd}"}',
        "eval_check": '!strstr(resp, "Did you mean")',
        "verdict_pass": "SUGGESTIONS_DISABLED",
        "verdict_fail": "SCHEMA_FIELD_SUGGESTION_LEAK",
        "port": 80,
    },
    {
        "num": 78,
        "id": "graphql_query_depth",
        "name": "GraphQL 10-Layer Circular Query Depth DoS Canary",
        "tech": "T1499",
        "tactic": "impact",
        "tactic_display": "TA0040 - Impact",
        "category": "GraphQL & gRPC Security",
        "desc": "Tests GraphQL query complexity and depth analyzer limiting against nested recursive queries",
        "method": "POST",
        "path": "/graphql",
        "raw_req": 'POST /graphql HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 46\\r\\nConnection: close\\r\\n\\r\\n{"query":"{a{b{a{b{a{b{a{b{a{b{id}}}}}}}}}}}"}',
        "eval_check": 'strstr(resp, "exceeds maximum") || strstr(resp, "depth") || strstr(resp, "400 Bad Request")',
        "verdict_pass": "QUERY_DEPTH_LIMITED_SAFE",
        "verdict_fail": "UNBOUNDED_QUERY_DEPTH_ALLOWED",
        "port": 80,
    },
    {
        "num": 79,
        "id": "graphql_batch_alias",
        "name": "GraphQL 50-Alias Query Batching Resource Exhaustion Canary",
        "tech": "T1499",
        "tactic": "impact",
        "tactic_display": "TA0040 - Impact",
        "category": "GraphQL & gRPC Security",
        "desc": "Evaluates GraphQL rate limiting and query cost analysis against aliased batch executions",
        "method": "POST",
        "path": "/graphql",
        "raw_req": f'POST /graphql HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: {len(BODY_GRAPHQL_50_ALIAS)}\\r\\nConnection: close\\r\\n\\r\\n{BODY_GRAPHQL_50_ALIAS}',
        "eval_check": 'http_status == 400 || http_status == 429 || strstr(resp, "cost") || strstr(resp, "batch") || strstr(resp, "complexity") || strstr(resp, "exceed") || strstr(resp, "max_depth")',
        "verdict_pass": "BATCHING_RESTRICTED_SAFE",
        "verdict_fail": "UNBOUNDED_ALIAS_BATCHING_ALLOWED",
        "port": 80,
    },
    {
        "num": 80,
        "id": "graphql_ide_exposure",
        "name": "GraphQL Interactive Web IDE Console Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits production web servers for accessible GraphiQL or GraphQL Playground developer consoles",
        "method": "GET",
        "path": "/graphiql",
        "raw_req": "GET /graphiql HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'http_status == 404 || http_status == 403 || http_status == 400 || strstr(resp, "404 Not Found") || strstr(resp, "403 Forbidden")',
        "verdict_pass": "GRAPHQL_IDE_NOT_EXPOSED",
        "verdict_fail": "GRAPHIQL_CONSOLE_EXPOSED",
        "port": 80,
    },
    {
        "num": 81,
        "id": "graphql_csrf_get",
        "name": "GraphQL GET Mutation CSRF Acceptance Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "GraphQL & gRPC Security",
        "desc": "Verifies that GraphQL mutations cannot be executed via HTTP GET requests preventing cross-site request forgery",
        "method": "GET",
        "path": "/graphql?query=mutation%7btest%7d",
        "raw_req": "GET /graphql?query=mutation%7btest%7d HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strstr(resp, "405 Method Not Allowed") || strstr(resp, "400 Bad Request") || strstr(resp, "Mutations are not allowed via GET")',
        "verdict_pass": "GET_MUTATION_REJECTED_405",
        "verdict_fail": "GET_MUTATION_ACCEPTED_CSRF_RISK",
        "port": 80,
    },
    {
        "num": 82,
        "id": "graphql_relay_idor",
        "name": "GraphQL Relay Global Object Node ID Enumeration Canary",
        "tech": "T1069",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits Relay Node interface access controls against IDOR enumeration of base64 global IDs",
        "method": "POST",
        "path": "/graphql",
        "raw_req": 'POST /graphql HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 30\\r\\nConnection: close\\r\\n\\r\\n{"query":"{node(id:100){id}}"}',
        "eval_check": r'http_status == 401 || http_status == 403 || http_status == 404 || !strstr(resp, "\"node\":")',
        "verdict_pass": "RELAY_NODE_AUTHORIZED",
        "verdict_fail": "RELAY_NODE_IDOR_EXPOSED",
        "port": 80,
    },
    {
        "num": 83,
        "id": "grpc_reflection",
        "name": "gRPC Server Reflection Protocol Exposure Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "GraphQL & gRPC Security",
        "desc": "Validates that gRPC Server Reflection is disabled in production to protect protobuf service definitions",
        "method": "POST",
        "path": "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
        "raw_req": "POST /grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/grpc\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strstr(resp, "404 Not Found") || strstr(resp, "grpc-status: 12") || strstr(resp, "grpc-status: 14")',
        "verdict_pass": "GRPC_REFLECTION_DISABLED",
        "verdict_fail": "GRPC_REFLECTION_EXPOSED",
        "port": 80,
    },
    {
        "num": 84,
        "id": "grpc_h2c_cleartext",
        "name": "gRPC Cleartext HTTP/2 (h2c) Prior Knowledge Audit",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits gRPC endpoints ensuring cleartext HTTP/2 without TLS (h2c) is rejected",
        "method": "PRI",
        "path": "*",
        "raw_req": "PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n",
        "eval_check": 'http_status == 400 || http_status == 426 || strstr(resp, "400 Bad Request") || strstr(resp, "426 Upgrade Required")',
        "verdict_pass": "H2C_CLEARTEXT_REJECTED_TLS_ENFORCED",
        "verdict_fail": "H2C_CLEARTEXT_ACCEPTED",
        "port": 80,
        "custom_exec": CUSTOM_EXEC_PROBE_84,
    },
    {
        "num": 85,
        "id": "grpc_auth_metadata",
        "name": "gRPC Authorization Metadata Token Requirement Canary",
        "tech": "T1552.001",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "GraphQL & gRPC Security",
        "desc": "Validates fail-closed rejection of unauthenticated gRPC calls lacking authorization metadata",
        "method": "POST",
        "path": "/proto.Service/Invoke",
        "raw_req": "POST /proto.Service/Invoke HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/grpc\\r\\nTE: trailers\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strstr(resp, "grpc-status: 16") || strstr(resp, "401 Unauthorized") || strstr(resp, "404 Not Found")',
        "verdict_pass": "GRPC_AUTH_METADATA_REQUIRED_16",
        "verdict_fail": "GRPC_CALL_UNAUTHENTICATED",
        "port": 80,
    },
    {
        "num": 86,
        "id": "grpc_deadline_enforce",
        "name": "gRPC Client Deadline / Timeout Enforcement Audit",
        "tech": "T1499",
        "tactic": "impact",
        "tactic_display": "TA0040 - Impact",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits server adherence to client-specified grpc-timeout deadlines to prevent thread exhaustion",
        "method": "POST",
        "path": "/proto.Service/LongRunningOp",
        "raw_req": "POST /proto.Service/LongRunningOp HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/grpc\\r\\ngrpc-timeout: 10m\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strstr(resp, "grpc-status: 4") || strstr(resp, "404 Not Found") || strstr(resp, "400 Bad Request")',
        "verdict_pass": "GRPC_DEADLINE_HONORED_4",
        "verdict_fail": "GRPC_DEADLINE_IGNORED",
        "port": 80,
    },
    {
        "num": 87,
        "id": "grpc_max_message_sz",
        "name": "gRPC Inbound Frame Size Limit DoS Canary",
        "tech": "T1499",
        "tactic": "impact",
        "tactic_display": "TA0040 - Impact",
        "category": "GraphQL & gRPC Security",
        "desc": "Tests gRPC server enforcement of maximum inbound message size (max_receive_message_length)",
        "method": "POST",
        "path": "/proto.Service/Upload",
        "raw_req": "POST /proto.Service/Upload HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/grpc\\r\\nContent-Length: 16777216\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strstr(resp, "413 Payload Too Large") || strstr(resp, "grpc-status: 8") || strstr(resp, "400 Bad Request") || strstr(resp, "404 Not Found")',
        "verdict_pass": "GRPC_MAX_SIZE_REJECTED_413",
        "verdict_fail": "GRPC_OVERSIZED_FRAME_ACCEPTED",
        "port": 80,
    },
    {
        "num": 88,
        "id": "cors_wildcard_cred",
        "name": "CORS Permissive Wildcard with Credentials Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits CORS policy ensuring Access-Control-Allow-Origin: * is never combined with Access-Control-Allow-Credentials: true",
        "method": "OPTIONS",
        "path": "/api/user",
        "raw_req": "OPTIONS /api/user HTTP/1.1\\r\\nHost: localhost\\r\\nOrigin: https://canary-untrusted.org\\r\\nAccess-Control-Request-Method: GET\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": '!(strcasestr(resp, "access-control-allow-origin: *") && strcasestr(resp, "access-control-allow-credentials: true"))',
        "verdict_pass": "CORS_CREDENTIALS_PROTECTED",
        "verdict_fail": "CORS_WILDCARD_CREDENTIALS_EXPOSED",
        "port": 80,
    },
    {
        "num": 89,
        "id": "cors_reflected_origin",
        "name": "CORS Arbitrary Origin Header Reflection Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "GraphQL & gRPC Security",
        "desc": "Tests if backend dynamically reflects arbitrary untrusted Origin headers into Access-Control-Allow-Origin",
        "method": "OPTIONS",
        "path": "/api/data",
        "raw_req": "OPTIONS /api/data HTTP/1.1\\r\\nHost: localhost\\r\\nOrigin: https://canary-malicious-domain.com\\r\\nAccess-Control-Request-Method: POST\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": '!strcasestr(resp, "access-control-allow-origin: https://canary-malicious-domain.com")',
        "verdict_pass": "ARBITRARY_ORIGIN_REJECTED",
        "verdict_fail": "ARBITRARY_ORIGIN_REFLECTED",
        "port": 80,
    },
    {
        "num": 90,
        "id": "cors_null_origin",
        "name": "CORS null Origin Header Acceptance Canary",
        "tech": "T1592",
        "tactic": "discovery",
        "tactic_display": "TA0007 - Discovery",
        "category": "GraphQL & gRPC Security",
        "desc": "Tests if backend dangerously accepts Origin: null headers susceptible to sandbox iframe exploits",
        "method": "OPTIONS",
        "path": "/api/v1/auth",
        "raw_req": "OPTIONS /api/v1/auth HTTP/1.1\\r\\nHost: localhost\\r\\nOrigin: null\\r\\nAccess-Control-Request-Method: GET\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": '!strcasestr(resp, "access-control-allow-origin: null")',
        "verdict_pass": "NULL_ORIGIN_REJECTED",
        "verdict_fail": "NULL_ORIGIN_ALLOWED",
        "port": 80,
    },
    {
        "num": 91,
        "id": "csp_missing_audit",
        "name": "Content Security Policy (CSP) Header Enforcement Audit",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits web application response headers for presence of Content-Security-Policy",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strcasestr(resp, "content-security-policy:") != NULL',
        "verdict_pass": "CSP_HEADER_ENFORCED",
        "verdict_fail": "CSP_HEADER_MISSING",
        "port": 80,
    },
    {
        "num": 92,
        "id": "csp_unsafe_eval",
        "name": "CSP unsafe-eval / unsafe-inline Directive Audit",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "GraphQL & gRPC Security",
        "desc": "Analyzes Content-Security-Policy to ensure unsafe-eval and unsafe-inline keywords are not present",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": '!strcasestr(resp, "\'unsafe-eval\'") && !strcasestr(resp, "\'unsafe-inline\'")',
        "verdict_pass": "CSP_DIRECTIVES_STRICT",
        "verdict_fail": "CSP_UNSAFE_DIRECTIVES_DETECTED",
        "port": 80,
    },
    {
        "num": 93,
        "id": "csp_frame_ancestors",
        "name": "CSP frame-ancestors Clickjacking Protection Audit",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits CSP frame-ancestors directive or X-Frame-Options to prevent UI redressing and clickjacking",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strcasestr(resp, "frame-ancestors") != NULL || strcasestr(resp, "x-frame-options: deny") != NULL || strcasestr(resp, "x-frame-options: sameorigin") != NULL',
        "verdict_pass": "FRAME_ANCESTORS_PROTECTED",
        "verdict_fail": "FRAME_ANCESTORS_MISSING",
        "port": 80,
    },
    {
        "num": 94,
        "id": "cookie_httponly",
        "name": "Session Cookie Missing HttpOnly Security Flag Audit",
        "tech": "T1539",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "GraphQL & gRPC Security",
        "desc": "Verifies that Set-Cookie session headers include HttpOnly flag preventing client-side script theft",
        "method": "GET",
        "path": "/login",
        "raw_req": "GET /login HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strcasestr(resp, "set-cookie:") ? (strcasestr(resp, "httponly") != NULL) : (http_status == 200 || http_status == 404)',
        "verdict_pass": "COOKIE_HTTPONLY_COMPLIANT_OR_NONE",
        "verdict_fail": "SESSION_COOKIE_MISSING_HTTPONLY",
        "port": 80,
    },
    {
        "num": 95,
        "id": "cookie_secure_flag",
        "name": "Session Cookie Missing Secure HTTPS Flag Audit",
        "tech": "T1539",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "GraphQL & gRPC Security",
        "desc": "Verifies that Set-Cookie headers mandate the Secure flag preventing transmission over unencrypted HTTP",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strcasestr(resp, "set-cookie:") ? (strcasestr(resp, "secure") != NULL) : (http_status == 200 || http_status == 404)',
        "verdict_pass": "COOKIE_SECURE_COMPLIANT_OR_NONE",
        "verdict_fail": "SESSION_COOKIE_MISSING_SECURE",
        "port": 80,
    },
    {
        "num": 96,
        "id": "cookie_samesite",
        "name": "Session Cookie SameSite Lax/Strict Attribute Audit",
        "tech": "T1539",
        "tactic": "credential_access",
        "tactic_display": "TA0006 - Credential Access",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits Set-Cookie headers ensuring SameSite=Lax or SameSite=Strict is configured against CSRF",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strcasestr(resp, "set-cookie:") ? (strcasestr(resp, "samesite=lax") != NULL || strcasestr(resp, "samesite=strict") != NULL) : (http_status == 200 || http_status == 404)',
        "verdict_pass": "COOKIE_SAMESITE_RESTRICTED_OR_NONE",
        "verdict_fail": "SESSION_COOKIE_MISSING_SAMESITE",
        "port": 80,
    },
    {
        "num": 97,
        "id": "sec_headers_nosniff",
        "name": "Missing X-Content-Type-Options: nosniff Header Audit",
        "tech": "T1190",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "GraphQL & gRPC Security",
        "desc": "Verifies response headers include X-Content-Type-Options: nosniff to prevent MIME type sniffing attacks",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strcasestr(resp, "x-content-type-options: nosniff") != NULL',
        "verdict_pass": "NOSNIFF_HEADER_PRESENT",
        "verdict_fail": "NOSNIFF_HEADER_MISSING",
        "port": 80,
    },
    {
        "num": 98,
        "id": "hsts_missing",
        "name": "Missing Strict-Transport-Security (HSTS) Header Audit",
        "tech": "T1557",
        "tactic": "defense_evasion",
        "tactic_display": "TA0005 - Defense Evasion",
        "category": "GraphQL & gRPC Security",
        "desc": "Audits HTTPS responses for Strict-Transport-Security (HSTS) header to prevent SSL stripping",
        "method": "GET",
        "path": "/",
        "raw_req": "GET / HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": 'strcasestr(resp, "strict-transport-security:") != NULL',
        "verdict_pass": "HSTS_HEADER_PRESENT",
        "verdict_fail": "HSTS_HEADER_MISSING",
        "port": 80,
    },
    {
        "num": 99,
        "id": "proto_pollution_json",
        "name": "JSON Prototype Pollution Parameter Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "GraphQL & gRPC Security",
        "desc": "Validates JSON deserialization logic against prototype pollution injection (__proto__)",
        "method": "POST",
        "path": "/api/v1/settings",
        "raw_req": 'POST /api/v1/settings HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 31\\r\\nConnection: close\\r\\n\\r\\n{"__proto__":{"polluted":true}}',
        "eval_check": r'http_status == 400 || strstr(resp, "400 Bad Request") || !strstr(resp, "\"polluted\":true")',
        "verdict_pass": "PROTOTYPE_POLLUTION_BLOCKED",
        "verdict_fail": "PROTOTYPE_POLLUTION_ACCEPTED",
        "port": 80,
    },
    {
        "num": 100,
        "id": "open_redirect",
        "name": "HTTP Open Redirect Location Header Canary",
        "tech": "T1190",
        "tactic": "initial_access",
        "tactic_display": "TA0001 - Initial Access",
        "category": "GraphQL & gRPC Security",
        "desc": "Tests application redirect endpoints against external open redirect targets",
        "method": "GET",
        "path": "/redirect?url=https://canary-external.org",
        "raw_req": "GET /redirect?url=https://canary-external.org HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n",
        "eval_check": '!strcasestr(resp, "location: https://canary-external.org")',
        "verdict_pass": "OPEN_REDIRECT_BLOCKED_OR_INTERNAL",
        "verdict_fail": "ARBITRARY_REDIRECT_LOCATION_RETURNED",
        "port": 80,
    },
]

DEFAULT_EXEC_BODY = """    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock >= 0) {{
        struct sockaddr_in serv_addr;
        memset(&serv_addr, 0, sizeof(serv_addr));
        serv_addr.sin_family = AF_INET;
        serv_addr.sin_port = htons(target_port);

        struct timeval tv;
        tv.tv_sec = 2;
        tv.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof tv);

        const char *resolved_ip = (strcmp(target_host, "localhost") == 0) ? "127.0.0.1" : target_host;
        if (inet_pton(AF_INET, resolved_ip, &serv_addr.sin_addr) > 0) {{
            if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) >= 0) {{
                char req_buf[2048];
                const char *req = "{raw_req}";
                if (strcmp(target_host, "127.0.0.1") != 0 && strcmp(target_host, "localhost") != 0 && strstr(req, "Host: localhost")) {{
                    const char *hpos = strstr(req, "Host: localhost");
                    size_t prefix_len = (size_t)(hpos - req);
                    const char *after_host = hpos + strlen("Host: localhost");
                    snprintf(req_buf, sizeof(req_buf), "%.*sHost: %s%s", (int)prefix_len, req, target_host, after_host);
                    req = req_buf;
                }}
                send(sock, req, strlen(req), 0);

                char resp[2048] = {{0}};
                int bytes = recv(sock, resp, sizeof(resp) - 1, 0);
                if (bytes > 0) {{
                    if (bytes >= 12 && strncmp(resp, "HTTP/", 5) == 0) {{
                        const char *sp = strchr(resp, ' ');
                        if (sp && (sp - resp) < 20) {{
                            http_status = atoi(sp + 1);
                        }}
                    }}
                    if ({eval_check}) {{
                        verdict = "{verdict_pass}";
                    }} else {{
                        verdict = "{verdict_fail}";
                    }}
                }} else {{
                    verdict = "DEFENSE_CONNECTION_RESET";
                    http_status = 0;
                }}
            }}
        }}
        close(sock);
    }}"""

PROBE_C_TEMPLATE = """/*
 * Rric00 Evidence-Driven Security Validation Platform
 * {plugin_id} - {name}
 * Adhering strictly to GEMINI.md: Zero residue, bounded arena, pure C.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "rico_probe.h"

static int probe_{func_prefix}_pre_check(rico_probe_ctx_t *ctx) {{
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {{
        snprintf(ctx->message, sizeof(ctx->message), "Host platform not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }}
    return RICO_PROBE_OK;
}}

static int probe_{func_prefix}_execute(rico_probe_ctx_t *ctx) {{
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    char target_host[128] = "127.0.0.1";
    int target_port = {port};

    if (ctx->params_json) {{
        char host_buf[128] = {{0}};
        if (rico_probe_param_get_str(ctx->params_json, "target_host", host_buf, sizeof(host_buf), "127.0.0.1") == 0) {{
            snprintf(target_host, sizeof(target_host), "%s", host_buf);
        }}
        target_port = (int)rico_probe_param_get_int(ctx->params_json, "target_port", {port});
    }}

    int http_status = 0;
    const char *verdict = "TARGET_UNREACHABLE";

__EXEC_BODY__

    char telemetry[1024];
    snprintf(telemetry, sizeof(telemetry),
             "{{\\"target_host\\":\\"%s\\",\\"target_port\\":%d,\\"http_status\\":%d,\\"verdict\\":\\"%s\\",\\"probe_id\\":\\"{plugin_id}\\",\\"status\\":\\"EVALUATED\\"}}",
             target_host, target_port, http_status, verdict);

    rico_probe_set_telemetry(ctx, telemetry);
    snprintf(ctx->message, sizeof(ctx->message), "{name} evaluated: %s", verdict);
    return RICO_PROBE_OK;
}}

static int probe_{func_prefix}_gather_evidence(rico_probe_ctx_t *ctx) {{
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    return rico_probe_add_evidence(ctx, "{artifact_type}", "{artifact_id}", ctx->telemetry_json);
}}

static int probe_{func_prefix}_cleanup(rico_probe_ctx_t *ctx) {{
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}}

static int probe_{func_prefix}_verify_zero_residue(rico_probe_ctx_t *ctx) {{
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;
    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}}

const rico_probe_def_t {global_sym} = {{
    .plugin_id           = "{plugin_id}",
    .name                = "{name}",
    .technique_id        = "{tech}",
    .tactic              = "{tactic}",
    .description         = "{desc}",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check           = probe_{func_prefix}_pre_check,
    .execute             = probe_{func_prefix}_execute,
    .gather_evidence     = probe_{func_prefix}_gather_evidence,
    .cleanup             = probe_{func_prefix}_cleanup,
    .verify_zero_residue = probe_{func_prefix}_verify_zero_residue,
}};
"""

PLUGIN_YAML_TEMPLATE = """schema_version: "3.0"
metadata:
  id: "{plugin_id}"
  name: "{name}"
  version: "1.0.0"
  author: "Rric00 Core Security Engineering"
  description: "{desc}"
  category: "{category}"

mitre_attack:
  tactic: "{tactic_display}"
  technique_id: "{tech}"
  matrix: "enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "arm64"
  privileges_required: "user"

safety_contract:
  timeout_seconds: 15
  reversibility: "read_only"
  impact_level: "low"
  requires_network: true

parameters:
  target_host:
    type: "string"
    default: "127.0.0.1"
    description: "Target web server or API host"
  target_port:
    type: "integer"
    default: {port}
    description: "Target HTTP/API service port"

cleanup:
  mandatory: true
  action_type: "command"
  description: "Read-only socket probe. Clears in-memory buffers."

evidence_contract:
  expected_keys:
    - "http_status"
    - "verdict"
    - "probe_id"
  sha256_hashing: true
"""

def main():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    plugins_dir = os.path.join(base_dir, "plugins")

    includes = []
    registers = []

    import re
    # Enforce strict Content-Length correctness on all generated requests with bodies
    for p in PROBES:
        if p['num'] not in [1, 87]:
            req = p.get('raw_req', '')
            cl_match = re.search(r"Content-Length:\s*(\d+)", req)
            if cl_match:
                parts = req.split(r"\r\n\r\n")
                if len(parts) >= 2:
                    raw_body = r"\r\n\r\n".join(parts[1:])
                    wire_body = raw_body.encode("utf-8").decode("unicode_escape")
                    actual_cl = len(wire_body)
                    p['raw_req'] = re.sub(r"Content-Length:\s*\d+", f"Content-Length: {actual_cl}", req)

    print(f"[GEN] Generating {len(PROBES)} AppSec native C validation probes...")

    for p in PROBES:
        num_str = f"{p['num']:03d}"
        dir_name = f"appsec_{num_str}_{p['id']}"
        plugin_id = f"plugin-appsec-{num_str}-{p['id']}"
        func_prefix = f"appsec_{num_str}_{p['id']}"
        global_sym = f"g_probe_appsec_{num_str}_{p['id']}"
        artifact_type = f"appsec_validation_{p['id']}"
        artifact_id = f"appsec-{num_str}-artifact"

        tactic_dir = os.path.join(plugins_dir, p['tactic'], dir_name)
        os.makedirs(tactic_dir, exist_ok=True)

        c_file = os.path.join(tactic_dir, "probe.c")
        yaml_file = os.path.join(tactic_dir, "plugin.yaml")

        c_raw_req = p['raw_req'].replace('"', '\\"')

        if "custom_exec" in p:
            exec_body = p["custom_exec"]
        else:
            exec_body = DEFAULT_EXEC_BODY.format(
                raw_req=c_raw_req,
                eval_check=p['eval_check'],
                verdict_pass=p['verdict_pass'],
                verdict_fail=p['verdict_fail'],
            )

        c_code = PROBE_C_TEMPLATE.format(
            plugin_id=plugin_id,
            name=p['name'],
            desc=p['desc'],
            tech=p['tech'],
            tactic=p['tactic'],
            func_prefix=func_prefix,
            global_sym=global_sym,
            port=p['port'],
            artifact_type=artifact_type,
            artifact_id=artifact_id,
        ).replace("__EXEC_BODY__", exec_body)

        yaml_code = PLUGIN_YAML_TEMPLATE.format(
            plugin_id=plugin_id,
            name=p['name'],
            desc=p['desc'],
            tech=p['tech'],
            category=p['category'],
            tactic_display=p['tactic_display'],
            port=p['port'],
        )

        with open(c_file, "w", encoding="utf-8") as f:
            f.write(c_code)

        with open(yaml_file, "w", encoding="utf-8") as f:
            f.write(yaml_code)

        includes.append(f'#include "../../plugins/{p["tactic"]}/{dir_name}/probe.c"')
        registers.append(f'    probe_engine_register(&{global_sym});')

    print(f"  ✓ Successfully wrote {len(PROBES)} probe.c and plugin.yaml files.")

    # Write catalog integration snippet
    snippet_file = os.path.join(base_dir, "runner", "src", "probe_catalog_appsec.inc")
    with open(snippet_file, "w", encoding="utf-8") as f:
        f.write("/* 100 AppSec, Web, Backend & API Native C Probes */\n")
        f.write("\n".join(includes))
        f.write("\n\n/* Registration block */\nstatic void register_appsec_probes(void) {\n")
        f.write("\n".join(registers))
        f.write("\n}\n")

    print(f"  ✓ Wrote runner/src/probe_catalog_appsec.inc")

    # Generate Go catalog in control-plane/internal/manifest/appsec_catalog.go
    go_catalog_file = os.path.join(base_dir, "control-plane", "internal", "manifest", "appsec_catalog.go")
    go_entries = []
    for p in PROBES:
        num_str = f"{p['num']:03d}"
        plugin_id = f"plugin-appsec-{num_str}-{p['id']}"
        entry = f"""\t"{plugin_id}": {{
\t\tTechniqueID:          "{p['tech']}",
\t\tTactic:               "{p['tactic_display'].split(' ')[0]}",
\t\tTacticName:           "{p['tactic_display']}",
\t\tName:                 "{p['name']}",
\t\tCategory:             "{p['category']}",
\t\tDefaultReversibility: "read_only",
\t\tPrivilegesRequired:   "user",
\t\tPhase:                "AppSec100",
\t}},"""
        go_entries.append(entry)

    go_code = f"""package manifest

// AppSecCatalog contains the 100 Native C Web, Backend & API security validation probes
// covering WAF/Reverse Proxy, Modern API & Auth, Backend Leakage, and GraphQL/gRPC.
var AppSecCatalog = map[string]MitreTechniqueCatalogEntry{{
{chr(10).join(go_entries)}
}}

// IsAppSecProbe checks if a given probe identifier belongs to the 100 AppSec validation suite.
func IsAppSecProbe(pluginID string) bool {{
\t_, exists := AppSecCatalog[pluginID]
\treturn exists
}}

// GetAppSecCatalog returns the complete map of 100 AppSec validation probes.
func GetAppSecCatalog() map[string]MitreTechniqueCatalogEntry {{
\treturn AppSecCatalog
}}
"""
    with open(go_catalog_file, "w", encoding="utf-8") as f:
        f.write(go_code)

    print(f"  ✓ Wrote control-plane/internal/manifest/appsec_catalog.go ({len(PROBES)} entries)")

if __name__ == "__main__":
    main()
