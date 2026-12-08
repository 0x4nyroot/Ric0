#define _POSIX_C_SOURCE 200809L
#include "rico_probe_v4.h"
#include <arpa/inet.h>
#include <assert.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void test_fail_closed_http_classifier(void) {
    char verdict[64];
    assert(rico_v4_classify_fail_closed_http(404, false, false, verdict, sizeof(verdict)));
    assert(strcmp(verdict, RICO_VERDICT_ENDPOINT_NOT_FOUND_404) == 0);

    assert(rico_v4_classify_fail_closed_http(429, false, false, verdict, sizeof(verdict)));
    assert(strcmp(verdict, RICO_VERDICT_RATE_LIMITED_429) == 0);
    assert(!rico_v4_classify_fail_closed_http(429, true, false, verdict, sizeof(verdict)));

    assert(rico_v4_classify_fail_closed_http(422, false, false, verdict, sizeof(verdict)));
    assert(strcmp(verdict, RICO_VERDICT_SCHEMA_REJECTED_422) == 0);

    assert(rico_v4_classify_fail_closed_http(401, false, true, verdict, sizeof(verdict)));
    assert(strcmp(verdict, RICO_VERDICT_AUTH_REQUIRED_401) == 0);

    /* Ensure generic API JSON keys no longer trigger false positives */
    assert(!rico_v4_has_acceptance_indicator("{\"ok\":true,\"success\":true,\"accepted\":true,\"updated\":true}", "\"specific_gap\":true"));
    assert(rico_v4_has_acceptance_indicator("{\"specific_gap\":true}", "\"specific_gap\":true"));
    assert(rico_v4_has_acceptance_indicator("{\"control_gap\":true}", "\"specific_gap\":true"));
    assert(!rico_v4_has_acceptance_indicator("{\"control_gap\":false,\"specific_gap\":true}", "\"specific_gap\":true"));

    assert(!rico_v4_has_caller_auth("{\"target_host\":\"127.0.0.1\"}"));
    assert(rico_v4_has_caller_auth("{\"auth_token\":\"tok123\"}"));
    assert(rico_v4_has_caller_auth("{\"cookie\":\"sid=xyz\"}"));
}

static void test_session_and_csrf_jar(void) {
    rico_http_session_t sess;
    assert(rico_session_init(&sess, "127.0.0.1", 5432, false, 5) == RICO_PROBE_ERR_INVALID);
    assert(rico_session_init(&sess, "127.0.0.1", 8080, false, 5) == RICO_PROBE_OK);
    assert(rico_session_set_cookie(&sess, "sid", "abc123") == RICO_PROBE_OK);
    assert(rico_session_set_cookie(&sess, "bad\r\n", "val") == RICO_PROBE_ERR_INVALID);

    const char *mock_resp = "HTTP/1.1 200 OK\r\nSet-Cookie: XSRF-TOKEN=tok999; Path=/\r\n\r\n{\"csrf_token\":\"csrf_xyz\"}";
    assert(rico_session_extract_csrf(&sess, mock_resp, "csrf_token") == RICO_PROBE_OK);
    assert(strcmp(sess.csrf_token, "csrf_xyz") == 0);

    rico_session_clear(&sess);
    assert(sess.target_port == 0);

    /* Header helpers must inspect only the HTTP header block and never match body content */
    const char *hdr_vs_body =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html\r\n"
        "Set-Cookie: sid=real123\r\n"
        "\r\n"
        "<html>Set-Cookie: fake=1; HttpOnly; Secure\nStrict-Transport-Security: max-age=1</html>";
    assert(rico_v4_has_header_ci(hdr_vs_body, "Set-Cookie"));
    assert(!rico_v4_header_contains_ci(hdr_vs_body, "Set-Cookie", "HttpOnly"));
    assert(!rico_v4_has_header_ci(hdr_vs_body, "Strict-Transport-Security"));

    /* Body-only & HTML-shell helpers */
    assert(rico_v4_body_contains_any_ci(hdr_vs_body, (const char *const[]){"strict-transport-security"}, 1U));
    assert(rico_v4_is_html_shell(hdr_vs_body));
    assert(!rico_v4_is_echo_mirror(hdr_vs_body));
}

static void test_asn1_krb5_smb_ntlm_parsers(void) {
    /* Valid DER SEQUENCE */
    const uint8_t der_seq[] = {0x30, 0x03, 0x02, 0x01, 0x05};
    rico_asn1_tlv_t tlv;
    assert(rico_asn1_parse_tlv(der_seq, sizeof(der_seq), &tlv) == RICO_PROBE_OK);
    assert(tlv.tag == 0x30 && tlv.length == 3 && !tlv.non_canonical_der);

    /* Non-canonical BER indefinite length rejected */
    const uint8_t ber_indef[] = {0x30, 0x80, 0x00, 0x00};
    assert(rico_asn1_parse_tlv(ber_indef, sizeof(ber_indef), &tlv) == RICO_PROBE_ERR_INVALID);

    /* Kerberos AS-REQ builder + KRB-ERROR parser */
    int32_t enctypes[2] = {18, 23};
    uint8_t krb_req[512];
    size_t krb_len = 0;
    assert(rico_krb5_build_as_req("CORP.LOCAL", "alice", enctypes, 2, true, krb_req, sizeof(krb_req), &krb_len) == RICO_PROBE_OK);
    assert(krb_len > 20 && krb_req[4] == 0x6A);

    const uint8_t krb_err[] = {0x7E, 0x07, 0x30, 0x05, 0xA6, 0x03, 0x02, 0x01, 25};
    int32_t err_code = 0;
    assert(rico_krb5_parse_err(krb_err, sizeof(krb_err), &err_code) == RICO_PROBE_OK);
    assert(err_code == 25);

    /* NTLM Type 2 Challenge parser */
    uint8_t ntlm[56];
    memset(ntlm, 0, sizeof(ntlm));
    memcpy(ntlm, "NTLMSSP\0", 8);
    ntlm[8] = 2;
    ntlm[20] = 0x05; ntlm[21] = 0x82;
    ntlm[40] = 4; ntlm[44] = 48;
    uint32_t flags = 0;
    bool has_ti = false;
    assert(rico_ntlm_parse_challenge(ntlm, sizeof(ntlm), &flags, &has_ti) == RICO_PROBE_OK);
    assert(has_ti == true && (flags & 0x00008205U) == 0x00008205U);
}

static void test_crypto_cloud_doc_and_oast(void) {
    /* Shannon entropy */
    const uint8_t low_ent[16] = {0};
    assert(rico_crypto_shannon_entropy(low_ent, sizeof(low_ent)) == 0.0);
    const uint8_t high_ent[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    assert(rico_crypto_shannon_entropy(high_ent, sizeof(high_ent)) > 3.9);

    /* AWS SigV4 deterministic signing */
    char auth_hdr[512];
    assert(rico_aws_sigv4_sign(
        "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "us-east-1", "sts", "20261125T120000Z", "GET", "/", "Action=GetCallerIdentity",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        auth_hdr, sizeof(auth_hdr)) == RICO_PROBE_OK);
    assert(strstr(auth_hdr, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261125/us-east-1/sts/aws4_request") != NULL);

    /* JWT header inspector */
    char alg[32], kid[64];
    bool has_jku = false;
    /* {"alg":"RS256","kid":"key-1","jku":"http://oast.local/jwks"} */
    const char *jwt = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwiamt1IjoiaHR0cDovL29hc3QubG9jYWwvandrcyJ9.e30.sig";
    assert(rico_jwt_jwks_verify(jwt, alg, sizeof(alg), kid, sizeof(kid), &has_jku) == RICO_PROBE_OK);
    assert(strcmp(alg, "RS256") == 0 && strcmp(kid, "key-1") == 0 && has_jku == true);

    /* Zip slip canary & XML XXE canary */
    uint8_t zip_buf[512];
    size_t zip_len = 0;
    const uint8_t payload[] = "canary";
    assert(rico_zip_build_canary("../../rico_canary.txt", payload, 6, zip_buf, sizeof(zip_buf), &zip_len) == RICO_PROBE_OK);
    assert(zip_len > 60 && zip_buf[0] == 'P' && zip_buf[1] == 'K');

    char xml_buf[512];
    size_t xml_len = 0;
    assert(rico_xml_build_safe_canary("http://oast.local/dtd", "canary", xml_buf, sizeof(xml_buf), &xml_len) == RICO_PROBE_OK);
    assert(strstr(xml_buf, "DOCTYPE canary") != NULL);

    /* OAST FQDN formatting */
    char fqdn[128];
    assert(rico_oast_format_token("oast.rico.local", "nonce_01", fqdn, sizeof(fqdn)) == RICO_PROBE_OK);
    assert(strcmp(fqdn, "nonce_01.oast.rico.local") == 0);
    assert(rico_oast_format_token("oast.rico.local", "bad;nonce", fqdn, sizeof(fqdn)) == RICO_PROBE_ERR_INVALID);

    /* Canonical verdict taxonomy & multi-signal HTTP confirmation */
    assert(strcmp(rico_v4_canonical_verdict("CONTROL_BYPASS_ACCEPTED"), RICO_VERDICT_CONTROL_GAP_CONFIRMED) == 0);
    assert(strcmp(rico_v4_canonical_verdict("CONFIRMED_RESOURCE_EXPOSURE"), RICO_VERDICT_CONTROL_GAP_CONFIRMED) == 0);
    assert(strcmp(rico_v4_canonical_verdict("SESSION_COOKIE_MISSING_HTTPONLY"), RICO_VERDICT_CONTROL_GAP_CONFIRMED) == 0);
    assert(strcmp(rico_v4_canonical_verdict("AUTH_OR_VALIDATION_REJECTED"), RICO_VERDICT_BLOCKED_BY_DEFENSE) == 0);
    assert(strcmp(rico_v4_canonical_verdict("COOKIE_HTTPONLY_COMPLIANT_OR_NONE"), RICO_VERDICT_CONTROL_ENFORCED) == 0);
    assert(strcmp(rico_v4_canonical_verdict("ENDPOINT_NOT_FOUND_404"), RICO_VERDICT_ENDPOINT_NOT_FOUND_404) == 0);
    assert(strcmp(rico_v4_canonical_verdict("RATE_LIMITED_429"), RICO_VERDICT_RATE_LIMITED_429) == 0);

    const char *echo_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nHostname: echo-1\nRemoteAddr: 10.0.0.2\nHost: localhost";
    assert(!rico_v4_confirm_http_finding("127.0.0.1", 0, 1, "/test", 200, echo_resp, NULL, 0, false));
    const char *spa_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!doctype html><html><body>SPA</body></html>";
    assert(!rico_v4_confirm_http_finding("127.0.0.1", 0, 1, "/.env", 200, spa_resp, NULL, 0, false));

    const char *json_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"email\" : \"a@b.c\", \"createdAt\": \"2026-01-01\"}";
    assert(rico_v4_json_has_key(json_resp, "email"));
    assert(rico_v4_json_has_key(json_resp, "createdAt"));
    assert(!rico_v4_json_has_key(json_resp, "password"));
    static const char *const k_jk[] = {"missing_key", "email"};
    static const char *const k_tm[] = {"nonexistent_sig"};
    assert(rico_v4_match_body_or_json_key(json_resp, k_jk, 2U, k_tm, 1U));

    /* Raw Cookie header parsing (no forced rico_session= wrapper) */
    rico_http_session_t csess;
    assert(rico_session_init(&csess, "127.0.0.1", 8080, false, 3) == RICO_PROBE_OK);
    assert(rico_session_set_cookie_header(&csess, "JSESSIONID=jvm99; csrftoken=xyz") == RICO_PROBE_OK);
    assert(csess.cookie_count == 2);
    assert(strcmp(csess.cookies[0].name, "JSESSIONID") == 0 && strcmp(csess.cookies[0].value, "jvm99") == 0);
    assert(strcmp(csess.cookies[1].name, "csrftoken") == 0 && strcmp(csess.cookies[1].value, "xyz") == 0);
    assert(rico_session_set_cookie(&csess, "rico_session", "sid=abc") == RICO_PROBE_OK);
    assert(csess.cookie_count == 3 && strcmp(csess.cookies[2].name, "sid") == 0);
    rico_session_clear(&csess);

    /* DOM sink dataflow proximity check */
    const char *safe_js = "HTTP/1.1 200 OK\r\n\r\n<script>console.log(location.href); /* innerHTML mentioned in docs */</script>";
    const char *vuln_js = "HTTP/1.1 200 OK\r\n\r\n<script>el.innerHTML = new URLSearchParams(location.search).get('q');</script>";
    assert(!rico_v4_has_dom_sink_dataflow(safe_js));
    assert(rico_v4_has_dom_sink_dataflow(vuln_js));
}

typedef struct {
    int listen_fd;
    int port;
    volatile int stop;
} fp_mock_srv_t;

static void *fp_mock_server_thread(void *arg) {
    fp_mock_srv_t *srv = (fp_mock_srv_t *)arg;
    while (!srv->stop) {
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        char buf[1024];
        ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            if (strstr(buf, "GET /__rico_soft404_canary") != NULL) {
                const char *r = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
                (void)send(cfd, r, strlen(r), 0);
            } else if (strstr(buf, "GET /api/leak?q=exploit") != NULL) {
                const char *r = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"leaked\":\"root:x:0:0:root:/root:/bin/bash\",\"extra\":\"much_larger_response_body_payload\"}";
                (void)send(cfd, r, strlen(r), 0);
            } else {
                const char *r = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"items\":[],\"status\":\"ok\"}";
                (void)send(cfd, r, strlen(r), 0);
            }
        }
        close(cfd);
    }
    return NULL;
}

static void test_null_marker_baseline_fp_filter(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    int opt = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(lfd, 8) == 0);
    socklen_t alen = sizeof(addr);
    assert(getsockname(lfd, (struct sockaddr *)&addr, &alen) == 0);
    int port = ntohs(addr.sin_port);

    fp_mock_srv_t srv = { .listen_fd = lfd, .port = port, .stop = 0 };
    pthread_t th;
    assert(pthread_create(&th, NULL, fp_mock_server_thread, &srv) == 0);

    /* 1. Identical baseline vs probe response with NULL markers MUST be filtered as FP */
    const char *same_probe_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"items\":[],\"status\":\"ok\"}";
    assert(!rico_v4_confirm_http_finding("127.0.0.1", port, 2U, "/api/search?q='OR+1=1", 200, same_probe_resp, NULL, 0, false));

    /* 2. Distinct leaked response with NULL markers passes baseline diff */
    const char *diff_probe_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"leaked\":\"root:x:0:0:root:/root:/bin/bash\",\"extra\":\"much_larger_response_body_payload\"}";
    assert(rico_v4_confirm_http_finding("127.0.0.1", port, 2U, "/api/leak?q=exploit", 200, diff_probe_resp, NULL, 0, false));

    srv.stop = 1;
    shutdown(lfd, SHUT_RDWR);
    close(lfd);
    pthread_join(th, NULL);
}

typedef struct {
    int listen_fd;
    volatile int stop;
} transport_mock_srv_t;

static void *transport_mock_server_thread(void *arg) {
    transport_mock_srv_t *srv = (transport_mock_srv_t *)arg;
    /* Real gzip bytes for {"ok":true,"transport":"c11"} (29 bytes) */
    static const uint8_t k_gz_json[] = {
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03,
        0xab, 0x56, 0xca, 0xcf, 0x56, 0xb2, 0x2a, 0x29, 0x2a, 0x4d,
        0xd5, 0x51, 0x2a, 0x29, 0x4a, 0xcc, 0x2b, 0x2e, 0xc8, 0x2f,
        0x2a, 0x51, 0xb2, 0x52, 0x4a, 0x36, 0x34, 0x54, 0xaa, 0x05,
        0x00, 0x64, 0xf4, 0x76, 0x2c, 0x1d, 0x00, 0x00, 0x00
    };
    while (!srv->stop) {
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        char buf[2048];
        ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            if (strncmp(buf, "PRI * HTTP/2.0", 14) == 0) {
                /* Send server SETTINGS + HEADERS(:status 200) + DATA({"h2":"ok"}) */
                static const uint8_t h2_resp[] = {
                    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, /* SETTINGS */
                    0x00, 0x00, 0x01, 0x01, 0x04, 0x00, 0x00, 0x00, 0x01, /* HEADERS stream 1 END_HEADERS */
                    0x88,                                                 /* indexed :status 200 */
                    0x00, 0x00, 0x0b, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, /* DATA stream 1 END_STREAM */
                    '{', '"', 'h', '2', '"', ':', '"', 'o', 'k', '"', '}'
                };
                (void)send(cfd, (const char *)h2_resp, sizeof(h2_resp), 0);
            } else if (strstr(buf, "GET /redir") != NULL) {
                const char *r = "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                (void)send(cfd, r, strlen(r), 0);
            } else if (strstr(buf, "GET /final") != NULL) {
                /* Chunked + gzipped response */
                char hdr[256];
                int hn = snprintf(hdr, sizeof(hdr),
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                  "Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n"
                                  "%zx\r\n", sizeof(k_gz_json));
                (void)send(cfd, hdr, (size_t)hn, 0);
                (void)send(cfd, (const char *)k_gz_json, sizeof(k_gz_json), 0);
                (void)send(cfd, "\r\n0\r\n\r\n", 7, 0);
            }
        }
        close(cfd);
    }
    return NULL;
}

static void test_http_transport_chunked_gzip_redirect_h2(void) {
    /* 1. Direct chunked + gzip codec unit test */
    const char *chunked = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    char dechunk_out[64];
    size_t dlen = 0;
    assert(rico_codec_dechunk(chunked, strlen(chunked), dechunk_out, sizeof(dechunk_out), &dlen) == RICO_PROBE_OK);
    assert(dlen == 11 && strcmp(dechunk_out, "hello world") == 0);

    /* 2. HPACK Huffman decode test (RFC 7541 Appendix C.4.1: "www.example.com" = f1e3 c2e5 f23a 6ba0 ab90 f4ff) */
    static const uint8_t k_huff_sample[] = {0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff};
    char huff_out[64];
    size_t huff_len = 0;
    assert(rico_hpack_decode_huffman(k_huff_sample, sizeof(k_huff_sample), huff_out, sizeof(huff_out), &huff_len) == RICO_PROBE_OK);
    assert(strcmp(huff_out, "www.example.com") == 0);

    /* 3. Live socket test for Redirect (302 -> /final) + Chunked + Gzip AND HTTP/2 h2c */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    int opt = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(lfd, 8) == 0);
    socklen_t alen = sizeof(addr);
    assert(getsockname(lfd, (struct sockaddr *)&addr, &alen) == 0);
    int port = ntohs(addr.sin_port);

    transport_mock_srv_t srv = { .listen_fd = lfd, .stop = 0 };
    pthread_t th;
    assert(pthread_create(&th, NULL, transport_mock_server_thread, &srv) == 0);

    rico_http_session_t sess;
    assert(rico_session_init(&sess, "127.0.0.1", port, false, 3) == RICO_PROBE_OK);
    sess.follow_redirects = true;
    sess.max_redirects = 3;
    rico_probe_http_response_t resp;
    memset(&resp, 0, sizeof(resp));
    assert(rico_session_request(&sess, "GET", "/redir", NULL, NULL, 0, &resp) == RICO_PROBE_OK);
    assert(resp.http_status == 200);
    assert(strstr(resp.resp_buf, "{\"ok\":true,\"transport\":\"c11\"}") != NULL);
    rico_session_clear(&sess);

    /* 4. Live HTTP/2 (h2c) request/response test */
    memset(&resp, 0, sizeof(resp));
    assert(rico_probe_http2_exchange("127.0.0.1", port, "GET", "/h2test", NULL, NULL, 0, false, 3, &resp) == RICO_PROBE_OK);
    assert(resp.http_status == 200);
    assert(strstr(resp.resp_buf, "{\"h2\":\"ok\"}") != NULL);

    srv.stop = 1;
    shutdown(lfd, SHUT_RDWR);
    close(lfd);
    pthread_join(th, NULL);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    test_fail_closed_http_classifier();
    test_session_and_csrf_jar();
    test_asn1_krb5_smb_ntlm_parsers();
    test_crypto_cloud_doc_and_oast();
    test_null_marker_baseline_fp_filter();
    test_http_transport_chunked_gzip_redirect_h2();
    printf("✓ All C11 SDK v4 unit tests passed.\n");
    return 0;
}
