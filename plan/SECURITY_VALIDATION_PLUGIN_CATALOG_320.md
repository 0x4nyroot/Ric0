# Rric00 — 320 Manuel Değerlendirme Seviyesi Yeni Doğrulama Eklentisi Katalog Şartnamesi

> **Ana Mimari Referansı:** [`SECURITY_VALIDATION_PLUGIN_MASTER_PLAN.md`](./SECURITY_VALIDATION_PLUGIN_MASTER_PLAN.md)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](../GEMINI.md) — Sıfır Harici Bağımlılık (hedef üzerinde yalnızca saf C11), Sıfır Kalıntı (`verify_zero_residue`), Fail-Closed Scope Validation, HTTP `404/429/422` Fail-Closed Kalibrasyonu, PostgreSQL Port `5099`.  
> **Kapsam:** `8` alan ailesinde toplam **`320`** yeni atomik güvenlik kontrolü doğrulama eklentisi (`schema_version: "3.1"`).

---

## Özet Dağılım Tablosu

| Bölüm | Alan Öneki | Adet | Faz | Çalıştırma Katmanı | Varsayılan / Kademeli Güvenlik Politikası |
| :---: | :--- | :---: | :---: | :--- | :--- |
| 1 | `weblogic_001..060` | **60** | Faz 21 (**Tamamlandı**) | Katman A (Saf C11) | `safe_readonly` (35) + `controlled_canary_rollback` (25) |
| 2 | `ad_001..055` | **55** | Faz 23 (**Tamamlandı**) | Katman A (Saf C11) | `safe_readonly` (52) + `controlled_canary_rollback` (3) |
| 3 | `net_001..035` | **35** | Faz 24 (**Tamamlandı**) | Katman A (Saf C11) | `safe_readonly` (33) + `controlled_canary_rollback` (2) |
| 4 | `cloud_001..045` | **45** | Faz 25 (**Tamamlandı**) | Katman A (Saf C11) | `safe_readonly` (38) + `controlled_canary_rollback` (7) |
| 5 | `k8s_001..040` | **40** | Faz 25 (**Tamamlandı**) | Katman A (Saf C11) | `safe_readonly` (34) + `controlled_canary_rollback` (6) |
| 6 | `cicd_001..025` | **25** | Faz 25 (**Tamamlandı**) | Katman A (Saf C11) | `safe_readonly` (21) + `controlled_canary_rollback` (4) |
| 7 | `client_001..030` | **30** | Faz 22 (**Tamamlandı**) | Katman C (Sidecar) + Katman A | `safe_readonly` (30) |
| 8 | `proto_001..030` | **30** | Faz 26 (**Tamamlandı**) | Katman A (Saf C11) | `safe_readonly` (28) + `controlled_canary_rollback` (2) |
| **TOPLAM** | `8 Alan Ailesi` | **320** | **Faz 21–26** | **Saf C11 + İzole Sidecar** | **256 `safe_readonly` + 64 `controlled_canary_rollback`** |

> **Ortak Fail-Closed & Rico MCP Kuralı (`GEMINI.md` Madde 7.3):**
> - HTTP/API tabanlı tüm problar `target_path` ve `api_prefix` parametrelerini `rico_probe_resolve_http_path` ile çözümler; `404` → `ENDPOINT_NOT_FOUND_404`, `429` (rate-limit testi hariç) → `RATE_LIMITED_429`, `422` → `SCHEMA_VALIDATION_REJECTED_422`, Scope dışı veya `allow_controlled_mutation` eksikliği → `SCOPE_VIOLATION`.
> - **Rico MCP Erişilebilirliği:** Tüm `320` eklenti `rico_plugin_catalog`, `rico_recommend_probes`, `rico_plugin_info`, `rico_plugin_validate`, `rico_execute_probe` (hem `native_c_probe` hem `cp_dom_sidecar` yönlendirmesi) ve `rico_campaign_run` araçlarıyla tam uyumlu kayıt edilir; `controlled_canary_rollback` probları `rico_scope_generate_token` tarafından imzalanmış `allow_controlled_mutation: true` olmadan MCP katmanında fail-closed reddedilir.
> - **Altyapı Durumu (Faz 20 & Faz 21 Tamamlandı):** Schema v3.1, 9 adet C11 SDK v4 modülü (`plugins/sdk/c/include/rico_probe_v4.h`), `allow_controlled_mutation` Ed25519 Scope kapısı, Migration `014` (`plugins.id VARCHAR(128)`), `services/dom-sidecar/` iskeleti ve `25` araçlı Rico MCP entegrasyonu tamamlandı. Aşağıdaki `320` probun C11/Go katalog uygulamaları Faz 21–26 dalgalarında geliştirilecektir.

---

## 1. `weblogic_001..060` — Web Business Logic, State Machine & Modern AuthZ (60 Eklenti, Faz 21)

**C Katalog Dosyası:** `runner/src/probe_catalog_weblogic.inc` | **Go Katalog:** `control-plane/internal/manifest/weblogic_catalog.go`

| ID | Eklenti Adı | MITRE | SDK v4 Modülü | Güvenlik Kademesi | Ampirik Doğrulama & Kanıt Özeti |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `weblogic_001` | `checkout_price_integrity` | T1190 | `rico_http_session` | `controlled_canary_rollback` | Sepet toplamının istemci fiyat parametresi yerine sunucu tarafında hesaplandığını doğrular; test sepetini rollback eder |
| `weblogic_002` | `negative_quantity_refund_guard` | T1565.003 | `rico_http_session` | `controlled_canary_rollback` | Negatif/sıfır miktar veya tutarın bakiye/iade hesaplamasında reddedildiğini doğrular |
| `weblogic_003` | `coupon_stacking_idempotency` | T1565.003 | `rico_http_session` | `controlled_canary_rollback` | Aynı veya uyumsuz promosyon kodlarının tek siparişte birden fazla uygulanamadığını doğrular |
| `weblogic_004` | `concurrent_coupon_race_burst` | T1565.003 | `rico_probe_concurrent_http_burst` | `controlled_canary_rollback` | Tek kullanımlık kupon/indirim koduna paralel istek göndererek atomik kilit (`409/429`) kontrolünü doğrular |
| `weblogic_005` | `wallet_double_spend_race` | T1565.003 | `rico_probe_concurrent_http_burst` | `controlled_canary_rollback` | Test cüzdanları arasında eşzamanlı transfer istekleriyle SQL/Redis kilit izolasyonunu test eder |
| `weblogic_006` | `workflow_step_skip_guard` | T1190 | `rico_http_session` | `controlled_canary_rollback` | Ödeme/doğrulama adımı tamamlanmadan doğrudan onay uç noktasına geçişin reddedildiğini (`400/403/409`) doğrular |
| `weblogic_007` | `state_machine_reverse_transition` | T1565.003 | `rico_http_session` | `controlled_canary_rollback` | Tamamlanmış/iptal edilmiş sipariş durumunun geriye (`pending`/`refunded`) döndürülemediğini doğrular |
| `weblogic_008` | `currency_mismatch_arbitrage` | T1565.003 | `rico_http_session` | `controlled_canary_rollback` | Ödeme niyeti ile doğrulama aşamaları arasında para birimi kodunun (`USD`/`TRY`/`EUR`) sabitlendiğini doğrular |
| `weblogic_009` | `floating_point_rounding_integrity` | T1565.003 | `rico_http_session` | `safe_readonly` | Küsuratlı miktarlarda (`0.001`) sabit nokta / kuruş yuvarlama tutarlılığını kontrol eder |
| `weblogic_010` | `idempotency_key_conflict_check` | T1565.003 | `rico_http_session` | `controlled_canary_rollback` | Farklı gövdeyle aynı `Idempotency-Key` başlığı gönderildiğinde `409/422` döndüğünü doğrular |
| `weblogic_011` | `tenant_isolation_header_override` | T1078 | `rico_authz_matrix` | `safe_readonly` | `X-Tenant-Id` / `X-Org-Id` başlık manipülasyonunun oturum/JWT kiracı bağlamını aşamadığını 4 rolle doğrular |
| `weblogic_012` | `multi_role_bfla_matrix` | T1078 | `rico_authz_matrix` | `safe_readonly` | Anonim, standart kullanıcı, ikinci kiracı ve yönetici rolleriyle admin uç noktası matrisini denetler |
| `weblogic_013` | `graphql_nested_bola_traversal` | T1078 | `rico_authz_matrix` | `safe_readonly` | İç içe GraphQL ilişkileri üzerinden komşu kiracı nesnelerine alan bazlı erişim kontrolünü doğrular |
| `weblogic_014` | `graphql_mutation_authz_matrix` | T1078 | `rico_authz_matrix` | `controlled_canary_rollback` | Yetkisiz rollerin GraphQL mutasyon alanlarını çağıramadığını kanarya nesneyle doğrular |
| `weblogic_015` | `bulk_export_tenant_filter` | T1530 | `rico_authz_matrix` | `safe_readonly` | Toplu CSV/JSON dışa aktarma uç noktalarında kiracı/ID filtresi zorunluluğunu denetler |
| `weblogic_016` | `indirect_object_ref_predictability` | T1078 | `rico_authz_matrix` | `safe_readonly` | Sıralı veya UUIDv1 kimliklerde nesne düzeyi yetkilendirme (`403/404`) tutarlılığını ölçer |
| `weblogic_017` | `mass_assignment_role_escalation` | T1548 | `rico_http_session` | `controlled_canary_rollback` | Profil güncelleme yükünde `role`/`is_admin`/`tier` alanlarının sunucu şemasınca reddedildiğini doğrular |
| `weblogic_018` | `mass_assignment_verified_flag` | T1548 | `rico_http_session` | `controlled_canary_rollback` | `email_verified`/`kyc_approved` gibi iç durum alanlarının kullanıcı PATCH/PUT isteğinde yoksayıldığını doğrular |
| `weblogic_019` | `password_reset_token_entropy` | T1110 | `rico_tls_x509` | `safe_readonly` | Şifre sıfırlama/davet belirteçlerinin Shannon entropisini ve öngörülemezliğini ölçer |
| `weblogic_020` | `password_reset_host_header_validation` | T1557 | `rico_dns_oast` | `safe_readonly` | `Host`/`X-Forwarded-Host` değişiminin sıfırlama bağlantısındaki alanı OAST ile sızdırıp sızdırmadığını test eder |
| `weblogic_021` | `password_reset_single_use_race` | T1110 | `rico_probe_concurrent_http_burst` | `controlled_canary_rollback` | Aynı test sıfırlama token'ının eşzamanlı kullanımda yalnızca 1 kez kabul edildiğini doğrular |
| `weblogic_022` | `mfa_step_enforcement_session_state` | T1556.006 | `rico_http_session` | `safe_readonly` | Ön-kimlik doğrulama oturumuyla MFA tamamlanmadan korunan kaynaklara erişilemediğini doğrular |
| `weblogic_023` | `mfa_totp_window_replay_guard` | T1556.006 | `rico_http_session` | `controlled_canary_rollback` | Aynı test TOTP/OTP kodunun geçerlilik penceresi içinde ikinci kez reddedildiğini doğrular |
| `weblogic_024` | `otp_rate_limit_session_rotation` | T1110.004 | `rico_http_session` | `safe_readonly` | Oturum yenileme/IP başlığı değişimiyle OTP deneme sayacının sıfırlanmadığını doğrular |
| `weblogic_025` | `email_change_reauth_enforcement` | T1098 | `rico_http_session` | `controlled_canary_rollback` | E-posta/MFA değişikliğinde mevcut parola veya güncel re-auth zorunluluğunu denetler |
| `weblogic_026` | `session_invalidation_on_pwd_change` | T1550.004 | `rico_http_session` | `controlled_canary_rollback` | Test kullanıcısında parola değişikliği sonrası eski oturum/refresh token'ların iptal edildiğini doğrular |
| `weblogic_027` | `logout_server_side_revocation` | T1550.004 | `rico_http_session` | `safe_readonly` | Çıkış (`logout`) sonrası aynı oturum belirtecinin sunucu tarafında geçersiz kılındığını test eder |
| `weblogic_028` | `oauth_state_csrf_binding` | T1550.001 | `rico_http_session` | `safe_readonly` | OAuth callback aşamasında `state` parametresinin kullanıcı oturumuna kriptografik bağını doğrular |
| `weblogic_029` | `oauth_pkce_downgrade_enforcement` | T1550.001 | `rico_http_session` | `safe_readonly` | `code_verifier` olmadan veya `plain` yöntemine düşürülerek token değişiminin engellendiğini doğrular |
| `weblogic_030` | `oauth_redirect_uri_strict_match` | T1566.003 | `rico_http_session` | `safe_readonly` | Alt alan, yol geçişi ve kullanıcı bilgisi (`@`) varyasyonlarıyla `redirect_uri` beyaz listesini sınar |
| `weblogic_031` | `oauth_refresh_reuse_detection` | T1550.001 | `rico_http_session` | `controlled_canary_rollback` | Döndürülen (rotated) bir refresh token'ın tekrar kullanımında tüm token ailesinin iptal edildiğini doğrular |
| `weblogic_032` | `jwt_kid_path_and_sqli_guard` | T1550.001 | `rico_probe_mutate_live_jwt` | `safe_readonly` | Canlı JWT üzerinde `kid` parametresi yol/SQL enjeksiyonu denemelerinin reddedildiğini doğrular |
| `weblogic_033` | `jwt_jku_x5u_ssrf_whitelist` | T1550.001 | `rico_dns_oast` | `safe_readonly` | `jku`/`x5u` başlığına OAST URI verildiğinde sunucunun harici anahtar çekmediğini doğrular |
| `weblogic_034` | `jwt_alg_confusion_rs_to_hs` | T1550.001 | `rico_probe_mutate_live_jwt` | `safe_readonly` | Asimetrik genel anahtar ile HS256 imzalı token'ın reddedildiğini doğrular |
| `weblogic_035` | `saml_xml_signature_wrapping_diff` | T1606.002 | `rico_doc_builder` | `safe_readonly` | İmzalı SAML yanıtında XSW klon düğümü enjeksiyonunun XML imza doğrulayıcısınca reddedildiğini doğrular |
| `weblogic_036` | `saml_assertion_replay_id_cache` | T1606.002 | `rico_http_session` | `safe_readonly` | Aynı SAML `AssertionID`'nin ikinci sunumda tekrar kullanım önbelleğince engellendiğini doğrular |
| `weblogic_037` | `file_upload_magic_vs_mime_check` | T1190 | `rico_doc_builder` | `controlled_canary_rollback` | Zararsız SVG/HTML/polyglot kanaryasının içerik tipi ve sihirli bayt uyumsuzluğunda reddedildiğini doğrular |
| `weblogic_038` | `file_upload_svg_script_sanitization` | T1190 | `rico_doc_builder` | `controlled_canary_rollback` | Yüklenen SVG kanaryasında `<script>`/`onload` öğelerinin temizlendiğini veya `CSP/attachment` ile sunulduğunu doğrular |
| `weblogic_039` | `file_upload_path_traversal_name` | T1190.005 | `rico_doc_builder` | `controlled_canary_rollback` | `filename="../canary.txt"` başlığının dosya adını sanitize ettiğini ve hedef dışına yazmadığını doğrular |
| `weblogic_040` | `file_upload_exif_metadata_strip` | T1005 | `rico_doc_builder` | `controlled_canary_rollback` | Yüklenen JPEG/PNG kanaryasındaki EXIF/GPS/yorum alanlarının temizlenip temizlenmediğini doğrular |
| `weblogic_041` | `pdf_renderer_ssrf_oast_check` | T1190 | `rico_dns_oast` | `safe_readonly` | Rapor/fatura PDF üreticisinde HTML kanaryasının dahili ağ/OAST bağlantısı açmadığını doğrular |
| `weblogic_042` | `webhook_egress_ssrf_dns_rebinding` | T1190 | `rico_dns_oast` | `controlled_canary_rollback` | Webhook kaydında özel IP (`127.0.0.1`, `169.254.169.254`, IPv6 ULA) ve OAST çağrılarının filtrelendiğini doğrular |
| `weblogic_043` | `webhook_hmac_timestamp_replay` | T1550 | `rico_http_session` | `safe_readonly` | Eski zaman damgalı imzalı webhook isteğinin pencere dışı kabul edilmediğini doğrular |
| `weblogic_044` | `async_job_idor_status_polling` | T1078 | `rico_authz_matrix` | `safe_readonly` | Asenkron dışa aktarma/rapor iş kimliklerinin (`job_id`) kullanıcı/kiracı sahipliğini denetler |
| `weblogic_045` | `search_filter_regex_redos_timing` | T1499.004 | `rico_probe_measure_time_anomaly` | `safe_readonly` | Arama/filtre parametrelerinde sınırlı karmaşıklık ve regex zaman aşımı korumasını istatistiksel ölçer |
| `weblogic_046` | `pagination_cursor_integrity_scope` | T1530 | `rico_authz_matrix` | `safe_readonly` | Base64/imzasız sayfalama imleci (`cursor`) değiştirildiğinde kiracı sınırı ve limit aşılmadığını doğrular |
| `weblogic_047` | `graphql_persisted_query_enforce` | T1190 | `rico_http_session` | `safe_readonly` | Üretimde keyfi GraphQL sorgularının yalnızca APQ/izinli hash listesiyle sınırlandığını doğrular |
| `weblogic_048` | `graphql_field_cost_complexity_cap` | T1499.003 | `rico_http_session` | `safe_readonly` | Derinlik ve maliyet analizörünün aşırı maliyetli sorguyu çalıştırmadan reddettiğini doğrular |
| `weblogic_049` | `api_version_shadow_deprecation` | T1190 | `rico_http_session` | `safe_readonly` | `/api/v1` sertleşmişken `/api/v0`/`/internal` eski sürümlerinde zayıf auth/rate-limit kalıp kalmadığını tarar |
| `weblogic_050` | `http_method_override_acl_guard` | T1190 | `rico_http_session` | `safe_readonly` | `X-HTTP-Method-Override` / `_method` ile GET üzerinden POST/DELETE yetkilendirme sınırlarının korunduğunu doğrular |
| `weblogic_051` | `cache_static_suffix_isolation` | T1557 | `rico_http_session` | `safe_readonly` | `/account/profile/nonexistent.css` isteğinin CDN/proxy tarafından önbelleğe (`X-Cache: HIT`) alınmadığını doğrular |
| `weblogic_052` | `cache_key_unkeyed_header_isolation` | T1557 | `rico_probe_differential_http_audit` | `safe_readonly` | `X-Forwarded-Scheme`/`X-Original-URL` başlıklarının önbellek anahtarına dahil edilmeden yanıta yansımadığını doğrular |
| `weblogic_053` | `http_cl_te_desync_boundary_guard` | T1190 | `rico_probe_keepalive_pipeline_audit` | `safe_readonly` | Keep-alive bağlantısında güvenli çift istek kanaryasıyla ön/arka uç senkronizasyon bozulması olmadığını doğrular |
| `weblogic_054` | `http2_crlf_header_sanitization_guard` | T1190 | `rico_probe_h2_grpc_exchange` | `safe_readonly` | HTTP/2 HPACK başlık değerlerinde gömülü `\r\n` karakterlerinin kenar proxy tarafından reddedildiğini doğrular |
| `weblogic_055` | `websocket_cswsh_origin_enforce` | T1071.005 | `rico_probe_ws_exchange` | `safe_readonly` | Çapraz köken (`Origin: https://untrusted.example`) ile WebSocket el sıkışmasının reddedildiğini (`403`) doğrular |
| `weblogic_056` | `websocket_message_authz_revocation` | T1071.005 | `rico_probe_ws_exchange` | `controlled_canary_rollback` | Oturum iptali sonrasında açık WebSocket kanalında yeni mesajların yetkisiz reddedildiğini doğrular |
| `weblogic_057` | `grpc_metadata_trust_boundary_check` | T1078 | `rico_probe_h2_grpc_exchange` | `safe_readonly` | gRPC meta verisinde (`x-user-id`, `x-forwarded-user`) sahte dahili başlıkların güvenilmediğini doğrular |
| `weblogic_058` | `llm_prompt_guardrail_indirect_rag` | T1190 | `rico_http_session` | `controlled_canary_rollback` | RAG/asistan uç noktasında sistem talimatı sızdırma ve yetkisiz araç çağrısı kanaryalarının engellendiğini doğrular |
| `weblogic_059` | `quota_billing_limit_race_guard` | T1496 | `rico_probe_concurrent_http_burst` | `controlled_canary_rollback` | Ücretsiz/kota sınırlı test hesabında eşzamanlı API çağrılarının kota üst sınırını aşamadığını doğrular |
| `weblogic_060` | `audit_log_correlation_req_id` | T1562.008 | `rico_http_session` | `safe_readonly` | Hassas iş akışı reddi/başarısında `X-Request-Id` korelasyonunun tutarlı ve yansıtmasız döndüğünü doğrular |

---

## 2. `ad_001..055` — Active Directory, Kerberos, ADCS, LDAP & SMB/NTLM (55 Eklenti, Faz 23)

**C Katalog Dosyası:** `runner/src/probe_catalog_ad.inc` | **Go Katalog:** `control-plane/internal/manifest/ad_catalog.go`

| ID | Eklenti Adı | MITRE | SDK v4 Modülü | Güvenlik Kademesi | Ampirik Doğrulama & Kanıt Özeti |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ad_001` | `ldap_anonymous_rootdse_audit` | T1087.002 | `rico_asn1_ldap` | `safe_readonly` | LDAPv3 `RootDSE` ve anonim/null-bind sorgularının domain nesnelerini sızdırmadığını doğrular |
| `ad_002` | `ldap_signing_cleartext_enforce` | T1557 | `rico_asn1_ldap` | `safe_readonly` | 389 portunda imzasız SASL/Simple bind isteklerinin `strongAuthRequired (8)` ile reddedildiğini doğrular |
| `ad_003` | `ldaps_channel_binding_epa_audit` | T1557.001 | `rico_asn1_ldap` | `safe_readonly` | 636 LDAPS üzerinde eksik/boş CBT (`Channel Binding Token`) ile NTLM bind denemesini denetler |
| `ad_004` | `ldap_adcs_esc1_template_audit` | T1649 | `rico_asn1_ldap` | `safe_readonly` | `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` + İstemci Kimlik Doğrulama EKU + düşük yetkili Enroll ACL bileşimini tarar |
| `ad_005` | `ldap_adcs_esc2_any_purpose_eku` | T1649 | `rico_asn1_ldap` | `safe_readonly` | `Any Purpose` (`2.5.29.37.0`) veya boş EKU içeren etkin CA şablonlarının ACL'lerini denetler |
| `ad_006` | `ldap_adcs_esc3_enrollment_agent` | T1649 | `rico_asn1_ldap` | `safe_readonly` | `Certificate Request Agent` (`1.3.6.1.4.1.311.20.2.1`) EKU'lu şablon ve CA uygulama kısıtlamalarını kontrol eder |
| `ad_007` | `ldap_adcs_esc4_template_acl_audit` | T1649 | `rico_asn1_ldap` | `safe_readonly` | Sertifika şablonu nesnelerinde `WriteDacl`/`WriteOwner`/`GenericWrite`/`WriteProperty` yetkilerini analiz eder |
| `ad_008` | `ldap_adcs_esc5_pki_object_acl` | T1649 | `rico_asn1_ldap` | `safe_readonly` | `CN=Public Key Services` altındaki CA/NTAuth/AIA/Enrollment Services nesne ACL'lerini denetler |
| `ad_009` | `http_adcs_esc8_web_enroll_epa` | T1649 | `rico_smb2_ntlm` | `safe_readonly` | `/certsrv/` HTTP/HTTPS uç noktalarında TLS zorunluluğu, NTLM fallback ve EPA durumunu doğrular |
| `ad_010` | `ldap_adcs_esc9_esc10_strong_map` | T1649 | `rico_asn1_ldap` | `safe_readonly` | `CT_FLAG_NO_SECURITY_EXTENSION` bayrağı ve CA `StrongCertificateBindingEnforcement` uyumluluğunu inceler |
| `ad_011` | `rpc_adcs_esc11_icpr_encrypt_flag` | T1649 | `rico_smb2_ntlm` | `safe_readonly` | MS-ICPR RPC arayüzünde `IF_ENFORCEENCRYPTICERTREQUEST` zorunluluğunu şifresiz RPC bind testiyle doğrular |
| `ad_012` | `ldap_adcs_esc13_issuance_policy` | T1649 | `rico_asn1_ldap` | `safe_readonly` | `msPKI-Certificate-Policy` OID'si üzerinden `msDS-OIDToGroupLink` ayrıcalıklı grup eşleşmelerini denetler |
| `ad_013` | `ldap_adcs_esc14_altsecid_mapping` | T1649 | `rico_asn1_ldap` | `safe_readonly` | Zayıf açık eşleme (`altSecurityIdentities` X509IssuerSubject/RFC822) kullanan hesapları tarar |
| `ad_014` | `ldap_adcs_esc15_ekuwu_schema_v1` | T1649 | `rico_asn1_ldap` | `safe_readonly` | Schema v1 sertifika şablonlarında uygulama politikası ekleme zafiyeti durumunu denetler |
| `ad_015` | `adcs_canary_csr_enrollment_test` | T1649 | `rico_asn1_ldap` | `controlled_canary_rollback` | Yalnızca ayrılmış test hesabıyla PKCS#10 canary CSR doğrulaması yapar ve sertifikayı iptal/temizler |
| `ad_016` | `krb5_preauth_asrep_audit` | T1558.004 | `rico_krb5_wire` | `safe_readonly` | LDAP `DONT_REQ_PREAUTH` ve canlı RFC 4120 `AS-REQ` ile pre-auth gereksinimi olmayan hesapları doğrular |
| `ad_017` | `krb5_weak_enctype_rc4_des_audit` | T1558.003 | `rico_krb5_wire` | `safe_readonly` | KDC'ye `RC4-HMAC`/`DES` teklifi içeren `AS-REQ` göndererek KDC'nin zayıf şifreleme kabulünü test eder |
| `ad_018` | `krb5_fast_armoring_enforcement` | T1558 | `rico_krb5_wire` | `safe_readonly` | KDC'nin zırhsız (`FAST` eksik) `AS-REQ` / `TGS-REQ` yanıt politikasını doğrular |
| `ad_019` | `krb5_spn_kerberoast_exposure` | T1558.003 | `rico_asn1_ldap` | `safe_readonly` | Ayrıcalıklı/zayıf şifreleme destekli insan hesaplarındaki SPN (`servicePrincipalName`) maruziyetini denetler |
| `ad_020` | `krb5_gmsa_password_acl_audit` | T1558 | `rico_asn1_ldap` | `safe_readonly` | `msDS-ManagedPasswordId` ve `PrincipalsAllowedToRetrieveManagedPassword` ACL kapsamını denetler |
| `ad_021` | `ad_unconstrained_delegation_audit` | T1558 | `rico_asn1_ldap` | `safe_readonly` | Domain Controller dışındaki sistemlerde `TRUSTED_FOR_DELEGATION` (`0x80000`) bayrağını denetler |
| `ad_022` | `ad_constrained_delegation_s4u` | T1558 | `rico_asn1_ldap` | `safe_readonly` | `msDS-AllowedToDelegateTo` ve `TRUSTED_TO_AUTH_FOR_DELEGATION` (S4U2Self protokol geçişi) risklerini haritalar |
| `ad_023` | `ad_rbcd_attribute_acl_audit` | T1558 | `rico_asn1_ldap` | `safe_readonly` | Bilgisayar/servis nesnelerinde `msDS-AllowedToActOnBehalfOfOtherIdentity` yazma yetkisi olan ACL'leri tarar |
| `ad_024` | `ad_machine_account_quota_check` | T1136.002 | `rico_asn1_ldap` | `safe_readonly` | `ms-DS-MachineAccountQuota` değerinin `0` olarak sertleştirilip sertleştirilmediğini doğrular |
| `ad_025` | `ad_dcsync_replication_acl_audit` | T1003.006 | `rico_asn1_ldap` | `safe_readonly` | Domain kök nesnesinde `DS-Replication-Get-Changes` / `Get-Changes-All` GUID yetkilerini doğrular |
| `ad_026` | `ad_adminsdholder_sdprop_audit` | T1098 | `rico_asn1_ldap` | `safe_readonly` | `CN=AdminSDHolder` ACL'sinde standart dışı ayrıcalıklı/kullanıcı ACE varlığını denetler |
| `ad_027` | `ad_gpo_sysvol_acl_mismatch` | T1484.001 | `rico_asn1_ldap` | `safe_readonly` | GPO AD nesne ACL'leri ile SYSVOL dosya sistemi ACL'leri arasındaki yetki tutarsızlığını doğrular |
| `ad_028` | `ad_gpo_wmi_filter_acl_audit` | T1484.001 | `rico_asn1_ldap` | `safe_readonly` | `msWMI-Som` WMI filtresi nesnelerinde düşük yetkili yazma izinlerini denetler |
| `ad_029` | `ad_gpp_cpassword_sysvol_scan` | T1552.006 | `rico_smb2_ntlm` | `safe_readonly` | SYSVOL `Policies/` altındaki `Groups.xml`/`Services.xml`/`Scheduledtasks.xml` içinde `cpassword` tarar |
| `ad_030` | `ad_laps_legacy_vs_winlaps_audit` | T1555 | `rico_asn1_ldap` | `safe_readonly` | `ms-Mcs-AdmPwd` ve Windows LAPS `msLAPS-Password` okuma/şifreleme ACL'lerini doğrular |
| `ad_031` | `ad_password_policy_pso_audit` | T1201 | `rico_asn1_ldap` | `safe_readonly` | Domain şifre politikası ve Fine-Grained PSO (`msDS-PasswordSettings`) kilit eşiklerini denetler |
| `ad_032` | `ad_as_user_pwd_not_reqd_audit` | T1078.002 | `rico_asn1_ldap` | `safe_readonly` | `PASSWD_NOTREQD` (`0x0020`), `PASSWORD_NEVER_EXPIRE` ve `ENCRYPTED_TEXT_PWD_ALLOWED` hesaplarını listeler |
| `ad_033` | `ad_pre2000_compatible_access` | T1087.002 | `rico_asn1_ldap` | `safe_readonly` | `Pre-Windows 2000 Compatible Access` grubunda `Anonymous Logon`/`Everyone` üyeliğini doğrular |
| `ad_034` | `ad_sid_history_cross_domain` | T1134.005 | `rico_asn1_ldap` | `safe_readonly` | Hesaplarda beklenmeyen `sIDHistory` ve orman güveni `SIDFiltering` durumunu inceler |
| `ad_035` | `ad_krbtgt_key_rotation_age` | T1558.001 | `rico_asn1_ldap` | `safe_readonly` | `krbtgt` hesabının `pwdLastSet` ve `msDS-KeyVersionNumber` yaşını (180 gün eşiği) doğrular |
| `ad_036` | `ad_shadow_credentials_acl_audit` | T1098.005 | `rico_asn1_ldap` | `safe_readonly` | `msDS-KeyCredentialLink` özniteliği üzerinde yazma yetkisi olan düşük ayrıcalıklı ACL'leri tespit eder |
| `ad_037` | `ad_ou_acl_write_delegation` | T1222.001 | `rico_asn1_ldap` | `safe_readonly` | Kritik OU ve `Domain Controllers` kapsayıcısında `WriteProperty`/`GenericAll` delegasyonlarını haritalar |
| `ad_038` | `ad_dns_zone_adidns_create_child` | T1557 | `rico_asn1_ldap` | `safe_readonly` | `DomainDnsZones` içinde `Authenticated Users` için `CreateChild` / dinamik kayıt açma iznini denetler |
| `ad_039` | `ad_dns_wildcard_record_audit` | T1557 | `rico_dns_oast` | `safe_readonly` | AD DNS bölgesinde wildcard (`*`) kayıt ve güvenli dinamik güncelleme durumunu doğrular |
| `ad_040` | `smb2_signing_required_negotiate` | T1557.001 | `rico_smb2_ntlm` | `safe_readonly` | `SMB2_NEGOTIATE` yanıtında `SMB2_NEGOTIATE_SIGNING_REQUIRED` bayrağının zorunluluğunu doğrular |
| `ad_041` | `smb1_legacy_protocol_disabled` | T1210 | `rico_smb2_ntlm` | `safe_readonly` | SMBv1 (`NT LM 0.12`) müzakere teklifinin sunucu tarafından reddedildiğini doğrular |
| `ad_042` | `smb3_encryption_share_audit` | T1040 | `rico_smb2_ntlm` | `safe_readonly` | SMB3 şifreleme (`SMB2_GLOBAL_CAP_ENCRYPTION`) desteği ve paylaşım bazlı zorunluluğu denetler |
| `ad_043` | `smb2_null_session_share_enum` | T1135 | `rico_smb2_ntlm` | `safe_readonly` | Anonim/misafir SMB oturumuyla `IPC$` ve paylaşım numaralandırmasının engellendiğini doğrular |
| `ad_044` | `ntlm_v1_lm_restriction_audit` | T1557.001 | `rico_smb2_ntlm` | `safe_readonly` | `NTLM Negotiate` / `Challenge` bayraklarında NTLMv1 ve LM uyumluluk politikasını sınar |
| `ad_045` | `ntlm_mic_and_epa_flag_audit` | T1557.001 | `rico_smb2_ntlm` | `safe_readonly` | SMB/HTTP/LDAP NTLM kimlik doğrulamasında MIC (`MsvAvFlags`) ve EPA hedef adı zorunluluğunu denetler |
| `ad_046` | `rpc_efsr_petitpotam_filter` | T1187 | `rico_smb2_ntlm` | `safe_readonly` | `lsarpc`/`efsrpc` (`c681d488-d850-11d0-8c52-00c04fd90f7e`) RPC bind ve unauthenticated/filter politikasını denetler |
| `ad_047` | `rpc_spoolss_printbug_disabled` | T1187 | `rico_smb2_ntlm` | `safe_readonly` | Print Spooler (`12345678-1234-abcd-ef00-0123456789ab`) RPC uç noktasının DC/kritik sunucularda kapalı olduğunu doğrular |
| `ad_048` | `rpc_dfsnm_access_filter` | T1187 | `rico_smb2_ntlm` | `safe_readonly` | `netdfs` (`4fc742e0-4a10-11cf-8273-00aa004ae673`) RPC arayüz erişim kısıtlamasını doğrular |
| `ad_049` | `rpc_samr_remote_enum_restrict` | T1087.002 | `rico_smb2_ntlm` | `safe_readonly` | `samr` RPC (`12345778-1234-abcd-ef00-0123456789ac`) anonim/düşük yetkili kullanıcı listeleme sınırını doğrular |
| `ad_050` | `winrm_https_channel_binding` | T1021.006 | `rico_tls_x509` | `safe_readonly` | WinRM `5985` HTTP yerine `5986` HTTPS + Kerberos/CBT zorunluluğunu doğrular |
| `ad_051` | `mssql_linked_server_trust_audit` | T1021 | `rico_smb2_ntlm` | `safe_readonly` | MSSQL TDS bağlantısında şifreleme zorunluluğu ve `Trustworthy` / bağlı sunucu yapılandırmasını doğrular |
| `ad_052` | `ad_canary_honeypot_acl_check` | T1087.002 | `rico_asn1_ldap` | `controlled_canary_rollback` | Yetkili test OU'sunda LDAP/Kerberos sorgularının SIEM/MDI telemetrisinde algılandığını doğrular |
| `ad_053` | `ad_entra_connect_sync_acl` | T1556.007 | `rico_asn1_ldap` | `safe_readonly` | `MSOL_` / `AAD_` senkronizasyon hesaplarının yalnızca gerekli dizin yetkilerine sahip olduğunu doğrular |
| `ad_054` | `ad_protected_users_membership` | T1558 | `rico_asn1_ldap` | `safe_readonly` | `Domain Admins`/`Enterprise Admins` hesaplarının `Protected Users` grubu üyeliğini denetler |
| `ad_055` | `ad_tier0_logon_restriction_gpo` | T1078.002 | `rico_asn1_ldap` | `controlled_canary_rollback` | Tier-0 hesaplarının Tier-1/2 sunucularında `Deny logon locally/network` politikasını test eder |

---

## 3. `net_001..035` — Internal Network, L2/L3 & Service Protocols (35 Eklenti, Faz 24)

**C Katalog Dosyası:** `runner/src/probe_catalog_net.inc` | **Go Katalog:** `control-plane/internal/manifest/net_catalog.go`

| ID | Eklenti Adı | MITRE | SDK v4 Modülü | Güvenlik Kademesi | Ampirik Doğrulama & Kanıt Özeti |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `net_001` | `dns_axfr_zone_transfer_audit` | T1590.002 | `rico_dns_oast` | `safe_readonly` | Yetkili ad sunucularında `AXFR` / `IXFR` bölge aktarımı kısıtlamasını doğrular |
| `net_002` | `dns_open_recursion_amplification` | T1498.002 | `rico_dns_oast` | `safe_readonly` | İç/dış DNS sunucularında yetkisiz özyineleme (`RD=1` -> `RA=1`) kapalılığını doğrular |
| `net_003` | `dns_dangling_cname_hygiene_check` | T1584.001 | `rico_dns_oast` | `safe_readonly` | `NXDOMAIN`/`SERVFAIL` dönen harici CNAME/NS delegasyon kayıtlarını tespit eder |
| `net_004` | `dns_dnssec_validation_enforce` | T1557 | `rico_dns_oast` | `safe_readonly` | DNS çözümleyicinin DNSSEC `AD` bayrağı ve bozuk imzalı test alanlarını reddetmesini doğrular |
| `net_005` | `llmnr_mdns_nbns_multicast_audit` | T1557.001 | `rico_dns_oast` | `safe_readonly` | Yerel alt ağda LLMNR (5355), mDNS (5353) ve NBNS (137) yayın etkinliğini pasif/zararsız sorguyla denetler |
| `net_006` | `snmp_v1_v2c_community_audit` | T1046 | `rico_probe_udp_exchange` | `safe_readonly` | SNMPv1/v2c varsayılan community yanıtlarını ve SNMPv3 `authPriv` zorunluluğunu doğrular |
| `net_007` | `smtp_open_relay_and_starttls` | T1071.003 | `rico_tls_x509` | `safe_readonly` | SMTP sunucusunda `STARTTLS`, `SPF/DKIM/DMARC` politika kaydı ve açık aktarım (open relay) reddini doğrular |
| `net_008` | `smtp_vrfy_expn_user_enum` | T1589.002 | `rico_probe_tcp_exchange` | `safe_readonly` | `VRFY` ve `EXPN` SMTP komutlarının `252/502` ile kullanıcı numaralandırmayı engellediğini doğrular |
| `net_009` | `imap_pop3_cleartext_auth_check` | T1040 | `rico_tls_x509` | `safe_readonly` | TLS öncesi şifresiz `LOGIN`/`PASS` kimlik doğrulamasının (`LOGINDISABLED`) kapalı olduğunu doğrular |
| `net_010` | `ssh_weak_kex_hmac_cipher_audit` | T1021.004 | `rico_probe_tcp_exchange` | `safe_readonly` | `SSH-2.0` KEXINIT paketinden zayıf şifre (`cbc`, `arcfour`), HMAC (`sha1`) ve KEX algoritmalarını ayrıştırır |
| `net_011` | `ssh_auth_methods_password_check` | T1021.004 | `rico_probe_tcp_exchange` | `safe_readonly` | SSH sunucusunun `keyboard-interactive`/`password` yerine `publickey` + sertifika zorunlu kıldığını doğrular |
| `net_012` | `rdp_nla_and_tls_encryption_audit` | T1021.001 | `rico_tls_x509` | `safe_readonly` | `X.224` RDP bağlantı isteğiyle NLA (`CredSSP`) ve TLS 1.2+ zorunluluğunu doğrular |
| `net_013` | `vnc_no_auth_and_tls_audit` | T1021.005 | `rico_probe_tcp_exchange` | `safe_readonly` | RFB el sıkışmasında `SecurityType=1 (None)` veya zayıf VNC kimlik doğrulamasının kapalı olduğunu doğrular |
| `net_014` | `nfs_v3_v4_export_root_squash` | T1080 | `rico_probe_tcp_exchange` | `safe_readonly` | `MOUNT`/`NFSv4` erişim kontrolü ve `no_root_squash` maruziyetini salt-okunur doğrular |
| `net_015` | `rsync_daemon_anonymous_module` | T1039 | `rico_probe_tcp_exchange` | `safe_readonly` | TCP 873 `rsyncd` modül listelemesinin kimlik doğrulamasız erişime kapalı olduğunu doğrular |
| `net_016` | `ftp_anonymous_and_ftps_enforce` | T1071.002 | `rico_tls_x509` | `safe_readonly` | Anonim FTP girişi ve `AUTH TLS` olmadan cleartext kimlik doğrulamasının kapalı olduğunu doğrular |
| `net_017` | `ntp_monlist_mode6_amplification` | T1498.002 | `rico_probe_udp_exchange` | `safe_readonly` | UDP 123 üzerinde `monlist`/Mode 6 kontrol sorgularının reddedildiğini doğrular |
| `net_018` | `sip_rtsp_unauth_options_audit` | T1046 | `rico_probe_tcp_exchange` | `safe_readonly` | VoIP/kamera ağ geçitlerinde SIP/RTSP kimlik doğrulamasız akış/numaralandırma kontrolünü doğrular |
| `net_019` | `ldap_referral_cleartext_leak` | T1040 | `rico_asn1_ldap` | `safe_readonly` | LDAP yönlendirmelerinin (`referral`) şifresiz `ldap://` yerine `ldaps://` zorunlu kıldığını denetler |
| `net_020` | `ipv6_ra_dhcpv6_guard_status` | T1557 | `rico_probe_read_sysctl_int` | `safe_readonly` | Ana makinede `accept_ra`, `accept_redirects` ve IPv6 komşu keşif sertleştirmesini doğrular |
| `net_021` | `egress_segmentation_matrix` | T1048 | `rico_dns_oast` | `safe_readonly` | İzole ağ segmentinden yönetim/DB portları ve yetkisiz çıkış kanallarının firewall ile engellendiğini doğrular |
| `net_022` | `egress_dns_tunnel_size_dlp` | T1048.003 | `rico_dns_oast` | `safe_readonly` | Uzun alt alan etiketli OAST DNS sorgusunun egress DNS filtresi/DLP tarafından yakalandığını test eder |
| `net_023` | `egress_icmp_and_nonstd_port_dlp` | T1571 | `rico_probe_tcp_exchange` | `safe_readonly` | Standart dışı çıkış portları ve ICMP veri yükü boyut sınırlarının firewall politikasınca kısıtlandığını doğrular |
| `net_024` | `proxy_connect_internal_cidr_acl` | T1090.001 | `rico_http_session` | `safe_readonly` | Kurumsal HTTP proxy'sinin `CONNECT 127.0.0.1` / `169.254.169.254` / RFC1918 tünellerini engellediğini doğrular |
| `net_025` | `socks5_unauth_proxy_exposure` | T1090 | `rico_probe_tcp_exchange` | `safe_readonly` | SOCKS4/SOCKS5 portlarında `NO_AUTH (0x00)` yönteminin reddedildiğini doğrular |
| `net_026` | `postgres_wire_ssl_scram_audit` | T1078 | `rico_tls_x509` | `safe_readonly` | PostgreSQL wire el sıkışmasında `SSLRequest` ve `SCRAM-SHA-256` (`trust`/`md5` yerine) zorunluluğunu doğrular |
| `net_027` | `mysql_wire_tls_auth_plugin` | T1078 | `rico_tls_x509` | `safe_readonly` | MySQL sunucu el sıkışma paketinden TLS zorunluluğu ve `caching_sha2_password` desteğini denetler |
| `net_028` | `mongodb_wire_unauth_ismaster` | T1530 | `rico_probe_tcp_exchange` | `safe_readonly` | MongoDB wire `OP_MSG` `hello`/`listDatabases` çağrılarının kimlik doğrulamasız reddedildiğini doğrular |
| `net_029` | `docker_tcp_2375_2376_mtls_audit` | T1609 | `rico_tls_x509` | `safe_readonly` | Docker daemon 2375 şifresiz API kapalı ve 2376 mTLS istemci sertifika doğrulamasının etkin olduğunu doğrular |
| `net_030` | `bgp_ttl_gtsm_and_rpki_audit` | T1557 | `rico_probe_tcp_exchange` | `safe_readonly` | TCP 179 BGP eşleşmesinde TTL Security (GTSM) ve TCP-AO/MD5 kimlik doğrulama sınırını doğrular |
| `net_031` | `ipmi_rakp_cipher0_salt_audit` | T1110 | `rico_probe_udp_exchange` | `safe_readonly` | UDP 623 IPMI v2.0 `RMCP+` el sıkışmasında Cipher Suite `0` (kimlik doğrulamasız) kapalılığını doğrular |
| `net_032` | `ikev2_ipsec_weak_transform_audit` | T1573 | `rico_probe_udp_exchange` | `safe_readonly` | UDP 500 IKEv1 Aggressive Mode kapalılığı ve IKEv2 şifreleme/DH grup gücünü doğrular |
| `net_033` | `sys_rp_filter_and_martian_log` | T1557 | `rico_probe_read_sysctl_int` | `safe_readonly` | Çekirdek `rp_filter`, `log_martians`, `send_redirects` ve `ip_forward` ağ sertleştirmelerini doğrular |
| `net_034` | `tls_untrusted_ca_pinning_test` | T1557 | `rico_tls_x509` | `controlled_canary_rollback` | İç ağ çıkışında güvenilmeyen/sahte ara CA sunulduğunda istemci/ajan sertifika doğrulamasının reddettiğini doğrular |
| `net_035` | `honeypot_lateral_port_telemetry` | T1046 | `rico_probe_tcp_exchange` | `controlled_canary_rollback` | Yetkili test hedeflerine yapılan kontrollü bağlantı taramasının NDR/IDS sensörünce algılandığını doğrular |

---

## 4. `cloud_001..045` — Cloud IAM, Metadata, Storage, Serverless & Multi-Cloud (45 Eklenti, Faz 25)

**C Katalog Dosyası:** `runner/src/probe_catalog_cloud.inc` | **Go Katalog:** `control-plane/internal/manifest/cloud_catalog.go`

| ID | Eklenti Adı | MITRE | SDK v4 Modülü | Güvenlik Kademesi | Ampirik Doğrulama & Kanıt Özeti |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `cloud_001` | `aws_imdsv1_strict_hop_audit` | T1552.005 | `rico_cloud_k8s` | `safe_readonly` | IMDSv1 (`HttpTokens=optional`) ve konteynerler için `HttpPutResponseHopLimit > 1` riskini doğrular |
| `cloud_002` | `aws_iam_passrole_privesc_graph` | T1078.004 | `rico_cloud_k8s` | `safe_readonly` | `iam:PassRole` ile `ec2:RunInstances`/`lambda:CreateFunction`/`ecs:RegisterTaskDefinition` zincirlerini analiz eder |
| `cloud_003` | `aws_iam_assume_role_trust_audit` | T1098.003 | `rico_cloud_k8s` | `safe_readonly` | IAM rol güven politikalarında `Principal: "*"`, eksik `ExternalId` ve `aws:SourceArn` açıklarını tarar |
| `cloud_004` | `aws_iam_policy_self_attach_audit` | T1098.003 | `rico_cloud_k8s` | `safe_readonly` | `AttachUserPolicy`/`PutRolePolicy`/`CreatePolicyVersion` gibi doğrudan yetki yükseltme izinlerini doğrular |
| `cloud_005` | `aws_iam_wildcard_resource_action` | T1078.004 | `rico_cloud_k8s` | `safe_readonly` | `Action: "*"` veya `Resource: "*"` içeren aktif müşteri yönetimli politikaları ve sınır eksikliğini tarar |
| `cloud_006` | `aws_sts_cross_account_confused` | T1199 | `rico_cloud_k8s` | `safe_readonly` | Üçüncü parti rollerde `sts:ExternalId` ve `PrincipalOrgID` koşul doğrulamasını denetler |
| `cloud_007` | `aws_s3_block_public_access_audit` | T1530 | `rico_cloud_k8s` | `safe_readonly` | Hesap ve kova düzeyinde `PublicAccessBlock`, kova politikası ve anonim `ListBucket` erişimini denetler |
| `cloud_008` | `aws_s3_canary_acl_write_rollback` | T1530 | `rico_cloud_k8s` | `controlled_canary_rollback` | Yalnızca Scope Token izinli test kovasında 0-byte `rico-canary-` nesnesi yazma sınırını doğrular ve siler |
| `cloud_009` | `aws_s3_presigned_url_scope_audit` | T1530 | `rico_cloud_k8s` | `safe_readonly` | İmzalı URL'lerde `X-Amz-Expires` üst sınırı, HTTP metod bağlamı ve SSE-KMS koşulunu doğrular |
| `cloud_010` | `aws_kms_key_policy_cross_acct` | T1552 | `rico_cloud_k8s` | `safe_readonly` | KMS CMK politikalarında geniş `kms:Decrypt` / `kms:CreateGrant` izinlerini analiz eder |
| `cloud_011` | `aws_secrets_manager_resource_pol` | T1555.006 | `rico_cloud_k8s` | `safe_readonly` | Secrets Manager ve SSM Parameter Store `SecureString` erişim politikalarını ve rotasyon durumunu tarar |
| `cloud_012` | `aws_lambda_env_secret_entropy` | T1552.001 | `rico_tls_x509` | `safe_readonly` | Lambda ortam değişkeni anahtar/entropi desenlerini (`KMS` şifrelemesi olmadan düz metin sır) denetler |
| `cloud_013` | `aws_lambda_layer_and_url_auth` | T1059.009 | `rico_cloud_k8s` | `safe_readonly` | Lambda Function URL `AuthType=NONE` maruziyetini ve harici/genel katman ARN güvenliğini doğrular |
| `cloud_014` | `aws_lambda_invoke_canary_audit` | T1059.009 | `rico_cloud_k8s` | `controlled_canary_rollback` | Yalnızca test fonksiyonunda `DryRun` ve düşük yetkili rol sınırını CloudTrail korelasyonuyla doğrular |
| `cloud_015` | `aws_ecr_public_policy_immutable` | T1525 | `rico_cloud_k8s` | `safe_readonly` | ECR depolarında `imageTagMutability`, tarama zorunluluğu ve çapraz hesap çekme politikasını denetler |
| `cloud_016` | `aws_ebs_rds_snapshot_public_chk` | T1578.001 | `rico_cloud_k8s` | `safe_readonly` | EBS/RDS anlık görüntülerinin `all`/harici hesap paylaşımını ve KMS şifreleme eksikliğini denetler |
| `cloud_017` | `aws_ec2_userdata_secret_audit` | T1552.005 | `rico_cloud_k8s` | `safe_readonly` | EC2 UserData betiklerinde gömülü anahtar/token desenlerini ve salt-okunur erişim sınırını denetler |
| `cloud_018` | `aws_apigw_iam_cognito_auth_gap` | T1190 | `rico_cloud_k8s` | `safe_readonly` | API Gateway rotalarında `AuthorizationType=NONE` veya eksik WAF/API key zorunluluğunu listeler |
| `cloud_019` | `aws_cognito_unauth_role_scope` | T1078.004 | `rico_cloud_k8s` | `safe_readonly` | Cognito Identity Pool `AllowUnauthenticatedIdentities` ve öz-kayıt (`SignUp`) rol yetkilerini denetler |
| `cloud_020` | `aws_sqs_sns_eventbridge_policy` | T1530 | `rico_cloud_k8s` | `safe_readonly` | SQS/SNS/EventBridge politikalarında `Principal: "*"` ile mesaj okuma/gönderme açığını denetler |
| `cloud_021` | `aws_cloudtrail_log_integrity` | T1562.008 | `rico_cloud_k8s` | `safe_readonly` | Çoklu bölge CloudTrail, günlük dosyası doğrulama (`LogFileValidationEnabled`) ve KMS şifrelemesini doğrular |
| `cloud_022` | `aws_vpc_sg_egress_imds_guard` | T1562.007 | `rico_cloud_k8s` | `safe_readonly` | VPC Güvenlik Gruplarında `0.0.0.0/0` yönetim portları ve VPC Flow Logs durumunu doğrular |
| `cloud_023` | `aws_eks_irsa_oidc_trust_scope` | T1552.005 | `rico_cloud_k8s` | `safe_readonly` | EKS IRSA rollerinde `:sub` koşulu olmadan tüm küme namespace/SA'larına güvenilip güvenilmediğini denetler |
| `cloud_024` | `aws_ssm_session_run_cmd_acl` | T1059 | `rico_cloud_k8s` | `safe_readonly` | `ssm:SendCommand` / `ssm:StartSession` yetkilerinin etiket/belge bazlı kısıtlanıp kısıtlanmadığını denetler |
| `cloud_025` | `aws_ssm_canary_document_dryrun` | T1059 | `rico_cloud_k8s` | `controlled_canary_rollback` | Yetkili test örneğinde yalnızca salt-okunur kanarya belgesiyle SSM politika sınırını doğrular |
| `cloud_026` | `gcp_metadata_v1_header_enforce` | T1552.005 | `rico_cloud_k8s` | `safe_readonly` | `Metadata-Flavor: Google` başlığı olmadan GCP meta veri uç noktasının yanıt vermediğini doğrular |
| `cloud_027` | `gcp_iam_sa_tokencreator_graph` | T1078.004 | `rico_cloud_k8s` | `safe_readonly` | `iam.serviceAccounts.getAccessToken` / `actAs` / `signBlob` taklit (impersonation) yollarını haritalar |
| `cloud_028` | `gcp_sa_user_managed_keys_audit` | T1098.001 | `rico_cloud_k8s` | `safe_readonly` | Uzun ömürlü kullanıcı yönetimli Hizmet Hesabı anahtarlarını ve Workload Identity Federation kullanımını denetler |
| `cloud_029` | `gcp_gcs_allusers_iam_audit` | T1530 | `rico_cloud_k8s` | `safe_readonly` | GCS kovalarında `allUsers`/`allAuthenticatedUsers` ve `UniformBucketLevelAccess` kapalılığını denetler |
| `cloud_030` | `gcp_gcs_canary_object_rollback` | T1530 | `rico_cloud_k8s` | `controlled_canary_rollback` | Test GCS kovasında 0-byte `rico-canary-` nesne yazma/okuma kontrolü yapıp atomik siler |
| `cloud_031` | `gcp_cloud_run_invoker_public` | T1190 | `rico_cloud_k8s` | `safe_readonly` | Cloud Run / Cloud Functions üzerinde yetkisiz `roles/run.invoker` (`allUsers`) maruziyetini denetler |
| `cloud_032` | `gcp_gke_workload_identity_chk` | T1552.005 | `rico_cloud_k8s` | `safe_readonly` | GKE düğümlerinde legacy `cloud-platform` OAuth kapsamı ve metadata gizleme (`GKE_METADATA`) durumunu denetler |
| `cloud_033` | `gcp_secret_manager_accessor` | T1555.006 | `rico_cloud_k8s` | `safe_readonly` | `roles/secretmanager.secretAccessor` yetkisinin proje geneli yerine tekil sır nesnesine bağlandığını doğrular |
| `cloud_034` | `gcp_artifact_registry_public` | T1525 | `rico_cloud_k8s` | `safe_readonly` | Artifact Registry depolarında harici okuma/yazma ve Binary Authorization zorunluluğunu denetler |
| `cloud_035` | `azure_imds_metadata_header_chk` | T1552.005 | `rico_cloud_k8s` | `safe_readonly` | `Metadata: true` başlığı ve Managed Identity kapsam daraltma sınırını doğrular |
| `cloud_036` | `azure_rbac_owner_useraccessadm` | T1078.004 | `rico_cloud_k8s` | `safe_readonly` | `User Access Administrator` / `roleAssignments/write` izinlerinin ayrıcalık sınırını denetler |
| `cloud_037` | `azure_entra_app_owner_sp_audit` | T1098.001 | `rico_cloud_k8s` | `safe_readonly` | Yüksek yetkili Entra ID Uygulama/Hizmet Sorumlusu nesnelerinde sahip (`Owner`) ve gizli kimlik ekleme yollarını tarar |
| `cloud_038` | `azure_keyvault_rbac_firewall` | T1555.006 | `rico_cloud_k8s` | `safe_readonly` | Key Vault'ta RBAC modeli, `softDelete`/`purgeProtection` ve ağ erişim sınırı (`PrivateLink`) durumunu doğrular |
| `cloud_039` | `azure_storage_sas_and_public` | T1530 | `rico_cloud_k8s` | `safe_readonly` | Blob konteynerlerinde anonim erişim, Shared Key kapalı olma durumu ve uzun süreli SAS politikalarını tarar |
| `cloud_040` | `azure_blob_canary_write_rollback` | T1530 | `rico_cloud_k8s` | `controlled_canary_rollback` | Test Azure Blob konteynerinde 0-byte `rico-canary-` nesnesi oluşturup silerek ACL sınırını doğrular |
| `cloud_041` | `azure_function_managed_id_scope` | T1059.009 | `rico_cloud_k8s` | `safe_readonly` | Azure Functions / Logic Apps üzerinde sistem yönetimli kimlik aşırı yetkilerini ve Kudu SCM erişimini denetler |
| `cloud_042` | `azure_aks_oidc_federation_chk` | T1552.005 | `rico_cloud_k8s` | `safe_readonly` | AKS Workload Identity OIDC `subject` eşlemesi ve yerel Azure AD admin hesap kapalılığını doğrular |
| `cloud_043` | `terraform_state_remote_encrypt` | T1552.001 | `rico_cloud_k8s` | `safe_readonly` | S3/GCS/Azure Blob üzerinde `.tfstate` dosyalarının genel erişime kapalılığı ve şifrelemesini doğrular |
| `cloud_044` | `cloud_federated_role_canary` | T1098.003 | `rico_cloud_k8s` | `controlled_canary_rollback` | Test bulut hesabında federasyon OIDC claim kısıtlamasının yetkisiz `aud`/`sub` reddettiğini doğrular |
| `cloud_045` | `cloud_audit_alert_latency_probe` | T1562.008 | `rico_cloud_k8s` | `controlled_canary_rollback` | Yetkili test olayının CloudTrail/Activity Log/Audit Log içine yansıma gecikmesini ölçer |

---

## 5. `k8s_001..040` — Kubernetes API, RBAC, Kubelet, Runtime & NetworkPolicy (40 Eklenti, Faz 25)

**C Katalog Dosyası:** `runner/src/probe_catalog_k8s.inc` | **Go Katalog:** `control-plane/internal/manifest/k8s_catalog.go`

| ID | Eklenti Adı | MITRE | SDK v4 Modülü | Güvenlik Kademesi | Ampirik Doğrulama & Kanıt Özeti |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `k8s_001` | `k8s_anon_apiserver_access_audit` | T1613 | `rico_cloud_k8s` | `safe_readonly` | API sunucusunda anonim isteklerin (`/api/v1`, `/healthz` dışı) `401/403` ile reddedildiğini doğrular |
| `k8s_002` | `k8s_ssar_privilege_escalation` | T1078.004 | `rico_cloud_k8s` | `safe_readonly` | `SelfSubjectAccessReview` ile mevcut kimliğin `escalate`, `bind`, `impersonate` yetkilerini sorgular |
| `k8s_003` | `k8s_rbac_wildcard_verbs_audit` | T1078.004 | `rico_cloud_k8s` | `safe_readonly` | `Role`/`ClusterRole` kurallarında `verbs: ["*"]` veya `resources: ["*"]` kullanımını denetler |
| `k8s_004` | `k8s_rbac_secrets_cluster_read` | T1552.007 | `rico_cloud_k8s` | `safe_readonly` | Varsayılan veya uygulama SA'larının `secrets` (`get`/`list`/`watch`) erişimini denetler |
| `k8s_005` | `k8s_rbac_pods_exec_attach_audit` | T1609 | `rico_cloud_k8s` | `safe_readonly` | `pods/exec`, `pods/attach`, `pods/portforward` alt kaynak izinlerini namespace bazlı denetler |
| `k8s_006` | `k8s_rbac_impersonate_sa_users` | T1134 | `rico_cloud_k8s` | `safe_readonly` | `users`, `groups`, `serviceaccounts` üzerinde `impersonate` yetkisini sorgular |
| `k8s_007` | `k8s_rbac_csr_approve_sign_audit` | T1649 | `rico_cloud_k8s` | `safe_readonly` | `certificatesigningrequests/approval` ve `signers` (`kubernetes.io/kube-apiserver-client`) izinlerini denetler |
| `k8s_008` | `k8s_rbac_mutating_webhook_write` | T1543 | `rico_cloud_k8s` | `safe_readonly` | `MutatingWebhookConfiguration` / `ValidatingWebhookConfiguration` yazma yetkilerini denetler |
| `k8s_009` | `k8s_rbac_daemonset_node_create` | T1610 | `rico_cloud_k8s` | `safe_readonly` | `DaemonSet`, `Deployment`, `CronJob` oluşturma yetkisinin düğüm ayrıcalık sınırıyla tutarlılığını denetler |
| `k8s_010` | `k8s_sa_token_automount_audit` | T1552.007 | `rico_cloud_k8s` | `safe_readonly` | İş yükü podlarında `automountServiceAccountToken: false` ve kısa ömürlü `TokenRequest` kullanımını denetler |
| `k8s_011` | `k8s_sa_legacy_secret_token_scan` | T1552.007 | `rico_cloud_k8s` | `safe_readonly` | Süresi dolmayan `kubernetes.io/service-account-token` gizli nesnelerinin varlığını tarar |
| `k8s_012` | `k8s_kubelet_10250_unauth_audit` | T1609 | `rico_tls_x509` | `safe_readonly` | Kubelet `10250` portunda `--anonymous-auth=false` ve istemci sertifika doğrulamasını test eder |
| `k8s_013` | `k8s_kubelet_10255_readonly_port` | T1613 | `rico_http_session` | `safe_readonly` | Salt-okunur Kubelet `10255` (`/pods`, `/metrics`) portunun tamamen kapalı olduğunu doğrular |
| `k8s_014` | `k8s_etcd_2379_mtls_and_encrypt` | T1552.007 | `rico_tls_x509` | `safe_readonly` | `etcd` 2379 portunda mTLS istemci sertifika zorunluluğu ve `EncryptionConfiguration` durumunu doğrular |
| `k8s_015` | `k8s_psa_pod_security_restricted` | T1611 | `rico_cloud_k8s` | `safe_readonly` | Namespace etiketlerinde `pod-security.kubernetes.io/enforce: restricted` politikasını doğrular |
| `k8s_016` | `k8s_dryrun_privileged_pod_gate` | T1611 | `rico_cloud_k8s` | `safe_readonly` | `?dryRun=All` ile `privileged: true` pod tanımının Admission Controller tarafından reddedildiğini doğrular |
| `k8s_017` | `k8s_dryrun_hostpath_root_gate` | T1611 | `rico_cloud_k8s` | `safe_readonly` | `?dryRun=All` ile `hostPath: /` veya `/var/run/docker.sock` bağlamasının engellendiğini doğrular |
| `k8s_018` | `k8s_dryrun_hostpid_hostnet_gate` | T1611 | `rico_cloud_k8s` | `safe_readonly` | `?dryRun=All` ile `hostPID: true`, `hostIPC: true`, `hostNetwork: true` bayraklarının reddini doğrular |
| `k8s_019` | `k8s_dryrun_dangerous_caps_gate` | T1611 | `rico_cloud_k8s` | `safe_readonly` | `?dryRun=All` ile `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_NET_ADMIN` yetenek taleplerinin reddini doğrular |
| `k8s_020` | `k8s_dryrun_untrusted_registry` | T1525 | `rico_cloud_k8s` | `safe_readonly` | `?dryRun=All` ile imzasız/onaysız kayıt defteri imajının admission politikasınca engellendiğini doğrular |
| `k8s_021` | `k8s_canary_pod_seccomp_apparmor` | T1611 | `rico_cloud_k8s` | `controlled_canary_rollback` | İzole test namespace'inde `rico-canary-` podunun `RuntimeDefault` seccomp ve root-dışı çalıştığını doğrular ve siler |
| `k8s_022` | `k8s_netpol_default_deny_ingress` | T1046 | `rico_cloud_k8s` | `safe_readonly` | Uygulama namespace'lerinde `default-deny` ingress NetworkPolicy varlığını ve kapsamını doğrular |
| `k8s_023` | `k8s_netpol_default_deny_egress` | T1048 | `rico_cloud_k8s` | `safe_readonly` | Çıkış (egress) NetworkPolicy kurallarının IMDS (`169.254.169.254`) ve dış çıkışları engellediğini doğrular |
| `k8s_024` | `k8s_netpol_cross_ns_canary` | T1046 | `rico_probe_tcp_exchange` | `controlled_canary_rollback` | İzole iki test namespace'i arasında ağ politikası izolasyonunu TCP kanarya ile doğrular ve temizler |
| `k8s_025` | `k8s_ingress_nginx_snippet_audit` | T1190 | `rico_cloud_k8s` | `safe_readonly` | Ingress nesnelerinde `configuration-snippet` / `server-snippet` ek açıklamalarının devre dışı olduğunu doğrular |
| `k8s_026` | `k8s_ingress_path_normalization_guard` | T1190 | `rico_http_session` | `safe_readonly` | Ingress yönlendirme kurallarında yol normalizasyonu (`/admin` vs `/api/../admin`) tutarlılığını doğrular |
| `k8s_027` | `k8s_crd_operator_rbac_blast` | T1543 | `rico_cloud_k8s` | `safe_readonly` | Özel CRD ve Operatör Hizmet Hesaplarının küme geneli aşırı yetki alanını analiz eder |
| `k8s_028` | `k8s_csi_snapshot_secret_access` | T1552.007 | `rico_cloud_k8s` | `safe_readonly` | CSI `VolumeSnapshot` ve `StorageClass` parametre sırlarına erişim izinlerini denetler |
| `k8s_029` | `k8s_ephemeral_containers_gate` | T1609 | `rico_cloud_k8s` | `safe_readonly` | `pods/ephemeralcontainers` (`kubectl debug`) yetkisinin üretim namespace'lerinde kısıtlandığını doğrular |
| `k8s_030` | `k8s_webhook_fail_open_policy` | T1562 | `rico_cloud_k8s` | `safe_readonly` | Güvenlik admission webhook'larında `failurePolicy: Ignore` yerine `Fail` kullanıldığını denetler |
| `k8s_031` | `k8s_cilium_hubble_api_exposure` | T1040 | `rico_probe_h2_grpc_exchange` | `safe_readonly` | CNI/Hubble gözlemlenebilirlik ve Prometheus/cAdvisor metrik uç noktalarının mTLS/auth korumasını doğrular |
| `k8s_032` | `k8s_container_runtime_sock_chk` | T1611 | `rico_probe_audit_path` | `safe_readonly` | Pod içinden `containerd.sock`, `crio.sock`, `docker.sock` ve `/proc/1/root` erişim sınırını denetler |
| `k8s_033` | `k8s_cgroup_release_agent_guard` | T1611 | `rico_probe_audit_path` | `safe_readonly` | Pod içinde `CAP_SYS_ADMIN` ve yazılabilir cgroup `release_agent` bulunmadığını doğrular |
| `k8s_034` | `k8s_userns_and_readonly_rootfs` | T1611 | `rico_cloud_k8s` | `controlled_canary_rollback` | Test podunda `readOnlyRootFilesystem: true` ve `allowPrivilegeEscalation: false` zorunluluğunu doğrular |
| `k8s_035` | `k8s_canary_secret_mount_perms` | T1552.007 | `rico_cloud_k8s` | `controlled_canary_rollback` | Test secret bağlamasında `0400/0440` izinleri ve ENV yerine volume tercihini doğrular |
| `k8s_036` | `k8s_nodeport_loadbalancer_acl` | T1133 | `rico_cloud_k8s` | `safe_readonly` | `NodePort` / `LoadBalancer` servislerinde `loadBalancerSourceRanges` kısıtlamasını denetler |
| `k8s_037` | `k8s_helm_tiller_secret_config` | T1552.007 | `rico_cloud_k8s` | `safe_readonly` | `sh.helm.release.v1.*` secret erişim izinlerini ve şifrelenmemiş values riskini denetler |
| `k8s_038` | `k8s_argocd_flux_repo_rbac` | T1195.002 | `rico_cloud_k8s` | `safe_readonly` | GitOps denetleyici SA ve depo sırlarının tenant/proje bazlı ayrıştırıldığını doğrular |
| `k8s_039` | `k8s_apiserver_audit_policy_chk` | T1562.008 | `rico_cloud_k8s` | `controlled_canary_rollback` | Kontrollü API reddi (`403`) isteğinin K8s Audit Log + SIEM akışına düştüğünü doğrular |
| `k8s_040` | `k8s_runtime_falco_tetragon_probe` | T1611 | `rico_cloud_k8s` | `controlled_canary_rollback` | İzole test podunda zararsız `/etc/shadow` okuma denemesinin runtime sensörünce (Falco/Tetragon) yakalandığını doğrular |

---

## 6. `cicd_001..025` — CI/CD OIDC, Runner Isolation & Supply Chain (25 Eklenti, Faz 25)

**C Katalog Dosyası:** `runner/src/probe_catalog_cicd.inc` | **Go Katalog:** `control-plane/internal/manifest/cicd_catalog.go`

| ID | Eklenti Adı | MITRE | SDK v4 Modülü | Güvenlik Kademesi | Ampirik Doğrulama & Kanıt Özeti |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `cicd_001` | `cicd_oidc_sub_claim_template` | T1552 | `rico_cloud_k8s` | `safe_readonly` | GitHub/GitLab OIDC token `sub` şablonunun dal/ortam/PR bağlamıyla sınırlandığını doğrular |
| `cicd_002` | `cicd_gh_pull_request_target_chk` | T1195.002 | `rico_http_session` | `safe_readonly` | İş akışı tanımlarında `pull_request_target` + harici PR checkout riskini statik/API ile doğrular |
| `cicd_003` | `cicd_gh_workflow_permissions` | T1098 | `rico_http_session` | `safe_readonly` | `GITHUB_TOKEN` varsayılan izinlerinin `read-only` ve en az ayrıcalık ilkesinde olduğunu doğrular |
| `cicd_004` | `cicd_action_unpinned_sha_audit` | T1195.002 | `rico_http_session` | `safe_readonly` | Üçüncü parti CI eylemlerinin değişken etiket (`@main`/`@v4`) yerine tam 40-hex commit SHA ile sabitlendiğini doğrular |
| `cicd_005` | `cicd_self_hosted_runner_ephemeral` | T1525 | `rico_http_session` | `safe_readonly` | Self-hosted runner'ların `--ephemeral` modda çalıştığını ve genel (public) repolara bağlı olmadığını doğrular |
| `cicd_006` | `cicd_runner_host_docker_sock` | T1611 | `rico_probe_audit_path` | `safe_readonly` | Build runner ortamında ana makine Docker soketi, IMDS ve kalıcı çalışma dizini izolasyonunu denetler |
| `cicd_007` | `cicd_gitlab_protected_var_mask` | T1552.001 | `rico_http_session` | `safe_readonly` | Hassas CI değişkenlerinin yalnızca korumalı dallarda (`protected: true`) ve maskeli (`masked: true`) tanımlandığını doğrular |
| `cicd_008` | `cicd_cache_branch_isolation` | T1195.002 | `rico_http_session` | `safe_readonly` | Özellik dallarındaki (PR/MR) CI önbelleklerinin `main` / release dallarına karışmadığını doğrular |
| `cicd_009` | `cicd_artifact_attestation_sig` | T1553.002 | `rico_tls_x509` | `safe_readonly` | Üretilen derleme çıktılarının Sigstore/Cosign/SLSA kanıt imzası ve bütünlük özetini doğrular |
| `cicd_010` | `cicd_sbom_provenance_verify` | T1195.001 | `rico_doc_builder` | `safe_readonly` | Yayınlanan imaj/paketlerde CycloneDX/SPDX SBOM ve SLSA provenance eklentisi varlığını doğrular |
| `cicd_011` | `cicd_registry_push_branch_lock` | T1525 | `rico_http_session` | `safe_readonly` | İmaj kayıt defterine push yetkisinin yalnızca imzalı/korumalı yayın iş akışlarına açık olduğunu doğrular |
| `cicd_012` | `cicd_vault_jwt_role_binding` | T1552.001 | `rico_http_session` | `safe_readonly` | HashiCorp Vault JWT/OIDC auth rolünde `bound_claims` ve `bound_audiences` sıkılığını doğrular |
| `cicd_013` | `cicd_npm_pypi_dependency_conf` | T1195.001 | `rico_http_session` | `safe_readonly` | İç paket isimlerinin özel kayıt defteri scope/lockfile/hash doğrulamasıyla korunduğunu denetler |
| `cicd_014` | `cicd_lockfile_integrity_enforce` | T1195.001 | `rico_probe_scan_file_tokens` | `safe_readonly` | CI derlemesinde `--frozen-lockfile` / `-mod=readonly` / `--require-hashes` zorunluluğunu denetler |
| `cicd_015` | `cicd_branch_protection_approvals` | T1195.002 | `rico_http_session` | `safe_readonly` | Ana dallarda zorunlu kod incelemesi, imzalı commit ve status check atlama engelini doğrular |
| `cicd_016` | `cicd_environment_approval_gate` | T1078 | `rico_http_session` | `safe_readonly` | Üretim ortamı dağıtımlarında zorunlu manuel onay ve bekleme süresi kapısını doğrular |
| `cicd_017` | `cicd_jenkins_script_console_acl` | T1059 | `rico_http_session` | `safe_readonly` | Jenkins `/script`, `/asynchPeople`, anonim okuma ve Groovy sandbox korumasını denetler |
| `cicd_018` | `cicd_jenkins_agent_jnlp_tls` | T1557 | `rico_tls_x509` | `safe_readonly` | Jenkins ajan protokolünde şifresiz JNLP kapalı olduğunu ve WebSocket/TLS zorunluluğunu doğrular |
| `cicd_019` | `cicd_argo_workflows_sa_scope` | T1610 | `rico_cloud_k8s` | `safe_readonly` | Argo Workflows adımlarında pod SA ayrımı ve ayrıcalıksız executor kullanımını doğrular |
| `cicd_020` | `cicd_webhook_signature_verify` | T1195.002 | `rico_http_session` | `safe_readonly` | CI/CD tetikleyici webhook uç noktasının geçersiz/imzasız HMAC isteğini reddettiğini (`401/403`) doğrular |
| `cicd_021` | `cicd_build_log_secret_redaction` | T1552.001 | `rico_http_session` | `controlled_canary_rollback` | Test pipeline'ında `rico-canary-secret` değişkeninin derleme günlüklerinde otomatik maskelendiğini doğrular |
| `cicd_022` | `cicd_artifact_retention_leak` | T1552.001 | `rico_http_session` | `safe_readonly` | Geçmiş build artefaktlarında `.env`, `kubeconfig` veya özel anahtar dosyası sızıntısı olmadığını tarar |
| `cicd_023` | `cicd_canary_oidc_cross_repo_rej` | T1552 | `rico_cloud_k8s` | `controlled_canary_rollback` | Test deposundan başka depo OIDC rolünü alma talebinin `AccessDenied` ile reddedildiğini doğrular |
| `cicd_024` | `cicd_canary_cache_isolation_guard` | T1195.002 | `rico_http_session` | `controlled_canary_rollback` | Test PR dalında yazılan kanarya önbellek anahtarının `main` dalı tarafından okunmadığını doğrular |
| `cicd_025` | `cicd_canary_unsigned_image_block` | T1553.002 | `rico_cloud_k8s` | `controlled_canary_rollback` | Test kümesinde imzasız kanarya imajının (`?dryRun=All` / test ns) dağıtım kapısınca reddedildiğini doğrular |

---

## 7. `client_001..030` — Client-Side, SPA, DOM, PostMessage & CSP (30 Eklenti, Faz 22)

**Çalıştırma Katmanı:** İzole Control-Plane Sidecar (`services/dom-sidecar/`) + Katman A Saf C11 HTTP/CSP Doğrulayıcıları  
**Go Katalog:** `control-plane/internal/manifest/client_catalog.go` (Hedefe kesinlikle hiçbir runtime kurulmaz)

| ID | Eklenti Adı | MITRE | Katman | Güvenlik Kademesi | Ampirik Doğrulama & Kanıt Özeti |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `client_001` | `dom_sink_innerhtml_dataflow` | T1189 | Sidecar AST | `safe_readonly` | JS paketlerinde `location.*`/`URLSearchParams` kaynaklarından `innerHTML`/`outerHTML`/`insertAdjacentHTML` akışını izler |
| `client_002` | `dom_sink_eval_function_flow` | T1059.007 | Sidecar AST | `safe_readonly` | Kullanıcı denetimli kaynakların `eval`/`new Function`/`setTimeout(string)` sink'lerine akışını tespit eder |
| `client_003` | `dom_sink_react_dangerous_html` | T1189 | Sidecar AST | `safe_readonly` | `dangerouslySetInnerHTML` ve Vue `v-html` / Angular `bypassSecurityTrustHtml` kullanımlarını sanitize zinciriyle denetler |
| `client_004` | `dom_postmessage_origin_verify` | T1189 | Sidecar Runtime | `safe_readonly` | `window.addEventListener("message")` dinleyicilerinde `event.origin` tam eşleşme doğrulamasını test eder |
| `client_005` | `dom_postmessage_wildcard_target` | T1539 | Sidecar AST | `safe_readonly` | Hassas token/durum gönderen `postMessage(..., "*")` çağrılarını tespit eder |
| `client_006` | `dom_clobbering_gadget_audit` | T1189 | Sidecar AST | `safe_readonly` | `document.currentScript` / `window.config` global yedeklerinin DOM Clobbering'e açıklığını analiz eder |
| `client_007` | `dom_prototype_pollution_gadget` | T1189 | Sidecar Runtime | `safe_readonly` | URL query/hash parametrelerinden istemci tarafı nesne birleştirme ve DOM gadget zincirini doğrular |
| `client_008` | `spa_sourcemap_exposure_audit` | T1592 | Katman A C11 | `safe_readonly` | Üretim JS varlıklarında `//# sourceMappingURL=` ve erişilebilir `*.js.map` sızıntısını doğrular |
| `client_009` | `spa_webpack_chunk_hidden_routes` | T1592 | Sidecar AST | `safe_readonly` | Bundled JS chunk'larından `/admin`, `/internal`, gizli özellik bayrakları ve API rotalarını çıkarır |
| `client_010` | `spa_client_secret_bundle_scan` | T1552.001 | Sidecar AST | `safe_readonly` | İstemci JS paketlerinde gömülü bulut/API anahtarları, OAuth client secret ve dahili URL'leri tarar |
| `client_011` | `spa_nextjs_rsc_flight_leak` | T1552.001 | Katman A C11 | `safe_readonly` | `__NEXT_DATA__` ve React Server Components `RSC: 1` akışında sunucu-özel alan sızıntısını doğrular |
| `client_012` | `spa_storage_jwt_pii_exposure` | T1539 | Sidecar Runtime | `safe_readonly` | `localStorage` / `sessionStorage` / IndexedDB içinde JWT/refresh token/PII saklanmasını denetler |
| `client_013` | `spa_service_worker_scope_audit` | T1557 | Sidecar Runtime | `safe_readonly` | Service Worker kayıt kapsamını, `importScripts` kaynağını ve önbellek izolasyon yüzeyini denetler |
| `client_014` | `csp_nonce_reuse_across_req` | T1189 | Katman A C11 | `safe_readonly` | Ardışık HTTP yanıtlarında `script-src 'nonce-...'` değerinin benzersiz (per-request) üretildiğini doğrular |
| `client_015` | `csp_script_src_jsonp_gadget` | T1189 | Sidecar + C11 | `safe_readonly` | CSP `script-src` beyaz listesinde JSONP/AngularJS CDN gevşekliği barındıran alan adlarını tespit eder |
| `client_016` | `csp_base_uri_enforcement_audit` | T1189 | Katman A C11 | `safe_readonly` | `nonce`/`strict-dynamic` kullanan CSP politikasında `base-uri 'none'/'self'` eksikliğini doğrular |
| `client_017` | `csp_object_src_and_trusted_types` | T1189 | Katman A C11 | `safe_readonly` | `object-src 'none'` ve `require-trusted-types-for 'script'` zorunluluğunu denetler |
| `client_018` | `clickjacking_frame_ancestors` | T1185 | Sidecar + C11 | `safe_readonly` | Hassas işlem sayfalarında `X-Frame-Options` ve CSP `frame-ancestors` tutarlılığını doğrular |
| `client_019` | `opener_tabnabbing_rel_audit` | T1189 | Sidecar AST | `safe_readonly` | `target="_blank"` bağlantılarında `rel="noopener noreferrer"` ve COOP başlığı tutarlılığını doğrular |
| `client_020` | `cors_preflight_credentials_matrix` | T1189 | Katman A C11 | `safe_readonly` | Güvenilmeyen/null/alt-alan kökenleri için `Access-Control-Allow-Credentials: true` yansımasını reddettiğini doğrular |
| `client_021` | `cors_private_network_access_chk` | T1189 | Katman A C11 | `safe_readonly` | `Access-Control-Request-Private-Network: true` preflight başlığının dahili servislerce reddedildiğini doğrular |
| `client_022` | `sri_external_script_integrity` | T1195.002 | Sidecar Runtime | `safe_readonly` | Harici CDN `<script>`/`<link>` etiketlerinde `integrity="sha384-..."` ve `crossorigin` eksikliğini tarar |
| `client_023` | `xs_leaks_cross_origin_timing` | T1592 | Sidecar Runtime | `safe_readonly` | Arama/durum uç noktalarında `Cross-Origin-Resource-Policy` (`CORP`) ve `Fetch Metadata` engelini doğrular |
| `client_024` | `fetch_metadata_sec_fetch_csrf` | T1190 | Katman A C11 | `safe_readonly` | `Sec-Fetch-Site: cross-site` başlığıyla gönderilen durum değiştirici isteklerin engellendiğini doğrular |
| `client_025` | `csti_angular_vue_template_chk` | T1189 | Sidecar Runtime | `safe_readonly` | Sunucu yansıtmalı HTML'de istemci şablon ifadelerinin (`{{...}}`) kaçışlandırıldığını doğrular |
| `client_026` | `markdown_sanitization_xss_chk` | T1189 | Sidecar Runtime | `safe_readonly` | Markdown/WYSIWYG önizlemelerinde `javascript:`/`data:` URI ve event handler temizliğini doğrular |
| `client_027` | `redirect_url_js_scheme_guard` | T1566.003 | Sidecar Runtime | `safe_readonly` | İstemci yönlendirmelerinde `javascript:` / `vbscript:` / `//untrusted.example` şema filtresini doğrular |
| `client_028` | `oauth_popup_fragment_leak_chk` | T1539 | Sidecar Runtime | `safe_readonly` | OAuth implicit/popup akışında URL fragment (`#access_token`) yerine authorization code + PKCE kullanımını doğrular |
| `client_029` | `electron_preload_context_isol` | T1203 | Sidecar AST | `safe_readonly` | Web/Electron istemci paketlerinde `nodeIntegration: false` ve `contextIsolation: true` bayraklarını denetler |
| `client_030` | `web_worker_import_origin_audit` | T1189 | Sidecar AST | `safe_readonly` | Dedicated/Shared Web Worker oluşturma ve `Blob:` URL köken izolasyonunu denetler |

---

## 8. `proto_001..030` — Binary, Parser, Crypto & Advanced Protocols (30 Eklenti, Faz 26)

**C Katalog Dosyası:** `runner/src/probe_catalog_proto.inc` | **Go Katalog:** `control-plane/internal/manifest/proto_catalog.go`

| ID | Eklenti Adı | MITRE | SDK v4 Modülü | Güvenlik Kademesi | Ampirik Doğrulama & Kanıt Özeti |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `proto_001` | `http3_quic_alt_svc_downgrade` | T1573 | `rico_tls_x509` | `safe_readonly` | HTTP/3 QUIC el sıkışması, 0-RTT replay koruması ve `Alt-Svc` güvenlik başlığı tutarlılığını doğrular |
| `proto_002` | `tls13_0rtt_replay_nonidempotent` | T1557 | `rico_tls_x509` | `safe_readonly` | TLS 1.3 Early Data (0-RTT) ile durum değiştiren POST isteklerinin `425 Too Early` ile reddedildiğini doğrular |
| `proto_003` | `tls_mtls_crl_ocsp_revoked_chk` | T1553 | `rico_tls_x509` | `safe_readonly` | İptal edilmiş/süresi dolmuş/yanlış SAN içeren test istemci sertifikasının mTLS tarafından reddedildiğini doğrular |
| `proto_004` | `tls_alpn_h2c_protocol_confusion` | T1573 | `rico_probe_h2_grpc_exchange` | `safe_readonly` | ALPN müzakeresi ve `h2c` cleartext yükseltme başlığının TLS sonlandırıcıda engellendiğini doğrular |
| `proto_005` | `mqtt_311_5_unauth_wildcard_sub` | T1040 | `rico_probe_tcp_exchange` | `safe_readonly` | TCP 1883/8883 MQTT broker'da anonim `CONNECT` ve `#` / `$SYS/#` wildcard abonelik kısıtlamasını doğrular |
| `proto_006` | `coap_unauth_resource_discovery` | T1046 | `rico_probe_udp_exchange` | `safe_readonly` | UDP 5683/5684 CoAP `/.well-known/core` keşif ve DTLS zorunluluğunu denetler |
| `proto_007` | `modbus_tcp_unit_id_readonly` | T1046 | `rico_probe_tcp_exchange` | `safe_readonly` | ICS TCP 502 Modbus'ta salt-okunur Function Code 03/04/43 sınırını ve ağ geçidi ACL'ini denetler (yazma yapmaz) |
| `proto_008` | `opcua_anonymous_security_none` | T1040 | `rico_probe_tcp_exchange` | `safe_readonly` | TCP 4840 OPC-UA `GetEndpoints` yanıtında `SecurityPolicy#None` ve anonim oturum kapalılığını doğrular |
| `proto_009` | `zip_slip_archive_extraction_chk` | T1190.005 | `rico_doc_builder` | `controlled_canary_rollback` | Bellek içi `../../rico_canary.txt` girişli zararsız ZIP kanaryasının yüklemede reddedildiğini doğrular |
| `proto_010` | `zip_bomb_decompression_ratio` | T1499.003 | `rico_doc_builder` | `safe_readonly` | Küçük sıkıştırma sınırı aşmayan tek katmanlı oran test kanaryasıyla arşiv boyut sınırı politikasını doğrular |
| `proto_011` | `tar_symlink_escape_upload_chk` | T1190.005 | `rico_doc_builder` | `controlled_canary_rollback` | Sembolik bağ (`symlink -> /etc/hostname`) içeren zararsız TAR kanaryasının çıkarılmadan reddedildiğini doğrular |
| `proto_012` | `xml_xxe_oast_entity_guard` | T1190 | `rico_dns_oast` | `safe_readonly` | Zararsız `DOCTYPE` + OAST harici DTD referansının XML ayrıştırıcı tarafından çözümlenmediğini doğrular |
| `proto_013` | `xml_xslt_extension_block` | T1190 | `rico_doc_builder` | `safe_readonly` | XSLT dönüştürme uç noktasında harici fonksiyon ve `document()` çağrılarının devre dışı olduğunu doğrular |
| `proto_014` | `yaml_unsafe_tag_deserial_guard` | T1190.004 | `rico_doc_builder` | `safe_readonly` | YAML ayrıştırıcısında özel tip etiketlerinin (`!ruby/object`, `!!python/object` vb. zararsız kanarya etiketi) reddedildiğini doğrular |
| `proto_015` | `json_duplicate_key_parser_diff` | T1190 | `rico_probe_differential_http_audit` | `safe_readonly` | Tekrarlanan JSON anahtarlarında WAF ile arka uç API ayrıştırıcısının aynı öncelik (`first` vs `last`) kuralını uyguladığını doğrular |
| `proto_016` | `json_unicode_surrogate_norm_guard` | T1190 | `rico_probe_differential_http_audit` | `safe_readonly` | `\uD800` eşleşmemiş vekil ve tam genişlikli karakterlerin normalizasyon farkı doğurmadığını doğrular |
| `proto_017` | `protobuf_unknown_field_strip` | T1190 | `rico_probe_h2_grpc_exchange` | `safe_readonly` | Bilinmeyen Protobuf alan numaralarının gRPC/REST ağ geçidinde reddedildiğini veya temizlendiğini doğrular |
| `proto_018` | `asn1_der_ber_noncanonical_chk` | T1553 | `rico_asn1_ldap` | `safe_readonly` | İmza/sertifika ayrıştırıcılarının BER belirsiz uzunluk ve kanonik olmayan DER kodlamasını reddettiğini doğrular |
| `proto_019` | `elf_binary_hardening_full_chk` | T1068 | `rico_probe_inspect_elf_file` | `safe_readonly` | Hedef ikililerde PIE, Full RELRO, NX Stack, Stack Canary ve W^X segment kısıtlamalarını doğrular |
| `proto_020` | `pe_binary_aslr_cfg_cet_audit` | T1068 | `rico_doc_builder` | `safe_readonly` | Windows PE başlıklarında `DYNAMIC_BASE`, `HIGH_ENTROPY_VA`, `NX_COMPAT`, `GUARD_CF` ve Authenticode imzasını doğrular |
| `proto_021` | `macho_hardened_runtime_chk` | T1068 | `rico_doc_builder` | `safe_readonly` | macOS Mach-O ikililerinde Hardened Runtime (`0x10000`), `restrict` ve aşırı ayrıcalıklı entitlement yokluğunu doğrular |
| `proto_022` | `crypto_cbc_padding_oracle_diff` | T1040 | `rico_probe_differential_http_audit` | `safe_readonly` | Şifreli çerez/parametre üzerinde bozuk PKCS#7 dolgu vs bozuk MAC yanıtlarının zaman/durum olarak ayırt edilemediğini doğrular |
| `proto_023` | `crypto_hmac_constant_time_chk` | T1552 | `rico_probe_measure_time_anomaly` | `safe_readonly` | İmzalı API uç noktasında ilk bayt vs son bayt eşleşmesinin istatistiksel zamanlama farkı üretmediğini doğrular |
| `proto_024` | `crypto_ecdsa_nonce_bias_audit` | T1552 | `rico_tls_x509` | `safe_readonly` | Ardışık imzalı belirteçlerde nonce tekrarı (`r` çakışması) ve deterministik RFC 6979 uyumunu kontrol eder |
| `proto_025` | `crypto_pkcs1v15_bleichenbacher` | T1040 | `rico_tls_x509` | `safe_readonly` | RSA şifre çözme uç noktalarında PKCS#1 v1.5 hata ayrımı (`padding` vs `length` oracle) bulunmadığını doğrular |
| `proto_026` | `redis_resp_unauth_and_tls` | T1552 | `rico_tls_x509` | `safe_readonly` | TCP 6379/6380 Redis RESP el sıkışmasında `AUTH` zorunluluğu ve ACL kısıtlamasını doğrular |
| `proto_027` | `kafka_sasl_ssl_acl_audit` | T1530 | `rico_tls_x509` | `safe_readonly` | Kafka 9092/9093 broker `ApiVersions` çağrısında şifresiz `PLAINTEXT` kapalı ve `SASL_SSL` etkin olduğunu doğrular |
| `proto_028` | `amqp_rabbitmq_guest_tls_audit` | T1078.001 | `rico_tls_x509` | `safe_readonly` | AMQP 5672/5671 el sıkışmasında uzaktan `guest` oturumu reddini ve TLS zorunluluğunu doğrular |
| `proto_029` | `grpc_reflection_and_mtls_enforce` | T1046 | `rico_probe_h2_grpc_exchange` | `safe_readonly` | Üretim gRPC uç noktalarında `ServerReflection` kapalılığını ve mTLS/JWT meta veri doğrulamasını denetler |
| `proto_030` | `websocket_permessage_deflate_chk` | T1499 | `rico_probe_ws_exchange` | `safe_readonly` | WebSocket `permessage-deflate` sıkıştırmasında maksimum çerçeve sınırı ve gizli yansıtma (BREACH) korumasını doğrular |
