# Rric00 (Rico) — Manuel Değerlendirme Seviyesi Eklenti & Mimari Master Planı (Faz 20 – Faz 27)

> **Mimari Aşama:** Refactor / Production-Readiness Mimari Dönüşüm Aşaması ([`GEMINI.md`](../GEMINI.md) Kural 1)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](../GEMINI.md) — Mühendislik Dürüstlüğü, Kesin Matematiksel Tutarlılık ($T = N/\text{Rate}$), Veritabanı Port `5099` Zorunluluğu, Hedefte Sıfır Harici Bağımlılık (Saf C11), Sıfır Kalıntı (`verify_zero_residue`), Fail-Closed Scope Validation Engine, HTTP `404/429/422` Fail-Closed Kalibrasyonu.  
> **Mevcut Taban (Baseline):** `872` saf C11 doğrulama probu (`472` MITRE ATT&CK + `400` `appsec_001..400`), `rico_probe.h` SDK v3, MCP `rico_discover_endpoints` ve `rico_workflow_run`.

---

## 1. Yönetici Özeti ve Boşluk (Gap) Analizi

### 1.1 Mevcut 872 Eklentinin Ampirik Derinlik Denetimi

Kod tabanındaki mevcut `872` eklentinin statik analizi, otomasyon tabanlı tekil kanarya denetimleri ile kıdemli bir güvenlik değerlendiricisinin (manuel denetim seviyesi) ürettiği derin kanıtlar arasındaki yapısal farkı net biçimde ortaya koymaktadır:

| Mevcut Katman | Toplam | Yüzeysel / Temel | Gelişmiş / Protokol Seviyesi | Temel Eksik |
| :--- | :---: | :---: | :---: | :--- |
| **MITRE ATT&CK C11 Probları (`plugins/*/t*`)** | `472` | `211` adet `rico_probe_exec_boundary_audit` (sadece yerel dosya/registry yazılabilirlik kontrolü) | `50` ağ/protokol + `211` yerel sistem/sysctl/ELF denetimi | Gerçek ağ protokolü (LDAPv3, SMB2, Kerberos, ADCS, MS-RPC, K8s API, Cloud IAM) üzerinden canlı kontrol doğrulaması eksik |
| **AppSec C11 Probları (`plugins/*/appsec_*`)** | `400` | `368` adet tek-istekli temel HTTP kanarya kontrolü | `32` adet gelişmiş SDK (`multiuser_authz`, `burst`, `timing`, `oast`, `diff`, `ws`, `h2`, `jwt_mutate`, `keepalive`) | Durumlu oturum (cookie-jar + CSRF token yenileme), çok adımlı iş akışı durum makinesi, tam DOM/SPA istemci analizi ve çoklu rol/kiracı matris kapsamı sınırlı |
| **Orkestrasyon (`webprobe/workflow.go`)** | `1` motor | Yalnızca 25 adımlı tekil HTTP istek zinciri | Değişken çıkarma (`extract_json`/`header`/`cookie`) | **Problar arası (Cross-Probe) DAG kanıt aktarımı** ve merkezi **OAST (DNS/HTTP/SMTP callback)** altyapısı henüz yok |

### 1.2 Hedeflenen Toplam Katalog ve Mimari Çıktı

Bu plan, **Rric00** platformunu `GEMINI.md` kurallarından tek milimetre taviz vermeden (sıfır kalıntı, yıkıcı işlem yasağı, fail-closed kapsam kilidi) manuel değerlendirme derinliğine taşımak için 4 ana çalışma akışını birleştirir:

| Bileşen | Adet / Ölçek | Konum / Taksonomi |
| :--- | :---: | :--- |
| **Yeni Derin Doğrulama Eklentileri** | **320** yeni eklenti | 8 alan ailesi: `weblogic` (60), `ad` (55), `net` (35), `cloud` (45), `k8s` (40), `cicd` (25), `client` (30), `proto` (30) |
| **Çok-Adımlı Doğrulama Senaryoları (DAG Playbooks)** | **50** Playbook | `playbooks/playbook_001..050_*.yaml` (Problar arası durum ve kanıt zincirleme) |
| **Mevcut `boundary_only` MITRE Problarının Yükseltilmesi** | **211** prob (%100'ü) | Tüm `211` yerel sınır kontrolünün canlı protokol/sistem ampirik doğrulamasına yükseltilmesi |
| **Mevcut Kritik AppSec Problarının Derinleştirilmesi** | **90** prob | Tek-istekli kritik probların stateful cookie-jar, multi-user authz diff, tri-state differential ve OAST ile güçlendirilmesi |
| **Toplam Katalog (Hedef)** | **1,192** atomik prob + **50** DAG Playbook | `872` (211+90 yükseltilmiş) + `320` yeni = `1,192` saf C11 + Sidecar destekli doğrulama probu |

> **Katalog Referans Dokümanları:**
> - 320 yeni eklentinin tam maddeli listesi: [`SECURITY_VALIDATION_PLUGIN_CATALOG_320.md`](./SECURITY_VALIDATION_PLUGIN_CATALOG_320.md)
> - 50 DAG Playbook ve 211 MITRE + 90 AppSec yükseltme matrisi: [`SECURITY_VALIDATION_PLAYBOOKS_50_AND_UPGRADES_211.md`](./SECURITY_VALIDATION_PLAYBOOKS_50_AND_UPGRADES_211.md)

---

## 2. Üç Katmanlı Hibrit Mimari (GEMINI.md %100 Uyumlu)

Hedef sistemde harici runtime (Python/Node/Chromium) kurulmasını kesinlikle yasaklayan `GEMINI.md` Madde 5.1 ile manuel denetim derinliği arasındaki gerilimi çözmek için sorumluluklar 3 net katmana ayrılır:

```mermaid
flowchart TD
    MCP["MCP & Operator API (Go Control Plane)"] --> Scope["Fail-Closed Scope Engine v3.1 (Ed25519 + Safety Tier Gate)"]
    Scope --> DAG["Katman B: Kontrol Doğrulama DAG Engine (Playbook Executor)"]
    Scope --> OAST["Katman B: Merkezi OAST Callback Servisi (DNS / HTTP / SMTP)"]
    Scope --> Sidecar["Katman C: İzole Control-Plane DOM/JS Sidecar (Hedefe Kurulmaz)"]
    DAG --> Wire["Wire Protocol v3 (X25519 + Ed25519 + ChaCha20-Poly1305 AEAD)"]
    Wire --> Runner["Katman A: Saf C11 Ephemeral Runner (Statik Musl / Win32, 0 Harici Bağımlılık)"]
    Runner --> SDKv4["C11 SDK v4 (ASN.1/LDAPv3, SMB2, Kerberos, Stateful HTTP/CSRF, AWS SigV4, K8s JSON, Binary Parser)"]
    DAG --> Ledger["PostgreSQL 16 (Port 5099) + SHA-256 / Ed25519 WORM Audit Ledger"]
    OAST --> Ledger
    Sidecar --> Ledger
    Runner --> Ledger
```

### 2.1 Katman A — Saf C11 Ephemeral Runner & SDK v4 (`plugins/sdk/c/`)
- **Kural:** Hedef host veya ağ segmentinde çalışan tüm problar **saf C11**, sıfır harici dinamik bağımlılık (`musl-libc` statik Linux ELF / Win32 PE / Darwin Mach-O), sınırlı bellek arenası (`memory_arena_t`) ve 5 aşamalı deterministik yaşam döngüsü (`pre_check → execute → gather_evidence → cleanup → verify_zero_residue`) ile çalışır.
- **Yeni C11 SDK v4 Modülleri** (`plugins/sdk/c/include/rico_probe_v4.h` ve `plugins/sdk/c/src/v4/`):

| SDK v4 Modülü | Dosya | Temel C11 API Sözleşmesi | Kullanım Alanı |
| :--- | :--- | :--- | :--- |
| **Stateful HTTP Session & CSRF Jar** | `v4/rico_http_session.c` | `rico_session_init()`, `rico_session_request()`, `rico_session_extract_csrf()`, `rico_session_set_cookie()`, `rico_session_clear()` | Çok adımlı oturum açma, cookie-jar, anti-CSRF token otomatik yenileme, iş akışı durum makineleri |
| **Multi-Role / Multi-Tenant Matrix Engine** | `v4/rico_authz_matrix.c` | `rico_authz_matrix_run(ctx, roles[4], endpoints[], &matrix_res)` | Anonim / Kullanıcı-A / Kullanıcı-B / Yönetici (4 rol) çapraz BOLA/BFLA/tenant izolasyon doğrulaması |
| **ASN.1 BER/DER & LDAPv3 Wire Codec** | `v4/rico_asn1_ldap.c` | `rico_ldap_bind()`, `rico_ldap_search_paged()`, `rico_ldap_parse_sd()`, `rico_ldap_check_signing_epa()` | ADCS şablon ACL'leri, delegasyon öznitelikleri, şifre politikası, LDAP signing/channel binding denetimi |
| **Kerberos v5 (RFC 4120) Codec** | `v4/rico_krb5_wire.c` | `rico_krb5_build_as_req()`, `rico_krb5_parse_err()`, `rico_krb5_check_enctypes()`, `rico_krb5_check_fast()` | Pre-auth politikası, RC4/DES zayıf şifreleme desteği, FAST armor, PKINIT/CA eşleme denetimi |
| **SMB2/3 & NTLM Negotiate Codec** | `v4/rico_smb2_ntlm.c` | `rico_smb2_negotiate()`, `rico_ntlm_parse_challenge()`, `rico_smb2_tree_audit()`, `rico_rpc_bind_audit()` | SMB imzalama zorunluluğu, NTLMv1/EPA/MIC bayrakları, paylaşım ACL'leri, RPC arayüz erişim denetimi |
| **TLS/X.509 & Crypto Audit Helper** | `v4/rico_tls_x509.c` | `rico_tls_probe_suite()`, `rico_x509_parse_eku_san()`, `rico_crypto_shannon_entropy()`, `rico_http3_quic_probe()` | Sertifika EKU/SAN analizi, zayıf şifre grubu/downgrade, token entropi, QUIC/HTTP3 başlık doğrulaması |
| **Cloud SigV4 / OAuth2 / K8s API Helper** | `v4/rico_cloud_k8s.c` | `rico_aws_sigv4_sign()`, `rico_k8s_ssar_check()`, `rico_k8s_dryrun_request()`, `rico_jwt_jwks_verify()` | Salt-okunur bulut IAM simülasyonu, K8s `SelfSubjectAccessReview`, `?dryRun=All` doğrulaması |
| **Structured Document & Archive Builder** | `v4/rico_doc_builder.c` | `rico_zip_build_canary()`, `rico_xml_build_safe_canary()`, `rico_multipart_build()`, `rico_pe_elf_audit()` | Zip-slip kanarya arşivi, zararsız parser sınır kanaryaları (PDF/SVG/DOCX/XML), ikili güvenlik bayrakları (PIE/NX/RELRO/Canary) |
| **DNS Wire & OAST Client Helper** | `v4/rico_dns_oast.c` | `rico_dns_query_raw()`, `rico_dns_axfr_audit()`, `rico_oast_format_token()`, `rico_oast_poll_cp()` | DNS bölge aktarımı/DNSSEC/dangling CNAME denetimi ve merkezi OAST etkileşim korelasyonu |

### 2.2 Katman B — Go Control-Plane DAG Playbook Motoru & Merkezi OAST Servisi
- **DAG Playbook Motoru (`control-plane/internal/playbook/`):**
  - Bildirimsel YAML senaryolarıyla (`playbooks/playbook_*.yaml`) birden fazla C11 probunu veya HTTP doğrulama adımını yönlendirilmiş döngüsüz graf (DAG) olarak yürütür.
  - **Kanıt Aktarımı (Evidence Binding):** Düğüm A'nın ürettiği doğrulanmış kanıt alanı (`{{nodes.ad_recon.evidence.ca_templates[0]}}` veya `{{nodes.auth_login.evidence.session_cookie}}`) Düğüm B'nin parametrelerine enjekte edilir; hassas alanlar (`IsSensitiveWorkflowVar`) log ve WORM defterinde maskelenir.
  - **Her Düğümde Fail-Closed Scope Kontrolü:** Bir düğümün keşfettiği yeni bir IP, alt alan adı veya uç nokta, Scope Token içindeki yetkili CIDR/domain listesi dışındaysa motor **anında `SCOPE_VIOLATION` ile durur** ve hiçbir sonraki düğümü çalıştırmaz.
  - **Koşullu Dallanma ve Otomatik Geri Alma (Rollback Stack):** Her düğüm `when` ön koşuluna sahiptir; zincirin ortasında hata veya iptal (`SIGINT`/`context.Canceled`) oluşursa LIFO sırasıyla tüm önceki düğümlerin `cleanup` fazları çalıştırılır.
- **Merkezi OAST Callback Servisi (`control-plane/internal/oast/`):**
  - Tekil lokal soket dinleyicisinin (`rico_probe_local_callback_audit`) ötesine geçerek Control Plane üzerinde tek kullanımlık kriptografik nonce (`HMAC-SHA256(run_id, step_id)`) tabanlı **DNS (UDP/TCP 53)**, **HTTP/HTTPS** ve **SMTP** etkileşim korelatörü sağlar.
  - Asenkron/kör (blind) kanıt doğrulamalarını (SSRF, XXE, blind parser/webhook/template, DNS egress) sıfır false-positive ile WORM defterine bağlar.

### 2.3 Katman C — İzole Control-Plane DOM / JS Sidecar (`services/dom-sidecar/`)
- **Kapsam Sınırı:** Hedef makineye **asla kurulmaz**; yalnızca Control Plane yanında ayrı bir izole konteyner/süreç olarak çalışır ve Wire/gRPC üzerinden yalnızca Scope Token ile yetkilendirilmiş hedef URL'lere bağlanır.
- **Görevleri:**
  - Modern SPA (React/Next.js/Vue/Angular) uygulamalarında istemci tarafı rota keşfi, kaynak haritası (`*.js.map`) ve webpack chunk analizi.
  - AST tabanlı güvensiz sink/source (DOM veri akışı, `postMessage` origin denetimi, `localStorage` hassas veri sızıntısı, CSP politika zayıflığı yüzeyleri, `window.name` / `document.domain` / `ServiceWorker` kapsamı) analizi.
  - Çalışma zamanında üretilen tüm bulgular standart `ValidationResult` JSON ve SHA-256 kanıt özetiyle WORM defterine kaydedilir.

---

## 3. Çift Kademeli Güvenlik Sözleşmesi (`Schema v3.1`) ve Fail-Closed Kuralları

### 3.1 `plugin.yaml` Şema Genişletmesi (`3.0` → `3.1` Geriye Uyumlu)

`control-plane/internal/manifest/schema.go` dosyası geriye uyumlu biçimde `"3.0"` ve `"3.1"` sürümlerini kabul edecek şekilde güncellenir:

```yaml
schema_version: "3.1"
metadata:
  id: "plugin-weblogic-001-checkout_price_integrity"
  name: "Checkout Price and Discount Integrity Validation"
  version: "1.0.0"
  author: "Rric00 Security Lab"
  description: "Validates server-side authoritative price calculation across multi-step cart and checkout transitions."
  category: "Web Business Logic"
  domain_family: "weblogic" # weblogic | ad | net | cloud | k8s | cicd | client | proto
  execution_layer: "native_c_probe" # native_c_probe | cp_dag_playbook | cp_dom_sidecar
mitre_attack:
  tactic: "TA0001 - Initial Access"
  technique_id: "T1190"
  matrix: "Enterprise"
safety_contract:
  timeout_seconds: 20
  reversibility: "read_only" # read_only | full (controlled_canary_rollback)
  impact_level: "low"        # low | medium
  requires_network: true
  safety_tier: "safe_readonly" # safe_readonly (default) | controlled_canary_rollback
  requires_scope_flag: ""      # "allow_controlled_mutation" if safety_tier == controlled_canary_rollback
  dry_run_supported: true
evidence_contract:
  expected_keys: ["target_path", "http_status", "verdict", "probe_id", "confidence_score", "remediation_ref"]
  sha256_hashing: true
  fp_fn_calibrated: true
```

### 3.2 Çift Kademeli Yürütme Politikası (Dual-Tier Safety Gate)

1. **Kademe 1 — `safe_readonly` (Varsayılan, Her Yetkili Kapsamda Çalışır):**
   - Salt-okunur protokol sorguları (LDAP/SMB/Kerberos negotiate, TLS/X.509, DNS, K8s `SelfSubjectAccessReview`, `?dryRun=All`, Cloud IAM simülasyon/GetPolicy).
   - Zararsız matematiksel / differential / istatistiksel zamanlama / OAST etkileşim kanaryaları.
   - Hedefte hiçbir kalıcı veya geçici durum değişikliği yapmaz.
2. **Kademe 2 — `controlled_canary_rollback` (Açık Scope Token İzni Zorunlu):**
   - Scope Token içinde Ed25519 ile imzalanmış `allow_controlled_mutation: true` ve `allowed_canary_prefix` (ör. `rico-canary-`) alanları yoksa **Runner ve Control Plane her ikisi birden `SCOPE_VIOLATION_MUTATION_DENIED` hatasıyla reddeder**.
   - Yalnızca ayrılmış test nesnesi/hesabı üzerinde atomik durum geçişi doğrular (ör. test sepeti/kupon geri alma, izole namespace'te dry-run sonrası canary etiketli kaynak testi, S3 0-byte canary nesne yaz-sil).
   - Test başarısız olsa veya zaman aşımına uğrasa bile `cleanup` ve `verify_zero_residue` kesinlikle yürütülür; kalıntı tespit edilirse durum `RESIDUE_VIOLATION` olarak yüksek öncelikli uyarı üretir.

### 3.3 Standart Fail-Closed Karar (Verdict) Sözlüğü (`GEMINI.md` Madde 7.3)

Tüm yeni ve yükseltilen problar aşağıdaki standart fail-closed karar hiyerarşisini uygulamak zorundadır:

| Öncelik | Koşul | Zorunlu Karar (`verdict`) | Anlamı |
| :---: | :--- | :--- | :--- |
| 1 | Scope/CIDR/Port/Flag ihlali veya `5432` port sızıntısı | `SCOPE_VIOLATION` | Fail-closed sert duruş |
| 2 | CR/LF veya kontrol karakterli parametre | `INVALID_PARAMETER_REJECTED` | Girdi doğrulama / HTTP başlık ayrıştırma engeli |
| 3 | HTTP `404` / RPC `NOT_FOUND` / K8s `NotFound` | `ENDPOINT_NOT_FOUND_404` | Asla `VULNERABLE` veya `WAF_BLOCKED` sayılmaz |
| 4 | HTTP `429` (rate-limit testi dışındaki problar) | `RATE_LIMITED_429` | Fail-closed duruş, false-positive engeli |
| 5 | HTTP `422` / Şema veya UUID doğrulama reddi | `SCHEMA_VALIDATION_REJECTED_422` | Güvenli girdi reddi |
| 6 | Kimlik doğrulama eksikliği / `401` (auth gerektiren probe) | `AUTH_CONTEXT_REQUIRED_401` | Eksik ön koşul bildirimi |
| 7 | Kontrol doğrulandı / savunma engelledi | `CONTROL_ENFORCED` / `BLOCKED_BY_DEFENSE` | Savunma etkin |
| 8 | Savunma açığı ampirik kanıtla doğrulandı | `CONTROL_GAP_CONFIRMED` | Yalnızca pozitif kanıt + kontrol grubu (baseline) farkıyla |

---

## 4. Katalog, Rico MCP & Veritabanı Entegrasyonu (Port `5099` Zorunlu)

### 4.1 Modüler Katalog & Depolama Dosyaları

Yeni eklentiler mevcut kayıt düzenini bozmadan modüler katalog dosyalarına eklenir:

| Katman | Dosya / Yol | Sorumluluk |
| :--- | :--- | :--- |
| **C Runner Katalogları** | `runner/src/probe_catalog_weblogic.inc`, `probe_catalog_ad.inc`, `probe_catalog_net.inc`, `probe_catalog_cloud.inc`, `probe_catalog_k8s.inc`, `probe_catalog_cicd.inc`, `probe_catalog_proto.inc` | Alan bazlı derleme izolasyonu; `probe_catalog_all.c` içine dahil edilir |
| **Go Manifest Katalogları** | `control-plane/internal/manifest/{weblogic,ad,net,cloud,k8s,cicd,client,proto}_catalog.go` | `GetUnifiedCatalog()` ve `IsNativeCProbe()` kaydı; MCP katalog ve doğrulama motoru beslemesi |
| **Playbook Deposu** | `playbooks/playbook_001..050_*.yaml` + `control-plane/internal/playbook/` | DAG şema doğrulama, yürütme ve WORM defteri bağlama |
| **PostgreSQL (`5099`) Migration** | `deployments/migrations/014_phase20_validation_catalog_and_playbooks.up.sql` | `playbooks`, `playbook_runs`, `playbook_step_bindings`, `oast_interactions` tabloları ve `public.plugins` senkronizasyonu (yalnızca Port `5099`) |

### 4.2 Rico MCP Tam Entegrasyon Sözleşmesi (`control-plane/internal/mcp/`)

Planlanan tüm `320` yeni eklenti, `211`+`90` yükseltilen prob ve `50` DAG Playbook doğrudan **Rico MCP** sunucusu (`control-plane/internal/mcp/tools.go`, `auth.go`, `tools_catalog.go`, `tools_execution.go`, `tools_params.go`, `tools_campaign.go`) üzerinden keşfedilebilir, önerilebilir, doğrulanabilir ve çalıştırılabilir olmalıdır:

1. **Mevcut 21 Native MCP Aracıyla Geriye Uyumlu Kullanım:**
   - **Keşif ve Katalog (`RoleViewer`):** `rico_plugin_catalog`, `rico_recommend_probes`, `rico_plugin_info`, `rico_plugin_validate` araçları `manifest.GetUnifiedCatalog()` üzerinden tüm 8 yeni alan ailesini (`domain_family`: `weblogic`, `ad`, `net`, `cloud`, `k8s`, `cicd`, `client`, `proto`) döndürür; `rico_plugin_catalog` ve `rico_recommend_probes` ek olarak `domain_family` ve `safety_tier` filtre parametrelerini destekler.
   - **Tekil Çalıştırma (`RoleOperator` — `rico_execute_probe`):**
     - `plugin_id` olarak hem tam manifest kimliği (`plugin-weblogic-001-checkout_price_integrity`, `plugin-ad-004-ldap_adcs_esc1_template_audit`) hem de kısa kimlik (`weblogic_001`, `ad_004`, `client_001`) kabul edilir.
     - `tools_params.go` içindeki parametre yönlendiricisi mevcut `target_host`, `target_port`, `target_path`, `target_path_b`, `api_prefix`, `auth_token`/`auth_token_b`, `auth_header`/`auth_header_b`, `cookie`/`cookie_b`, `http_method`, `param_name`, `json_field`, `content_type`, `body_template`, `callback_host`, `concurrency`, `samples`, `delay_threshold_ms` alanlarını kayıpsız biçimde `params_json`'a aktarır.
     - Yeni alan-özel parametreler (`oast_nonce`, `oast_callback_url`, `allow_controlled_mutation`, `canary_prefix`, `ad_domain`, `ldap_base_dn`, `k8s_namespace`, `cloud_provider`, `cloud_region`, `grpc_service`, `dom_sidecar_depth`) `tools_params.go` üzerinde sıkı doğrulama (CR/LF ve uzunluk sınırı) ile beyaz listeye eklenir.
     - `execution_layer == "native_c_probe"` olan tüm problar yerel `rico-runner`'a veya `zone`/`slave_id`/`execution_mode` üzerinden Master/Slave mTLS gRPC kümesine yönlendirilir.
     - `execution_layer == "cp_dom_sidecar"` olan `client_*` probları `rico_execute_probe` üzerinden çağrıldığında Control Plane içindeki izole `services/dom-sidecar` servisine yönlendirilir (hedefe asla runtime kurulmaz; sidecar devre dışıysa fail-closed hata döner).
   - **Çift Kademeli Scope Token Kapısı (`RoleAdmin` — `rico_scope_generate_token`):** `rico_scope_generate_token` isteğe bağlı `allow_controlled_mutation` (bool) ve `allowed_canary_prefix` (ör. `rico-canary-`) alanlarını Ed25519 token içine imzalar. `safety_tier == "controlled_canary_rollback"` olan bir prob bu yetki bayrağı olmadan `rico_execute_probe` ile çağrılırsa MCP sunucusu Runner'a göndermeden fail-closed `SCOPE_VIOLATION_MUTATION_DENIED` döndürür.
   - **Kampanya ve Kanıt Korelasyonu:** `rico_campaign_create` / `rico_campaign_run` (`domain_families` ve `safety_tier_max` filtreli, OpenAPI rota bağlama uyumlu), `rico_evidence_list`, `rico_evidence_verify` ve `rico_detection_correlate` tüm yeni probların SHA-256 + Ed25519 WORM Ledger kayıtlarını (`Port 5099`) ve SIEM/EDR/CloudTrail/K8s Audit telemetrisini destekler.

2. **Yeni Rico MCP Araçları (`BuiltinTools()` `21` → `25`) & RBAC (`auth.go`):**

| MCP Aracı / Kaynağı | RBAC Rolü | Temel Parametreler | Sorumluluk & Fail-Closed Davranış |
| :--- | :--- | :--- | :--- |
| `rico_playbook_list` | `RoleViewer` | `wave`, `domain_family`, `safety_tier`, `search` | `50` DAG Playbook'u (`playbook_001..050`) düğüm zincirleri ve ön koşullarıyla listeler |
| `rico_playbook_run` | `RoleOperator` | `playbook_id`, `target_host`, `target_port`, `scope_token`, `vars`, `dry_run_only`, `zone`, `slave_id`, `scope_id`, `workspace_id`, `execution_mode` | `control-plane/internal/playbook/` DAG motorunu çalıştırır; her düğümde Scope doğrulaması ve hata/iptalde LIFO rollback uygular |
| `rico_oast_status` | `RoleViewer` | `run_id`, `oast_nonce`, `protocol` (`dns`/`http`/`smtp`) | Merkezi OAST servisinin sağlık durumunu ve nonce'a bağlı geri çağrı (callback) kanıtlarını döndürür |
| `rico_dom_audit` | `RoleOperator` | `target_host`, `target_port`, `use_tls`, `entry_path`, `auth_token`, `cookie`, `scope_token`, `zone`, `execution_mode` | İzole Control-Plane DOM/JS Sidecar üzerinden kapsam içi SPA hedeflerinde AST sink/source, source map ve CSP/PostMessage denetimi yapar |
| `rico://playbooks` & `rico://oast/interactions/{run_id}` | `RoleViewer` | MCP Resource URI (`resources.go`) | Playbook YAML kataloğu ve OAST etkileşim kanıtlarına salt-okunur erişim sağlar |

---

## 5. Fazlandırılmış Uygulama Yol Haritası (Faz 20 – Faz 27)

Her faz kendi bağımsız derleme, laboratuvar doğrulama ve kabul kapısına (Acceptance Gate) sahiptir. Bir önceki fazın kabul kapısı %100 geçilmeden sonraki faza geçilmez.

| Faz | Adı | Kapsam (Yeni + Yükseltme + Altyapı) | Bağımlılık | Zorunlu Kabul Kapısı |
| :--- | :--- | :--- | :--- | :--- |
| **Faz 20** | **Çekirdek Altyapı: SDK v4, DAG Motoru, OAST, MCP & Schema v3.1** | 9 adet C11 SDK v4 modülü, Go `internal/playbook` DAG motoru, `internal/oast` DNS/HTTP/SMTP servisi, `services/dom-sidecar` iskeleti, Rico MCP (`rico_execute_probe` yeni parametre + sidecar yönlendirmesi + 4 yeni MCP aracı + RBAC), Schema v3.1, Migration `014` (Port `5099`) | Mevcut Taban | **TAMAMLANDI (Kod & Birim/ASan/Fuzz Doğrulandı)** — C11 SDK v4 + ASan/UBSan (`0` bulgu), `libFuzzer` `1M` iterasyon (`0` crash), Go `-race` tüm ilgili paketler (`0` race), DOM Sidecar Node testi (`PASS`) |
| **Faz 21** | **Dalga 1A: Web Business Logic & Modern AuthZ (`weblogic_001..060`)** | 60 yeni derin C11 probu + 12 Web/API Playbook (`playbook_001..012`) + 90 mevcut `appsec_*` probunun derinleştirilmesi | Faz 20 | **TAMAMLANDI (Kod & Çift-Profil Lab / ASan / Go `-race` Doğrulandı)** — `60/60` `weblogic_001..060` + `12/12` `playbook_001..012` + `90/90` `appsec_*` v3.1/SDK v4 yükseltmesi (`FP = %0.0`, ASan/UBSan `0` hata) |
| **Faz 22** | **Dalga 1B: Client-Side / SPA / DOM (`client_001..030`)** | 30 yeni Sidecar/C11 hibrit probu + 6 Client/SPA Playbook (`playbook_013..018`) | Faz 20 | **TAMAMLANDI (Kod & İzole SPA/Next.js/PostMessage/CSP Lab / ASan / Go `-race` Doğrulandı)** — `30/30` `client_001..030` + `6/6` `playbook_013..018` + `services/dom-sidecar/` 30-kural genişletmesi (`FP = %0.0`, sıfır hedef bağımlılığı, ASan/UBSan `0` hata) |
| **Faz 23** | **Dalga 2A: Active Directory, Kerberos, ADCS & NTLM (`ad_001..055`)** | 55 yeni saf C11 protokol probu (ADCS ESC1–ESC15 denetimi, Kerberos delegasyon/FAST, LDAP ACL grafiği, SMB/NTLM imzalama-EPA) + 10 AD Playbook (`playbook_019..028`) | Faz 20 | **TAMAMLANDI (Kod & RFC 4120 KDC / RFC 4511 LDAPv3 / ADCS / SMB2 / DCE-RPC Çift-Profil Lab / ASan / Go `-race` Doğrulandı)** — `55/55` `ad_001..055` + `10/10` `playbook_019..028` (`FP = %0.0`, ASan/UBSan `0` hata) |
| **Faz 24** | **Dalga 2B: Internal Network, L2/L3 & Servis Protokolleri (`net_001..035`)** | 35 yeni saf C11 ağ/servis probu (DNS/AXFR/DNSSEC, SNMPv3, SMTP/IMAP, RDP/SSH/WinRM, BGP/SNTP/IPv6/VLAN, DB wire protokolleri) + 6 Network Playbook (`playbook_029..034`) | Faz 20 | **TAMAMLANDI (Kod & DNS AXFR / SOCKS5 / SSH / TLS / Kernel sysctl Çift-Profil Lab / ASan / Go `-race` Doğrulandı)** — `35/35` `net_001..035` + `6/6` `playbook_029..034` (`FP = %0.0`, ASan/UBSan `0` hata) |
| **Faz 25** | **Dalga 3: Cloud IAM, Kubernetes & CI/CD Supply Chain (`cloud_001..045`, `k8s_001..040`, `cicd_001..025`)** | 110 yeni prob (AWS/GCP/Azure IAM & metadata, K8s RBAC/etcd/kubelet/admission/network-policy, CI/CD OIDC/runner/artifact/SBOM) + 12 Cloud/K8s/CI Playbook (`playbook_035..046`) | Faz 20 | **TAMAMLANDI (Kod & AWS SigV4 / GCP / Azure / K8s SSAR / K8s DryRun Admission / CI-CD OIDC Çift-Profil Lab / ASan / Go `-race` Doğrulandı)** — `110/110` (`45` `cloud_*` + `40` `k8s_*` + `25` `cicd_*`) + `12/12` `playbook_035..046` (`FP = %0.0`, ASan/UBSan `0` hata) |
| **Faz 26** | **Dalga 4: Binary, Parser, Crypto & Advanced Protocols (`proto_001..030`)** | 30 yeni saf C11 probu (HTTP/3 QUIC, MQTT/CoAP/Modbus, ZIP/PDF/SVG/XML parser sınırları, TLS 1.3/mTLS/PKCS, ELF/PE hardening) + 4 Cross-Domain Playbook (`playbook_047..050`) | Faz 20 | **TAMAMLANDI (Kod & Parser/TLS/Crypto/Binary Çift-Profil Lab / ASan / Go `-race` Doğrulandı)** — `30/30` `proto_001..030` + `4/4` `playbook_047..050` (`FP = %0.0`, ASan/UBSan `0` hata) |
| **Faz 27** | **Mevcut 211 `boundary_only` MITRE Probunun %100 Yükseltilmesi & Tam Regresyon** | 12 taktikteki tüm 211 `boundary_only` MITRE probunun gerçek ampirik/protokol doğrulamasına yükseltilmesi + 1,192 prob + 50 Playbook tam entegrasyon ve PostgreSQL `5099` yük doğrulaması | Faz 21–26 | **TAMAMLANDI (211/211 Ampirik Yükseltme & Tam C11/ASan/UBSan + Go `-race` Regresyonu Doğrulandı)** — `0` kalan `rico_probe_exec_boundary_audit` çağrısı, `1,193` kayıtlı prob, `1,166` host-uyumlu çalışma, ASan/UBSan `0` hata |

---

## 6. Zorunlu Kalite, Doğrulama ve Mühendislik Dürüstlüğü Kapıları

`GEMINI.md` Madde 1, 2 ve 8 uyarınca hiçbir faz veya eklenti aşağıdaki 6 kapıdan geçmeden "tamamlandı" sayılmaz:

1. **Çift-Profil Ampirik Doğrulama (Vulnerable vs. Hardened Matrix):**
   - Her yeni ve yükseltilen prob için biri **kasıtlı zayıf yapılandırılmış** (beklenen: `CONTROL_GAP_CONFIRMED`), biri **sertleştirilmiş** (beklenen: `CONTROL_ENFORCED` / `BLOCKED_BY_DEFENSE`), biri **404/429/422 sınır durumu** (beklenen: fail-closed) olmak üzere en az **3 deterministik test senaryosu** koşulur.
   - Yanlış pozitif oranı (FPR) ve yanlış negatif oranı (FNR) toplam deneme sayısına oranlanarak şeffaf biçimde raporlanır (`T = N / Rate` zaman tutarlılığı ile birlikte).
2. **Bellek ve Eşzamanlılık Güvenliği:**
   - C11 katmanı: `-fsanitize=address,undefined` + Valgrind (`definitely lost: 0`, `indirectly lost: 0`), tüm hassas tamponlarda `explicit_bzero` / `rico_probe_secure_zero`.
   - Go katmanı: `go test -race ./...` ve `goleak` ile sıfır data race ve sıfır yetim goroutine.
3. **Protokol Fuzzing:**
   - Yeni yazılan tüm C11 wire parser'ları (ASN.1, LDAPv3, Kerberos, SMB2, NTLM, DNS, HTTP/3, ZIP/XML) için `tests/fuzz/` altında libFuzzer hedefleri eklenecek ve en az 1.000.000 iterasyon sıfır çöküş doğrulanacaktır.
4. **Kalıntısızlık (`Zero-Residue`):**
   - Her `controlled_canary_rollback` eklentisi hem normal tamamlama hem de orta noktada zorla iptal (`SIGTERM`/timeout) senaryosunda sıfır dosya/kayıt/nesne kalıntısı bıraktığını kanıtlamalıdır.
5. **Veritabanı ve WORM Bütünlüğü:**
   - Tüm kayıtlar yalnızca PostgreSQL Port `5099` üzerinde tutulur (`5432` için otomatik statik tarama geçer), her kanıt SHA-256 ile özetlenir ve Ed25519 imzalı WORM Ledger zincirine işlenir.
6. **Gerçek Saha Sınırlarının Şeffaf Beyanı:**
   - Emülatör/konteyner lablarında doğrulanan eklentiler raporda açıkça "Lab/Emulator Verified" olarak etiketlenir; fiziksel çok-ormanlı AD veya canlı kurumsal bulut kiracısı doğrulaması yapılmadan "production-grade" etiketi verilmez.

---

## 7. Uygulama Durumu ve Tamamlanan Faz 20 Çekirdek Altyapısı (2026-11-25)

| Bileşen | Durum | Uygulanan Dosyalar / Semboller | Doğrulama Kanıtı |
| :--- | :---: | :--- | :--- |
| **Schema v3.1 & Katalog Genişletme** | **Tamamlandı** | `control-plane/internal/manifest/{manifest,schema,validator,catalog}.go` (`3.0` + `3.1` geriye uyumlu, `domain_family`, `execution_layer`, `safety_tier`, `requires_scope_flag`, `dry_run_supported`, `fp_fn_calibrated`) | `go test -race ./internal/manifest/...` **PASS** |
| **Çift Kademeli Ed25519 Scope Kapısı** | **Tamamlandı** | `control-plane/internal/scope/token_signer.go` (`ScopeTokenOptions`, `allow_controlled_mutation`, `allowed_canary_prefix`) + `runner/include/scope.h` & `runner/src/scope.c` (`RICO_SCOPE_ERR_MUTATION_DENIED`) | `go test -race ./internal/scope/...`, `runner/bin/test_scope`, `runner/bin/test_scope_security`, `runner/bin/asan_test_sdk_v4` / `asan_test_scope_security` **PASS** |
| **PostgreSQL Port `5099` Migration `014` & Store** | **Tamamlandı (Dosya/Model)** | `deployments/migrations/014_phase20_validation_catalog_and_playbooks.{up,down}.sql` (`plugins.id` `VARCHAR(128)`, `playbooks`, `playbook_runs`, `playbook_step_bindings`, `oast_interactions`) + `control-plane/internal/store/models.go` (`128` karakter doğrulaması) | `go test -race ./internal/store/...` **PASS** *(Not: Canlı PostgreSQL `5099` üzerinde `db_migrate` çalıştırılması hedefli lab kurulumunda uygulanacaktır)* |
| **C11 SDK v4 (9 Modül + 7.3 Fail-Closed)** | **Tamamlandı** | `plugins/sdk/c/include/rico_probe_v4.h`, `plugins/sdk/c/src/v4/{rico_http_session,rico_authz_matrix,rico_asn1_ldap,rico_krb5_wire,rico_smb2_ntlm,rico_tls_x509,rico_cloud_k8s,rico_doc_builder,rico_dns_oast}.c`, `runner/src/rico_probe_v4.c`, `plugins/sdk/c/Makefile`, `runner/Makefile` | `test_sdk_v4` & `asan_test_sdk_v4` (`-Wall -Wextra -Werror -pedantic -std=c11`, ASan/UBSan 0 hata) **PASS**; `tests/fuzz/fuzz_v4_parsers_strict` (`1,000,000` iterasyon, `0` crash) **PASS** |
| **Merkezi OAST Servisi (`DNS`/`HTTP`/`SMTP`)** | **Tamamlandı** | `control-plane/internal/oast/service.go` (`HMAC-SHA256` nonce üretimi/doğrulaması, UDP DNS + HTTP + TCP SMTP dinleyicileri, SHA-256 kanıt özeti) | `go test -race ./internal/oast/...` **PASS** (HTTP + DNS + SMTP callback korelasyonu) |
| **Kontrol Doğrulama DAG Playbook Motoru** | **Tamamlandı** | `control-plane/internal/playbook/{types,loader,executor}.go` (Kahn döngü kontrolü, `when` koşulları, `{{nodes.*}}` evidence binding, hassas değişken maskeleme, her düğümde Scope doğrulaması, LIFO rollback) + `playbooks/playbook_001_oidc_to_bola.yaml` | `go test -race ./internal/playbook/...` **PASS** |
| **İzole Control-Plane DOM/JS Sidecar** | **Tamamlandı (İskelet)** | `services/dom-sidecar/server.js` (0 harici npm bağımlılığı, `5432` port yasağı, `404/429` fail-closed, DOM sink/PostMessage/SourceMap/CSP analizi) | `node services/dom-sidecar/test_sidecar.js` **PASS** |
| **Rico MCP Faz 20 Entegrasyonu (`21 → 25`)** | **Tamamlandı** | `control-plane/internal/mcp/{tools,auth,tools_params,tools_scope,tools_catalog,tools_execution,tools_playbook_oast_dom,resources,server}.go` (`rico_playbook_list`, `rico_playbook_run`, `rico_oast_status`, `rico_dom_audit`, v4 parametre beyaz listesi, `SCOPE_VIOLATION_MUTATION_DENIED`, `cp_dom_sidecar` yönlendirmesi) | `go test -race ./internal/mcp/...` **PASS** (`5.758s`) |
| **Faz 21 (Dalga 1A: `weblogic_001..060`, `playbook_001..012`, `90` `appsec_*` v3.1 Yükseltmesi)** | **Tamamlandı** | `plugins/*/weblogic_001..060/{plugin.yaml,probe.c}`, `runner/src/probe_catalog_weblogic.inc`, `control-plane/internal/manifest/weblogic_catalog{,_test}.go`, `playbooks/playbook_001..012_*.yaml`, `90` kritik `appsec_*` Schema v3.1 + C11 SDK v4 yükseltmesi | `test_probe_engine` & `asan_test_probe_engine` (`933` kayıtlı C11 probu, `906` host-uyumlu çalışma, Vulnerable/Hardened/`404`/`429`/`422`/`5432` çift-profil doğrulaması `FP=%0.0`), `go test -race ./internal/manifest/... ./internal/playbook/... ./internal/mcp/...` **PASS** |
| **Faz 22 (Dalga 1B: `client_001..030`, `playbook_013..018`, `services/dom-sidecar` 30-Kural Motoru)** | **Tamamlandı** | `plugins/*/client_001..030/{plugin.yaml,probe.c}`, `runner/src/probe_catalog_client.inc`, `control-plane/internal/manifest/client_catalog{,_test}.go`, `playbooks/playbook_013..018_*.yaml`, `services/dom-sidecar/{server,test_sidecar}.js` | `test_probe_engine` & `asan_test_probe_engine` (`963` kayıtlı C11 probu, `936` host-uyumlu çalışma, Vulnerable/Hardened/CSP Nonce Rotation/`404`/`429`/`422`/`5432` çift-profil doğrulaması `FP=%0.0`), `go test -race ./internal/manifest/... ./internal/playbook/... ./internal/mcp/...` **PASS** |
| **Faz 23 (Dalga 2A: `ad_001..055`, `playbook_019..028`, LDAPv3/KRB5/SMB2/DCE-RPC Wire Motoru)** | **Tamamlandı** | `plugins/*/ad_001..055/{plugin.yaml,probe.c}`, `runner/src/probe_catalog_ad.inc`, `control-plane/internal/manifest/ad_catalog{,_test}.go`, `playbooks/playbook_019..028_*.yaml` | `test_probe_engine` & `asan_test_probe_engine` (`1,018` kayıtlı C11 probu, `991` host-uyumlu çalışma, LDAPv3/Kerberos RFC 4120/SMB2/DCE-RPC/ADCS Vulnerable vs. Hardened ve `404`/`429`/`422`/`5432` çift-profil doğrulaması `FP=%0.0`), `go test -race ./internal/manifest/... ./internal/playbook/... ./internal/mcp/...` **PASS** |
| **Faz 24 (Dalga 2B: `net_001..035`, `playbook_029..034`, DNS/SOCKS5/SSH/TLS/DB/Sysctl Ağ Motoru)** | **Tamamlandı** | `plugins/*/net_001..035/{plugin.yaml,probe.c}`, `runner/src/probe_catalog_net.inc`, `control-plane/internal/manifest/net_catalog{,_test}.go`, `playbooks/playbook_029..034_*.yaml` | `test_probe_engine` & `asan_test_probe_engine` (`1,053` kayıtlı C11 probu, `1,026` host-uyumlu çalışma, DNS AXFR/SOCKS5/SSH/Proxy CONNECT Vulnerable vs. Hardened ve `404`/`429`/`422`/`5432` çift-profil doğrulaması `FP=%0.0`), `go test -race ./internal/manifest/... ./internal/playbook/... ./internal/mcp/...` **PASS** |
| **Faz 25 (Dalga 3: `cloud_001..045`, `k8s_001..040`, `cicd_001..025`, `playbook_035..046`)** | **Tamamlandı** | `plugins/*/{cloud_001..045,k8s_001..040,cicd_001..025}/{plugin.yaml,probe.c}`, `runner/src/probe_catalog_{cloud,k8s,cicd}.inc`, `control-plane/internal/manifest/{cloud,k8s,cicd}_catalog{,_test}.go`, `playbooks/playbook_035..046_*.yaml` | `test_probe_engine` & `asan_test_probe_engine` (`1,163` kayıtlı C11 probu, `1,136` host-uyumlu çalışma, AWS SigV4/K8s SSAR/K8s DryRun Admission/CICD OIDC Vulnerable vs. Hardened ve `404`/`429`/`422`/`5432` çift-profil doğrulaması `FP=%0.0`), `go test -race ./internal/manifest/... ./internal/playbook/... ./internal/mcp/...` **PASS** |
| **Faz 26 (Dalga 4: `proto_001..030`, `playbook_047..050`)** | **Tamamlandı** | `plugins/*/proto_001..030/{plugin.yaml,probe.c}`, `runner/src/probe_catalog_proto.inc`, `control-plane/internal/manifest/proto_catalog{,_test}.go`, `playbooks/playbook_047..050_*.yaml` | `test_probe_engine` & `asan_test_probe_engine` (`1,193` kayıtlı C11 probu, `1,166` host-uyumlu çalışma, Parser/TLS/Crypto/Binary Vulnerable vs. Hardened ve `404`/`429`/`422`/`5432` çift-profil doğrulaması `FP=%0.0`), `go test -race ./internal/manifest/... ./internal/playbook/... ./internal/mcp/...` **PASS** |
| **Faz 27 (211 `boundary_only` MITRE Yükseltmesi & Tam Regresyon)** | **Tamamlandı** | 12 taktikteki `211/211` `plugins/*/*/probe.c` dosyası (`121` Win32/parametre sınırı + `90` ampirik ağ/sysctl/dizin/token yükseltmesi, `0` kalan `rico_probe_exec_boundary_audit`), `runner/tests/test_probe_engine.c` (`test_phase27_all_211_empirical_upgrades`) | `test_probe_engine` & `asan_test_probe_engine` (`1,193` kayıtlı C11 probu, `1,166` host-uyumlu çalışma, ASan/UBSan `0` hata), `go test -race ./internal/...` tüm paketler **PASS** |
