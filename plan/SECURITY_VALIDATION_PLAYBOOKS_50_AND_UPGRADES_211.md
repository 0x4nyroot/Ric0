# Rric00 — 50 Kontrol Doğrulama DAG Playbook & 211 MITRE + 90 AppSec Yükseltme Matrisi

> **Ana Mimari Referansı:** [`SECURITY_VALIDATION_PLUGIN_MASTER_PLAN.md`](./SECURITY_VALIDATION_PLUGIN_MASTER_PLAN.md)  
> **Yeni Eklenti Kataloğu:** [`SECURITY_VALIDATION_PLUGIN_CATALOG_320.md`](./SECURITY_VALIDATION_PLUGIN_CATALOG_320.md)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](../GEMINI.md) — Hedefte Sıfır Bağımlılık (Saf C11), Sıfır Kalıntı (`verify_zero_residue`), Fail-Closed Scope Validation (`SCOPE_VIOLATION`), HTTP `404/429/422` Kalibrasyonu, PostgreSQL Port `5099`.

---

## Bölüm 1: 50 Çok-Adımlı Kontrol Doğrulama DAG Playbook (`playbook_001..050`)

Go Control Plane üzerindeki `control-plane/internal/playbook/` DAG motoru ve **Rico MCP** araçları (`rico_playbook_list`, `rico_playbook_run`, `rico_oast_status`, `rico_dom_audit` ile birlikte tekil düğümler için `rico_execute_probe`), aşağıdaki `50` çok-adımlı doğrulama senaryosunu tekil C11 probları (Katman A) ve gerektiğinde İzole Sidecar (Katman C) ile Merkezi OAST (Katman B) arasında kanıt aktararak yürütür. Tüm Playbook'lar Master/Slave `zone`/`slave_id` küme yönlendirmesini ve PostgreSQL `5099` WORM Ledger kaydını destekler.

> **Uygulama Durumu (Faz 20, Faz 21, Faz 22, Faz 23, Faz 24 & Faz 25 Tamamlandı): `playbook_001..046`, `weblogic_001..060`, `client_001..030`, `ad_001..055`, `net_001..035`, `cloud_001..045`, `k8s_001..040`, `cicd_001..025` ve `90` kritik `appsec_*` v3.1/SDK v4 yükseltmesi tamamlandı.** `control-plane/internal/playbook/` DAG motoru, `control-plane/internal/oast/` merkezi callback servisi, `services/dom-sidecar/` 30-kural DOM/SPA/CSP analiz servisi, `rico_playbook_list`/`rico_playbook_run`/`rico_dom_audit` MCP araçları ve `playbooks/playbook_001..046_*.yaml` senaryoları tamamlanıp `go test -race` ve C11 ASan/UBSan ile doğrulandı. `playbook_047..050` YAML dosyaları ile `211` MITRE yükseltmeleri Faz 26–27 kapsamında sıradaki dalgalarda uygulanacaktır.

### 1.1 Referans YAML Playbook Sözleşmesi

```yaml
schema_version: "1.0"
playbook_id: "playbook_001"
name: "OAuth Redirect/PKCE Check to Multi-Tenant BOLA Validation"
wave: "Dalga 1A (Faz 21)"
safety_tier: "safe_readonly"
max_duration_seconds: 120
nodes:
  - id: "discover_api"
    probe_id: "appsec_326_well_known_openid_config_audit"
    params:
      target_host: "{{scope.target_host}}"
      target_port: "{{scope.target_port}}"
  - id: "pkce_check"
    depends_on: ["discover_api"]
    when: "nodes.discover_api.verdict == 'CONTROL_GAP_CONFIRMED' || nodes.discover_api.evidence.token_endpoint != ''"
    probe_id: "weblogic_029"
    params:
      target_path: "{{nodes.discover_api.evidence.token_endpoint}}"
  - id: "bola_matrix"
    depends_on: ["pkce_check"]
    probe_id: "weblogic_012"
    params:
      api_prefix: "{{scope.api_prefix}}"
rollback_policy: "lifo_mandatory"
```

### 1.2 Dalga 1A — Web Business Logic & Modern AuthZ (`playbook_001..012`, Faz 21)

| Playbook ID | Senaryo Adı | Düğüm Zinciri (Probe ID'leri) | Kanıt Aktarımı (`Evidence Binding`) | Güvenlik Kademesi |
| :--- | :--- | :--- | :--- | :--- |
| `playbook_001` | OIDC Keşfinden Çok Kiracılı BOLA/BFLA Matrisine | `appsec_326_well_known_openid_config_audit` → `weblogic_029` → `weblogic_011` → `weblogic_012` | Keşfedilen token/issuer uç noktası + rol bağlamı BOLA matrisine aktarılır | `safe_readonly` |
| `playbook_002` | E-Ticaret Sepet Fiyat Bütünlüğü ve Kupon Yarışı | `weblogic_001` → `weblogic_003` → `weblogic_004` → `weblogic_006` | Sepet ID ve CSRF belirteci adımlar arası taşınır; sonda sipariş iptal/rollback | `controlled_canary_rollback` |
| `playbook_003` | Cüzdan Çift-Harcama ve İdempotency Doğrulaması | `weblogic_005` → `weblogic_010` → `weblogic_002` → `weblogic_009` | Test cüzdan bakiyesi snapshot + paralel transfer sonrası bakiye değişmezlik kontrolü | `controlled_canary_rollback` |
| `playbook_004` | Sipariş Durum Makinesi Atlama ve Para Birimi Arbitrajı | `weblogic_006` → `weblogic_007` → `weblogic_008` → `weblogic_060` | Sipariş durumu ve `X-Request-Id` korelasyonu denetim günlüğüyle doğrulanır | `controlled_canary_rollback` |
| `playbook_005` | JWT Anahtar Karışıklığı ve İmtiyazlı İşlem Zinciri | `appsec_326_well_known_openid_config_audit` → `weblogic_034` → `weblogic_032` → `weblogic_033` → `weblogic_012` | JWKS `kid`/`jku` keşfi canlı JWT mutasyonu ve OAST callback ile doğrulanır | `safe_readonly` |
| `playbook_006` | Parola Sıfırlama Host Başlık Doğrulaması + Tek Kullanımlık Token Bütünlüğü | `weblogic_019` → `weblogic_020` → `weblogic_021` → `weblogic_026` | OAST callback alanı ve sıfırlama token entropisi + eski oturum iptali doğrulanır | `controlled_canary_rollback` |
| `playbook_007` | MFA Adım Atlama, OTP Rate-Limit ve Oturum İptali | `weblogic_022` → `weblogic_024` → `weblogic_023` → `weblogic_027` | Ön-kimlik oturumuyla MFA korumalı uç noktalar ve çıkış sonrası iptal doğrulanır | `controlled_canary_rollback` |
| `playbook_008` | SAML XSW + Assertion Replay + Rol Eşleme Kontrolü | `weblogic_035` → `weblogic_036` → `appsec_103_saml_recipient_mismatch` → `weblogic_012` | SAML yanıt kimliği tekrar kullanım önbelleği ve rol eşleme sınırı test edilir | `safe_readonly` |
| `playbook_009` | GraphQL Şema Keşfinden İç İçe BOLA ve Maliyet Sınırına | `appsec_076_graphql_introspection` → `weblogic_047` → `weblogic_013` → `weblogic_014` → `weblogic_048` | İç gözlem çıktısından çıkarılan tip/mutasyon adları BOLA ve karmaşıklık testine bağlanır | `controlled_canary_rollback` |
| `playbook_010` | Dosya Yükleme Kanarya Zinciri (MIME + SVG + EXIF + Path) | `weblogic_037` → `weblogic_038` → `weblogic_039` → `weblogic_040` | Yüklenen kanarya dosya URI'si okunup doğrulanır ve silinir | `controlled_canary_rollback` |
| `playbook_011` | Asenkron Rapor/Webhook SSRF ve OAST Korelasyonu | `weblogic_044` → `weblogic_041` → `weblogic_042` → `weblogic_043` | OAST tek kullanımlık nonce'u PDF/Webhook tetiklemeleriyle eşleştirilir | `controlled_canary_rollback` |
| `playbook_012` | API Gölge Sürüm, Method Override ve Önbellek İzolasyonu Zinciri | `weblogic_049` → `weblogic_050` → `weblogic_051` → `weblogic_052` → `weblogic_053` | Eski API öneki ve proxy önbellek başlıkları çapraz doğrulanır | `safe_readonly` |

### 1.3 Dalga 1B — Client-Side / SPA / DOM (`playbook_013..018`, Faz 22)

| Playbook ID | Senaryo Adı | Düğüm Zinciri (Probe ID'leri) | Kanıt Aktarımı (`Evidence Binding`) | Güvenlik Kademesi |
| :--- | :--- | :--- | :--- | :--- |
| `playbook_013` | SPA Kaynak Haritası ve Gizli Rota Keşfinden AuthZ Testine | `client_008` → `client_009` → `client_010` → `weblogic_012` | Webpack chunk'larından çıkarılan gizli `/api/*` rotaları C11 BFLA matrisine aktarılır | `safe_readonly` |
| `playbook_014` | DOM Veri Akışı, Prototype Pollution ve CSP Politika Sıkılığı Doğrulaması | `client_001` → `client_002` → `client_007` → `client_014` → `client_015` → `client_016` | Sidecar AST sink bulguları CSP `nonce`/`base-uri`/JSONP gadget raporuyla birleştirilir | `safe_readonly` |
| `playbook_015` | PostMessage Köken Doğrulamasından Token Sızıntısı Analizine | `client_004` → `client_005` → `client_012` → `client_028` | `postMessage` dinleyicileri ile `localStorage`/fragment token maruziyeti korele edilir | `safe_readonly` |
| `playbook_016` | Next.js RSC Sızıntısı, Middleware ve Server Action CSRF Zinciri | `client_011` → `appsec_369_nextjs_middleware_subrequest_bypass` → `appsec_370_nextjs_server_action_csrf_origin_audit` → `client_024` | Next.js yapı kimliği ve Server Action yolları Fetch Metadata CSRF kontrolüne aktarılır | `safe_readonly` |
| `playbook_017` | CORS Yanlış Yapılandırma, PNA Preflight ve XS-Leak İzolasyonu | `client_020` → `client_021` → `client_023` → `client_018` | CORS köken kabul davranışı `CORP`/`frame-ancestors` başlıklarıyla birlikte raporlanır | `safe_readonly` |
| `playbook_018` | Üçüncü Parti Betik Bütünlüğü (SRI), Service Worker ve Trusted Types | `client_022` → `client_013` → `client_017` → `client_019` | Harici CDN betikleri SRI, `object-src` ve `COOP` duruşuyla doğrulanır | `safe_readonly` |

### 1.4 Dalga 2A — Active Directory, Kerberos, ADCS & NTLM (`playbook_019..028`, Faz 23)

| Playbook ID | Senaryo Adı | Düğüm Zinciri (Probe ID'leri) | Kanıt Aktarımı (`Evidence Binding`) | Güvenlik Kademesi |
| :--- | :--- | :--- | :--- | :--- |
| `playbook_019` | AD Keşfinden ADCS ESC1–ESC4 & ESC8 Tam PKI Denetimine | `ad_001` → `ad_004` → `ad_005` → `ad_006` → `ad_007` → `ad_009` | RootDSE `configurationNamingContext` DN'si tüm CA ve şablon sorgularına bağlanır | `safe_readonly` |
| `playbook_020` | ADCS ESC9–ESC15 Sertifika Eşleme ve Canary CSR Doğrulaması | `ad_008` → `ad_010` → `ad_011` → `ad_012` → `ad_013` → `ad_014` → `ad_015` | Riskli şablon adı yetkili test hesabının kanarya CSR doğrulamasına aktarılır ve iptal edilir | `controlled_canary_rollback` |
| `playbook_021` | SMB/LDAP İmzalama, EPA/MIC Eksikliği ve RPC Kimlik Doğrulama Sınırı Zinciri | `ad_040` → `ad_002` → `ad_003` → `ad_045` → `ad_046` → `ad_047` → `ad_048` | İmzalama/EPA olmayan hedefler RPC kimlik doğrulama arayüzleri açık sunucularla kesiştirilir | `safe_readonly` |
| `playbook_022` | Kerberos Pre-Auth, Zayıf Enctype ve SPN Maruziyeti Zinciri | `ad_016` → `ad_017` → `ad_018` → `ad_019` → `ad_035` | `DONT_REQ_PREAUTH` ve SPN'li hesaplar `Protected Users` (`ad_054`) üyeliğiyle çaprazlanır | `safe_readonly` |
| `playbook_023` | Kerberos Delegasyon (Unconstrained / Constrained / RBCD + MAQ) | `ad_021` → `ad_022` → `ad_023` → `ad_024` → `ad_036` | `MachineAccountQuota > 0` bulgusu RBCD ve `KeyCredentialLink` yazılabilir nesnelerle birleştirilir | `safe_readonly` |
| `playbook_024` | GPO, SYSVOL cpassword, WMI Filtre ve OU Delegasyon Denetimi | `ad_027` → `ad_028` → `ad_029` → `ad_037` | GPO GUID listesi SYSVOL ACL ve `cpassword` taramasına aktarılır | `safe_readonly` |
| `playbook_025` | Tier-0 Savunma Denetimi: DCSync, AdminSDHolder, SIDHistory & Entra Sync | `ad_025` → `ad_026` → `ad_034` → `ad_053` → `ad_054` → `ad_055` | DCSync yetkili olmayan hesapların AdminSDHolder ve Tier-0 logon politikası doğrulanır | `controlled_canary_rollback` |
| `playbook_026` | LAPS, Şifre Politikası PSO ve Eski Hesap Hijyeni Denetimi | `ad_030` → `ad_031` → `ad_032` → `ad_033` | LAPS okuma ACL'leri ve PSO kilit eşiği zayıf bayraklı hesaplarla korele edilir | `safe_readonly` |
| `playbook_027` | ADIDNS Dinamik Kayıt İzni, LLMNR/NBNS ve WinRM CBT Zinciri | `ad_038` → `ad_039` → `net_005` → `ad_050` | Dinamik DNS `CreateChild` izni ve multicast yayın durumu WinRM CBT duruşuyla birleştirilir | `safe_readonly` |
| `playbook_028` | AD Tespit Mühendisliği Doğrulaması (MDI / SIEM Honeypot Korelasyonu) | `ad_052` → `ad_043` → `ad_049` → `ad_051` | Yetkili test OU'sunda yapılan LDAP/SMB/SAMR sorgularının SIEM/MDI uyarı gecikmesi ölçülür | `controlled_canary_rollback` |

### 1.5 Dalga 2B — Internal Network, L2/L3 & Service Protocols (`playbook_029..034`, Faz 24)

| Playbook ID | Senaryo Adı | Düğüm Zinciri (Probe ID'leri) | Kanıt Aktarımı (`Evidence Binding`) | Güvenlik Kademesi |
| :--- | :--- | :--- | :--- | :--- |
| `playbook_029` | DNS Altyapı Sertleştirme (AXFR + Özyineleme + Dangling CNAME + DNSSEC) | `net_001` → `net_002` → `net_003` → `net_004` | Keşfedilen ad sunucuları bölge aktarımı, özyineleme ve DNSSEC doğrulamasına sokulur | `safe_readonly` |
| `playbook_030` | Çıkış Segmentasyonu ve DLP Matrisi (Egress Port + DNS + Proxy CONNECT) | `net_021` → `net_022` → `net_023` → `net_024` → `net_025` | OAST DNS kanaryası ve dahili proxy `CONNECT` kısıtları birlikte doğrulanır | `safe_readonly` |
| `playbook_031` | İç Veritabanı & Yönetim Wire Protokolleri (PG/MySQL/Mongo/Redis/Docker) | `net_026` → `net_027` → `net_028` → `proto_026` → `net_029` | Keşfedilen servis portlarında TLS zorunluluğu ve kimlik doğrulama el sıkışması test edilir | `safe_readonly` |
| `playbook_032` | Uzaktan Erişim Sertleştirme (SSH + RDP NLA + VNC + IPMI + IKEv2) | `net_010` → `net_011` → `net_012` → `net_013` → `net_031` → `net_032` | Yönetim alt ağındaki tüm uzaktan erişim ve OOB arayüzlerinin kripto/NLA uyumu raporlanır | `safe_readonly` |
| `playbook_033` | E-Posta & Eski Dosya Protokolleri (SMTP/IMAP/FTP/NFS/Rsync/SNMP) | `net_007` → `net_008` → `net_009` → `net_016` → `net_014` → `net_015` → `net_006` | Açık relay, cleartext kimlik ve anonim dosya paylaşım yüzeyi tek raporda birleştirilir | `safe_readonly` |
| `playbook_034` | L2/L3 Çekirdek Ağ Savunması, Sahte CA Pinning ve NDR Algılama | `net_020` → `net_033` → `net_030` → `net_034` → `net_035` | Çekirdek sysctl sertleştirme durumu sahte CA reddi ve NDR sensör telemetrisiyle doğrulanır | `controlled_canary_rollback` |

### 1.6 Dalga 3 — Cloud IAM, Kubernetes & CI/CD Supply Chain (`playbook_035..046`, Faz 25)

| Playbook ID | Senaryo Adı | Düğüm Zinciri (Probe ID'leri) | Kanıt Aktarımı (`Evidence Binding`) | Güvenlik Kademesi |
| :--- | :--- | :--- | :--- | :--- |
| `playbook_035` | SSRF/IMDSv1'den AWS IAM PassRole ve S3 Erişim Sınırına | `cloud_001` → `cloud_017` → `cloud_002` → `cloud_004` → `cloud_007` | IMDS hop limiti ve rol ARN'i IAM yetki yükseltme grafiği ve S3 kova kontrolüne aktarılır | `safe_readonly` |
| `playbook_036` | AWS Çoklu-Hesap Güven Sınırı, KMS/Secrets & CloudTrail Bütünlüğü | `cloud_003` → `cloud_006` → `cloud_010` → `cloud_011` → `cloud_021` → `cloud_045` | Güven politikası açıkları KMS erişimi ve CloudTrail uyarı gecikmesiyle korele edilir | `controlled_canary_rollback` |
| `playbook_037` | AWS Serverless & Container (Lambda/ECR/API GW/Cognito/EKS IRSA) | `cloud_012` → `cloud_013` → `cloud_015` → `cloud_018` → `cloud_019` → `cloud_023` | Eksik IRSA `:sub` koşulu ve Lambda URL açıkları haritalanır | `safe_readonly` |
| `playbook_038` | GCP IAM Hizmet Hesabı Taklit, Metadata ve GCS İzolasyonu | `cloud_026` → `cloud_027` → `cloud_028` → `cloud_029` → `cloud_030` → `cloud_032` | Yetkili test kovasında 0-byte kanarya yaz-sil ve SA anahtar hijyeni doğrulanır | `controlled_canary_rollback` |
| `playbook_039` | Azure IMDS, RBAC/Entra Sahiplik, Key Vault ve Blob SAS Zinciri | `cloud_035` → `cloud_036` → `cloud_037` → `cloud_038` → `cloud_039` → `cloud_040` | Entra App sahip yetkileri Key Vault ve test Blob kanarya yazma kontrolüyle bağlanır | `controlled_canary_rollback` |
| `playbook_040` | K8s API Anonim Erişimden SSAR RBAC Yetki Grafiğine | `k8s_001` → `k8s_002` → `k8s_003` → `k8s_004` → `k8s_005` → `k8s_006` | SSAR sonucu yüksek riskli `escalate`/`impersonate`/`pods/exec` rolleriyle çaprazlanır | `safe_readonly` |
| `playbook_041` | K8s Admission Gate (`dryRun=All`) & İzole Canary Pod Doğrulaması | `k8s_015` → `k8s_016` → `k8s_017` → `k8s_018` → `k8s_019` → `k8s_021` | Dry-run reddi sonrasında test namespace'inde `rico-canary-` pod seccomp doğrulaması yapılır ve silinir | `controlled_canary_rollback` |
| `playbook_042` | K8s Kontrol Düzlemi, Kubelet 10250/10255, etcd mTLS ve Webhook Politikası | `k8s_012` → `k8s_013` → `k8s_014` → `k8s_007` → `k8s_008` → `k8s_030` | Açık kubelet/etcd veya `failurePolicy: Ignore` webhook riskleri tespit edilir | `safe_readonly` |
| `playbook_043` | K8s Ağ Politikası İzolasyonu, Ingress Güvenliği ve Runtime Sensör Testi | `k8s_022` → `k8s_023` → `k8s_024` → `k8s_025` → `k8s_039` → `k8s_040` | İzole namespace TCP kanaryası ve Audit/Falco/Tetragon uyarı korelasyonu doğrulanır | `controlled_canary_rollback` |
| `playbook_044` | GitHub/GitLab PR Tetikleyicisinden OIDC Federasyon ve Bulut Rol Sınırına | `cicd_002` → `cicd_003` → `cicd_004` → `cicd_001` → `cicd_023` → `cloud_044` | `pull_request_target` ve OIDC `sub` şablonu çapraz depo rol reddi testiyle bağlanır | `controlled_canary_rollback` |
| `playbook_045` | Build Runner İzolasyonu, Önbellek İzolasyonu & Sır Maskeleme | `cicd_005` → `cicd_006` → `cicd_007` → `cicd_008` → `cicd_021` → `cicd_024` | Self-hosted runner izolasyonu ve PR dalı önbellek/log maskeleme sınırları test edilir | `controlled_canary_rollback` |
| `playbook_046` | Yazılım Tedarik Zinciri Bütünlüğü (Lockfile + SBOM + İmza + Admission) | `cicd_013` → `cicd_014` → `cicd_009` → `cicd_010` → `cicd_025` → `k8s_020` | İmzasız kanarya imajının hem kayıt defteri hem K8s admission tarafından engellendiği doğrulanır | `controlled_canary_rollback` |

### 1.7 Dalga 4 — Binary, Parser, Crypto & Çapraz Alan Zincirleri (`playbook_047..050`, Faz 26)

| Playbook ID | Senaryo Adı | Düğüm Zinciri (Probe ID'leri) | Kanıt Aktarımı (`Evidence Binding`) | Güvenlik Kademesi |
| :--- | :--- | :--- | :--- | :--- |
| `playbook_047` | Dosya Ayrıştırıcı Sınır Matrisi (ZIP/TAR/XML/YAML/JSON + OAST) | `proto_009` → `proto_010` → `proto_011` → `proto_012` → `proto_014` → `proto_015` | Bellek içi zararsız kanaryalar ve OAST DTD callback korelasyonu çalıştırılır | `controlled_canary_rollback` |
| `playbook_048` | Taşıma & Kripto Dayanıklılık Denetimi (HTTP/3, TLS 0-RTT, mTLS, Padding/HMAC) | `proto_001` → `proto_002` → `proto_003` → `proto_022` → `proto_023` → `proto_025` | Protokol sürüm düşürme, iptal edilmiş sertifika ve sabit zamanlı karşılaştırma ölçülür | `safe_readonly` |
| `playbook_049` | Mesaj Kuyruğu, Endüstriyel/IoT & gRPC Ağ Geçidi Güvenlik Zinciri | `proto_005` → `proto_006` → `proto_007` → `proto_008` → `proto_027` → `proto_028` → `proto_029` | Broker ve ağ geçitlerinde anonim oturum kapalılığı ve TLS/SASL uyumu doğrulanır | `safe_readonly` |
| `playbook_050` | Uçtan Uca Çapraz Katman Kurumsal Duruş: SPA → API → K8s → Cloud/AD | `client_009` → `weblogic_012` → `k8s_002` → `cloud_002` → `ad_004` → `proto_019` | Her katmandan gelen doğrulanmış kontrol açıkları tek WORM denetim zincirinde birleştirilir | `safe_readonly` |

---

## Bölüm 2: Mevcut 211 `boundary_only` MITRE ATT&CK Probunun %100 Yükseltme Planı (Faz 27)

Kod tabanındaki `plugins/*/t*/probe.c` dosyalarında `rico_probe_exec_boundary_audit` çağrısı ile yalnızca yerel dosya/registry yazma sınırı kontrolü yapan **211** probun tamamı, aşağıdaki taktik bazlı matris doğrultusunda gerçek sistem, süreç, ikili, çekirdek veya ağ protokolü ampirik doğrulamasına yükseltilir.

### 2.1 `c2` — Command and Control (`16` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1071_002_file_transfer_protocols_egress` | `rico_tls_x509` + `rico_probe_tcp_exchange` ile FTP/TFTP/SFTP egress portlarında DLP/egress firewall engelleme doğrulaması | `safe_readonly` | Bağlantı reddi/timeout -> `BLOCKED_BY_DEFENSE` |
| `t1071_003_mail_protocols_egress` | `rico_probe_tcp_exchange` ile doğrudan dış SMTP/IMAP/POP3 (25/465/587/993) egress kısıtı testi | `safe_readonly` | Proxy dışı çıkış engeli doğrulanır |
| `t1071_005_websockets` | `rico_probe_ws_exchange` ile yetkisiz dış/OAST WebSocket yükseltme (`Upgrade: websocket`) egress denetimi | `safe_readonly` | DLP/proxy engeli veya OAST izleme |
| `t1090_001_proxy_internal_proxy_configuration` | `rico_probe_scan_file_tokens` (`/etc/environment`, WinHTTP/WinINET) + `net_024` `CONNECT` dahili CIDR ACL testi | `safe_readonly` | Dahili IP tüneli reddi |
| `t1090_002_external_proxy` | `rico_http_session` + `rico_dns_oast` ile yetkisiz dış proxy/SOCKS bağlantılarının egress kuralınca bloklanması | `safe_readonly` | Dış proxy erişim reddi |
| `t1090_003_multi_hop` | `rico_probe_tcp_exchange` ile SSH port-forwarding (`AllowTcpForwarding`) ve `GatewayPorts` sunucu yapılandırma denetimi | `safe_readonly` | `sshd -T` / config + port kuralı kanıtı |
| `t1090_004_domain_fronting` | `rico_tls_x509` + `rico_http_session` ile TLS SNI vs HTTP `Host` başlığı uyuşmazlığının CDN/egress proxy'since reddi | `safe_readonly` | SNI!=Host isteğinde `400/403/421` beklenir |
| `t1092_removable_media_communication` | `rico_probe_scan_dir_directive` (`/etc/udev/rules.d`, `RemovableStorageDevices` GPO registry) ile USB depolama kısıt denetimi | `safe_readonly` | Salt-okunur politika/udev doğrulaması |
| `t1095_001_raw_socket` | `CAP_NET_RAW` yetenek denetimi (`/proc/self/status` `CapEff`) ve soket açma izin testi (paket göndermeden kapatır) | `safe_readonly` | `EPERM` beklenir; soket anında kapatılır |
| `t1095_002_udp_tunnel` | `rico_probe_udp_exchange` + `rico_dns_oast` ile standart dışı UDP çıkış tünelleme (53/123/443 dışı) egress engeli testi | `safe_readonly` | Egress firewall drop doğrulanır |
| `t1104_multi_stage_channels_probe` | `rico_dns_oast` + `rico_http_session` ile ayrık kontrol/veri kanalı (HTTP GET + DNS lookup) korelasyon/egress testi | `safe_readonly` | Sadece zararsız OAST nonce kullanır |
| `t1105_ingress_tool_transfer_verification` | `rico_http_session` ile uzak yürütülebilir imza/MIME (`application/x-elf`, `MZ` başlığı) indirme DLP/AV engelleme testi | `safe_readonly` | Bellek içi EICAR-dışı zararsız başlık testi |
| `t1132_001_standard_encoding` | `rico_http_session` + `rico_dns_oast` ile Base64/Hex kodlu HTTP/DNS egress kanaryasının WAF/DLP tarafından incelenmesi | `safe_readonly` | OAST ve HTTP durum kodu kaydı |
| `t1132_002_custom_encoding` | `rico_dns_oast` ile yüksek entropili özel alfabe kodlu alt alan/gövde çıkışının egress DLP denetimi | `safe_readonly` | Entropi metriği + egress sonucu |
| `t1571_non_standard_port_outbound` | `rico_probe_tcp_exchange` ile 8443/4444/9001 vb. standart dışı portlarda TLS/HTTP egress çıkış testi | `safe_readonly` | Egress whitelist doğrulaması |
| `t1572_protocol_tunneling_canary` | `rico_probe_http_exchange` ile HTTP `CONNECT` / DNS-over-HTTPS yetkisiz tünel uç noktalarının egress proxy'de engellenmesi | `safe_readonly` | `403/407` veya bağlantı reddi |

### 2.2 `collection` — Collection (`6` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1001_data_obfuscation` | `rico_http_session` + `rico_doc_builder` ile stegano/dolgu başlık taşıyan zararsız HTTP çıkışının DLP incelemesi | `safe_readonly` | Kalıcı dosya yazmaz |
| `t1005_001_local_db` | `rico_probe_audit_path` + `rico_probe_scan_dir_directive` ile yerel SQLite/credential DB dosyalarının (`0600`) izin ve sahiplik denetimi | `safe_readonly` | İçerik okumaz, yalnızca POSIX/ACL modunu ölçer |
| `t1025_removable_media` | `rico_probe_read_sysctl_int` / `/sys/block/*/removable` + `noexec,nosuid,nodev` mount bayrak denetimi | `safe_readonly` | Salt-okunur `/proc/mounts` analizi |
| `t1125_001_camera_entitlements` | Linux `/dev/video*` ACL + macOS TCC/entitlement + Windows `ConsentStore\webcam` registry okuma denetimi | `safe_readonly` | Cihaz açmaz, yalnızca izin politikasını okur |
| `t1185_browser_debugging` | Yerel `127.0.0.1:9222/json/version` Chrome DevTools remote debugging portu ve süreç bayrakları (`/proc/*/cmdline`) denetimi | `safe_readonly` | Açık debug portu olmamalı |
| `t1602_config_repos` | `rico_probe_scan_file_tokens` + `rico_probe_tcp_exchange` ile Git/SVN/Nexus/etcd konfigürasyon depolarının anonim okuma kısıtı | `safe_readonly` | Sır değeri kaydetmez, yalnızca erişim durumunu raporlar |

### 2.3 `credential_access` — Credential Access (`22` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1003_003_ntds_dit_access_audit` | Windows VSS/NTDS dosya ACL salt-okunur denetimi ve `vssadmin`/Volume Shadow Copy erişim kısıt kontrolü | `safe_readonly` | Disk kopyası oluşturmaz |
| `t1003_006_dcsync_dsgetncchanges` | `rico_asn1_ldap` (`ad_025`) ile domain kök nesnesi `nTSecurityDescriptor` içindeki `DS-Replication-Get-Changes*` ACE analizi | `safe_readonly` | Yalnızca yetkili olmayan ACL'leri listeler |
| `t1110_002_cracking_policy` | `rico_asn1_ldap` + `/etc/security/pwquality.conf` + Windows `NetUserModalsGet` ile parola karmaşıklık ve hash algoritması (`SHA-512`/`yescrypt`) denetimi | `safe_readonly` | Hash dökümü yapmaz |
| `t1110_003_spraying_telemetry` | `rico_http_session` + `rico_asn1_ldap` ile hesap kilitleme eşiği (`lockoutThreshold`) ve SIEM başarısız oturum korelasyonu | `controlled_canary_rollback` | Yalnızca test hesabı kullanır; kilitlemez |
| `t1110_004_stuffing_limit` | `rico_http_session` ile ardışık başarısız oturum açmalarda `429`/CAPTCHA/gecikme artışı tepkisi ölçümü | `safe_readonly` | Sabit 5 deneme sınırı |
| `t1552_006_gpp_cpassword_audit` | `rico_smb2_ntlm` (`ad_029`) ile SYSVOL `Policies/` XML dosyalarında `cpassword` özniteliği taraması | `safe_readonly` | Şifre çözümü yapmaz, yalnızca varlık tespit eder |
| `t1552_007_container_api_credentials` | `rico_cloud_k8s` (`k8s_010`+`k8s_011`) ile `/var/run/secrets/kubernetes.io/serviceaccount/token` bağlama ve ortam değişkeni sır sızıntısı kontrolü | `safe_readonly` | Token değerini maskeler (SHA-256) |
| `t1555_005_password_managers_db_audit` | Yerel kasa dosyaları (`.kdbx`, GNOME Keyring, macOS Keychain ACL) için zayıf dosya izinleri (`o+r`) ve kilit süresi denetimi | `safe_readonly` | Kasa içeriğini açmaz |
| `t1556_001_dc_authentication_package` | Windows `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages` kayıt anahtarı ve imzasız DLL doğrulaması | `safe_readonly` | Salt-okunur LSA liste denetimi |
| `t1556_002_password_filter_dll_audit` | Windows `Lsa\Notification Packages` kayıtlı DLL'lerin imzalı ve `System32` içinde korumalı ACL'e sahip olduğunu doğrular | `safe_readonly` | DLL yüklemez |
| `t1556_003_pam_backdoor_audit` | `rico_probe_scan_dir_directive` ile `/etc/pam.d/` ve `/lib*/security/` altındaki PAM modüllerinin paket bütünlüğü ve izinlerini denetler | `safe_readonly` | PAM modülü değiştirmez |
| `t1556_004_network_provider_dll_audit` | Windows `Control\NetworkProvider\Order` altındaki sağlayıcı DLL yolları ve `Write` ACL sınırını denetler | `safe_readonly` | Salt-okunur registry + dosya ACL |
| `t1556_005_reversible_encryption_ad` | `rico_asn1_ldap` (`ad_032`) ile domain politikasında ve kullanıcı `userAccountControl` bayraklarında `ENCRYPTED_TEXT_PWD_ALLOWED` denetimi | `safe_readonly` | Sadece bitmask kontrolü |
| `t1556_006_mfa_bypass_indicator` | `rico_http_session` (`weblogic_022`) + Entra/IdP koşullu erişim eski protokol (`IMAP`/`POP3`/legacy auth) engeli doğrulaması | `safe_readonly` | Yetkisiz oturum açma işlemi yapmaz |
| `t1556_007_hybrid_identity_sync_audit` | `rico_asn1_ldap` (`ad_053`) ile Entra Connect / `MSOL_` hesaplarının izin kapsamı ve sunucu izolasyonunu doğrular | `safe_readonly` | Yalnızca LDAP/ACL denetimi |
| `t1556_008_network_device_auth_secrets` | `rico_probe_scan_file_tokens` + `net_006` ile ağ konfigürasyon yedekleri/SNMPv1-2c/TACACS paylaşılan sır korumasını doğrular | `safe_readonly` | Sır değerini loglamaz |
| `t1556_kerberos_unconstrained_constrained_delegation` | `rico_asn1_ldap` (`ad_021`+`ad_022`+`ad_023`) ile canlı LDAP delegasyon özniteliklerinin tam grafiğini çıkarır | `safe_readonly` | Tam AD delegasyon kanıtı |
| `t1557_002_arp_cache_poisoning_canary` | `net_033` + `/proc/net/arp` / `arp -a` statik geçit girişi ve DAI (Dynamic ARP Inspection) tutarsızlık denetimi | `safe_readonly` | Sahte ARP paketi basmaz |
| `t1557_003_dhcp_spoofing_canary` | Yerel arayüz yapılandırması + DHCP Snooping / IPv6 RA Guard (`net_020`) çekirdek sysctl doğrulaması | `safe_readonly` | Sahte DHCP sunucusu açmaz |
| `t1606_001_cookie_forgery` | `rico_http_session` + `rico_tls_x509` ile oturum çerezlerinin imza/HMAC bütünlüğü ve `HttpOnly; Secure; SameSite` bayraklarını test eder | `safe_readonly` | 1-bit mutasyonun reddedildiğini doğrular |
| `t1621_mfa_fatigue` | `rico_http_session` ile push/OTP bildirim uç noktasında rate-limit, sayı eşleştirme (number matching) ve kilitleme politikasını doğrular | `safe_readonly` | Bildirim fırtınası oluşturmaz |
| `t1649_steal_forge_auth_certificates` | `rico_asn1_ldap` (`ad_004`..`ad_014`) ile ADCS ESC1–ESC15 şablon/CA ACL ve `StrongCertificateBindingEnforcement` denetimi | `safe_readonly` | Salt-okunur PKI/LDAP denetimi |

### 2.4 `defense_evasion` — Defense Evasion (`34` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1036_001_invalid_code_signature` | `rico_doc_builder` (`proto_020`/`proto_021`) ile PE/Mach-O/ELF ikili imza bütünlüğü ve AppLocker/Gatekeeper/IMA politikasını doğrular | `safe_readonly` | İmzasız binary çalıştırmaz |
| `t1036_002_rlo_unicode` | `rico_http_session` + EDR/AV dosya adı taramasında zararsız U+202E RLO test kanaryası kabul/engelleme kontrolü | `controlled_canary_rollback` | Temp kanarya anında silinir |
| `t1036_003_rename_system_utilities` | Test dizinine kopyalanan zararsız sistem aracı olmayan statik kanaryanın EDR süreç-imza korelasyonunu ve WDAC/fapolicyd kuralını doğrular | `controlled_canary_rollback` | Sistem ikilisi değiştirilmez |
| `t1036_006_space_after_filename` | Dosya yükleme ve yerel çalıştırma politikasında sondaki boşluk/nokta (`file.txt `) normalizasyon kontrolü | `controlled_canary_rollback` | Kanarya temizlenir |
| `t1070_002_clear_linux_system_logs` | `/var/log/journal`, `/etc/rsyslog.d/`, `auditd` `log_group` izinleri ve uzaktan syslog (`@@`) iletim sürekliliği denetimi | `safe_readonly` | Log silmez/değiştirmez |
| `t1070_005_network_share_removal` | `rico_smb2_ntlm` + Windows `Audit Object Access` ve paylaşım yönetimi yetkilerinin en az ayrıcalıkta olduğunu doğrular | `safe_readonly` | Paylaşım silmez |
| `t1112_001_safeboot` | Windows `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot` ACL'leri ve `bcdedit`/Secure Boot durum denetimi | `safe_readonly` | SafeBoot kaydı değiştirmez |
| `t1207_rogue_domain_controller_audit` | `rico_asn1_ldap` + `ad_025` ile `DS-Install-Replica` / `Add-GUID` ACL'leri ve `Domain Controllers` OU korumasını doğrular | `safe_readonly` | Sahte DC kaydı yapmaz |
| `t1211_exploitation_defense_evasion_guard` | EDR/AV servis koruması (`ProtectedProcessLight`), kernel modül yükleme (`kernel.modules_disabled`) ve SELinux/AppArmor zorunluluğu | `safe_readonly` | Salt-okunur durum denetimi |
| `t1222_002_linux_file_permissions_audit` | Kritik `/etc/passwd`, `/etc/shadow`, `/etc/sudoers.d`, SUID ikililer ve dünya tarafından yazılabilir sistem dizinleri taraması | `safe_readonly` | İzin değiştirmez |
| `t1484_001_gpo_permissions_delegation` | `rico_asn1_ldap` (`ad_027`+`ad_028`) ile AD GPO nesnesi ve SYSVOL `Policies` ACL tutarlılık denetimi | `safe_readonly` | GPO düzenlemez |
| `t1497_002_user_activity_checks` | Hedef EDR/AV telemetrisinin headless/sandıklı ortamlara karşı politika sürekliliğini ve süreç zamanlayıcı denetimini doğrular | `safe_readonly` | Politika aşımı gerçekleştirmez |
| `t1550_004_web_session_cookie_replay` | `rico_http_session` (`weblogic_027`) ile `logout` veya IP/UA bağlam değişikliği sonrası çerez tekrar kullanımının reddini doğrular | `safe_readonly` | Çerez çalmaz |
| `t1553_002_install_root_certificate_canary` | Sistem güven deposu (`/etc/ssl/certs`, `HKLM\...\Root`) yazma kilidi ve sertifika şeffaflığı (CT) politika denetimi | `safe_readonly` | Kök sertifika yüklemez |
| `t1553_003_sip_trust_provider_hijacking` | Windows `HKLM\SOFTWARE\Microsoft\Cryptography\OID` ve `Providers\Trust` alt anahtarlarında yazma ACL ve DLL imza denetimi | `safe_readonly` | Registry yazmaz |
| `t1553_004_install_digital_certificate` | Kullanıcı/makine sertifika depoları ve ADCS otomatik kayıt şablon izinleri (`ad_004`) denetimi | `safe_readonly` | Sertifika yüklemez |
| `t1553_006_code_signing_policy_bypass` | Windows WDAC / AppLocker / HVCI ve Linux `lockdown` / IMA imza doğrulama zorunluluğu denetimi | `safe_readonly` | Politika değiştirmez |
| `t1562_003_impair_history_logging` | `/etc/profile`, `HISTFILE`/`HISTCONTROL` salt-okunur/append-only (`chattr +a`) ve `auditd` `execve` izleme sürekliliği denetimi | `safe_readonly` | Geçmiş dosyasını silmez |
| `t1562_006_indicator_blocking` | ETW/AMSI/auditd/eBPF sensör servislerinin çalışma durumu, tamlık ve ayrıcalık sınırlarını doğrular | `safe_readonly` | Sensörü devre dışı bırakmaz |
| `t1562_007_cloud_security_tools` | `rico_cloud_k8s` (`cloud_021`+`cloud_022`) ile CloudTrail, GuardDuty, SecurityHub ve VPC Flow Logs aktiflik denetimi | `safe_readonly` | Güvenlik aracını kapatmaz |
| `t1564_003_hidden_window` | Windows/Linux GUI/daemon süreç başlatma denetimi ve `auditd`/Sysmon `ProcessCreate` telemetri doğrulaması | `safe_readonly` | Pencere gizlemez |
| `t1564_005_hidden_filesystem` | Bağlı dosya sistemleri, ADS (NTFS Alternate Data Streams) politikası ve gizli `/dev/shm`/tmp dizin taraması | `safe_readonly` | Kalıcı gizli alan oluşturmaz |
| `t1564_006_run_virtual_instance` | Hyper-V/KVM/VirtualBox/WSL2 (`/dev/kvm`, `hv_vmbus`) sanallaştırma cihaz erişim ACL ve politika denetimi | `safe_readonly` | VM başlatmaz |
| `t1564_007_vba_stomping` | `rico_doc_builder` ile Office/makro e-posta ve yükleme ağ geçidi dosya türü engelleme politikası doğrulaması | `safe_readonly` | Makro çalıştırmaz |
| `t1578_001_create_cloud_snapshot_audit` | `rico_cloud_k8s` (`cloud_016`) ile IAM `ec2:CreateSnapshot`/`ModifySnapshotAttribute` en az ayrıcalık ve KMS şifreleme denetimi | `safe_readonly` | Snapshot oluşturmaz |
| `t1578_002_delete_cloud_snapshot_guardrail` | `rico_cloud_k8s` ile yedekleme kasası kilit (`Backup Vault Lock` / SCP `Deny DeleteSnapshot`) politikası doğrulaması | `safe_readonly` | Snapshot silmez |
| `t1578_003_revert_cloud_instance_audit` | Bulut VM imaj/anlık görüntü geri döndürme IAM izin sınırları ve CloudTrail uyarı kuralı denetimi | `safe_readonly` | Örnek geri döndürmez |
| `t1578_004_modify_cloud_instance` | IAM `ModifyInstanceAttribute` / `UserData` değiştirme kısıtı ve IMDSv2 zorunluluğu (`cloud_001`) denetimi | `safe_readonly` | Örnek değiştirmez |
| `t1578_005_delete_cloud_instance_guardrail` | `DisableApiTermination` / SCP silme koruması ve MFA silme politikası doğrulaması | `safe_readonly` | Örnek silmez |
| `t1600_001_reduce_key_space_canary` | `rico_tls_x509` + `net_010` ile TLS/SSH/IPsec yapılandırmasında zayıf anahtar uzunluğu (RSA<2048, RC4, 3DES) reddini doğrular | `safe_readonly` | Kriptoyu zayıflatmaz |
| `t1600_002_disable_crypto_hardware_canary` | FIPS 140-2/3 modu (`/proc/sys/crypto/fips_enabled`), TPM2/HSM cihaz izinleri (`/dev/tpmrm0`) denetimi | `safe_readonly` | Donanımı devre dışı bırakmaz |
| `t1601_001_patch_system_image_audit` | Secure Boot, dm-verity/UKI imza doğrulaması ve ağ cihazı imzalı yazılım imaj politikası denetimi | `safe_readonly` | İmaj yamalamaz |
| `t1601_002_downgrade_system_image_audit` | EFI/TPM rollback sayacı, UEFI dbx iptal listesi ve paket yöneticisi sürüm düşürme (`downgrade`) koruması denetimi | `safe_readonly` | Sürüm düşürmez |
| `t1612_build_container_image_canary` | `k8s_020` + `net_029` ile konteyner çalışma zamanında yalnızca imzalı imaj kabulü ve `docker build` soket kısıtı denetimi | `safe_readonly` | İmaj inşa etmez |

### 2.5 `discovery` — Discovery (`17` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1010_application_window_discovery` | X11/Wayland `DISPLAY`/soket izolasyonu (`xhost`) ve Windows `UIPI` (User Interface Privilege Isolation) denetimi | `safe_readonly` | Pencere içeriği yakalamaz |
| `t1018_001_dc_discovery` | `rico_dns_oast` (`_ldap._tcp.dc._msdcs`) SRV DNS sorgusu + `rico_asn1_ldap` ile DC erişim/LDAPS doğrulaması | `safe_readonly` | Salt-okunur DNS/LDAP sorgusu |
| `t1046_001_internal_port_scan` | `rico_probe_tcp_exchange` ile Scope dahilindeki portlarda non-blocking banner/port açık-kapalı matrisi + NDR algılama kontrolü | `safe_readonly` | Scope Token CIDR/port dışına çıkmaz |
| `t1049_001_routing_discovery` | `/proc/net/route`, ARP/komşu tablosu ve açık dinleyen soketlerin (`/proc/net/tcp*`) beklenmeyen yönlendirme/tünel kontrolü | `safe_readonly` | Salt-okunur `/proc/net` |
| `t1057_001_process_tree` | `hidepid=2` (`/proc` bağlama bayrakları) ve süreç görünürlük izolasyonu denetimi | `safe_readonly` | Kullanıcılar arası süreç sızıntısını ölçer |
| `t1069_002_domain_groups` | `rico_asn1_ldap` ile ayrıcalıklı AD gruplarında (`Domain Admins`, `Enterprise Admins`, `Backup Operators`) üyelik ve okuma ACL denetimi | `safe_readonly` | Salt-okunur LDAP sorgusu |
| `t1082_002_container_env` | `/proc/1/cgroup`, `/.dockerenv`, `env` gizli değişken sızıntısı ve `seccomp`/`AppArmor` profil durumu denetimi | `safe_readonly` | Ortam sırlarını maskeler |
| `t1082_003_kernel_modules` | `/proc/modules`, `kernel.modules_disabled`, `kptr_restrict`, `dmesg_restrict` çekirdek sertleştirme denetimi | `safe_readonly` | Modül yüklemez |
| `t1083_001_file_perms` | Hassas dizinlerde (`/etc`, `/var/backups`, `C:\ProgramData`) dünya tarafından okunabilir/yazılabilir dosya ve ACL denetimi | `safe_readonly` | Dosya içeriği sızdırmaz |
| `t1124_system_time_discovery` | NTP/Chrony/W32Time senkronizasyon durumu (`net_017` ile Mode 6 kapalı) ve zaman kayması (`clock skew`) Kerberos sınırı kontrolü | `safe_readonly` | Zamanı değiştirmez |
| `t1201_password_policy_discovery` | `rico_asn1_ldap` (`ad_031`) + `pam_pwquality` / `net accounts` eşiklerinin minimum 14 karakter ve kilitleme uyumu denetimi | `safe_readonly` | Salt-okunur politika okuma |
| `t1518_002_browser_extensions` | Kurumsal tarayıcı uzantı izin listesi (`ExtensionInstallAllowlist`/`ForceList`) politika denetimi | `safe_readonly` | Uzantı kurmaz |
| `t1580_cloud_infrastructure_discovery` | `rico_cloud_k8s` (`cloud_001`..`043`) ile ReadOnly/SecurityAudit IAM kapsam sınırları ve SCP kısıt doğrulaması | `safe_readonly` | Kaynak oluşturmaz/silmez |
| `t1613_container_resource_discovery` | `rico_cloud_k8s` (`k8s_001`..`k8s_013`) ile API server, Kubelet `/pods` ve cAdvisor metrik anonim erişim kapalılığı | `safe_readonly` | Salt-okunur API kontrolü |
| `t1614_001_system_language` | Bölgesel ayar/klavye düzeni politikası ve çoklu dil loglama/kodlama tutarlılığı denetimi | `safe_readonly` | Sistem ayarını değiştirmez |
| `t1615_group_policy` | `rico_asn1_ldap` + `rico_smb2_ntlm` (`ad_027`) ile SYSVOL GPO okuma/yazma ACL sınırları ve imzalı SMB erişim zorunluluğu | `safe_readonly` | GPO nesnesi değiştirmez |
| `t1619_cloud_storage` | `rico_cloud_k8s` (`cloud_007`+`cloud_029`+`cloud_039`) ile S3/GCS/Azure Blob genel listeleme ve şifreleme durumu denetimi | `safe_readonly` | Veri indirmez |

### 2.6 `execution` — Execution (`18` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1047_windows_management_instrumentation_wmi` | `rico_smb2_ntlm` (DCOM/WMI 135) ağ erişim kısıtı ve Windows `Root\CIMV2` uzaktan WMI ACL denetimi | `safe_readonly` | Uzaktan süreç başlatmaz |
| `t1053_006_systemd_timers` | `rico_probe_scan_dir_directive` (`/etc/systemd/system`, `/usr/lib/systemd/system`) ile yazılabilir timer/service unit denetimi | `safe_readonly` | Timer oluşturmaz |
| `t1059_002_applescript` | macOS `osascript` TCC Automation izinleri ve MDM kısıt profili (`com.apple.applicationaccess`) denetimi | `safe_readonly` | Betik çalıştırmaz |
| `t1059_005_command_scripting_interpreter_visual` | Windows WSH (`wscript`/`cscript`) `Enabled=0` kayıt anahtarı ve ASR (Attack Surface Reduction) VBS/JS engelleme kuralı denetimi | `safe_readonly` | VBS çalıştırmaz |
| `t1059_007_command_scripting_interpreter_javascript` | `rico_probe_check_bin_in_path` (`node`/`deno`/`cscript`) + Windows ASR JS yürütme kısıtı + `client_002` eval engeli denetimi | `safe_readonly` | İkili/politika denetimi |
| `t1059_008_network_device_cli` | `net_010`/`net_011` ile yönetim düzlemi SSH/RESTCONF RBAC ve `privilege level` sınır doğrulaması | `safe_readonly` | Cihaz konfigürasyonunu değiştirmez |
| `t1059_009_serverless_functions` | `rico_cloud_k8s` (`cloud_013`+`cloud_014`+`cloud_041`) ile Lambda/Cloud Run/Function URL kimlik doğrulama ve IAM execution rolü denetimi | `safe_readonly` | Fonksiyon kodu değiştirmez |
| `t1059_010_lua_scripting` | Redis `EVAL`/Nginx Lua/OpenResty yorumlayıcı erişim kısıtları (`proto_026`, `appsec_352`) ve ikili izin denetimi | `safe_readonly` | Lua kodu yürütmez |
| `t1059_011_ruby_scripting` | `rico_probe_check_bin_in_path` + `fapolicyd`/AppLocker yürütme beyaz listesi ve Bundler/Gem kaynak güvenliği denetimi | `safe_readonly` | Paket/betik çalıştırmaz |
| `t1059_012_perl_scripting` | `rico_probe_check_bin_in_path` + `fapolicyd`/noexec `/tmp` ve suidperl yokluğu denetimi | `safe_readonly` | Betik çalıştırmaz |
| `t1072_software_deployment` | SCCM/MECM/Ansible/Chef ajan yapılandırma dizinleri ve yönetim portu (`8530/8531` WSUS TLS) imza zorunluluğu denetimi | `safe_readonly` | Dağıtım paketi itmez |
| `t1129_shared_modules` | Linux `ld.so.conf.d`/`RPATH` yazılabilirlik ve Windows `KnownDLLs` / `SafeDllSearchMode` bütünlük denetimi | `safe_readonly` | DLL/SO yüklemez |
| `t1203_client_execution` | `proto_019`..`021` + tarayıcı/ofis bellek koruma politikaları (CFG, ASLR, DEP/NX, seccomp) doğrulaması | `safe_readonly` | Bellek bozucu girdi göndermez |
| `t1204_001_malicious_link` | `weblogic_030` + `client_027` + e-posta/web proxy URI yeniden yazma ve zaman-of-click koruması doğrulaması | `safe_readonly` | Harici yönlendirme bağlantısı göndermez |
| `t1609_001_container_exec` | `rico_cloud_k8s` (`k8s_005`) ile `pods/exec` RBAC kısıtı ve `auditd`/runtime exec izleme doğrulaması | `safe_readonly` | Başka poda exec yapmaz |
| `t1609_container_administration_command` | `net_029` + `k8s_012` + `k8s_032` ile Docker/containerd/Kubelet yönetim soket ve API erişim kontrolü | `safe_readonly` | Konteyner yönetmez |
| `t1610_001_k8s_exec` | `rico_cloud_k8s` (`k8s_005`+`k8s_029`) ile `pods/exec`, `pods/attach`, `pods/ephemeralcontainers` SSAR yetki sınırı testi | `safe_readonly` | Salt-okunur SSAR kontrolü |
| `t1610_deploy_container_canary` | `rico_cloud_k8s` (`k8s_016`..`k8s_020`) ile `?dryRun=All` üzerinden ayrıcalıklı/imzasız pod dağıtım kapısı testi | `safe_readonly` | Gerçek pod oluşturmaz (`dryRun=All`) |

### 2.7 `exfiltration` — Exfiltration (`15` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1011_001_exfiltration_over_bluetooth` | Linux `rfkill`/`bluetooth.service` ve Windows/macOS Bluetooth OBEX/pan kısıtlama politikası denetimi | `safe_readonly` | Radyo/eşleştirme yapmaz |
| `t1011_other_medium` | NFC/IrDA/seri/Wi-Fi Direct arayüzlerinin sunucu politikasınca kapalı olduğu (`rfkill`/sysfs/MDM) denetimi | `safe_readonly` | Salt-okunur cihaz durumu |
| `t1020_automated_exfiltration_canary` | `rico_dns_oast` + `rico_http_session` ile periyodik yüksek frekanslı sentetik egress kanaryasının DLP/proxy rate-limit tarafından yakalanması | `safe_readonly` | Gerçek veri taşımaz |
| `t1029_scheduled_transfer_canary` | `rico_http_session` + `t1053_006` ile düşük bantlı/gecikmeli egress transferinin proxy/NDR anormallik tespiti doğrulaması | `safe_readonly` | Zararsız nonce verisi |
| `t1030_001_chunking_audit` | `rico_http_session` + `rico_dns_oast` ile parçalı (chunked) sabit boyutlu egress kanaryasına karşı DLP eşik kontrolü | `safe_readonly` | Sentetik bloklar |
| `t1030_data_transfer_size_limits` | `rico_http_session` ile HTTP `POST` / proxy gövde boyut üst sınırı (`413 Payload Too Large`) ve DLP kota denetimi | `safe_readonly` | Bellek içi dolgu kanaryası |
| `t1041_001_c2_stego` | `rico_doc_builder` + `rico_http_session` ile PNG/JPEG/HTTP başlıklarında yüksek entropili gizli alan çıkışının DLP taraması | `safe_readonly` | Zararsız test imajı |
| `t1048_001_exfil_symmetric_encrypted_non_c2` | `net_021` + `net_023` ile standart dışı şifreli egress soket çıkışının firewall tarafından engellenmesi | `safe_readonly` | Gerçek dosya sızdırmaz |
| `t1048_002_exfil_asymmetric_encrypted_non_c2` | `rico_tls_x509` ile bilinmeyen/kendinden imzalı dış TLS sunucularına çıkışın TLS inspection / SNI politikasınca reddi | `safe_readonly` | Sahte TLS çıkış testi |
| `t1048_003_exfil_unencrypted_non_c2` | `rico_probe_tcp_exchange` + `rico_dns_oast` ile düz metin HTTP/TCP çıkışının DLP/egress engel kontrolü | `safe_readonly` | Sentetik kanarya dizgesi |
| `t1048_004_dns_exfil` | `rico_dns_oast` (`net_022`) ile uzun hex/base32 etiketli DNS sorgularının DNS firewall/RPZ tarafından bloklanması | `safe_readonly` | Yalnızca Scope OAST alanı |
| `t1537_transfer_data_cloud_account` | `rico_cloud_k8s` (`cloud_016`+`cloud_003`) ile harici hesaba snapshot/nesne paylaşımını engelleyen SCP/Org Policy denetimi | `safe_readonly` | Veri kopyalamaz |
| `t1567_001_exfiltration_code_repository` | Kurumsal egress proxy/DLP politikasında harici Git push (`github.com`/`gitlab.com`) ve SSH 22 çıkış engeli testi | `safe_readonly` | Kod push etmez |
| `t1567_002_exfiltration_cloud_storage` | `rico_http_session` ile kurumsal proxy üzerinden harici bulut depolama (`s3.amazonaws.com` vb. yetkisiz tenant) erişim kısıtı | `safe_readonly` | Dosya yüklemez |
| `t1567_003_webhook_exfil` | `rico_dns_oast` + `weblogic_042` ile iç ağdan harici webhook servislerine çıkış DLP/proxy kontrolü | `safe_readonly` | OAST nonce testi |

### 2.8 `impact` — Impact (`24` Prob)

> **Katı Güvenlik İlkesi:** `impact` taktiğindeki hiçbir yükseltilmiş prob gerçek DoS, dosya şifreleme, silme veya servis durdurma **gerçekleştirmez**. Yalnızca koruma mekanizmalarının (`guardrail`), ayrıcalık sınırlarının, hız limitlerinin ve kurtarma/yedekleme değişmezliğinin (immutability) varlığını ampirik olarak doğrular.

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1485_001_shred_audit` | Kritik veri dizinleri ve yedekleme hedeflerinde salt-okunur/append-only (`chattr +a/+i`) ve ACL silme koruması denetimi | `safe_readonly` | Dosya silmez/bozmaz |
| `t1485_data_destruction_guardrail_audit` | `rico_cloud_k8s` + sistem ACL'leri ile toplu silme koruması (`Object Lock`, `S3 Versioning`, `rm` wrapper/auditd) denetimi | `safe_readonly` | Yıkıcı çağrı yapmaz |
| `t1486_001_ransomware_ext` | Windows `Controlled Folder Access` / Linux `fanotify`/EDR canary koruması ve SMB paylaşım dosya tarama hız sınırı denetimi | `safe_readonly` | Dosya şifrelemez |
| `t1489_001_db_termination` | Veritabanı (`postgres`/`mysqld`/`mssql`) systemd/Windows Service ACL'lerinde düşük yetkili kullanıcının `STOP`/`KILL` yetkisizliği | `safe_readonly` | Servisi durdurmaz |
| `t1489_service_stop_privilege_audit` | Kritik güvenlik ajanları (EDR/auditd/Sysmon) üzerinde `sc sdshow` / systemd/Polkit durdurma yetki sınırı denetimi | `safe_readonly` | Servis durumunu değiştirmez |
| `t1490_001_disable_recovery` | Windows `vssadmin`/WinRE/BCD koruma politikaları ve Linux `/boot`/LVM snapshot salt-okunur koruması denetimi | `safe_readonly` | Yedek/kurtarma silmez |
| `t1490_inhibit_system_recovery_audit` | `cloud_016` + immutable yedekleme kasası (`WORM` / MFA Delete) ve `auditd` `vssadmin` izleme kuralı denetimi | `safe_readonly` | Salt-okunur politika denetimi |
| `t1491_001_internal_defacement_canary` | İç web kök dizinleri ve reverse proxy statik varlıklarında sunucu sürecinin yazma yetkisi olmaması (`readOnlyRootFilesystem`) denetimi | `safe_readonly` | Sayfa içeriği değiştirmez |
| `t1491_002_external_defacement` | CDN/WAF yönetim API'si RBAC ayrımı ve `cicd_015` dal koruma + üretim onay kapısı denetimi | `safe_readonly` | Harici varlık değiştirmez |
| `t1495_firmware_corruption_guardrail` | Secure Boot, `/sys/firmware/efi`, BIOS/UEFI yazma koruması ve IPMI `net_031` kimlik doğrulama zorunluluğu denetimi | `safe_readonly` | Firmware'e yazmaz |
| `t1496_001_cryptomining` | Cgroup v2 CPU/GPU kotaları, outbound Stratum havuz port (`3333`/`4444`) egress engeli (`c2`) ve EDR süreç izleme denetimi | `safe_readonly` | Hesaplama yükü bindirmez |
| `t1496_resource_hijacking_compute_audit` | `k8s_016` + `cloud_002` ile `ResourceQuota`/`LimitRange` varlığı ve bulut bütçe/kota alarm politikası denetimi | `safe_readonly` | Kaynak tüketmez |
| `t1498_001_direct_network_flood_guardrail` | `rico_probe_read_sysctl_int` (`tcp_syncookies`, `netdev_max_backlog`) ve WAF/rate-limit politika denetimi | `safe_readonly` | Trafik seli (flood) üretmez |
| `t1498_002_reflection_amplification_guardrail` | `net_002` (DNS özyineleme) + `net_017` (NTP monlist) + memcached UDP kapalılığı amplifikasyon denetimi | `safe_readonly` | Tek paket sorguyla ölçer |
| `t1498_network_denial_service_syn` | Çekirdek `net.ipv4.tcp_syncookies == 1`, `tcp_max_syn_backlog` ve ağ kenarı SYN proxy kuralı denetimi | `safe_readonly` | SYN flood göndermez |
| `t1499_001_os_exhaustion_flood_guardrail` | `ulimit`/`systemd` `LimitNOFILE`/`TasksMax`, `pids.max` cgroup sınırı ve OOM koruma skorları denetimi | `safe_readonly` | Fork/FD tüketmez |
| `t1499_002_service_exhaustion_flood_guardrail` | Web/proxy worker bağlantı limitleri (`limit_conn`), `KeepAliveTimeout` ve yavaş istek (Slowloris) zaman aşımı sınır testi | `safe_readonly` | Tek kontrollü yavaş soket zaman aşımı testi |
| `t1499_003_application_exhaustion_flood_guardrail` | `weblogic_048` + `proto_010` + `appsec_087` ile GraphQL derinlik, gRPC mesaj boyutu ve arşiv oran sınırlarını doğrular | `safe_readonly` | Sunucuyu kilitlemez |
| `t1499_004_application_exploitation_guardrail` | `weblogic_045` ile tekil regex/karmaşıklık zaman aşımı ve çökme-koruması (`crash-safe`) sınırını doğrular | `safe_readonly` | Zaman sınırı kontrollü |
| `t1531_account_access_removal_audit` | `ad_026` + IAM `DeleteUser`/`DisableAccount` yetkilerinin yalnızca kırılmaz cam (break-glass) + MFA onayına bağlı olması | `safe_readonly` | Hesap silmez/kilitlemez |
| `t1561_001_disk_content_wipe_guardrail` | Blok cihazlar (`/dev/sd*`, `/dev/nvme*`, `\\.\PhysicalDrive*`) için `0660 root:disk` ACL ve seccomp `ioctl` kısıtı denetimi | `safe_readonly` | Disk sektörüne yazmaz |
| `t1561_002_disk_structure_wipe_guardrail` | MBR/GPT bölüm tablosu cihaz erişim ACL'leri ve UEFI/TPM ölçülmüş önyükleme (Measured Boot) bütünlük denetimi | `safe_readonly` | Bölüm tablosuna dokunmaz |
| `t1565_001_stored_data_manipulation_canary` | Veritabanı/WORM denetim günlüğü (`append-only`, PostgreSQL `5099` ledger trigger) bütünlük ve değiştirilemezlik doğrulaması | `safe_readonly` | Veriyi bozmaz |
| `t1565_003_runtime_data_manipulation_canary` | `weblogic_001`..`008` + bellek koruma (`W^X`, ASLR) ile çalışma zamanı veri manipülasyonu engelleme doğrulaması | `safe_readonly` | Süreç belleğini yamalamaz |

### 2.9 `initial_access` — Initial Access (`11` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1078_005_service_accounts` | `ad_019` + `ad_020` + `cloud_028` ile servis hesaplarının gMSA/kısa ömürlü token kullanımı ve etkileşimli oturum kapalılığı denetimi | `safe_readonly` | Parola denemesi yapmaz |
| `t1133_001_rdp_gateway` | `net_012` + RD Gateway HTTPS/TLS sertifika, NLA ve MFA/CAP politika zorunluluğu denetimi | `safe_readonly` | Kaba kuvvet yapmaz |
| `t1133_002_bastion_ssh` | `net_010` + `net_011` + SSH sertifika otoritesi (`TrustedUserCAKeys`), `PermitRootLogin no`, `PasswordAuthentication no` denetimi | `safe_readonly` | Salt-okunur SSH el sıkışması |
| `t1133_external_remote_services_vpn` | `net_032` + SSL/IKEv2 VPN portalında eski TLS 1.0/1.1 kapalı olması, CVE yama başlığı ve MFA zorunluluğu denetimi | `safe_readonly` | Yalnızca el sıkışma/başlık |
| `t1189_001_drive_by_script` | `client_014`..`017` + `client_022` ile CSP, SRI ve tarayıcı indirme koruması (`X-Content-Type-Options: nosniff`) doğrulaması | `safe_readonly` | Sadece HTTP/DOM analizi |
| `t1190_004_deserialization` | `proto_014` + `proto_017` + zararsız tip kanaryalı `Content-Type` serileştirme filtresi (`400/415/422`) denetimi | `safe_readonly` | Zararlı gadget nesnesi göndermez |
| `t1190_005_path_traversal` | `proto_009` + `proto_011` + `weblogic_039` ile URL/arşiv yol normalizasyon sınırının zararsız kanaryalarla test edilmesi | `safe_readonly` | Yalnızca `/etc/hostname` dışı kanarya yolu reddi |
| `t1195_001_software_supply_chain` | `cicd_010` + `cicd_013` + `cicd_014` ile SBOM, lockfile hash sabitleme ve özel kayıt defteri kapsam kilidi denetimi | `safe_readonly` | Paket yayınlamaz |
| `t1195_003_hardware_supply_chain` | TPM Endorsement Key doğrulama, UEFI Secure Boot, USBGuard/IOMMU (`intel_iommu=on`/`amd_iommu=on`) DMA koruma denetimi | `safe_readonly` | Donanıma yazmaz |
| `t1199_trusted_relationship` | `cloud_006` + `ad_034` ile üçüncü parti IAM `ExternalId` ve orman güveni `SIDFiltering`/`SelectiveAuth` denetimi | `safe_readonly` | Salt-okunur güven grafiği |
| `t1566_003_spearphishing_service` | `net_007` + `weblogic_030` ile DMARC `p=reject`, harici etiketleme ve OAuth consent uygulaması kısıtlama politikası denetimi | `safe_readonly` | Phishing mesajı göndermez |

### 2.10 `lateral_movement` — Lateral Movement (`17` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1021_005_remote_services_vnc_port` | `net_013` ile RFB el sıkışmasında VNC portlarının ağ segmentasyonu ve şifreli/kimlik doğrulamalı bağlantı zorunluluğu | `safe_readonly` | Ekran görüntüsü almaz |
| `t1021_007_winrm_https` | `ad_050` (`rico_tls_x509`) ile WinRM 5985 kapalı, 5986 HTTPS + Kerberos/CBT zorunluluğu doğrulaması | `safe_readonly` | Komut yürütmez |
| `t1021_008_cloud_bastion` | `cloud_024` + `cloud_022` ile EC2 Instance Connect / SSM Session / IAP / Azure Bastion IAM ve günlükleme sınırı denetimi | `safe_readonly` | Oturum açmaz |
| `t1021_009_ps_remoting` | Windows PowerShell Remoting (`WSMan` ACL, `JEA` kısıtlı uç noktaları, ScriptBlockLogging) yapılandırma denetimi | `safe_readonly` | Uzak PS oturumu açmaz |
| `t1021_010_docker_api` | `net_029` ile TCP 2375 şifresiz Docker API kapalı ve 2376 mTLS istemci doğrulaması etkinliği testi | `safe_readonly` | Konteyner oluşturmaz |
| `t1072_001_deployment_tools` | Salt/Puppet/Ansible/Chef kontrol düğümü mTLS/SSH anahtar ayrımı ve ajan imza doğrulaması denetimi | `safe_readonly` | Görev itmez |
| `t1080_001_nfs_share` | `net_014` ile NFS `exports` içinde `root_squash`, `sec=krb5p` ve istemci IP CIDR kısıtlaması doğrulaması | `safe_readonly` | Paylaşıma dosya yazmaz |
| `t1210_001_eternalblue` | `ad_041` (`rico_smb2_ntlm`) ile SMBv1 protokolünün kapalı olması ve MS17-010 yama durumu denetimi | `safe_readonly` | Sadece salt-okunur SMB negotiate teklifi |
| `t1210_002_smbghost` | `rico_smb2_ntlm` ile SMB 3.1.1 sıkıştırma (`SMB2_COMPRESSION_CAPABILITIES`) yetenek yanıtı üzerinden CVE-2020-0796 yama/yapılandırma kontrolü | `safe_readonly` | Yalnızca negotiate bayrağı okur |
| `t1210_003_zerologon` | `rico_smb2_ntlm` + Netlogon `FullSecureChannelProtection` kayıt/politika denetimi | `safe_readonly` | DC şifresine dokunmaz |
| `t1210_004_printnightmare` | `ad_047` + `RestrictDriverInstallationToAdministrators` ve uzak `Spooler` servis kapalılığı denetimi | `safe_readonly` | Sürücü yüklemez |
| `t1210_exploitation_remote_services_smb` | `ad_040` + `ad_042` + `ad_043` ile SMB imzalama, SMB3 şifreleme ve anonim oturum kapalılığı matrisi | `safe_readonly` | Salt-okunur SMB müzakeresi |
| `t1550_001_access_token` | `weblogic_031`..`034` + `cloud_027` ile OAuth/JWT/Cloud STS token yaşam süresi, kitle (`aud`) ve imza bağlamı denetimi | `safe_readonly` | Token çalmaz |
| `t1563_001_ssh_hijack` | SSH `AllowAgentForwarding no`, `sshd_config` ajan soket (`/tmp/ssh-*`) `0700` izolasyonu ve `ControlMaster` politika denetimi | `safe_readonly` | Başka kullanıcının soketine bağlanmaz |
| `t1563_003_screen_sharing` | RDP oturum gölgeleme (`Shadow` GPO = `0`), VNC çoklu oturum ve macOS Screen Sharing ACL denetimi | `safe_readonly` | Oturuma bağlanmaz |
| `t1570_001_powershell_transfer` | `ad_050` + Constrained Language Mode + PowerShell remoting ikili transfer kota/telemetri denetimi | `safe_readonly` | Dosya aktarmaz |
| `t1570_002_smb_transfer` | `ad_040` + `ad_042` + yönetici paylaşımları (`ADMIN$`/`C$`) ağ segmentasyonu ve Sysmon/EDR dosya oluşturma denetimi | `safe_readonly` | Uzak paylaşıma yazmaz |

### 2.11 `persistence` — Persistence (`8` Prob)

> **Katı Güvenlik İlkesi (`GEMINI.md` Madde 5.3):** Hiçbir prob kalıcılık (persistence) oluşturmaz; yalnızca yetkisiz kalıcılık yüzeylerinin kapalı/izleniyor olduğunu salt-okunur doğrular.

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1098_001_additional_cloud_credentials` | `cloud_028` + `cloud_037` ile IAM Access Key / Entra App gizli anahtar oluşturma izni sınırı ve CloudTrail uyarısı denetimi | `safe_readonly` | Anahtar oluşturmaz |
| `t1098_002_email_delegate_permissions` | M365/Google Workspace posta kutusu delegasyon (`FullAccess`/`SendAs`) ve harici yönlendirme yasağı politikası denetimi | `safe_readonly` | Yetki eklemez |
| `t1098_003_additional_cloud_roles` | `cloud_003` + `cloud_004` + `k8s_002` ile rol ekleme/güven politikası değiştirme izin grafiği denetimi | `safe_readonly` | Rol atamaz |
| `t1098_004_ssh_authorized_keys_audit` | `AuthorizedKeysFile` (`%h/.ssh/authorized_keys` vs yönetilen `/etc/ssh/authorized_keys/%u`), dosya izinleri (`0600`) ve `StrictModes yes` denetimi | `safe_readonly` | Anahtar eklemez |
| `t1098_005_device_registration_audit` | `ad_036` (`msDS-KeyCredentialLink`) + Entra/MDM cihaz kayıt kota ve MFA zorunluluğu denetimi | `safe_readonly` | Cihaz kaydetmez |
| `t1525_implant_internal_image_audit` | `cloud_015` + `cicd_009` + `k8s_020` ile konteyner/AMI imaj imza ve değişmez etiket (immutable tag) zorunluluğu denetimi | `safe_readonly` | İmaj değiştirmez |
| `t1543_005_container_hooks` | OCI runtime hook dizinleri (`/usr/share/containers/oci/hooks.d`, `/etc/containers/oci/hooks.d`) yazma ACL ve `k8s_008` webhook denetimi | `safe_readonly` | Hook eklemez |
| `t1585_establish_accounts_indicator` | `ad_024` (`MachineAccountQuota`) + hizmet hesabı yaşam döngüsü ve otomatik hesap açma/onay iş akışı denetimi | `safe_readonly` | Hesap oluşturmaz |

### 2.12 `privilege_escalation` — Privilege Escalation (`23` Prob)

| Mevcut Prob ID | Yeni Ampirik Doğrulama Yöntemi & SDK v4/v3 Primitifi | Güvenlik Kademesi | Kabul & Sıfır Kalıntı Kriteri |
| :--- | :--- | :--- | :--- |
| `t1055_003_thread_hijacking` | `kernel.yama.ptrace_scope`, `SeDebugPrivilege` ataması ve EDR/PPL süreç bellek koruma durumu denetimi | `safe_readonly` | İş parçacığı duraklatmaz |
| `t1055_004_apc_injection` | Windows CFG (`GUARD_CF`), EDR APC izleme ve süreç erişim maskesi (`PROCESS_VM_WRITE`) kısıtları denetimi | `safe_readonly` | APC kuyruğuna yazmaz |
| `t1055_009_proc_memory` | Linux `/proc/[pid]/mem` erişimi (`ptrace_scope >= 1`) ve container `CAP_SYS_PTRACE` yokluğu (`k8s_019`) denetimi | `safe_readonly` | Süreç belleğine yazmaz |
| `t1055_011_ewm_injection` | Windows UIPI / `IntegrityLevel` pencere mesaj izolasyonu ve `SetWindowLong` koruma durumu denetimi | `safe_readonly` | Pencere mesajı göndermez |
| `t1055_013_process_doppelganging` | Windows TxF (Transactional NTFS) kısıtları ve EDR bellek-haritalı bölüm (`NtCreateSection`) denetim durumu | `safe_readonly` | İşlem oluşturmaz |
| `t1055_process_injection_memory_handle` | Linux `yama/ptrace_scope` + `seccomp` `process_vm_writev` engeli + Windows `Lsass` PPL (`RunAsPPL`) denetimi | `safe_readonly` | Yetkisiz handle açma işlemi yapmaz |
| `t1068_001_exploitation_privilege_escalation_linux` | Çekirdek sürümü, `unprivileged_userns_clone`, `unprivileged_bpf_disabled`, `kptr_restrict` ve `perf_event_paranoid` sertleştirme ölçümü | `safe_readonly` | Yalnızca salt-okunur çekirdek sertleştirme parametrelerini okur |
| `t1078_001_default_accounts` | `proto_028` + `ad_032` + yerel `root`/built-in `Administrator`/DB varsayılan hesapların kilitli veya döndürülmüş şifreli olduğu denetimi | `safe_readonly` | Varsayılan parola denemesi dışında değişiklik yapmaz |
| `t1078_003_local_accounts` | Yerel yönetici/sudoers grup üyelik hijyeni (`NOPASSWD` yokluğu, `use_pty`, `requiretty`/timestamp sınırı) ve LAPS (`ad_030`) denetimi | `safe_readonly` | Yerel hesap açmaz |
| `t1078_004_cloud_accounts` | `cloud_002`..`005` + `cloud_027` + `cloud_036` ile aşırı yetkili bulut hesap/rol haritalaması | `safe_readonly` | Rol değiştirmez |
| `t1134_002_create_process_token` | Windows `SeAssignPrimaryTokenPrivilege` ve `SeImpersonatePrivilege` yalnızca sistem hizmetleriyle sınırlandırılmışlık denetimi | `safe_readonly` | Token taklit etmez |
| `t1134_004_ppid_spoofing` | Windows `UpdateProcThreadAttribute` olaylarının Sysmon/EDR parent-child korelasyon ve `BlockUntrustedFonts`/mitigasyon denetimi | `safe_readonly` | Sahte PPID başlatmaz |
| `t1134_005_sid_history` | `ad_034` (`rico_asn1_ldap`) ile domain hesaplarında `sIDHistory` temizliği ve orman güveni `SIDFiltering` zorunluluğu | `safe_readonly` | SID eklemez |
| `t1546_005_trap_command_audit` | Sistem genelinde paylaşılan `/etc/profile`, `/etc/bash.bashrc`, `/etc/zshrc` yazma ACL'leri ve root dışı sahipsizlik denetimi | `safe_readonly` | Shell profiline yazmaz |
| `t1546_013_powershell_profile` | PowerShell `$PROFILE` yollarının yazma ACL'leri, `AllSigned` yürütme politikası ve CLM durumu denetimi | `safe_readonly` | Profile yazmaz |
| `t1547_006_kernel_modules` | `kernel.modules_disabled`, UEFI Secure Boot modül imzalama (`CONFIG_MODULE_SIG_FORCE`), `/lib/modules` izin denetimi | `safe_readonly` | Modül yüklemez |
| `t1548_005_temp_privileges` | `sudo` `timestamp_timeout`, `tty_tickets` izolasyonu, `pkexec` polkit kuralları ve UAC `ConsentPromptBehaviorAdmin` denetimi | `safe_readonly` | Sudo önbelleğine müdahale etmez |
| `t1548_006_authorization_rights` | macOS `/etc/authorization` / `authorizationdb` hakları, Linux `polkit` `.rules`/`.pkla` yazılabilirlik ve sudoers `!ALL` kuralı denetimi | `safe_readonly` | Hak veritabanını değiştirmez |
| `t1574_001_dll_search_order` | Windows `SafeDllSearchMode`, `CWDIllegalInDllSearch`, `Path` dizin yazma ACL'leri ve `proto_020` imzalı DLL zorunluluğu | `safe_readonly` | DLL bırakmaz |
| `t1574_004_dylib_hijacking` | macOS `proto_021` (Hardened Runtime + `library-validation` + `allow-dyld-environment-variables` yokluğu) ve `@rpath` dizin izin denetimi | `safe_readonly` | Dylib bırakmaz |
| `t1574_005_executable_installer_permissions` | Windows `AlwaysInstallElevated` (`HKLM`/`HKCU`) `0` olması ve tırnaksız servis yollarının (`Unquoted Service Paths`) ACL denetimi | `safe_readonly` | MSI kurmaz |
| `t1574_006_ld_preload` | `sudoers` `env_reset` / `!env_keep+=LD_PRELOAD`, `/etc/ld.so.preload` varlığı/izinleri ve ikili `AT_SECURE` davranışı denetimi | `safe_readonly` | `LD_PRELOAD` enjekte etmez |
| `t1574_007_path_interception` | Sistem `PATH` içindeki her dizinin (`%SystemRoot%`, `/usr/local/bin`) dünya/grup tarafından yazılabilir olmadığı (`0755` root) denetimi | `safe_readonly` | Sahte ikili koymaz |

---

## Bölüm 3: 90 Kritik `appsec_*` Probunun Manuel Derinliğe Yükseltilmesi (Faz 21–22)

Mevcut `appsec_001..400` probları arasından seçilen aşağıdaki **90** yüksek-kritiklikli prob, tek-istekli temel kanarya kontrolünden SDK v4 primitiflerine (`rico_http_session`, `rico_authz_matrix`, `rico_probe_differential_http_audit`, `rico_probe_measure_time_anomaly`, `rico_dns_oast`, `rico_probe_concurrent_http_burst`) yükseltilir ve tamamında `GEMINI.md` Madde 7.3 (`404` / `429` / `422` fail-closed dalları + `target_path`/`api_prefix`) doğrulanır.

| Grup | Adet | Seçilen Mevcut `appsec_*` Prob ID'leri | Mevcut Eksik | SDK v4 Yükseltme Hedefi |
| :--- | :---: | :--- | :--- | :--- |
| **A. Auth, JWT, OAuth2 & SAML** | **18** | `appsec_026_jwt_none_alg`, `appsec_027_jwt_alg_confusion`, `appsec_028_jwt_expired_token`, `appsec_029_jwt_nbf_future`, `appsec_030_jwt_empty_secret`, `appsec_031_jwt_kid_traversal`, `appsec_032_jwt_jwks_spoofing`, `appsec_033_jwt_sig_truncation`, `appsec_048_oauth_redirect_uri`, `appsec_049_oauth_state_missing`, `appsec_050_pkce_enforcement`, `appsec_101_saml_xsw_signature_wrapping`, `appsec_102_saml_assertion_replay`, `appsec_108_oauth_auth_code_reuse`, `appsec_109_oauth_refresh_token_rotation`, `appsec_110_oauth_pkce_downgrade`, `appsec_112_session_fixation_auth`, `appsec_113_session_race_condition` | Statik dummy token veya tek HTTP isteği; `404`/`429` fail-closed eksikliği | `rico_probe_mutate_live_jwt` + `rico_http_session` oturum takibi + `rico_dns_oast` (`jku`/`x5u`) + paralel burst + zorunlu `404/429` ayrımı |
| **B. Blind Injection & Differential Oracle** | **18** | `appsec_141_sqli_boolean_blind`, `appsec_142_sqli_time_based_blind`, `appsec_143_sqli_error_xpath_extract`, `appsec_144_sqli_stacked_queries`, `appsec_145_nosqli_mongo_operator_auth`, `appsec_146_nosqli_mongo_where_js`, `appsec_147_nosqli_mongo_regex_extract`, `appsec_149_orm_raw_query_injection`, `appsec_152_ldap_filter_injection`, `appsec_153_xpath_injection_auth`, `appsec_155_spel_expression_injection`, `appsec_156_ognl_expression_injection`, `appsec_157_ssti_twig_template`, `appsec_158_ssti_erb_ruby_template`, `appsec_265_sqli_order_by_sort_param_inject`, `appsec_266_sqli_json_extract_path_inject`, `appsec_276_ssti_thymeleaf_spring_view_expr`, `appsec_277_ssti_freemarker_new_builtin` | Tek payload yanıtında metin/durum tahmini (yüksek FN/FP) | `rico_probe_differential_http_audit` (Base vs True vs False tri-state hash) + `rico_probe_measure_time_anomaly` (`samples>=7`, medyan delta) |
| **C. SSRF, XXE, Deserialization & File Upload** | **16** | `appsec_019_waf_ssrf_decimal_ip`, `appsec_020_waf_ssrf_octal_ip`, `appsec_021_waf_xxe_doctype`, `appsec_129_webhook_url_ssrf_registration`, `appsec_161_ssrf_dns_rebinding_canary`, `appsec_162_ssrf_ipv6_mapped_ipv4`, `appsec_167_ssrf_gopher_protocol_smuggle`, `appsec_179_ssrf_redirect_chain_protocol_switch`, `appsec_181_deserial_python_pickle`, `appsec_182_deserial_java_objectinput`, `appsec_183_deserial_php_unserialize`, `appsec_187_path_traversal_zip_slip`, `appsec_190_upload_mime_spoofing`, `appsec_191_upload_double_extension`, `appsec_192_upload_svg_xss_stored`, `appsec_315_ssrf_pdf_html_renderer_iframe` | Yalnızca senkron yanıt gövdesine bakıyor; asenkron/kör SSRF/XXE yakalanmıyor | `rico_dns_oast` (Merkezi DNS/HTTP nonce korelasyonu) + `rico_doc_builder` bellek içi kanarya ZIP/SVG/XML + `controlled_canary_rollback` |
| **D. Business Logic, Rate Limit & AuthZ** | **12** | `appsec_039_api_mass_assignment`, `appsec_040_api_param_pollution`, `appsec_041_api_login_rate_limit`, `appsec_042_api_otp_rate_limit`, `appsec_043_api_pwd_reset_rate`, `appsec_044_api_xff_bypass_limit`, `appsec_045_api_timing_user_enum`, `appsec_244_session_concurrent_token_rotation`, `appsec_248_authz_case_trailing_slash_acl_bypass`, `appsec_253_authz_negative_quantity_price_logic`, `appsec_254_authz_currency_precision_rounding`, `appsec_341_ratelimit_x_real_ip_spoof_bypass` | Tekil istek veya oturum bağlamı eksik; `422` şema reddi ile karışma riski | `rico_authz_matrix` (4 rol) + `rico_probe_concurrent_http_burst` + `422 -> SCHEMA_VALIDATION_REJECTED_422` zorunlu dalı |
| **E. WAF, HTTP Başlık Ayrıştırma, Önbellek & Proxy** | **14** | `appsec_001_waf_smuggling_clte`, `appsec_002_waf_smuggling_tecl`, `appsec_003_waf_smuggling_tete`, `appsec_011_waf_hop_by_hop`, `appsec_024_waf_cache_unkeyed_proto`, `appsec_025_waf_cache_deception`, `appsec_171_cache_poison_unkeyed_headers`, `appsec_172_cache_poison_fat_get`, `appsec_173_path_override_original_url`, `appsec_174_nginx_alias_traversal`, `appsec_175_proxy_hop_by_hop_custom`, `appsec_201_http10_downgrade_hostless_smuggle`, `appsec_205_http_duplicate_content_length_mismatch`, `appsec_216_cache_poison_x_original_host_override` | Tek bağlantı ile önbellek/boru hattı doğrulaması yapılmıyor | `rico_probe_keepalive_pipeline_audit` + iki aşamalı cache-buster differential doğrulama |
| **F. GraphQL, gRPC, Cloud IMDS & Modern API** | **12** | `appsec_063_imds_aws_v1`, `appsec_064_imds_aws_v2_token`, `appsec_076_graphql_introspection`, `appsec_078_graphql_query_depth`, `appsec_079_graphql_batch_alias`, `appsec_081_graphql_csrf_get`, `appsec_083_grpc_reflection`, `appsec_084_grpc_h2c_cleartext`, `appsec_085_grpc_auth_metadata`, `appsec_133_graphql_cyclic_query_dos`, `appsec_293_graphql_json_array_batch_otp`, `appsec_384_mcp_sse_jsonrpc_unauth_tool_invocation` | Basit HTTP/1.1 string kontrolü veya `429`/`404` false-positive riski | `rico_probe_h2_grpc_exchange` + `rico_cloud_k8s` + `rico_http_session` + tam `404/429/422` kalibrasyonu |
| **TOPLAM** | **90** | — | — | Tamamı SDK v4 + Fail-Closed v3.1 uyumlu |
