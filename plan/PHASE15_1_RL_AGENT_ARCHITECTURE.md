# 🎯 Rric00 (Rico) — Faz 15.1: İnsan Onaylı RL Destekli Ortam Analizi ve Doğrulama Öneri Motoru

## Güvenli Mimari ve Uygulama Planı

> **Tarih:** 2026-10-29  
> **Temel Dal:** `main`  
> **Önerilen Özellik Dalı:** `feature/phase15-1-policy-enforced-recommender`  
> **Bağımlılıklar:** Faz 14 kabulü (69 eklenti / 138 çift-döngü koşumu) ve Faz 15 skill/manifest doğrulama kapıları.  
> **Ana İlke:** Model yalnızca önerir. Yürütme; deterministik politika denetimi, geçerli imzalı kapsam tokenı ve açık insan onayı olmadan teknik olarak imkânsızdır.

---

## 1. Amaç, Kapsam ve Kesin Sınırlar

Faz 15.1, hedef ortamın mevcut, yetkili ve pasif envanter bilgisini analiz ederek 69 eklentilik katalogdan uygun güvenlik doğrulamalarını sıralayan bir karar katmanı kurar. Model; güvenlik kapsamını, eklenti kodunu veya runner'ın yürütme yüzeyini genişletemez.

### Dahil olanlar

- Onaylı hedef envanteri, etiketleri, OS/rol bilgisi, mevcut savunma görünürlüğü, bakım penceresi ve geçmiş doğrulanmış kanıt metadata'sından özellik çıkarımı.
- Onaylı manifest kataloğundan `plugin_id` ve manifestte tanımlı parametre şablonu önerisi.
- Offline RL / conservative contextual bandit ile öneri sıralaması; belirsizlik yüksekse `ABSTAIN` sonucu.
- Açıklanabilir öneri, insan onayı/reddi, öneri yaşlanması, tekrar doğrulama ve WORM denetim izi.
- Yalnız onaydan sonra mevcut Control Plane plugin pipeline'ına kontrollü geçiş.

### Kapsam dışı ve yasaklar

- Serbest shell komutu, Python kodu, base64 payload, binary veya yeni plugin üretmek.
- Modelin ham ağ hedefi, port, CIDR, timeout, privilege veya cleanup komutu seçmesi.
- İnsan onayı olmadan kuyruklama, dispatch veya runner çalıştırma.
- Canlı üretim hedefinde online exploration, kendi kendine eğitim, modelin kendi sürümünü yayınlaması ya da onay sürecini aşması.
- Parola, token, ham kimlik verisi veya WORM ham kanıtının model belleğine/eğitim verisine alınması.

Bu sınırlar `GEMINI.md` içindeki fail-closed scope, zero-residue, 0-bayt credential ve mühendislik dürüstlüğü ilkelerinin ürün seviyesindeki karşılığıdır.

---

## 2. Karar ve Yetki Ayrımı

```mermaid
flowchart LR
    A[Yetkili Pasif Ortam Envanteri] --> F[Deterministik Feature Extractor]
    F --> M[RL / Contextual Bandit Ranker]
    M --> R[Öneri: plugin_id + Parametre Şablonu + Gerekçe]
    R --> P{Policy Gate}
    P -->|Kapsam, risk, katalog veya bütçe ihlali| X[REJECT / ABSTAIN ve Audit]
    P -->|Geçerli| H[İnsan İncelemesi]
    H -->|Reddet / Süresi doldu| X
    H -->|Açık onay| V[Dispatch Öncesi Yeniden Doğrulama]
    V -->|Geçerli imzalı intent| O[Mevcut Plugin Pipeline]
    O --> E[Runner ve WORM Kanıt Defteri]
```

| Katman | Yetki | Modelin erişimi |
|---|---|---|
| Feature extractor | Pasif metadata'yı kanonik özelliğe çevirir | Modelden bağımsız, deterministik |
| Ranker | Katalog aksiyonlarını sıralar veya çekimser kalır | Salt-okunur katalog özeti ve redakte edilmiş özellikler |
| Policy gate | Hard constraint'leri uygular | Model çıktısını güvenilmez kabul eder |
| İnsan onayı | Öneriyi kabul/reddeder; gerekçe ve TTL girer | Ayrı kimlik/yetki denetimi |
| Dispatcher/Runner | İmzalı execution intent'i yürütür | Modele doğrudan erişim vermez |

---

## 3. Güvenli Veri ve Aksiyon Sözleşmesi

### 3.1 Yapısal ve Kategorik Ortam Özeti (Enhanced Structural Environment Snapshot)

Mevcut eklenti kataloğu (69 eklenti), ortamın yalnızca işletim sistemi ailesini bilmekle doğru önerilemeyecek kadar özelleşmiş yetenekler (Kerberos delegation, Kubelet API, IMDSv2, EDR unhooking, systemd vs openrc, UAC seviyesi) barındırır. Basit bir `os_family: "linux"` bilgisi; modelin Kubernetes pod'u ile bare-metal sunucuyu, veya AWS EC2 ile on-prem veri merkezini ayırt etmesine yetmez ve önerilerin `PRECHECK_FAILED` ile sonuçlanmasına yol açar.

Bu nedenle `EnvironmentSnapshot`, **`GEMINI.md` gizlilik ilkelerini (IP/CIDR, kullanıcı adı, token, parola ve ham artefakt sızdırmama) kesinlikle koruyarak**, modele **6 Boyutlu Yapısal ve Kategorik Parmak İzi** sunar:

```json
{
  "target_id": "tgt-srv-01",
  "scope_id": "scope-corp-prod-2026",
  "snapshot_id": "snap-98a7f-20261029",
  "collected_at": "2026-10-29T16:50:00Z",
  "expires_at": "2026-10-29T17:50:00Z",
  "identity_context": {
    "is_domain_joined": true,
    "is_domain_controller": false,
    "domain_auth_protocol": "kerberos_and_ntlm",
    "has_active_directory_reachable": true
  },
  "runtime_context": {
    "os_family": "linux",
    "distro_id": "ubuntu",
    "kernel_or_build_series": "6.8.x",
    "init_system": "systemd",
    "execution_privilege": "unprivileged_user",
    "sudo_or_elevation_available": true
  },
  "virtualization_context": {
    "hypervisor_type": "kvm",
    "is_container": true,
    "container_runtime": "containerd",
    "is_k8s_pod": true,
    "k8s_serviceaccount_mounted": true
  },
  "cloud_context": {
    "provider": "aws",
    "imds_enforcement": "v2_optional",
    "has_instance_profile_attached": true
  },
  "defense_context": {
    "edr_vendor": "crowdstrike",
    "audit_subsystem": "auditd",
    "selinux_apparmor_state": "enforcing",
    "uac_or_integrity_level": "not_applicable"
  },
  "network_surface_context": {
    "listening_services": ["ssh", "kubelet", "http_metrics"],
    "has_egress_internet": true,
    "dns_filtering_detected": false
  },
  "governance_metadata": {
    "maintenance_window_active": true,
    "allowed_risk_classes": ["read_only"],
    "source_data_hash": "sha256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "redaction_schema_version": "2.0.0"
  }
}
```

#### 6 Boyutun Eklenti Seçimindeki Hayati İşlevleri:
1. **`identity_context` (Kimlik & AD):** Makine bir Active Directory etki alanına üye değilse (`is_domain_joined: false`), model Kerberoasting (`T1558.003`), AS-REP Roasting (`T1558.004`) veya Domain Accounts (`T1087.002`) eklentilerini **asla önermez**; boşa düşen koşumları engeller.
2. **`runtime_context` (Çalışma Zamanı & Yetki):** Dağıtım Alpine ise `init_system: "openrc"` olacağından `T1543.002` (Systemd Service) elenir. `execution_privilege: "unprivileged_user"` ise root gerektiren eklentiler yerine `T1548.003` (Sudo NOPASSWD) ve `T1548.001` (Linux Capabilities) önceliklendirilir.
3. **`virtualization_context` (Sanallaştırma & Konteyner):** Hedef bare-metal ise Konteyner Kaçışı (`T1611`) ve Kubelet (`T1021.006`) doğrudan filtrelenir; sadece `is_k8s_pod: true` olduğunda K8s ServiceAccount (`T1613`) önerilir.
4. **`cloud_context` (Bulut Sağlayıcısı & IMDS):** Hedef on-premise veri merkezindeyse bulut metadata SSRF (`T1552.005`) önerilmez; AWS/Azure/GCP üzerinde ise IMDS koruma sürümüne göre doğru parametre şablonu seçilir.
5. **`defense_context` (Savunma & EDR):** Hedefte CrowdStrike veya Defender for Endpoint algılandığında, o EDR'ın telemetri kurallarını test eden Masquerading (`T1036.005`) veya In-Memory Packing (`T1027.002`) probları öneri sıralamasında öne çıkarılır.
6. **`network_surface_context` (Ağ Yüzeyi):** Hedefte RDP (3389) dinlemiyorsa `T1021.001` (RDP Probe) önerilmez; yalnızca dinlemede olan kategorik servisler (`listening_services`) için sentetik yoklama önerilir.

Snapshot'a **IP/CIDR adresleri, kullanıcı adları, parola/token dizgileri veya ham komut çıktıları kesinlikle dahil edilmez.** Snapshot süresi (`expires_at`) dolduğunda model fail-closed çekimser kalır (`ABSTAIN`).

### 3.2 İzinli aksiyon uzayı

Her aksiyon yalnız aşağıdaki kanonik nesnedir:

```json
{
  "plugin_id": "registered-manifest-id",
  "parameter_template_id": "manifest-approved-template-id",
  "risk_class": "read_only|lab_mutation",
  "decision": "RECOMMEND|ABSTAIN"
}
```

`plugin_id` aktif ve manifest doğrulamasından geçmiş katalogda bulunmalıdır. Parametre şablonu manifest şemasınca izinli değerlerin önceden tanımlı alt kümesidir. `lab_mutation` yalnız izolasyon etiketi, iki kişi onayı ve ayrı değişiklik penceresiyle önerilebilir; varsayılan üretim politikası `read_only`dir.

### 3.3 İmzalı yürütme niyeti

İnsan onayından sonra Control Plane, mevcut scope token'ı aşağıdaki bağlayıcı claim'lerle genişletir veya eşdeğer kanonik ayrı `ExecutionIntent` üretir:

- `recommendation_id`, `approval_id`, `approver_subject`, `approval_expires_at`
- `snapshot_hash`, `plugin_id`, `canonical_parameters_sha256`, `bundle_sha256`
- `target_id`, `target_ip`, izinli hedef port kümesi ve `scope_id`
- `risk_class`, `policy_version`, `model_version`, `catalog_version`
- `max_runs = 1`, geçerli zaman penceresi ve `rollback_contract_hash`

Runner, alınan bundle içeriğinin hash'ini kendisi hesaplar; `plugin_id`, kanonik parametre hash'i ve bundle hash'i signed intent ile bire bir eşleşmiyorsa fail-closed reddeder. Raw `command` ve `payload_data` fallback'i üretim yolundan kaldırılmadan Faz 15.1 canlı yürütmeye açılamaz.

---

## 4. Karar Modeli ve Öğrenme Yaşam Döngüsü

### 4.1 İlk model seçimi

İlk sürümde çok-adımlı online RL yerine **conservative offline contextual bandit** kullanılır. Gerekçe: her öneri bağımsız bir doğrulama seçimi olup canlı deneme maliyeti yüksektir; modelin belirsizlikte çekimser kalması gerçek ödül toplamaktan daha güvenlidir.

Ödül yalnız geçmişte insan onaylı, güvenli ve doğrulanmış lab koşumlarından hesaplanır:

- pozitif: geçerli ve yüksek sadakatli savunma/kanıt görünürlüğü;
- negatif: precheck başarısızlığı, yararsız tekrar, gecikme veya operatör reddi;
- **hard fail:** scope ihlali, cleanup başarısızlığı, kalıntı veya operasyonel degradation. Bunlar optimize edilecek ödül değil, veriyi reddeden/aksiyonu yasaklayan güvenlik ihlalleridir.

### 4.2 Yayın hattı

1. Redakte edilmiş ve imzalı eğitim dataseti oluşturulur.
2. Offline eğitim, sabit holdout ve güvenlik test setiyle değerlendirilir.
3. Model, model kartı, veri sürümü, değerlendirme metrikleri ve hash'i insan onayıyla kaydedilir.
4. Yeni model önce yalnız `shadow` modunda öneri üretir; hiçbir dispatch yapamaz.
5. Onaylı karşılaştırma kapısını geçen sürüm `recommend-only` moda alınır.
6. İnsan onaylı yürütme yalnız read-only aksiyonlarla ve tek koşum bütçesiyle açılır.

Model güncellemesi, katalog değişikliği veya policy sürüm değişikliği açıkça yeniden onay gerektirir. Model hiçbir zaman canlı telemetriyle kendini otomatik yeniden eğitmez.

---

## 5. Bileşenler ve Kalıcı Durum

Önerilen Go paketleri:

```
control-plane/internal/recommender/
├── snapshot.go              # 6-dimensional categorical & structural environment snapshot
├── features.go              # deterministic multi-context feature vector normalization
├── catalog.go               # manifest-derived action-space projection
├── ranker.go                # model adapter; RECOMMEND or ABSTAIN only
├── policy.go                # non-bypassable constraints and budgets
├── approval.go              # approver identity, TTL, two-person rule
├── intent.go                # canonical execution-intent hashing/signing
├── audit.go                 # append-only decision events
└── evaluator.go             # offline/shadow evaluation only
```

Önerilen kalıcı kayıtlar: `environment_snapshots`, `recommendations`, `recommendation_candidates`, `approval_decisions`, `model_releases`, `agent_decision_events`. Her kayıt `workspace_id`, `scope_id`, `policy_version`, zaman damgası ve hash içerir. Audit olayları mevcut ledger/WORM hattına bağlanır; onay veya ret silinemez şekilde saklanır.

Yeni CLI/API yüzeyi yalnız aşağıdaki operasyonlarla sınırlı olmalıdır:

- snapshot oluşturma/inceleme (6 boyutlu yapısal parmak izi);
- öneri üretme ve gerekçesini görüntüleme;
- onaylama veya reddetme;
- onaylı öneriyi dispatch öncesi yeniden doğrulama;
- model sürümü ve shadow değerlendirmesini inceleme.

CLI/API hiçbir `agent exec`, `command`, `script`, `payload`, serbest host/port veya model-aracı çağrısı sunmaz.

---

## 6. 24 Atomik Commit / 12 Blok Uygulama Planı

```
[Faz 15.1 Görev Dağılımı]
├── Blok 1: Mimari, threat model ve karar yetkisi ayrımı
│   ├── Commit 1: docs(plan): add Phase 15.1 policy-enforced recommendation architecture
│   └── Commit 2: test(threat-model): define prohibited model action and bypass cases
├── Blok 2: Ortam snapshot ve 6 boyutlu yapısal sözleşme
│   ├── Commit 3: feat(recommender): add 6-dimensional categorical environment snapshots
│   └── Commit 4: test(recommender): reject secrets, raw IPs, credentials and expired snapshots
├── Blok 3: Manifestten aksiyon uzayı çıkarımı
│   ├── Commit 5: feat(recommender): derive approved action catalog from strict manifests
│   └── Commit 6: test(recommender): reject unknown plugin IDs and non-template parameters
├── Blok 4: Deterministik feature ve risk sınıflandırması
│   ├── Commit 7: feat(recommender): implement 6-context feature vector normalization
│   └── Commit 8: test(recommender): enforce read-only default and lab-mutation isolation
├── Blok 5: Offline ranker arayüzü ve ABSTAIN davranışı
│   ├── Commit 9: feat(recommender): add contextual-bandit ranker adapter and confidence bounds
│   └── Commit 10: test(recommender): require abstention for out-of-distribution environments
├── Blok 6: Non-bypassable policy motoru ve bütçeler
│   ├── Commit 11: feat(policy): enforce scope, catalog, risk, TTL and one-run constraints
│   └── Commit 12: test(policy): property-test prohibited model outputs and fail-closed rejection
├── Blok 7: İnsan onayı ve çift onay kuralları
│   ├── Commit 13: feat(approval): add identity-bound approval, rejection and expiry lifecycle
│   └── Commit 14: test(approval): require two distinct approvers for lab-mutation actions
├── Blok 8: İmzalı execution intent ve runner önkoşulları
│   ├── Commit 15: feat(scope): bind snapshot, approval and canonical parameters to execution intent
│   └── Commit 16: test(runner): reject command/payload fallback and every signed-claim mismatch
├── Blok 9: Karar denetimi ve WORM kanıt zinciri
│   ├── Commit 17: feat(evidence): append recommendation and approval decision events to ledger
│   └── Commit 18: test(evidence): verify immutable decision-to-execution traceability
├── Blok 10: Offline eğitim ve model yayın güvenliği
│   ├── Commit 19: feat(recommender): add versioned offline evaluation and signed model-release metadata
│   └── Commit 20: test(recommender): prohibit automatic retraining and unapproved promotion
├── Blok 11: Shadow mode, API/CLI ve operatör görünürlüğü
│   ├── Commit 21: feat(api): expose snapshot, recommendation, approval and audit endpoints
│   └── Commit 22: test(e2e): prove shadow mode never queues or dispatches a validation
└── Blok 12: Kabul kapısı ve yayın belgesi
    ├── Commit 23: feat(ci): add Phase 15.1 policy-and-approval acceptance suite
    └── Commit 24: docs(release): publish measured Phase 15.1 readiness report
```

---

## 7. Kabul Kriterleri

1. **Katalog bütünlüğü:** Faz 14 kabulü sonrası 69 strict manifest yüklenir; aksiyon uzayı başka plugin veya parametre kabul etmez.
2. **Önce insan onayı:** Onaysız, reddedilmiş, süresi dolmuş veya başka hedef/snapshot için verilmiş hiçbir öneri kuyruklanamaz.
3. **Bağlı yürütme niyeti:** Runner; plugin, kanonik parametre, bundle, target/port, scope, onay, snapshot ve policy/model sürümlerinin tamamını imzalı intent ile eşleştiremezse reddeder.
4. **Serbest yürütme yok:** `command`, `payload_data`, base64 payload ve model-üretilmiş script için üretim E2E testi fail-closed geçmelidir.
5. **Pasif analiz:** Ortam analizinde yalnız yetkili snapshot kaynakları kullanılır; ajan aktif keşif veya ağ bağlantısı başlatamaz.
6. **Sıfır kalıntı:** İnsan onaylı koşumlar normal plugin lifecycle ve 138/138 regresyon kapısını bozmadan cleanup/residue doğrulamasını geçer.
7. **Shadow güvenliği:** Shadow mode'da `queued_jobs = 0` ve runner dispatch sayısı `0` olmalıdır.
8. **Ölçüm dürüstlüğü:** Model kalitesi yalnız ayrılmış holdout/lab verisiyle raporlanır; başarı iddiası canlı hedefte kontrolsüz exploration'a dayandırılamaz.

---

## 8. Fazlar Arası Yayın Sırası

1. **Faz 14:** 69 plugin, 138 çift-döngü koşumu ve iki smoke testi tamamlanır.
2. **Faz 15:** 69 eklentiye uyumlu skill, manifest ve AI-simülasyon kapıları tamamlanır.
3. **Faz 15.1 / Foundation:** command fallback kaldırılır; signed execution intent, policy, onay ve audit tamamlanır.
4. **Faz 15.1 / Shadow:** model yalnız öneri üretir, operatör sonuçları karşılaştırır.
5. **Faz 15.1 / Controlled:** yalnız read-only manifestler, açık insan onayı, tek koşum bütçesi ve geçerli snapshot ile dispatch edilir.

Bu sıra tersine çevrilemez: model eğitimi veya öneri kalitesi, fail-closed yürütme ve insan onayı kontrolünün yerine geçmez.
