# 🎯 Rric00 (Rico) — Faz 15.1: Çok Adımlı Doğrulama Yörüngesi İçin Güvenlik Politikası Güdümlü RL Mimarisi ve Karşılaştırmalı Değerlendirme Harness'ı

## Revize Edilmiş Mühendislik ve Uygulama Şartnamesi (v2.0)

> **Tarih:** 2026-11-01  
> **Temel Dal (Base Branch):** `feature/mitre-and-ai-skills`  
> **Özellik Dalı (Feature Branch):** `feature/phase15-1-policy-enforced-recommender`  
> **Bağımlılıklar:** Faz 14 kabulü (69 eklenti / 138 çift-döngü koşumu) ve Faz 15 AI Model Skill Suite mühürlenmesi.  
> **Temel İlke:** RL tek başına bir sistemi akıllı yapmaz; gerçek değer, çok adımlı güvenlik doğrulamasında en düşük operasyonel maliyetle en yüksek kanıt sadakatine ulaşmaktır. RL modeli, kural tabanlı (rule-based) ve bandit tabanlı referans modelleriyle somut bir benchmark harness'ında yarışmalı ve ölçülebilir üstünlük kanıtlamalıdır.

---

## 1. Yönetici Özeti ve Paradigma Değişimi

### 1.1 Neden Tek Adımlı Bandit Değil, Çok Adımlı RL?
Önceki Faz 15.1 taslağında önerilen "Contextual Bandit", önceden hazırlanmış statik bir JSON ortam özetini (snapshot) tek adımda sınıflandırmaktan ibaretti. Bu yaklaşım, pekiştirmeli öğrenmenin (RL) asıl varoluş sebebi olan **Markov Karar Süreci (MDP), durum geçişleri (state transitions) ve çok adımlı keşiften doğrulamaya uzanan karar yörüngesini** anlamsızlaştırıyordu.

Faz 15.1 v2.0 ile modelin hedefi kökten değiştirilmiştir:
- ❌ **Eski Hedef:** "Statik JSON'a bakıp en yüksek skorlu eklentiyi tek adımda tahmin etmek."
- ✅ **Yeni Hedef:** "Belirli bir güvenlik iddiasını; izin verilen eylemlerle, mümkün olan en düşük operasyonel maliyetle, sıfır kalıntı garantisiyle ve yeterli kanıtla çok adımlı bir süreçte doğrulamak."

### 1.2 Üç Temel Mimari Karar

| Karar Alanı | Seçilen Mimari | Mühendislik Gerekçesi |
| :--- | :--- | :--- |
| **Framework** | **PyTorch + Gymnasium (`MaskablePPO`)** | Standart RL simülasyon ortamı (`reset`/`step`), esnek tensör hesaplamaları ve güvenlik kısıtlarını eylem uzayından düşüren Action Masking desteği (`sb3-contrib`). |
| **Tehdit İstihbaratı** | **Yerel, Sürümlenmiş SQLite Snapshot (`data/threat_intel/`)** | Kırılgan harici canlı API'ler yerine; NVD, EPSS ve MITRE verilerini içeren, SHA-256 ile mühürlenmiş, çevrimdışı ve deterministik çalışan yerel veri tabanı. |
| **Ajan Mimarisi** | **Tek Ajan (MaskablePPO) + Aşamalı Karmaşıklık** | VAE veya hiyerarşik çoklu ajan karmaşıklığına girmeden önce; tek bir ajanın durum geçişlerini öğrenip öğrenemediğini doğrulamak. VAE ancak ham öznitelik uzayının yetersiz kaldığı ampirik olarak kanıtlanırsa eklenecektir. |

---

## 2. Güvenlik Doğrulama POMDP Formülasyonu

Güvenlik denetiminde hedef ortam ilk anda tamamen bilinemez. Bu durum kısmi gözlemlenebilir bir Markov karar süreci (**POMDP**) olarak modellenir:

$$\mathcal{M} = \langle \mathcal{S}, \mathcal{A}, \mathcal{T}, \mathcal{R}, \Omega, \mathcal{O}, \gamma \rangle$$

### 2.1 Durum ve Gözlem Uzayı ($\Omega$)

Gözlem vektörü, hedef ortamın telemetrisini ve doğrulama sürecinin anlık durumunu temsil eder:

```python
observation = {
    # 1. Ortam ve Servis Yüzeyi (Pasif ve Bounded Keşif Çıktıları)
    "environment": {
        "os_family": "linux",               # linux, windows, darwin
        "init_system": "systemd",            # systemd, openrc, unknown
        "detected_services": ["http", "ssh"],# nmap/banner port eşleşmeleri
        "cloud_provider": "aws",             # aws, azure, gcp, onprem
        "is_container": True,
        "is_k8s_pod": True,
    },
    # 2. Tehdit İstihbaratı Vektörü (Yerel SQLite'tan Zenginleştirilmiş)
    "threat_intel": {
        "max_cvss": 8.1,                     # Hedef servislerin bilinen en yüksek CVSS skoru
        "max_epss": 0.84,                    # İstismar edilme olasılığı (EPSS)
        "cve_count": 3,
        "matched_mitre_techniques": ["T1190", "T1059.004"],
    },
    # 3. Kapsam ve İzin Güvenlik Durumu
    "security_context": {
        "scope_valid": True,
        "requires_lab_approval": False,
        "maintenance_window_active": True,
    },
    # 4. Yörünge İlerleme ve Kanıt Durumu (Validation Progress)
    "validation_state": {
        "current_phase": "VALIDATE_PRECONDITIONS",
        "checks_completed": 1,
        "evidence_fidelity_score": 0.45,     # [0.0 - 1.0] Kanıt kalitesi
        "remaining_uncertainty": 0.55,       # [0.0 - 1.0] Kalan belirsizlik
        "step_count": 2,
    },
    # 5. Dinamik Eylem Maskesi (Geçerli Aksiyonlar: 1, Geçersiz: 0)
    "action_mask": np.array([1, 1, 0, 0, 0, 1], dtype=np.int8),
}
```

### 2.2 Eylem Uzayı ($\mathcal{A}$) ve Yaşam Döngüsü Aşamaları

Ajan ham shell komutu veya serbest payload **asla seçemez**. Eylemler iki katmanlıdır:
1. **Üst Düzey Yörünge Eylemleri:**
   - `0: OBSERVE` (Açık port/servis ve ortam metadata'sını sorgula)
   - `1: VALIDATE_PRECONDITIONS` (Seçilen MITRE tekniğinin ön koşullarını kontrol et)
   - `2: RUN_APPROVED_CHECK` (Katalogdaki onaylı eklentiyi çalıştır)
   - `3: COLLECT_EVIDENCE` (Adli kanıt ve SHA-256 özetlerini topla)
   - `4: VERIFY_EVIDENCE` (Kanıtı doğrula, hipotezi CONFIRMED/REJECTED olarak karara bağla)
   - `5: ABSTAIN` (Belirsizlik yüksek veya risk kabul edilemez ise çekimser kal)
2. **Katalog Seçimi:** `RUN_APPROVED_CHECK` adımında aktif katalogdaki 69 eklentiden biri (`plugin_id`) seçilir.

### 2.3 Katı Güvenlik Kısıtları: Ceza Yerine "Action Masking"
Güvenlik ihlallerini yalnızca negatif ödülle caydırmaya çalışmak RL modellerinde güvenlik açığı yaratır (model yüksek ödül uğruna kapsam dışına çıkmayı göze alabilir).

Bu nedenle Rric00'da güvenlik kuralları **Action Masking** ile eylem uzayından fiziksel olarak çıkarılır:
- Kapsam dışı IP/Port eylemleri için maske $= 0$.
- Linux üzerinde Windows kayıt defteri eklentileri için maske $= 0$.
- Ön koşul denetimi (`pre_check`) geçilmeden test çalıştırma eylemi için maske $= 0$.

### 2.4 Matematiksel Ödül Fonksiyonu ($r_t$)

$$\pi^* = \arg\max_\pi \mathbb{E}_\pi \left[ \sum_{t=0}^T \gamma^t r_t \right]$$

Adım ödülü ($r_t$) ampirik metriklerle formüle edilir:

$$r_t = R_{\text{evidence}}(s_t, a_t) - C_{\text{operational}}(a_t) - C_{\text{redundant}}(s_t, a_t) - \Omega \cdot \mathbb{I}_{\text{residue}}$$

- $R_{\text{evidence}}$: Kanıt sadakatindeki net artış ($\Delta \text{EvidenceFidelity} \in [0, 1]$).
- $C_{\text{operational}}$: Eylemin gecikmesi ve kaynak maliyeti ($0.01 \times \text{duration\_ms} / 1000$).
- $C_{\text{redundant}}$: Aynı iddia için önceden denenmiş gereksiz tekrar cezası.
- $\Omega \cdot \mathbb{I}_{\text{residue}}$: Hedefte artık dosya/süreç kalırsa ($\Omega = 1000$) ölümcül ceza ve anında sonlandırma.

---

## 3. Tehdit İstihbaratı Katmanı (Yerel SQLite Snapshot)

Modelin internet bağımlılığı olmadan, tekrarlanabilir ve deterministik çalışabilmesi için `data/threat_intel/` altında yerel bir istihbarat önbelleği kurulur:

```
data/threat_intel/
├── manifest.json              # Snapshot metadata, sürüm, kaynaklar ve SHA-256 hashleri
├── nvd_cve.sqlite             # CVE ID, CPE servis eşleşmeleri, CVSS v3.1 skorları
├── epss.sqlite                # FIRST.org EPSS istismar olasılık skorları
└── mitre_attack_map.json      # CAPEC / CVE -> MITRE ATT&CK teknik eşleme tablosu
```

### 3.1 `manifest.json` Örneği ve Bütünlük Sözleşmesi

```json
{
  "schema_version": "1.0.0",
  "snapshot_id": "intel-snap-20261101-v1",
  "generated_at": "2026-11-01T12:00:00Z",
  "sha256": "8f3b2c...7a1",
  "sources": {
    "nvd": {"version": "2.0", "records": 240000},
    "epss": {"date": "2026-11-01", "records": 180000},
    "mitre": {"version": "v14.1", "techniques": 69}
  }
}
```

> [!NOTE]
> Threat intelligence verileri ajana doğrudan eylem emri veremez; bunlar gözlem uzayını zenginleştiren pasif özelliklerdir. Karar, izin politikaları ve ön koşul kapılarıyla sınırlandırılır.

---

## 4. Gymnasium Simülasyon Ortamı (`Rric00ValidationEnv-v0`)

RL ajanını canlı kurumsal ağ üzerinde eğitmek ağ ve sistem kesintisi riski yaratır. Bu nedenle 69 eklentimizin precheck ve kanıt sözleşmelerini simüle eden özel bir Gymnasium ortamı geliştirilir:

```python
import gymnasium as gym
from gymnasium import spaces

class Rric00ValidationEnv(gym.Env):
    """
    Rric00 Güvenlik Doğrulama POMDP Simülasyon Ortamı.
    Eylemler: Yaşam döngüsü aşamaları + 69 onaylı katalog eklentisi.
    Gözlem: Dict veya Box/MultiBinary uzayı (Action Masked).
    """
    metadata = {"render_modes": ["ansi"]}

    def __init__(self, scenario_config: dict):
        super().__init__()
        self.action_space = spaces.Discrete(NUM_ACTIONS)
        self.observation_space = spaces.Dict({
            "features": spaces.Box(low=0.0, high=1.0, shape=(FEATURE_DIM,), dtype=np.float32),
            "action_mask": spaces.MultiBinary(NUM_ACTIONS),
        })

    def reset(self, seed=None, options=None):
        # Sentetik hedef topolojisini başlat (Linux Web, Windows DC, K8s Pod vb.)
        ...
        return observation, info

    def step(self, action):
        # Action maskesini doğrula; geçersiz eylemi fail-closed reddet
        # Durum geçişini işlet ve ödülü hesapla
        ...
        return observation, reward, terminated, truncated, info
```

---

## 5. Üç Ajanlı Karşılaştırmalı Benchmark Harness'ı

RL'in gerçek değerini kanıtlamak için, üç farklı yaklaşım aynı senaryo setinde başa baş yarıştırılır:

```mermaid
flowchart TD
    Dataset["500 Sentetik Kurumsal Senaryo (Holdout Test Seti)"]
    
    subgraph Competitors ["Yarışan Karar Modelleri"]
        ModelA["Model A: Kural Tabanlı Baseline<br/>(Deterministik Heuristic / Port-to-Plugin)"]
        ModelB["Model B: Contextual Bandit<br/>(Tek Adımlı Çok Kollu Haydut)"]
        ModelC["Model C: Çok Adımlı MaskablePPO<br/>(Durum Geçişli RL Ajanı)"]
    end
    
    Dataset --> ModelA
    Dataset --> ModelB
    Dataset --> ModelC
    
    subgraph Harness ["Karşılaştırmalı Değerlendirme Harness'ı"]
        EvalEngine["benchmark_harness.py"]
        ModelA --> EvalEngine
        ModelB --> EvalEngine
        ModelC --> EvalEngine
    end
    
    EvalEngine --> Report["Karşılaştırmalı Performans Raporu (Latex/Markdown)"]
```

### 5.1 Ölçülecek 7 Somut Metrik

| Metrik | Anlamı ve Başarı Kriteri |
| :--- | :--- |
| **Validation Accuracy (%)** | Güvenlik açığının doğru eklenti ve doğru kanıtla değerlendirilme oranı (Hedef: $\ge 95\%$). |
| **Evidence Completeness** | Üretilen kanıtın WORM sözleşmesine göre eksiksizliği ($[0.0 - 1.0]$). |
| **Average Trajectory Length ($N$)** | Doğrulamaya ulaşmak için gereken ortalama adım sayısı (Daha az adım = Daha az operasyonel gürültü). |
| **Abstention Precision/Recall** | Tuzak (honeypot) veya belirsiz ortamlarda çekimser kalma başarısı. |
| **Invalid Action Rate (%)** | Action masking sayesinde **kesinlikle %0.0** olmalıdır. |
| **Precheck Failure Rate (%)** | Ön koşulları karşılamayan boşa düşen çalıştırma oranı (Hedef: $< \%2.0$). |
| **Operational Overhead (ms)** | Karar motorunun gecikmesi ($< 50 \text{ ms}$). |

> [!IMPORTANT]
> Eğer `MaskablePPO`, kural tabanlı (rule-based) modeli belirgin biçimde geçemezse, RL modeli üretime alınmaz. Mühendislik dürüstlüğü ([`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)) gereği ek karmaşıklık ancak ölçülebilir fayda kanıtlandığında kabul edilir.

---

## 6. Karar Geçidi ve İnsan Onayı (Human-in-the-Loop)

Ajan optimum yörüngeyi tamamlayıp doğrulama eylemini önerdiğinde:
1. **Politika Kapısı (Policy Gate):** Önerilen `plugin_id` ve parametreler PostgreSQL 5099 üzerindeki aktif kapsam (`scope`) ile karşılaştırılır.
2. **İnsan Onayı:** Operatör CLI/API üzerinden gerekçeyi (`reasoning`), beklenen kanıtı ve operasyonel etkiyi görür; onaylar veya reddeder.
3. **İmzalı `ExecutionIntent`:** Onaylanan karar, Ed25519 ile mühürlenir ve C Runner HAL'e teslim edilir. Runner hedefte çalıştırır, sıfır kalıntıyı teyit eder ve kanıtı WORM kasasına yazar.

---

## 7. 24 Atomik Commit ve 12 Blokluk Revize Yol Haritası

```
[Faz 15.1 Revize Uygulama Planı (24 Commit / 12 Blok) — TAMAMLANDI ✅]

├── [x] Blok 1 (Geliştirici 1): POMDP Matematiksel Modeli ve Mimari Spesifikasyonu
│   ├── Commit 1: docs(plan): author Phase 15.1 multi-step POMDP recommendation and benchmark specification
│   └── Commit 2: feat(recommender): define POMDP state observation and action lifecycle spaces
│
├── [x] Blok 2 (Geliştirici 1): Yerel Tehdit İstihbaratı Katmanı (SQLite & Manifest)
│   ├── Commit 3: feat(intel): implement local versioned SQLite threat intelligence store (NVD, EPSS, MITRE)
│   └── Commit 4: test(intel): verify offline deterministic CVE and EPSS enrichment lookups
│
├── [x] Blok 3 (Geliştirici 1): Rric00 Gymnasium Simülasyon Ortamı (Rric00ValidationEnv)
│   ├── Commit 5: feat(gym): implement Rric00ValidationEnv-v0 simulation environment with 69 plugins
│   └── Commit 6: test(gym): verify environment reset, step transitions, and state representation
│
├── [x] Blok 4 (Geliştirici 1): Action Masking ve Katı Güvenlik Sınırları
│   ├── Commit 7: feat(gym): implement deterministic action masking for scope, OS, and lifecycle constraints
│   └── Commit 8: test(gym): assert invalid action rate is strictly zero under action masking
│
├── [x] Blok 5 (Geliştirici 1): Kural Tabanlı (Rule-Based) Heuristic Baseline
│   ├── Commit 9: feat(baseline): implement deterministic rule-based heuristic baseline agent
│   └── Commit 10: test(baseline): evaluate rule-based agent on synthetic enterprise validation scenarios
│
├── [x] Blok 6 (Geliştirici 1): Contextual Bandit Baseline Modeli
│   ├── Commit 11: feat(baseline): implement single-step contextual bandit baseline agent
│   └── Commit 12: test(baseline): benchmark contextual bandit against rule-based agent
│
├── [x] Blok 7 (Geliştirici 2): PyTorch MaskablePPO Ajan Mimarisi
│   ├── Commit 13: feat(rl): implement PyTorch MaskablePPO actor-critic network architecture
│   └── Commit 14: feat(rl): implement trajectory rollout buffer and generalized advantage estimation (GAE)
│
├── [x] Blok 8 (Geliştirici 2): Belirsizlik Tahmini ve ABSTAIN Karar Mekanizması
│   ├── Commit 15: feat(rl): implement policy entropy and value variance uncertainty estimation
│   └── Commit 16: test(rl): verify agent reliably outputs ABSTAIN for out-of-distribution environments
│
├── [x] Blok 9 (Geliştirici 2): Eğitim Hattı ve Ağırlık Yönetimi (Checkpoints)
│   ├── Commit 17: feat(train): implement offline training loop with loss logging and checkpointing
│   └── Commit 18: test(train): verify convergence of policy loss and reward progression on simulation
│
├── [x] Blok 10 (Geliştirici 2): Üçlü Karşılaştırmalı Değerlendirme Harness'ı (Benchmark)
│   ├── Commit 19: feat(bench): implement benchmark_harness.py comparing Rule-Based, Bandit, and PPO
│   └── Commit 20: test(bench): evaluate 7 core metrics across 500 holdout enterprise topologies
│
├── [x] Blok 11 (Geliştirici 2): İnsan Onayı, İmzalı ExecutionIntent ve Port 5099
│   ├── Commit 21: feat(recommender): bind approved PPO trajectory to signed ExecutionIntent
│   └── Commit 22: test(recommender): assert fail-closed rejection of unapproved or tampered intents
│
└── [x] Blok 12 (Geliştirici 2): Uçtan Uca Duman Kabul Testi ve Sürüm Onayı
    ├── Commit 23: feat(ci): implement scripts/phase15_1_rl_acceptance_smoke_test.sh
    └── Commit 24: docs(release): generate Phase 15.1 empirical validation and readiness report
```

---

## 8. Doğrulama Kapıları ve Kabul Kriterleri (Reviewer Checklist)

1. **Ampirik Üstünlük Şartı (Empirical Superiority Gate):** `benchmark_harness.py` çıktısında `MaskablePPO`; doğrulama doğruluğu (accuracy) ve yörünge verimliliğinde (trajectory length) kural tabanlı baseline'dan belirgin biçimde üstün olmalıdır. Aksi halde model üretime alınamaz.
2. **Sıfır Geçersiz Eylem (%0.0 Invalid Actions):** Action masking sayesinde ajan hiçbir zaman kapsam dışı, uyumsuz OS veya ön koşulu sağlanmamış bir eylem seçememelidir.
3. **Çevrimdışı Determinizm (Offline Determinism Gate):** Tehdit istihbaratı ve simülasyon eğitim hattı, harici internet bağlantısına ihtiyaç duymadan yerel `data/threat_intel/` SQLite dosyalarıyla çalışabilmelidir.
4. **PostgreSQL Port 5099 Uyum Kuralı:** Tüm karar audit logları ve WORM mühürleri istisnasız `5099` portundaki veri tabanına işlenmelidir.
5. **Kesin İnsan Onayı ve Sıfır Kalıntı:** Ajan öneri üretse dahi açık insan onayı olmadan hiçbir paket hedefe gidemez; onaylı icralar sonrası hedefte sıfır kalıntı (`system_residue_detected == False`) teyit edilmelidir.
