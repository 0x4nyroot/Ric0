# 🧠 Rric00 Recommender & Multi-Step POMDP RL Ecosystem

> **Paket:** `recommender`  
> **Aşama:** Faz 15.1 — Güvenlik Politikası Güdümlü Öneri Motoru ve Benchmark Harness'ı  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](../GEMINI.md)

---

## 1. Mimari Genel Bakış

Bu paket, Rric00 platformunda güvenlik doğrulama sürecini çok adımlı bir POMDP (Kısmi Gözlemlenebilir Markov Karar Süreci) olarak modeller.

```
recommender/
├── README.md               # Bu dosya: Paket mimarisi ve rehber
├── spaces.py               # POMDP durum gözlem ve eylem uzayı tanımları
├── intel.py                # Yerel SQLite tehdit istihbaratı yöneticisi (NVD, EPSS, MITRE)
├── gym_env.py              # Gymnasium uyumlu Rric00ValidationEnv-v0 simülasyon ortamı
├── masking.py              # Katı güvenlik kısıtları için deterministik eylem maskeleme
├── baselines/              # Karşılaştırma modelleri
│   ├── rule_based.py       # Deterministik kural tabanlı sezgisel ajan
│   └── contextual_bandit.py# Tek adımlı contextual bandit ajanı
└── tests/                  # Birim ve entegrasyon testleri
```

---

## 2. Temel İlkeler

- **Action Masking:** Kapsam dışı veya uyumsuz eylemler asla rastgele denenemez; matematiksel olarak maskelenir.
- **Offline Determinizm:** Canlı internete bağımlı API çağrıları yasaktır; tüm tehdit istihbaratı `data/threat_intel/` altındaki yerel SQLite snapshot'larından beslenir.
- **Üçlü Benchmark:** PPO ajanı; Rule-Based ve Contextual Bandit modellerini 7 temel metrikte somut olarak geçmeden üretime alınamaz.
