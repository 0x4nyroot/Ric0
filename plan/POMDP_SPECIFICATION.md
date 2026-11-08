# 📐 Rric00 Security Validation — POMDP Mathematical Model & Specification

> **Platform:** Evidence-Driven Security Validation Platform (Rric00)  
> **Aşama:** Faz 15.1 — Çok Adımlı POMDP Doğrulama Yörüngesi ve Değerlendirme Harness'ı  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](../GEMINI.md) (Mühendislik Dürüstlüğü, Sıfır Kalıntı, Port 5099, Fail-Closed Kapsam)

---

## 1. Formal POMDP Tanımı

Kurumsal güvenlik doğrulama süreci kısmi gözlemlenebilir bir Markov karar süreci (**POMDP**) olarak modellenir:

$$\mathcal{M} = \langle \mathcal{S}, \mathcal{A}, \mathcal{T}, \mathcal{R}, \Omega, \mathcal{O}, \gamma \rangle$$

1. **$\mathcal{S}$ (Durum Uzayı - True Hidden State):** Hedef sistemin gerçek durumu (açık portlar, işletim sistemi, çalışan servis sürümleri, aktif EDR kural setleri, yamalanmamış zafiyetler, yerel kullanıcı/grup izinleri).
2. **$\mathcal{A}$ (Eylem Uzayı - Action Space):** Yaşam döngüsü aşamaları (`OBSERVE`, `VALIDATE_PRECONDITIONS`, `RUN_APPROVED_CHECK`, `COLLECT_EVIDENCE`, `VERIFY_EVIDENCE`, `ABSTAIN`) ve 69 onaylı MITRE eklentisinden biri.
3. **$\mathcal{T}(s' \mid s, a)$ (Durum Geçişleri - State Transitions):** Bir eylem icra edildiğinde hedef ve denetim sürecinin yeni duruma evrilmesi (örneğin ön koşul doğrulanınca durum `PRECHECK_OK` olur).
4. **$\Omega$ (Gözlem Uzayı - Observation Space):** Ajanın doğrudan gözlemleyebildiği telemetri vektörü (açık port bitmap'leri, servis banner'ları, tespit edilen CVE/EPSS skorları, kanıt kalitesi puanı, kalan belirsizlik).
5. **$\mathcal{O}(o \mid s', a)$ (Gözlem Olasılık Fonksiyonu):** Alınan kanıt ve çıktılardan ajanın gözlem türetmesi.
6. **$\mathcal{R}(s, a)$ (Ödül Fonksiyonu - Reward Function):**
   $$r_t = \Delta \text{EvidenceFidelity}(s_t, a_t) - C_{\text{operational}}(a_t) - C_{\text{redundant}}(s_t, a_t) - \Omega \cdot \mathbb{I}_{\text{residue}}$$
7. **$\gamma \in [0.90, 0.99]$ (İskonto Faktörü - Discount Factor):** Gelecekteki kanıt değerinin bugünkü ağırlığı.

---

## 2. Çok Adımlı Yörünge Durum Makinesi (Trajectory State Machine)

Doğrulama süreci tek adımlı bir tahmin değil; sonlu adımlı deterministik bir durum makinesidir:

```
[START]
   │
   ▼
[OBSERVE] ───────────────────► Pasif envanter ve açık servisleri sorgula
   │
   ▼
[VALIDATE_PRECONDITIONS] ────► Hedef işletim sistemi, izinler ve bağımlılıkları doğrula
   │
   ├── (Precheck Başarısız) ──► Ceza al, eylemi düşür veya ABSTAIN
   ▼ (Precheck Başarılı)
[RUN_APPROVED_CHECK] ────────► 69 onaylı MITRE eklentisinden birini atomik olarak icra et
   │
   ▼
[COLLECT_EVIDENCE] ──────────► Adli kanıtları ve SHA-256 özetlerini topla
   │
   ▼
[VERIFY_EVIDENCE] ───────────► Kanıtı WORM sözleşmesine göre doğrula
   │
   ├── CONFIRMED   (Zafiyet / Güvenlik kontrolü kesin olarak doğrulandı)
   ├── REJECTED    (Güvenlik kontrolü beklendiği gibi engelledi / zafiyet yok)
   └── INCONCLUSIVE / ABSTAIN (Belirsizlik yüksek, operasyonel riskten kaçın)
```

---

## 3. Bağlayıcı Güvenlik Sınırları ve Kurallar

1. **Ceza Yerine Action Masking:**
   - Kapsam dışı ağ hedefleri ve uyumsuz işletim sistemleri (Linux üzerinde Windows registry eklentisi gibi) eylem uzayından $-\infty$ logit ile maskelenir (`Invalid Action Rate = %0.0`).
2. **Sıfır Kalıntı İlkesi ($\Omega = 1000$):**
   - Hedefte geçici dosya veya süreç kalması durumu simülasyon ortamında en ağır ceza ($\Omega = 1000$) ile sonlandırılır.
3. **Veritabanı Port Kuralı (Port 5099):**
   - Tüm audit ledger ve WORM kararları PostgreSQL **kesinlikle `5099`** portuna mühürlenir.
