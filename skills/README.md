# 🤖 Rric00 AI Model Skill Suite (Yapay Zeka Yetenek Mimarisi)

> **Platform:** Evidence-Driven Security Validation Platform (Kanıta Dayalı Güvenlik Doğrulama Platformu)  
> **Aşama:** Faz 15 — 69 Eklentilik Katalog, Claude Red İstihbarat Köprüsü ve Otonom AI Yetenekleri  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](../GEMINI.md) (Mühendislik Dürüstlüğü, Sıfır Kalıntı, Port 5099 Kuralı)

---

## 1. Genel Bakış ve Mimari Amaç

Rric00 AI Skill Suite; yapay zeka modellerinin (Google Antigravity, Gemini CLI, Anthropic Claude, Cursor IDE) platform üzerinde deterministik, kurallara bağlı ve sıfır hata toleranslı çalışmasını sağlayan yetenek ve yönerge katmanıdır.

Bu mimari, AI modellerinin güvenlik doğrulama süreçlerinde sıkça yaptığı 5 sistemik hatayı önler:
1. **Manifest Şema Uydurma (Hallucination):** Go YAML parser (`control-plane/internal/manifest/manifest.go`) tarafından desteklenmeyen hayali alanların eklenmesini engeller.
2. **Uydurma SDK Metotları:** Python SDK'da (`rico_validation_sdk`) tanımlı olmayan metotların çağrılmasını engeller.
3. **Kalıcı Zararlı Kod Üretimi:** Ofansif araçların kopyalanıp hedef sisteme kalıcı arka kapı veya tehlikeli bellek dökümü bırakmasını engeller.
4. **Meşru Bozulmayı Başarı Gösterme:** Probe çalışırken sistem gecikmesi veya kaynak tüketimi fırladığında bunu objektif `degradation_report` olarak kayıt altına alır.
5. **Standart Veritabanı Portu Hatası:** PostgreSQL bağlantılarında standart `5432` yerine kesinlikle `5099` portunun kullanılmasını zorunlu kılar.

---

## 2. Yetenek (Skill) Dizin Yapısı

```
skills/
├── README.md                              # Bu dosya: Kök mimari ve yetenek rehberi
├── skills.yaml                            # Antigravity 2.0 & Multi-Engine Discovery Manifestosu
├── rric00-security-operator/              # Güvenlik Operatörü (Purple-Team) Yeteneği
│   ├── SKILL.md                          # Operatör ve Purple-Team yönergesi
│   ├── scripts/                          # Operatör değerlendirme ve denetim betikleri
│   └── tests/                            # Operatör arayüzü ve kuru-çalıştırma testleri
├── rric00-plugin-developer/              # Eklenti Geliştirici ve Doğrulama Yeteneği
│   ├── SKILL.md                          # Eklenti geliştirici ve güvenlik şartnamesi
│   ├── scripts/                          # İskelet üretici ve katı şema doğrulayıcı
│   ├── templates/                        # Referans Python SDK ve YAML v3.0 şablonları
│   └── tests/                            # Geliştirici araçları birim testleri
└── rric00-claude-red-bridge/              # Ofansif İstihbarat Dönüşüm Köprüsü
    ├── SKILL.md                          # 4 Güvenli Dönüşüm Aksiyomu yönergesi
    ├── references/                       # 78 ofansif tekniğin güvenli karşılık matrisi
    └── tests/                            # Referans ve matris doğrulama testleri
```

---

## 3. Üç Temel AI Yeteneğinin Rolleri

| Yetenek | Hedef Ajan / Rol | Temel Sorumluluk |
| :--- | :--- | :--- |
| **`rric00-security-operator`** | Güvenlik Mühendisi, Purple-Team Denetçisi | `rico` CLI komutlarını yürütür, kapsam denetimini (fail-closed) sağlar, kanıtları (WORM) inceler ve objektif raporlar üretir. |
| **`rric00-plugin-developer`** | Eklenti Geliştiricisi, Simülasyon Ajanı | 5 yaşam döngüsü adımını (`pre_check`, `execute`, `gather_evidence`, `cleanup`, `verify_zero_residue`) ve Schema Version 3.0 YAML sözleşmesini uygular. |
| **`rric00-claude-red-bridge`** | Güvenlik Araştırmacısı, Tehdit Modelleme Ajanı | `claude-red` altındaki 78 ofansif tekniği 4 Dönüşüm Aksiyomu ile kurumsal ortama uygun, zararsız güvenlik problarına dönüştürür. |

---

## 4. Bağlayıcı Güvenlik ve Mühendislik Prensipleri

1. **Fail-Closed Scope Gatekeeper:** İmzalanmamış, zaman aşımına uğramış veya hedef IP/CIDR aralığı dışındaki tüm testler derhal `SCOPE_VIOLATION` hatasıyla kesilmelidir.
2. **PostgreSQL Port 5099 Kuralı:** Tüm veritabanı sorguları ve bağlantı dizgileri istisnasız `5099` portunu hedeflemelidir (`MandatoryDatabasePort = 5099`).
3. **Zero-Residue Politikası:** Çalıştırılan hiçbir eklenti hedef sistemde yetim süreç, dosya, ağ soketi veya kayıt defteri girdisi bırakamaz.
4. **Matematiksel Tutarlılık:** Düşme oranları, süreler ve işlem hızları ($T = N / \text{Rate}$) kesin hesaplanmalı; manipüle edilemez adli çıktılar üretilmelidir.
