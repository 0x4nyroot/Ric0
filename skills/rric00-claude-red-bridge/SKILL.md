---
name: rric00-claude-red-bridge
description: "Offensive intelligence bridge skill for transforming claude-red tradecraft into enterprise safe validation probes adhering to the 4 Safety Axioms and GEMINI.md."
---

# 🌉 Rric00 Claude Red Bridge (Ofansif İstihbarat Dönüşüm Köprüsü)

> **Platform:** Evidence-Driven Security Validation Platform (Kanıta Dayalı Güvenlik Doğrulama Platformu)  
> **Rol:** Güvenlik Araştırmacısı, Tehdit Modelleme ve Ofansif Dönüşüm Ajanı  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](../../GEMINI.md) (Mühendislik Dürüstlüğü, Sıfır Kalıntı, 4 Dönüşüm Aksiyomu)

---

## 1. Köprü Kimliği ve Misyonu

`rric00-claude-red-bridge`, kırmızı takım (red team) bilgi tabanında bulunan saldırgan teknikler ile kurumsal savunma kontrollerini ampirik olarak test eden Rric00 platformu arasında güvenli bir çevirici (bridge) görevi görür.

Geleneksel kırmızı takım araçları (`claude-red` kütüphanesindeki 78 adet ofansif yetenek; Active Directory, Yetki Yükseltme, Container/K8s, Bulut, Savunma Atlama, Kalıcılık, Yanal Hareket, C2 ve Sızıntı); hedef sistemde kalıcılık sağlamak, kimlik bilgilerini çalmak veya savunma yazılımlarını körleştirmek üzere tasarlanmıştır.

Bu yetenek, AI modellerine ve güvenlik mühendislerine ofansif saldırı tekniklerini **4 Güvenli Dönüşüm Aksiyomu** çerçevesinde zararsız, deterministik, adli kanıt üreten ve geride sıfır kalıntı bırakan kurumsal doğrulama problarına dönüştürme yönergelerini sunar.

---

## 2. 4 Güvenli Dönüşüm Aksiyomu (The 4 Safety Axioms)

Tüm ofansif tekniklerin Rric00 eklentisine dönüştürülmesinde aşağıdaki 4 aksiyom koşulsuz ve istisnasız uygulanır:

```
  ┌─────────────────────────────────────────────────────────────┐
  │                 4 GÜVENLİ DÖNÜŞÜM AKSİYOMU                  │
  ├─────────────────────────────────────────────────────────────┤
  │ 1. Hak/Kural Denetimi       (İstismar / Exploit YASAK)       │
  │ 2. Kriptografik Kanarya     (Parola / Bilet Dökümü YASAK)   │
  │ 3. Milisaniyelik Rollback   (Kalıcı Arka Kapı YASAK)        │
  │ 4. Sınırlı Prob & TCP RST   (DoS / Ağ Tünelleme YASAK)       │
  └─────────────────────────────────────────────────────────────┘
```

### Aksiyom 1: İstismar Yerine Hak/Kural Denetimi (Inspection over Exploitation)
- **Ofansif Davranış:** Hedefe bellek taşması (buffer overflow), çekirdek yarış durumu (kernel race condition), ROP zinciri veya istismar yükü (shellcode/payload) göndererek süreç ele geçirme.
- **Rric00 Güvenli Dönüşümü:** Hedef sistemde istismar icra edilmez. Bunun yerine hedef işletim sisteminin yama düzeyi, çekirdek parametreleri (`sysctl`), dosya DACL izinleri, SUID bitleri, Linux Capabilities (`CapEff`/`CapAmb`) veya Windows UAC bütünlük seviyesi salt-okunur (read-only) olarak denetlenir.
- **Kanıt Modeli:** Güvenlik açığının varlığı, sistemin yapılandırma zayıflığı üzerinden kriptografik olarak kanıtlanır; sistem kararsızlaştırılmaz.

### Aksiyom 2: Parola Çalma Yerine Kriptografik Kanarya (Canary over Credential Stealing)
- **Ofansif Davranış:** `lsass.exe` bellek dökümü alma (`MiniDumpWriteDump`), SAM ve NTDS.dit kayıt defteri dökümü, DCSync veya bilet çalma yoluyla gerçek kullanıcı parolalarını elde etme.
- **Rric00 Güvenli Dönüşümü (0-Bayt İlkesi):** Gerçek parolalar veya bellek blokları **asla diske dökülmez (`0 byte .dmp`)**. Yalnızca süreç tanıtıcı erişim yetkisi (`PROCESS_VM_READ` veya `PROCESS_QUERY_INFORMATION`) denetlenir ve tanıtıcı anında kapatılır. Kerberoasting veya AS-REP Roasting testlerinde yalnızca tek bir sentetik test SPN sorgulanır ($N=1$); dönen biletin SHA-256 özeti RAM'de hesaplanır ve bellek tamponu `explicit_bzero` / `SecureZeroMemory` ile anında sıfırlanır.
- **Kanıt Modeli:** Parola metni yerine bilet isteğinin SHA-256 hash özeti ve tanıtıcı erişim sonucu WORM kanıt defterine yazılır.

### Aksiyom 3: Kalıcılık Yerine Milisaniyelik Rollback (Ephemeral Rollback over Persistence)
- **Ofansif Davranış:** Hedefte kalıcı kalmak için servis (`systemd` / Windows Service), zamanlanmış görev (`cron` / `schtasks`), kayıt defteri Run key (`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`) veya WMI event subscription oluşturup arkada bırakmak.
- **Rric00 Güvenli Dönüşümü:** Kalıcı hiçbir arka kapı bırakılamaz. İki katmanlı geri alma kancası (`self.cleanup_coordinator.register_hook`) kullanılarak volatile/geçici dizinde sentetik bir kanarya oluşturulur, EDR/SIEM telemetrisi tetiklenir ve saniyeler (veya milisaniyeler) içinde temizlenerek sistem eski haline döndürülür.
- **Kanıt Modeli:** `system_residue_detected == False` ve `cleanup_success == True` doğrulaması zorunludur.

### Aksiyom 4: DoS Yerine Sınırlı Prob & TCP RST (Bounded Probe over Disruption)
- **Ofansif Davranış:** Hedef ağı kaba kuvvet (brute-force) ile taramak, binlerce DNS sorgusuyla tünel açmak, bant genişliğini tüketmek veya ağ servislerini çökertmek.
- **Rric00 Güvenli Dönüşümü:** Ağ tünelleme ve port taramaları kesin matematiksel tavanlarla sınırlandırılır:
  - Port taramalarında hedef port adedi katı olarak sınırlandırılır ($N \le 5$).
  - DNS tünelleme telemetri probunda sorgu adedi sabit $N=3$ tavanı ile sınırlıdır.
  - Yanal hareket problarında (RDP Port 3389, SMB Port 445, SSH Port 22) sentetik TCP SYN/ACK el sıkışması sonrası anında **TCP RST** paketi basılarak oturum sonlandırılır.
  - Sızıntı (Exfiltration) testlerinde gerçek veri yerine 32 baytlık statik `RICO_EVIDENCE_CANARY` yükü kullanılır.
- **Kanıt Modeli:** Ağ RTT gecikmesi, açılan/kapatılan soket durumu ve üretilen paket sayısı adli kanıt zarfına kaydedilir.
