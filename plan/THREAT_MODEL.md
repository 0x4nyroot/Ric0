# 🛡️ Rric00 (Rico) — Tehdit Modeli ve Güvenlik Sınırları (Threat Model & Scope Enforcement)

> **Metodoloji:** STRIDE + MITRE ATT&CK Güven Sınırları (Trust Boundaries)  
> **Yaklaşım:** Red Team Saldırgan Perspektifi & Savunma Mühendisliği  
> **Temel İlke:** "Fail-Closed: Şüphe varsa veya kapsam doğrulanamıyorsa durdur"  
> **Dürüstlük ve Mühendislik Kuralları:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. Güven Sınırları ve Saldırı Yüzeyi (Trust Boundaries)

Rric00, kurumsal ağlarda güvenlik kontrollerini doğrulayan güçlü bir araç olduğundan, platformun kendisinin bir saldırı vektörüne (lateral movement atlama tahtası veya yetkisiz erişim aracı) dönüşmemesi hayati önem taşır:

```mermaid
flowchart TB
    subgraph Zone1 ["1. Yönetim & Operatör Bölgesi"]
        Operator["🧑‍💻 Operatör / Red Teamer"]
        AuthGateway["API Gateway<br/>(JWT & mTLS Yetkilendirme)"]
        Operator --> AuthGateway
    end

    subgraph Zone2 ["2. Control Plane & Güvenli Depolama"]
        ScopeEngine["Scope Gatekeeper<br/>(Fail-Closed Kapsam Denetimi)"]
        PostgresLedger[("PostgreSQL (Port 5099)<br/>WORM Kanıt Defteri")]
        AuthGateway --> ScopeEngine
        ScopeEngine <-->|"Defter Doğrulama"| PostgresLedger
    end

    subgraph UntrustedZone ["Ağ İletimi & Tehdit Hattı"]
        WireTunnel["Şifreli Taşıma Tüneli<br/>(ChaCha20-Poly1305 + Ed25519)"]
        Attacker["⚠️ MitM / Ağ Dinleyicisi<br/>(Replay & Tahrifat Saldırısı)"]
        Attacker -.-x|"Engellendi (AEAD & Anti-Replay)"| WireTunnel
        ScopeEngine ==> WireTunnel
    end

    subgraph Zone3 ["3. Hedef Sistem & Yürütme Bölgesi"]
        Runner["C Ephemeral Runner (Sandbox)"]
        TargetHost["Hedef Sistem / EDR Telemetrisi"]
        WireTunnel ==> Runner
        Runner --> TargetHost
    end
```

---

## 2. STRIDE Tehdit Analizi Matrisi

| Tehdit Kategorisi (STRIDE) | Olası Saldırı Senaryosu | Rric00 Savunma Mekanizması & Koruması |
| :--- | :--- | :--- |
| **Spoofing (Kimlik Sahteciliği)** | Saldırgan sahte bir Control Plane taklit ederek runner'a zararlı komut göndermeye çalışır. | **Ed25519 Görev İmzası:** Runner, Control Plane'in public anahtarı ile imzalanmamış hiçbir görevi kabul etmez ve hemen sonlanır. |
| **Tampering (Veri Tahrifatı)** | Ağ üzerindeki bir saldırgan görev parametrelerini veya toplanan kanıtı manipüle eder. | **AEAD Poly1305 + SHA-256 Zinciri:** Tüm paketler AEAD tag ile korunur; kanıtlar kriptografik özet zinciriyle PostgreSQL 5099 defterine yazılır. |
| **Repudiation (İnkar Edilebilirlik)** | Bir operatör kapsam dışı bir hedefi vurduğunu veya testi başlattığını reddeder. | **İmzalı Denetim Defteri (Audit Ledger):** Her operasyon operatör sertifikası, zaman damgası ve hedef CIDR bilgisi ile değiştirilemez şekilde loglanır. |
| **Information Disclosure (Bilgi İfşası)** | Hedef sistemden toplanan hassas konfigürasyon veya bellek kanıtı ağda sızdırılır. | **ChaCha20-Poly1305 Şifreleme:** Ağ trafiği uçtan uca şifrelidir; runner üzerinde geçici disk dosyası tutulmaz (`memfd_create`). |
| **Denial of Service (Servis Dışı Bırakma)** | Yoğun testler kurumsal hedef sistemin CPU'sunu tüketir veya ağı kilitler. | **Token Bucket Hız Sınırlayıcı & Watchdog:** Alt ağ başına eşzamanlılık kısıtı; her görev için kesin 30 saniye donanım/çekirdek alarm süresi (`alarm()`). |
| **Elevation of Privilege (Yetki Yükseltme)** | Kötü niyetli bir eklenti runner'ı kullanarak hedef sunucuda rootkit/persistence kurar. | **Zorunlu İdempotent Cleanup & Sandbox:** Yasaklı sistem çağrıları (seccomp filtresi), yetkisiz persistence kalıplarının reddi, test sonrası zorunlu temizlik. |

---

## 3. Fail-Closed Scope Gatekeeper (Kapsam Bekçisi)

Kapsam güvenliği, Rric00'nun kurumsal kurallara (Rules of Engagement - RoE) uyumunun garantisidir. Sistem bir hedefin kapsam içinde olduğundan %100 emin olamazsa testi **asla başlatmaz (Fail-Closed)**.

```mermaid
flowchart TD
    Req["Doğrulama İsteği Alındı<br/>(Target IP, Port, Time, PluginID)"] --> C1{"1. Hedef CIDR<br/>İçinde mi?"}
    
    C1 -->|"Hayır"| Reject1["🛑 REJECT: Kapsam Dışı IP<br/>(403 Forbidden)"]
    C1 -->|"Evet"| C2{"2. Kritik Kara<br/>Listede mi?"}
    
    C2 -->|"Evet"| Reject2["🛑 REJECT: Kritik Varlık!<br/>(Güvenlik Alarmı)"]
    C2 -->|"Hayır"| C3{"3. Zaman Penceresi<br/>Geçerli mi?"}
    
    C3 -->|"Hayır"| Reject3["🛑 REJECT: Zaman Dışı<br/>(Bakım Penceresi)"]
    C3 -->|"Evet"| C4{"4. Ed25519 İmzası<br/>Doğrulandı mı?"}
    
    C4 -->|"Hayır"| Reject4["🛑 REJECT: Yetkisiz İstek<br/>(İmza Hatası)"]
    C4 -->|"Evet"| SignToken["✅ ONAYLANDI: Token Üret<br/>(Görev Kuyruğa Alındı)"]
```

### Kapsam Sözleşmesi ve JSON Şeması
```json
{
  "scope_id": "scope-corp-prod-datacenter-v3",
  "workspace_id": "ws-security-validation-2026",
  "allowed_cidrs": [
    "10.200.10.0/24",
    "10.200.20.0/24"
  ],
  "blacklisted_ips": [
    "10.200.10.1",   // Default Gateway
    "10.200.10.5",   // Primary Domain Controller
    "10.200.10.6"    // HSM & PKI Root Server
  ],
  "time_window": {
    "start_iso": "2026-10-09T09:00:00Z",
    "end_iso": "2026-10-09T18:00:00Z",
    "timezone": "UTC"
  },
  "max_concurrency_per_target": 1,
  "signing_public_key": "MCowBQYDK2VwAyEA9fX..."
}
```

---

## 4. Kalıntısızlık Güvencesi (Zero Residual Verification)

Kurumsal kırmızı takım testlerinde sistem üzerinde unutulan tek bir dosya veya servis bile büyük bir denetim bulgusudur. Rric00 şu teknik tedbirlerle sıfır kalıntıyı garanti eder:
1. **İkili Süreç Takibi:** Yürütülen her alt sürecin PID'si runner tarafından takip edilir; test tamamlandığında süreç hayatta kalmışsa `SIGTERM` ve 500 ms sonra `SIGKILL` gönderilir.
2. **Bellek Sıfırlama (`secure_wipe`):** Tüm geçici tamponlar ve anahtarlar işletim sistemine iade edilmeden önce RAM üzerinde sıfırlanır.
3. **Kalıntı Denetim Defteri:** Eklentinin tamamlanmasının ardından hedef makinenin `/tmp`, `/dev/shm` dizinleri ve süreç tablosu denetlenerek hiçbir artık kalmadığı Control Plane'e raporlanır.
