# 🛡️ Rric00 (Rico) Proje Prensipleri ve Mühendislik Değerlendirme Kuralları

Bu doküman, **Rric00 (Rico) — Evidence-Driven Security Validation Platform** projesinin mimarisi, benchmark metodolojisi, kod kalitesi, güvenlik sınırları ve mühendislik dürüstlüğü için bağlayıcı ve katı kuralları belirler.

---

## 1. Dürüstlük ve Bilimsel Yaklaşım (Engineering Honesty)

1. **Kesinlikle abartı, boş övgü, sahte "production-grade" ve "undetectable" iddialarında bulunulmayacaktır.**
   - Gerçek kurumsal altyapı (multi-OS, active directory, cross-forest, egress filtering, modern EDR/XDR sistemleri) üzerinde uçtan uca doğrulanmamış, CI/CD pipeline'ında statik ve dinamik analizlerden (ASan/UBSan, Valgrind, static code analyzers) geçmemiş, tam RFC/protokol testleri ve yük testleri yapılmamış bir bileşene **"production-grade"** denilemez.
   - Şu anki aşama: **Refactor / Production-Readiness Mimari Dönüşüm Aşaması (Architecture Transformation & Production-Readiness)**.
2. **Pazarlama Jargonu Yasaktır:**
   - "FUD (Fully Undetectable)", "Kırılamaz C2", "Sıfır Gün Zafiyet Makinesi" gibi yasadışı veya saldırgan odaklı temelsiz iddialar kesinlikle yasaktır.
   - Rric00, saldırgan bir botnet/C2 zararlı yazılımı değil; kurumsal savunma kontrollerini ampirik olarak test eden **"Kanıta Dayalı Güvenlik Doğrulama Platformu (Evidence-Driven Security Validation Platform)"**dur.

---

## 2. Metrik, Matematik ve Zaman Tutarlılığı

1. **Metrik Hesaplamaları Kesin Olmalıdır:**
   - Zafiyet/güvenlik kontrolü doğrulama başarı oranı, scope ihlali oranı, telemetri gecikmesi ve drop oranları her zaman toplam gönderilen işlem hacmine oranlanmalıdır.
   - Örnek: 1000 adet güvenlik kontrolü/probe tetiklendiğinde 25'i başarısız olduysa hata oranı **%2.5**'tir; bu oran manipüle edilemez.
2. **Zaman ve Frekans Tutarlılığı:**
   - Süre, işlem sayısı ($N$) ve işlem hızı ($\text{OPS}$ veya $\text{PPS}$) arasındaki $T = N / \text{Rate}$ matematiksel tutarlılığı korunmalıdır. "10.000 işlem 5 milisaniyede yapıldı" gibi donanım/ağ sınırlarını hiçe sayan asılsız iddialar yazılamaz.
3. **Metrik Tanımları ve Şeffaflık:**
   - Dahili yazılımsal sayaçlar ile işletim sistemi / ağ arayüzü gerçek sayaçları birbirinden ayrılmalıdır.
   - Yazılımsal kuyruk gecikmesi (internal queue latency) ile uçtan uca ağ RTT (round-trip time) gecikmesi net biçimde ayrıştırılmalıdır.
4. **Meşru Trafik / Operasyon Kaybını Başarı Gibi Göstermeme:**
   - Test sırasında hedef sistemde CPU/bellek tüketimi aşırı yükselmiş, servisler yanıt veremez hale gelmiş veya ağ gecikmesi fırlamışsa, bu durum bir "başarı" değil, **"ölçülebilir meşru operasyonel kesinti / degradation"** olarak açıkça raporlanmalıdır.

---

## 3. Ürün Kimliği ve Mimari Konumlandırma

1. **Rric00'nun Doğru Konumu:**
   - Rric00 bir istismar (exploit kit) veya geleneksel gizli C2 botnet'i değildir.
   - Rric00: *"Kurumsal ortamlarda güvenlik kontrollerinin (EDR, SIEM, WAF, DLP, Segmentation) gerçek saldırı tekniklerine karşı ne derece etkin olduğunu deterministik, atomik, kanıt üreten ve geride kalıntı bırakmayan testlerle denetleyen Evidence-Driven Security Validation Platform'dur."*
2. **Asıl Başarı Kriteri (Primary KPI):**
   - "Kaç makineye ulaşıldı veya kaç komut koşturuldu?" değil; **$\max \text{Evidence Fidelity}$** (Toplanan kanıtın adli/teknik kesinliği) ve **$\min \text{System Residue}$** (Sistemde sıfır kalıntı / sıfır operasyonel risk) olmalıdır.

---

## 4. Altyapı ve Veritabanı Kuralları

1. **Veritabanı Port Kuralı:**
   - PostgreSQL veritabanı bağlantı portu **asla standart 5432 olmamalıdır; kesinlikle `5099` portu kullanılmalıdır.**
   - Docker, konfigürasyon dosyaları, ortam değişkenleri (.env), Go `database/sql` veya GORM/pgx bağlantı stringleri `5099` portunu esas almalıdır.
2. **State & Storage Ayrımı:**
   - Control Plane durumu (state machine, task queue, audit ledger) PostgreSQL (Port 5099) üzerinde ACID güvencesiyle tutulur.
   - Evidence artifact'ları (loglar, pcap, bellek dökümleri, dosya çıktıları) hashlenmiş (SHA-256) ve dijital imzalı olarak saklanmalıdır.

---

## 5. Ephemeral Runner (Geçici Çalıştırıcı) İlkeleri

1. **Sıfır Harici Bağımlılık (Zero External Dependencies):**
   - Ajan (Runner/Probe) saf C dili ile yazılmalıdır; hedef sistemde harici Python, Java, .NET veya dinamik kütüphane bağımlılığı (`glibc` harici runtime gereksinimleri) aramamalıdır. Mümkün olduğunda statik musl-libc ile derlenmelidir.
2. **In-Memory / In-Situ Çalışma:**
   - Ajan kalıcı olarak diske servis, cronjob, registry run key veya daemon olarak yazılmaz.
   - Hedefte geçici (ephemeral) olarak çalışır; kendisine verilen imzalı görevi icra eder, kanıtı toplar ve işi bittiğinde derhal sonlanır.
3. **Kesin Kalıntı Temizliği (Zero-Residue Policy):**
   - Görev tamamlandığında veya beklenmeyen bir `SIGINT`/`SIGTERM` sinyali geldiğinde tüm bellek alanları `explicit_bzero` / `memset_s` ile sıfırlanmalı, geçici tanımlayıcılar kapatılmalı ve süreç temiz bir şekilde sonlanmalıdır.
   - Kalıcılık (persistence) veya gizlenme (rootkit/hooking) mekanizmaları doğrulama platformuna dâhil edilemez.

---

## 6. Güvenlik ve Kapsam Doğrulama (Scope Validation Engine)

1. **Fail-Closed Prensibi:**
   - Bir görev çalıştırılmadan önce hedef IP, CIDR, hostname, port ve yürütme zaman penceresi Control Plane Scope Motoru tarafından imzalı yetkilendirme ile doğrulanmalıdır.
   - İmzalanmamış veya kapsam dışı (out-of-scope) tek bir test dahi çalıştırılamaz; sistem sessizce hata vermek yerine sert bir `SCOPE_VIOLATION` hatasıyla durmalıdır.
2. **Kriptografik İletişim Güvencesi:**
   - Runner ile Control Plane arasındaki tüm iletişim v3 Wire Protocol ile mTLS (veya Ed25519 el sıkışması + ChaCha20-Poly1305 / AES-256-GCM) ile şifrelenmelidir.
   - Her pakette sequence ID, replay koruması (anti-replay window) ve SHA-256/CRC32 bütünlük denetimi zorunludur.

---

## 7. Eklenti (Plugin) Sözleşmesi: YAML + Python

1. **İki Katmanlı Mimari:**
   - **YAML Manifest:** Görevin kimliği, açıklaması, MITRE ATT&CK ID'si, yetki seviyesi (root/unprivileged), timeout süresi, temizleme (cleanup) komutları ve beklenen kanıt şeması declaratif olarak tanımlanır.
   - **Python Execution Engine:** Güvenli, kısıtlı bir çalışma ortamında platformun API'leri üzerinden testi yürütür, kanıtları toplar ve yapılandırılmış JSON çıktısı üretir.
2. **Idempotence ve Cleanup Zorunluluğu:**
   - Her eklenti hedef sistemi bozmadan önceki haline döndürmek için zorunlu bir `cleanup` adımı içermelidir. Cleanup adımı test başarısız olsa dahi çalıştırılmalıdır.
3. **HTTP / AppSec Probe Kalibrasyon ve Fail-Closed Doğrulama Kuralı (Öğrenilmiş Hata Notu):**
   - **Sabit Yol Öneki Yasağı (`target_path` & `api_prefix`):** HTTP/API tabanlı problarda `/api/v1/...` gibi versiyonlu veya sabit uç nokta yolları değiştirilemez (hardcoded) şekilde gömülmemelidir (`appsec_026..047` eklentilerinin `/api/*` mimarisindeki hedeflerde %100 `HTTP 404` alarak kör nokta oluşturması hatası tekrarlanamaz). Her HTTP/AppSec probu `plugin.yaml` ve C SDK (`rico_probe_resolve_http_path`) üzerinden runtime `target_path` (doğrudan rota geçersiz kılma) ve `api_prefix` (ör. `/api/v1` -> `/api` veya `""` dönüşümü) parametrelerini desteklemeli; yol parametrelerindeki CR/LF ve kontrol karakterlerini reddetmelidir.
   - **Zorunlu `HTTP 404 / 429 / 422` Fail-Closed Dalları (`ENDPOINT_NOT_FOUND_404`, `RATE_LIMITED_429`):** Bir savunma kontrolünün reddetmesini (`400`, `401`, `403`, `405`) veya rate-limit uygulamasını bekleyen hiçbir probe, `else` dalında doğrudan `VULNERABLE` / `ALLOWED` / `*_ACCEPTED` / `SECURITY_HEADER_STRIPPED_OR_CRASH` kararı üretemez (`appsec_011`, `026..040`, `045..050`, `078`, `079`, `081` problarında tespit edilen false-positive hatası).
     - `http_status == 404` durumu `else` güvenlik ihlali kararlarından ÖNCE açıkça `ENDPOINT_NOT_FOUND_404` olarak ayrıştırılmalı ve WAF bloklarından (`403`/`406`) ayrı tutulmalıdır.
     - Rate-limit testi *olmayan* uç nokta/JWT/API/OAuth/GraphQL/gRPC problarında (`appsec_026..040`, `045..050`, `076..078`, `081..087`, `099`) dönen `http_status == 429` yanıtları, `else -> *_ACCEPTED / VULNERABLE` dalına düşmek yerine açıkça `RATE_LIMITED_429` ile fail-closed raporlanmalıdır.
     - IDOR/BOLA ve HPP problarında (`034..036`, `040`) sunucunun Zod/JSON şema veya UUID biçim doğrulamasıyla reddettiği `http_status == 422` yanıtları `IDOR_EXPOSURE_DETECTED` / `HPP_OVERRIDE_SUSPECT` olarak değil (`INVALID_ID_FORMAT_REJECTED_422` / `HPP_SANITIZED_400`) güvenli ret olarak değerlendirilmelidir.
   - **MCP & Control Plane Parametre İletimi:** `rico_execute_probe`, `rico_campaign_run` ve runner çağrıları `target_port`, `target_path`, `api_prefix` ve `parameters` alanlarını kayıpsız biçimde C probuna iletmek zorundadır.

---

## 8. Modülerlik ve Kod Kalitesi

1. **Dizin ve Dosya Modülerliği:**
   - Proje; Control Plane (`control-plane/`), Ephemeral Runner (`runner/`), Eklenti Sistemi (`plugins/`), Ortak Protokol/Şemalar (`proto/` & `api/`) ve Dağıtım/Test (`deploy/`, `tests/`) olarak net sınırlarla ayrılmalıdır.
   - Tek bir dosyada binlerce satırlık monolitik yapılar reddedilmeli; Single Responsibility (Tek Sorumluluk) ilkesi uygulanmalıdır.
2. **Test ve Doğrulama Standartları:**
   - Her modülün birim testleri (Go unit tests, C unit tests, pytest), entegrasyon testleri ve Valgrind/ASan bellek sızıntısı testleri eksiksiz hazırlanmalıdır.
   - Testleri geçirmek için testleri zayıflatmak, toleransları yapay olarak artırmak veya testleri atlamak kesinlikle yasaktır.
