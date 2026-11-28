# 🛡️ Rric00 (Rico) — Kullanım Kılavuzu & Komut Referansı
> **Evidence-Driven Security Validation Platform**  
> Bu doküman, Rric00 platformunun mimarisini, kurulumunu, CLI/Server komutlarını ve uçtan uca güvenlik testlerinin nasıl yürütüleceğini sıfırdan en ileri seviyeye kadar açıklar.

---

## 📌 İçindekiler
1. [Mimari Genel Bakış](#1-mimari-genel-bakış)
2. [Sistem Gereksinimleri ve Derleme](#2-sistem-gereksinimleri-ve-derleme)
3. [Veritabanı Kurulumu (Port 5099 Kuralı)](#3-veritabanı-kurulumu-port-5099-kuralı)
4. [Control Plane Başlatma (Master / Standalone / Slave)](#4-control-plane-başlatma)
5. [Yetkilendirme ve Kapsam Motoru (`rico scope`)](#5-yetkilendirme-ve-kapsam-motoru-rico-scope)
6. [Eklenti Kataloğu & Öneri Motoru (`rico plugin` & `rico recommend`)](#6-eklenti-kataloğu--öneri-motoru)
7. [Güvenlik Testlerini Çalıştırma (`rico test`)](#7-güvenlik-testlerini-çalıştırma-rico-test)
8. [C Ephemeral Runner ile Doğrudan Bellek İçi Test (`rico-runner`)](#8-c-ephemeral-runner-ile-doğrudan-bellek-içi-test)
9. [Web & Backend API Güvenlik Testleri (AppSec Probları)](#9-web--backend-api-güvenlik-testleri-appsec)
10. [Çok Hedefli Doğrulama Kampanyaları (`rico campaign`)](#10-çok-hedefli-doğrulama-kampanyaları-rico-campaign)
11. [WORM Adli Kanıt Denetimi (`rico evidence`)](#11-worm-adli-kanıt-denetimi-rico-evidence)
12. [EDR / SIEM Kapalı Çevrim Doğrulama (`rico detection`)](#12-edr--siem-kapalı-çevrim-doğrulama-rico-detection)
13. [Dağıtık Kümeleme & mTLS PKI (`rico cluster` & `rico slave`)](#13-dağıtık-kümeleme--mtls-pki)
14. [Model Context Protocol (MCP) Entegrasyonu (`rico mcp`)](#14-model-context-protocol-mcp-entegrasyonu)

---

## 1. Mimari Genel Bakış

Rric00, hedef sistemlerde kalıcı zararlı yazılım veya C2 botnet'i gibi çalışmak yerine, **kurumsal savunma kontrollerini (WAF, EDR, SIEM, DLP, Segmentasyon) deterministik, sıfır kalıntılı ve adli kanıt üreten testlerle denetleyen** bir güvenlik doğrulama platformudur.

Platform 3 temel bileşenden oluşur:
* **Control Plane (`rico-server` / `rico`):** Go ile yazılmış; iş kuyruğu, state machine, PostgreSQL (Port 5099), mTLS gRPC kümeleme ve REST/MCP API sunucusudur.
* **Ephemeral Runner (`rico-runner`):** Saf C dili ile yazılmış; hedefte bağımsız ve geçici çalışan, işi bittiğinde belleği `explicit_bzero` ile sıfırlayıp geride iz bırakmayan test çalıştırıcısıdır.
* **Eklenti Kütüphanesi (`plugins/`):** 725 adet MITRE ATT&CK ve AppSec web-backend doğrulama probunu barındıran bildirimsel (`plugin.yaml`) ve yürütülebilir saf C11 modülleridir.

---

## 2. Sistem Gereksinimleri ve Derleme

### Gereksinimler
* **İşletim Sistemi:** Linux (Ubuntu 22.04+ / Debian 12+) veya macOS
* **Derleyiciler:** `gcc` / `clang`, `make`, `musl-tools` (statik derlemeler için)
* **Diller:** Go 1.22+, Python 3.10+
* **Konteyner Altyapısı:** Docker ve Docker Compose (PostgreSQL 16 için)

### Projeyi Sıfırdan Derleme
Proje kök dizininde tek bir `make` komutu ile tüm bileşenleri derleyebilirsiniz:

```bash
# Tüm bileşenleri (server, runner, cli, mcp) derler ve bin/ altına koyar
make all
```

Derlenen ikili dosyalar `bin/` dizinine yerleştirilir:
* `bin/rico`: Birleşik operatör CLI aracı
* `bin/rico-server`: Control Plane orkestrasyon sunucusu
* `bin/rico-runner`: Saf C Ephemeral Runner probu
* `bin/rico-mcp`: Yapay zeka ajanları için Model Context Protocol (MCP) sunucusu

Birim ve entegrasyon testlerini çalıştırmak için:
```bash
# Go, C ve Python testlerini toplu çalıştırır
make test

# Runner C bellek sızıntısı ve AddressSanitizer (ASan) testleri
make test_runner_asan
```

---

## 3. Veritabanı Kurulumu (Port 5099 Kuralı)

> [!IMPORTANT]
> **Zorunlu Veritabanı Kuralı ([GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md)):**  
> PostgreSQL portu **asla standart 5432 olmamalıdır; kesinlikle `5099` portu kullanılmalıdır.** Tüm yapılandırmalar `5099` portuna sabitlenmiştir.

Rico CLI, Docker ortamını otomatik olarak yönetebilen yerleşik `db` komutlarına sahiptir:

```bash
# 1. PostgreSQL 16 veritabanı konteynerini Port 5099 üzerinde başlatır
./bin/rico db up

# 2. Veritabanı bağlantısını ve Port 5099 uygunluğunu kontrol eder
./bin/rico db status
# veya
./bin/rico db ping

# 3. Veritabanı şema göçlerini (migrations) uygular
./bin/rico db migrate

# Veritabanını durdurmak ve temizlemek için:
# ./bin/rico db down
```

---

## 4. Control Plane Başlatma

Control Plane (`rico server`), test görevlerini planlar, runner bağlantılarını yönetir ve kanıtları kaydeder.

### A) Standalone / Geliştirme Modu (Tek Makine)
Veritabanına bağlanarak veya hızlı test için bellekte (`--dev`) başlatılabilir:

```bash
# PostgreSQL (Port 5099) ile tam modda başlatma:
./bin/rico server start \
  --db-host 127.0.0.1 \
  --db-port 5099 \
  --db-user rric00_admin \
  --db-pass rric00_secure_pass \
  --db-name rric00_evidence_db \
  --http-addr :8080 \
  --wire-addr :8443

# Veritabanı olmadan hızlı geliştirme (dev) modu:
./bin/rico server start --dev --http-addr :8080 --wire-addr :8443
```

### B) Master Cluster Modu (Büyük Ölçekli Altyapılar İçin)
Merkezi Master sunucu, gRPC üzerinden Slave node'ları yönetir:
```bash
./bin/rico server start \
  --role master \
  --master-id master-01 \
  --grpc-addr :9443 \
  --http-addr :8080 \
  --wire-addr :8443 \
  --mtls-auto-gen-dir .rric00/pki
```

Sunucu açıldığında aşağıdaki arayüzleri dinler:
* `http://127.0.0.1:8080/healthz`: Sağlık kontrolü ve REST API
* `tcp://127.0.0.1:8443`: Wire Protocol v3 C Runner bağlantı portu
* `tcp://127.0.0.1:9443`: Slave Control Plane mTLS gRPC portu

---

## 5. Yetkilendirme ve Kapsam Motoru (`rico scope`)

> [!CAUTION]
> **Fail-Closed Prensibi:**  
> Kapsam dışındaki (out-of-scope) veya onaylanmamış IP/CIDR adreslerine hiçbir test çalıştırılamaz. Geçerli bir Ed25519 imzalı Scope olmadan yapılan istekler `SCOPE_VIOLATION` hatasıyla anında engellenir.

### Kapsam Tanımlama ve Yönetimi

```bash
# 1. Yeni bir hedef IP / CIDR aralığı için yetkili kapsam oluşturma
./bin/rico scope create \
  --name "Staging Web & API Scope" \
  --cidr "192.168.1.0/24,127.0.0.1/32" \
  --window-hours 72 \
  --org "Siber Güvenlik Ekibi"

# 2. Kayıtlı yetkili kapsamları listeleme
./bin/rico scope list

# 3. Master Ed25519 anahtarını veritabanı ile senkronize etme
./bin/rico scope sync-key

# 4. Acil Durum İptali (Emergency Revocation):
# Bir görevi veya hedefi anında durdurmak için token'ı iptal edin:
./bin/rico scope revoke --token <SCOPE_TOKEN_UUID>

# 5. İptal edilmiş (kara listedeki) token'ları listeleme
./bin/rico scope list-revocations
```

---

## 6. Eklenti Kataloğu & Öneri Motoru

Rric00, 725 adet saf C11 modül (375 MITRE ATT&CK + 350 Web Backend / AppSec probu) içerir. İhtiyacınız olan modülleri keşfetmek veya hedef ortama göre öneri almak için:

```bash
# 1. Kayıtlı tüm eklentileri listeleme
./bin/rico plugin list

# 2. Belirli bir eklenti manifest dosyasını (plugin.yaml) doğrulamak
./bin/rico plugin validate plugins/initial_access/t1190_waf_sql_injection/plugin.yaml

# 3. Hedef ortama göre akıllı prob önerisi alma (recommend)
# Örnek: Linux DMZ ortamında, yetkisiz (unprivileged) seviyede initial_access probları:
./bin/rico recommend \
  --os linux \
  --privilege unprivileged \
  --scenario linux_web_dmz \
  --tactic initial_access \
  --limit 5
```

---

## 7. Güvenlik Testlerini Çalıştırma (`rico test`)

Eklenti testleri, izole alt süreçlerde Python ve C SDK üzerinden atomik olarak yürütülür ve test bitiminde otomatik temizlik (`cleanup`) tetiklenir:

```bash
# Basit bir sistem bilgi toplama (T1082) testi
./bin/rico test run --plugin t1082

# JSON çıktısı ile süreç keşfi (T1057) testi
./bin/rico test run -p t1057 --json

# Parametre göndererek ağ yapılandırma denetimi (T1016)
./bin/rico test run -p t1016 --params '{"inspect_interfaces":true}'

# Zaman aşımı (timeout) belirterek test yürütme
./bin/rico test run -p t1082 --timeout 15
```

---

## 8. C Ephemeral Runner ile Doğrudan Bellek İçi Test

`rico-runner`, disk üzerinde iz bırakmadan doğrudan RAM üzerinde (in-memory) doğrulama probları çalıştırabilir.

### A) Yerel Doğrudan Yürütme Modu (Local In-Memory Execution)
```bash
# 1. Runner'ın kendi bellek ve arena testini çalıştırma
./bin/rico-runner --self-test

# 2. Yerleşik 725+ native C probu kataloğunu listeleme
./bin/rico-runner --catalog

# 3. Doğrudan yerel bir probu parametrelerle koşturma
./bin/rico-runner --probe plugin-mitre-t1082-sysinfo

# 4. CLI üzerinden runner çalıştırma
./bin/rico runner test
```

### B) Ağ Üzerinden Ajan Modu (Wire Protocol v3)
Ajan, Control Plane'e doğru yalnızca dışa doğru (egress) mTLS/Ed25519 tünel açar:
```bash
./bin/rico-runner \
  --server 127.0.0.1 \
  --port 8443 \
  --cp-key <CONTROL_PLANE_ED25519_HEX_KEY> \
  --timeout 60

# HTTP Proxy veya Kurumsal Egress arkasından çalıştırma:
./bin/rico-runner \
  --server 10.0.0.1 \
  --port 8443 \
  --proxy-host 192.168.1.254 \
  --proxy-port 8080 \
  --websocket
```

---

## 9. Web & Backend API Güvenlik Testleri (AppSec)

Web backend projelerinizin API ve güvenlik kontrollerini test etmek için 200 adet `appsec_*` probu kullanılır.

> [!TIP]
> **HTTP/AppSec Fail-Closed İlkesi ([GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md)):**  
> Problar sabit yollara bağımlı değildir (`target_path` ve `api_prefix` ile dinamik yönlendirilir). Hedef sunucunun `404 Not Found`, `429 Too Many Requests` veya Zod/şema hatası `422 Unprocessable Entity` döndürdüğü durumlar yanlış alarm (false positive) üretmez; fail-closed olarak ayrıştırılır.

### Örnek 1: Backend Login Rate-Limit Korumasını Test Etme
Geliştirdiğiniz backend'in kaba kuvvet saldırılarına karşı `429 Too Many Requests` üretip üretmediğini denetler:

```bash
./bin/rico-runner \
  --probe plugin-appsec-041-api_login_rate_limit \
  --params '{"target_host":"127.0.0.1","target_port":8080,"target_path":"/api/v1/auth/login"}'
```

### Örnek 2: Boş / Geçersiz JWT Bearer Token Denetimi
Backend uç noktasının boş token'ları `401 Unauthorized` ile reddettiğini doğrular:

```bash
./bin/rico-runner \
  --probe plugin-appsec-047-api_bearer_empty \
  --params '{"target_host":"127.0.0.1","target_port":8080,"target_path":"/api/v1/user/profile"}'
```

### Örnek 3: Hassas Dosya (.env / .git) İfşası Denetimi
Web sunucunuzun gizli konfigürasyon dosyalarını sızdırıp sızdırmadığını denetler:

```bash
./bin/rico-runner \
  --probe plugin-appsec-070-leak_env_file \
  --params '{"target_host":"127.0.0.1","target_port":8080}'
```

---

## 10. Çok Hedefli Doğrulama Kampanyaları (`rico campaign`)

Birden fazla hedef ve aşamayı kapsayan kurumsal test kampanyaları yürütmek için:

```bash
# 1. Yeni bir doğrulama kampanyası oluşturma
./bin/rico campaign create \
  --name "Q4 Production Perimeter Audit" \
  --profile "Enterprise ATT&CK"

# 2. Mevcut kampanyaları listeleme
./bin/rico campaign list

# 3. Kampanyanın gerçek zamanlı durumunu izleme
./bin/rico campaign status --id <CAMPAIGN_UUID>

# 4. MITRE ATT&CK teknik kapsam matrisini üretme
./bin/rico campaign matrix --id <CAMPAIGN_UUID>
```

---

## 11. WORM Adli Kanıt Denetimi (`rico evidence`)

Toplanan her test sonucu, adli geçerliliğe sahip (WORM - Write Once Read Many) bir kanıt nesnesi olarak SHA-256 hash'i ve Merkle Tree bütünlük kanıtıyla saklanır.

```bash
# 1. Kaydedilen adli kanıtları listeleme
./bin/rico evidence list

# 2. Belirli bir kanıt paketini indirme
./bin/rico evidence get <ARTIFACT_ID> --out /tmp/evidence_artifact.bin

# 3. Kanıt paketinin hash bütünlüğünü doğrulama (tamper check)
./bin/rico evidence verify <ARTIFACT_ID>

# 4. Kriptografik Merkle Tree adli denetim dosyasını (dossier) dışa aktarma
./bin/rico evidence export <RUN_ID> --out audit_dossier.json

# 5. Dışa aktarılan dosyayı veritabanı olmadan offline doğrulamak
./bin/rico evidence verify-proof audit_dossier.json
```

---

## 12. EDR / SIEM Kapalı Çevrim Doğrulama (`rico detection`)

Bir test çalıştırıldıktan sonra, CrowdStrike Falcon, Microsoft Defender, Splunk veya Wazuh gibi güvenlik ürünlerinin bu eylemi yakalayıp yakalamadığını otomatik denetler:

```bash
# 1. EDR/SIEM API bağlantısını ve kimlik bilgilerini test etme
./bin/rico detection ping --source wazuh

# 2. Çalıştırılan bir test için SIEM/EDR telemetri korelasyonunu tetikleme
./bin/rico detection correlate --run-id <RUN_UUID> --source wazuh

# 3. Yakalanan tespitleri ve savunma sonucunu (BLOCKED / DETECTED / MISSED) inceleme
./bin/rico detection list --run-id <RUN_UUID>
```

---

## 13. Dağıtık Kümeleme & mTLS PKI (`rico cluster` & `rico slave`)

Farklı ağ bölgelerinde (DMZ, Cloud, On-Prem) bulunan hedefleri test etmek için Master/Slave mimarisi kullanılır.

### A) PKI ve Sertifika Yönetimi
```bash
# 1. Küme Kök CA (Certificate Authority) oluşturma ve mTLS sertifikalarını üretme
./bin/rico cluster pki --out-dir .rric00/pki --domain cluster.rico.internal

# 2. Yeni bir müşteri/bölge için otomatik çalışma alanı ve sertifika paketi oluşturma
./bin/rico cluster onboard --org "Finans Envanteri" --zone "dmz-banking"
```

### B) Bölgesel Slave Node Başlatma
Slave node, Master sunucuya mTLS ile bağlanır ve yerel ağındaki C Runner'ları yönetir:
```bash
./bin/rico slave start \
  --master-addr 10.0.0.1:9443 \
  --zone "dmz-banking" \
  --region "eu-central-1" \
  --wire-addr :8443 \
  --mtls-ca .rric00/pki/ca.pem \
  --mtls-cert .rric00/pki/slave.pem \
  --mtls-key .rric00/pki/slave-key.pem
```

---

## 14. Model Context Protocol (MCP) Entegrasyonu (`rico mcp`)

Rric00, yapay zeka ajanlarının (Claude Desktop, Cursor, Gemini CLI) platformu doğrudan bir güvenlik analisti gibi yönetebilmesi için yerel bir MCP sunucusu sunar:

```bash
# MCP sunucusunu standart I/O (stdio) üzerinden başlatma
./bin/rico mcp run

# Belirli bir port üzerinden TCP/SSE modunda dinleme:
./bin/rico mcp run --addr :9090
```

### Claude Desktop / Ajan Konfigürasyon Örneği (`claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "rico": {
      "command": "/home/mehmet/Rric00/bin/rico-mcp",
      "args": ["run"]
    }
  }
}
```

---

## 💡 Hızlı İpuçları & Sık Karşılaşılan Sorunlar

* **Veritabanı Bağlantı Hatası:** Portun `5099` olduğundan emin olun (`./bin/rico db ping`). Asla 5432 kullanmayın.
* **Scope Hatası (`SCOPE_VIOLATION`):** Test etmek istediğiniz IP veya subnet'i `./bin/rico scope create` ile yetkilendirdiğinizden emin olun.
* **Bellek Sızıntısı Analizi:** Runner testlerinde bellek izolasyonunu teyit etmek için `make test_runner_asan` komutunu çalıştırın.
* **Yardım Alma:** Herhangi bir alt komutun detaylı bayraklarını görmek için sonuna `--help` ekleyin (ör. `./bin/rico runner start --help`).
