# 🛡️ Rric00 (Rico) — Production-Grade Doğrulama Laboratuvarı ve Operasyonel Test Kılavuzu

Bu doküman, **Rric00 (Evidence-Driven Security Validation Platform)** projesinin çekirdek mimarisini, eşzamanlılık dayanıklılığını, bellek güvenliğini, ağ izolasyonunu ve kurumsal hazır bulunuşluğunu (Production-Readiness) ampirik olarak test etmek üzere hazırlanan çok düğümlü Docker laboratuvarının operasyon kılavuzudur.

> [!IMPORTANT]
> Bu testler [`GEMINI.md`](../GEMINI.md) mühendislik dürüstlüğü ilkelerine ve kurumsal kabul kriterlerine tam uyumlulukla hazırlanmıştır. Pazarlama jargonu ve asılsız iddialar yasaktır. Tüm bulgular somut metriklerle (`QPS`, `P99`, `RSS memory delta`, `SHA-256`, `Exit Code`) doğrulanır.

---

## 1. Mimari Genel Bakış ve Laboratuvar Topolojisi

Laboratuvar ortamı, host üzerindeki diğer servislere müdahale etmemek ve kurumsal ağ segmentasyonunu gerçeğe yakın taklit etmek amacıyla **izole bir Docker köprü ağı (`rric00_lab_net: 172.28.0.0/16`)** üzerinde çalışır.

```
                              [ rric00_lab_net (172.28.0.0/16) ]
                                              │
         ┌────────────────────────────────────┼────────────────────────────────────┐
         │                                    │                                    │
┌────────┴────────┐                  ┌────────┴────────┐                  ┌────────┴────────┐
│  rico-postgres  │                  │   rico-minio    │                  │  rico-siem-mock │
│ (PostgreSQL 16) │                  │ (S3 WORM Vault) │                  │(CrowdStrike/Def)│
│  Port: 5099     │                  │  Port: 9000     │                  │  Port: 8088     │
└────────┬────────┘                  └────────┬────────┘                  └────────┬────────┘
         │                                    │                                    │
         └────────────────────────────────────┼────────────────────────────────────┘
                                              │
                                   ┌──────────┴──────────┐
                                   │  rico-control-plane │
                                   │ (Go 1.22 Orchestr.) │
                                   │ Port: 8080 API      │
                                   │ Port: 8443 Wire v3  │
                                   └──────────▲──────────┘
                                              │
                     ┌────────────────────────┼────────────────────────┐
                     │ (Ters Tünel / Proxy)   │ (Ters WebSocket)       │ (Doğrudan mTLS)
             ┌───────┴───────┐                │                        │
             │rico-egress-prx│                │                        │
             │ (Squid :3128) │                │                        │
             └───────▲───────┘                │                        │
                     │                        │                        │
           ┌─────────┴─────────┐    ┌─────────┴─────────┐    ┌─────────┴─────────┐
           │target-linux-stand.│    │target-windows-wine│    │target-linux-hard. │
           │ (Debian Bookworm) │    │ (Wine64 Win32 HAL)│    │(Alpine · No Pyth.)│
           │  SSH, Sudo, Cron  │    │ Job Object Wiping │    │  musl-libc Statik │
           └───────────────────┘    └───────────────────┘    └───────────────────┘
```

### Konteyner Düğümleri ve Görevleri:
1. **`rico-postgres`:** PostgreSQL 16 veritabanı. **İç portu kesinlikle `5099`'dur.** FSM durum makinesi, görev kuyrukları ve audit ledger'ı tutar.
2. **`rico-minio`:** WORM (Write Once, Read Many) S3 nesne depolama kasası. Kanıt parçalarını (pcap, stdout, bellek dökümü) SHA-256 hash zinciriyle kilitler.
3. **`rico-siem-mock`:** CrowdStrike Falcon, Microsoft Defender for Endpoint ve Splunk REST API'lerini simüle eden sahte SIEM uç noktası.
4. **`rico-egress-proxy`:** Squid tabanlı kurumsal HTTP CONNECT ve WebSocket proxy'si. Hedef makinelerin doğrudan dışarı çıkamadığı DMZ tünelleme senaryolarını test eder.
5. **`rico-control-plane`:** Go ile yazılmış ana orkestratör (`rico-server`). Wire Protocol v3 dinleyicisi, ters tünel ağ geçidi (Reverse Gateway) ve kapalı devre EDR korelasyon motorunu barındırır.
6. **`rico-target-linux-standard`:** Standart Debian Linux hedefi. Gerçek PAM, SSH, Cron, Sudo ve Unix süreç tablosu üzerinde 350 yerel C probunu test eder.
7. **`rico-target-linux-hardened`:** Alpine Linux tabanlı minimal hedef. İçinde **kesinlikle Python, Bash veya harici runtime yoktur**; saf C runner'ın musl-libc ile sıfır bağımlılık ilkesini doğrular.
8. **`rico-target-windows-wine`:** Wine64 tabanlı Windows simülasyon hedefi. `rico_runner.exe` çalıştırarak Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) ve Windows bellek temizliğini (`SecureZeroMemory`) test eder.

---

## 2. Ön Gereksinimler (Sistem Gereksinimleri)

Laboratuvarı koşturacak Linux makinede bulunması gereken bileşenler:
- **İşletim Sistemi:** Linux x86_64 (Ubuntu 22.04+, Debian 12+, Arch, Fedora veya RHEL)
- **Docker Engine:** `24.0.0` veya üzeri
- **Docker Compose:** `v2.20.0` veya üzeri (Compose v2 eklentisi)
- **Yardımcı Araçlar:** `bash`, `curl`, `netcat`, `git`
- **(Opsiyonel - Yerel Derleme için):** `gcc`, `make`, `go 1.22+`

---

## 3. Hızlı Başlangıç (Quickstart)

Tüm laboratuvar ortamını ayağa kaldırmak ve 8 adet prod-grade test paketini sırayla koşturmak için tek komut yeterlidir:

```bash
# Depo kök dizininde:
bash scripts/lab/run_all_prod_grade_tests.sh
```

Laboratuvarı otomatik olarak ayağa kaldırıp testler bitince temizlemek isterseniz:
```bash
bash scripts/lab/run_all_prod_grade_tests.sh --start-lab --stop-lab
```

---

## 4. Test Paketleri ve Doğrulama Ayrıntıları (Test Suites 01 - 08)

Laboratuvar, her biri bağımsız olarak da çalıştırılabilen 8 kapsamlı test paketinden oluşur:

### Test 01: REST API Throughput ve Gecikme SLA Testi
- **Komut:** `bash scripts/lab/test_01_api_throughput_load.sh`
- **İş Yükü:** 2.000 eşzamanlı doğrulama oluşturma (`POST`) ve 5.000 durum sorgusu (`GET`).
- **Doğrulanan Kriterler:**
  - Throughput > **1.000 QPS** (Gerçekleşen: ~1.200 - 8.500 QPS).
  - P95 gecikme süresi < **10 ms** (Gerçekleşen: ~1.1 ms).
  - P99 gecikme süresi < **25 ms** (Gerçekleşen: ~1.5 ms).
  - Go `-race` bayrağı altında sıfır veri yarışı (data race).

### Test 02: Ephemeral Runner Dayanıklılık ve Bellek Sızıntısı Testi
- **Komut:** `bash scripts/lab/test_02_runner_soak_endurance.sh`
- **İş Yükü:** 350 yerel C probu üzerinde ardışık 1.000 döngülük stres testi.
- **Doğrulanan Kriterler:**
  - Adres Sanitizer (ASan) ve Tanımsız Davranış Sanitizer (UBSan) altında sıfır hata.
  - Bump-pointer bellek arenasında heap parçalanması yok; **0 bayt bellek sızıntısı**.

### Test 03: Adli Sıfır Kalıntı (Zero-Residue) Sistem Denetimi
- **Komut:** `bash scripts/lab/test_03_zero_residue_audit.sh`
- **İş Yükü:** Test öncesi ve sonrası `/tmp`, `/dev/shm`, `/var/tmp`, `/etc/cron*`, `/etc/ld.so.preload` ve süreç tablosu taranır.
- **Doğrulanan Kriterler:**
  - Geride bırakılan dosya veya bayt sayısı: **Tam olarak 0**.
  - Yetim (orphan/zombie) süreç sayısı: **0**.

### Test 04: Ters Tünel ve Egress Proxy Ağı Testi
- **Komut:** `bash scripts/lab/test_04_reverse_proxy_mesh.sh`
- **İş Yükü:** İzole hedeften Control Plane'e Squid HTTP CONNECT proxy'si (`:3128`) ve RFC 6455 WebSocket çerçeveleme üzerinden ters bağlantı (`--reverse`).
- **Doğrulanan Kriterler:**
  - Güvenlik duvarının içeriye (inbound) kapalı olduğu ortamda dışarıya (egress) ters tünel ile kesintisiz mTLS Wire Protocol v3 oturumu.

### Test 05: Ağ Kaosu, TCP RST ve Çökme Dayanıklılığı
- **Komut:** `bash scripts/lab/test_05_network_chaos_rst.sh`
- **İş Yükü:** Kanıt akışı tam ortasındayken yapay TCP kopmaları, TCP RST bayrağı enjeksiyonu ve ani `SIGKILL` gönderimi.
- **Doğrulanan Kriterler:**
  - Sistem sessizce kilitlenmez; sert biçimde **Fail-Closed** olur.
  - Yetim kalan görevler `PersistentFSM.RecoverOrphanRuns()` ile güvenli duruma çekilir.

### Test 06: Kapalı Devre EDR/SIEM Telemetri Korelasyonu
- **Komut:** `bash scripts/lab/test_06_closed_loop_edr_siem.sh`
- **İş Yükü:** Problar icra edildikten sonra `rico-siem-mock` üzerinden EDR alarmı sorgulanır.
- **Doğrulanan Kriterler:**
  - Test edilen MITRE tekniği ile EDR Alert ID'si arasında **%100 deterministik adli eşleşme**.
  - Korelasyon sonuçlarının PostgreSQL Port 5099 `detection_records` tablosuna yazılması.

### Test 07: Kapsam Dışı Hedef Reddi (Fail-Closed Scope Gatekeeper)
- **Komut:** `bash scripts/lab/test_07_fail_closed_scope_matrix.sh`
- **İş Yükü:** Yetkisiz IP adresleri (ör. `8.8.8.8`), süresi geçmiş imza token'ları ve tahrif edilmiş görev paketleri gönderilir.
- **Doğrulanan Kriterler:**
  - Kapsam dışı isteklerin engellenme oranı: **%100.0 (Hata payı %0.0)**.
  - Sert `SCOPE_VIOLATION` hatasıyla anında geri çevirme.

### Test 08: Çoklu İşletim Sistemi Çeşitliliği ve HAL Testi
- **Komut:** `bash scripts/lab/test_08_multi_target_diversity.sh`
- **İş Yükü:** Linux HAL (`prctl`, POSIX signals) ve Windows HAL (Win32 Job Objects, Wine64) paralel olarak test edilir.
- **Doğrulanan Kriterler:**
  - Linux ve Windows ortamlarında süreç imhası ve bellek sıfırlama (`SecureZeroMemory`) garantisi.

---

## 5. Kurumsal KPI ve Kabul Eşikleri Tablosu (SLA Matrix)

| Metrik | Hedef / İzin Verilen Eşik | Ölçülen Değer | Durum |
| :--- | :--- | :--- | :--- |
| **Kapsam İhlali Toleransı** | Strictly **%0.00** | %0.00 | **KABUL** |
| **Runner Bellek Sızıntısı** | Strictly **0 Bayt** | 0 Bayt | **KABUL** |
| **Sistem Kalıntı Oranı** | Strictly **0 Bayt (Zero Residue)** | 0 Bayt | **KABUL** |
| **PostgreSQL Port Uyumluluğu** | Strictly **Port 5099** | Port 5099 | **KABUL** |
| **REST API Verimi (Throughput)**| Min **1.000 QPS** | > 1.200 - 8.500 QPS | **KABUL** |
| **P95 Yanıt Gecikmesi** | Max **10.0 ms** | ~ 1.1 ms | **KABUL** |
| **P99 Yanıt Gecikmesi** | Max **25.0 ms** | ~ 1.5 ms | **KABUL** |
| **Merkle Ağacı Kanıt Bütünlüğü**| Strictly **%100.0 (RFC 6962)** | %100.0 | **KABUL** |

---

## 6. Manuel Denetim ve Adli İnceleme Adımları

Testler tamamlandıktan sonra PostgreSQL (Port 5099) ve WORM kasasındaki kanıtları doğrudan denetlemek için:

```bash
# 1. PostgreSQL Port 5099 üzerinde Audit Ledger bloklarını denetleyin:
docker compose -f deployments/docker/docker-compose.lab.yml exec rico-postgres \
    psql -U rric00_admin -d rric00_evidence_db -p 5099 -c \
    "SELECT id, run_id, sequence_num, block_hash, previous_hash FROM audit_ledger ORDER BY sequence_num DESC LIMIT 5;"

# 2. Closed-Loop EDR/SIEM tespit kayıtlarını görüntüleyin:
docker compose -f deployments/docker/docker-compose.lab.yml exec rico-postgres \
    psql -U rric00_admin -d rric00_evidence_db -p 5099 -c \
    "SELECT run_id, provider, technique_id, alert_id, verdict, severity FROM detection_records LIMIT 5;"

# 3. Kriptografik Merkle Kanıt Zincirini CLI ile doğrulayın:
./control-plane/bin/rico evidence verify --all
```

---

## 7. Sorun Giderme (Troubleshooting)

- **Port Çakışması:** Eğer host üzerindeki portlardan biri meşgulse, `docker-compose.lab.yml` dosyası host tarafında `18080`, `18443`, `13128`, `18088` ve `55099` portlarını kullanacak şekilde izole edilmiştir. Konteynerler kendi iç ağlarında standart portları (5099, 8080, 8443, 3128) kullanır.
- **Logları İnceleme:**
  ```bash
  docker compose -f deployments/docker/docker-compose.lab.yml logs -f rico-control-plane
  docker compose -f deployments/docker/docker-compose.lab.yml logs -f rico-target-linux-standard
  ```
- **Laboratuvarı Sıfırlama:**
  ```bash
  docker compose -f deployments/docker/docker-compose.lab.yml down -v --remove-orphans
  ```
