-- Rric00 Evidence-Driven Security Validation Platform
-- PostgreSQL 16+ Database Migration (Strict Port: 5099)
-- Migration: 012_phase18_parti4_lab_validation_report.up.sql
-- Persists the Parti 4 (85 Pure C11 MITRE ATT&CK Probes) MCP Lab Validation Report into PostgreSQL Port 5099.

BEGIN;

CREATE TABLE IF NOT EXISTS public.validation_reports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    report_slug VARCHAR(128) NOT NULL UNIQUE,
    title VARCHAR(255) NOT NULL,
    batch_name VARCHAR(64) NOT NULL,
    total_plugins_tested INTEGER NOT NULL,
    total_runs_persisted INTEGER NOT NULL,
    succeeded_runs INTEGER NOT NULL,
    failed_runs INTEGER NOT NULL,
    cleanup_verified BOOLEAN NOT NULL DEFAULT true,
    db_port INTEGER NOT NULL DEFAULT 5099 CHECK (db_port = 5099),
    summary_metrics JSONB NOT NULL,
    report_markdown TEXT NOT NULL,
    sha256_digest CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO public.validation_reports (
    id, report_slug, title, batch_name,
    total_plugins_tested, total_runs_persisted, succeeded_runs, failed_runs,
    cleanup_verified, db_port, summary_metrics, report_markdown, sha256_digest, created_at
) VALUES (
    '00000000-0000-0000-0000-000000000485',
    'parti-4-batch4-mcp-lab-validation-report',
    'Rric00 Parti 4 (85 Pure C11 MITRE ATT&CK Probes) MCP Lab Validation & Database Report',
    'Parti 4 (Batch 4)',
    85,
    171,
    171,
    0,
    true,
    5099,
    $json${"report_id": "parti-4-batch4-mcp-lab-validation-2026-11-14", "database_port": 5099, "total_compiled_c_probes": 375, "parti4_new_c_probes": 85, "campaigns_executed": ["6d644bcf-6788-4041-aae0-1f4a27069641", "22586ed9-d22e-463d-9078-404c83ff5627", "c5a55fd6-75f0-4b50-a9ad-accfb4b7b077", "3d16ba31-9969-458d-8b4f-bf151acaa0dd", "f5a3353a-ceb6-4d00-90d0-fb602ff4fe40"], "total_parti4_validation_runs": 171, "succeeded_runs": 171, "failed_runs": 0, "cleanup_verified_rate": 1.0, "system_residue_detected": false, "cross_container_executions": 30, "sha256_report_digest": "08a34f4cfe423e1be3941ba2da323f01a4356bd99ad3f9d2b531bf853d2a533e"}$json$::jsonb,
    $md$# Rric00 (Rico) — Parti 4 (Batch 4: 85 Saf C11 MITRE ATT&CK Eklentisi) MCP Lab Doğrulama ve Veritabanı Kayıt Raporu

- **Rapor Tarihi:** `2026-11-14`
- **Mimari Aşama:** Refactor / Production-Readiness Mimari Dönüşüm Aşaması (Architecture Transformation & Production-Readiness)
- **Doğrulama Motoru:** `./bin/rico-mcp` (JSON-RPC 2.0 Stdio MCP Sunucusu) & `./bin/rico-runner` (Statik Saf C11 Ephemeral Runner)
- **Veritabanı:** PostgreSQL 16 (`127.0.0.1:5099`, Veritabanı: `rric00_evidence_db` — `GEMINI.md` Madde 4.1 uyarınca kesinlikle Port `5099`)
- **Toplam Derlenen Saf C11 Probe Sayısı:** `375` (`275` MITRE ATT&CK + `100` AppSec)
- **Bu Oturumda Doğrulanan Yeni Parti 4 (Batch 4) Probe Sayısı:** `85 / 85` (`%100.0` başarı, `%0.0` hata)

---

## 1. Mühendislik Dürüstlüğü ve Matematiksel Tutarlılık Özeti (`GEMINI.md` Madde 1 & 2)

| Metrik | Ölçülen Ampirik Değer | Matematiksel Bağıntı / Açıklama |
| :--- | :--- | :--- |
| **Parti 4 Eklenti Kapsamı ($N_{\text{plugin}}$)** | `85` saf C11 eklentisi | `T1558.001` .. `T1578.003` (7 MITRE taktiği) |
| **MCP Kampanya İcraları ($N_{\text{runs}}$)** | `171` (`85` çoklu lab hedefi + `85` master kampanya + `1` tekil test) | $85 + 85 + 1 = 171$ (`validation_runs` tablosu) |
| **Başarılı İcra Oranı** | `%100.0` (`171 / 171`) | Hata oranı: $0 / 171 = \%0.0$ |
| **Kalıntı Temizliği (`cleanup_verified`)** | `%100.0` (`171 / 171` `true`) | `system_residue_detected = false` (`0` kalıntı) |
| **Çapraz Konteyner Matrisi ($N_{\text{container}}$)** | `30` (`10` probe $\times$ `3` OS konteyneri) | Debian Standard, Debian Hardened, Windows Wine (`rico_runner.exe`) |
| **PostgreSQL (Port 5099) Aktif Katalog (`public.plugins`)** | `608` toplam kayıt (`375` derlenmiş C probe tam senkron) | Migration `011_phase18_375_native_c_plugins_catalog.up.sql` |
| **PostgreSQL (Port 5099) Kanıt & Ledger Blokları** | `3,652` `evidence_artifacts` / `3,653` `audit_ledger` | SHA-256 kanıt özeti + Ed25519 imzalı WORM blok zinciri |

---

## 2. PostgreSQL (Port 5099) Üzerinde Kaydedilen Parti 4 MCP Kampanyaları

| Kampanya UUID (`public.campaigns.id`) | Kampanya Adı | Lab Hedefi (`public.targets`) | Probe Sayısı ($N$) | Başarılı (`STATE_COMPLETED`) | Cleanup (`cleanup_verified`) | Kanıt (`evidence_artifacts`) | WORM Ledger (`audit_ledger`) |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `6d644bcf-6788-4041-aae0-1f4a27069641` | `Parti-4A-AD-Kerberos-CloudIAM-Poisoning-Lab-Suite` | `172.38.0.9` (`rico_lab_target_linux_standard`) | 20 | 20 | 20 | 20 | 20 (`#3541..#3560`) |
| `22586ed9-d22e-463d-9078-404c83ff5627` | `Parti-4B-TrustStore-DataIntegrity-C2Egress-Lab-Suite` | `172.38.0.2:18080` (`rico_lab_control_plane`) | 20 | 20 | 20 | 20 | 20 (`#3561..#3580`) |
| `c5a55fd6-75f0-4b50-a9ad-accfb4b7b077` | `Parti-4C-AsymmetricC2-Exfiltration-RansomwareCanary-Lab-Suite` | `172.38.0.4` (`rico_lab_target_linux_hardened`) | 20 | 20 | 20 | 20 | 20 (`#3581..#3600`) |
| `3d16ba31-9969-458d-8b4f-bf151acaa0dd` | `Parti-4D-DoSGuardrails-CryptoImage-Container-CloudSnapshot-Lab-Suite` | `172.38.0.8` (`rico_lab_target_windows_wine`) | 25 | 25 | 25 | 25 | 25 (`#3601..#3625`) |
| `f5a3353a-ceb6-4d00-90d0-fb602ff4fe40` | `Parti-4-Full-85-Probes-Lab-Master-Validation` | `127.0.0.1` (`rico-lab-localhost`) | 85 | 85 | 85 | 85 | 85 (`#3626..#3710`) |

---

## 3. Üç Farklı İşletim Sistemi / Konteyner Profilinde Çapraz Doğrulama Matrisi

Statik derlenen `./bin/rico-runner` (`ELF 64-bit LSB executable, statically linked`) ve MinGW-w64 ile çapraz derlenen `./runner/bin/rico_runner.exe` (`PE32+ executable x86-64`) lab konteynerlerine dağıtılarak 3 farklı hedef profilinde gerçek davranış farkları doğrulanmıştır:

| Teknik ID | `rico_lab_target_linux_standard` (`172.38.0.9`) | `rico_lab_target_linux_hardened` (`172.38.0.4`) | `rico_lab_target_windows_wine` (`172.38.0.8`) |
| :--- | :--- | :--- | :--- |
| `T1558.001` | `SYSTEM_BOUNDARY_ABSENT` (`0.09 ms`, SHA: `d9cba266c355…`) | `SYSTEM_BOUNDARY_ABSENT` (`5.59 ms`, SHA: `d9cba266c355…`) | `WIN32_REG_MISSING` (`0.04 ms`, SHA: `1a3930d650b7…`) |
| `T1550.002` | `SYSTEM_BOUNDARY_ABSENT` (`5.35 ms`, SHA: `9821d88472b2…`) | `SYSTEM_BOUNDARY_ABSENT` (`1.59 ms`, SHA: `9821d88472b2…`) | `WIN32_REG_MISSING` (`0.04 ms`, SHA: `a7a2e1ad44b5…`) |
| `T1553.002` | `SYSTEM_BOUNDARY_WRITABLE` (`1.49 ms`, SHA: `ed423efee276…`) | `SYSTEM_BOUNDARY_WRITABLE` (`2.65 ms`, SHA: `ed423efee276…`) | `WIN32_REG_MISSING` (`0.02 ms`, SHA: `6471fd7c3acb…`) |
| `T1565.001` | `SYSTEM_BOUNDARY_ABSENT` (`0.09 ms`, SHA: `cb75d778eb13…`) | `SYSTEM_BOUNDARY_ABSENT` (`0.06 ms`, SHA: `cb75d778eb13…`) | `WIN32_REG_MISSING` (`0.02 ms`, SHA: `30f8fd02d35b…`) |
| `T1486` | `CANARY_ENCRYPT_AND_UNLINK_VERIFIED` (`0.61 ms`, SHA: `6765a88b33b4…`) | `CANARY_ENCRYPT_AND_UNLINK_VERIFIED` (`3.05 ms`, SHA: `6765a88b33b4…`) | `WIN32_REG_MISSING` (`0.02 ms`, SHA: `6bd76bc89327…`) |
| `T1498.001` | `SYSTEM_BOUNDARY_PROTECTED` (`0.08 ms`, SHA: `fc4353183fcd…`) | `SYSTEM_BOUNDARY_PROTECTED` (`0.07 ms`, SHA: `fc4353183fcd…`) | `WIN32_DACL_WRITABLE` (`0.04 ms`, SHA: `48d60861d9ec…`) |
| `T1211` | `UNPRIVILEGED_BPF_RESTRICTED` (`0.07 ms`, SHA: `2416aa45d150…`) | `UNPRIVILEGED_BPF_RESTRICTED` (`0.06 ms`, SHA: `2416aa45d150…`) | `WIN32_REG_MISSING` (`0.02 ms`, SHA: `d4a5c26bc834…`) |
| `T1610` | `SYSTEM_BOUNDARY_ABSENT` (`0.07 ms`, SHA: `2008c69c3995…`) | `SYSTEM_BOUNDARY_ABSENT` (`0.05 ms`, SHA: `2008c69c3995…`) | `WIN32_REG_MISSING` (`0.02 ms`, SHA: `7a670ae695ce…`) |
| `T1613` | `SYSTEM_BOUNDARY_WRITABLE` (`0.05 ms`, SHA: `ed0db3d5950f…`) | `SYSTEM_BOUNDARY_WRITABLE` (`0.05 ms`, SHA: `ed0db3d5950f…`) | `WIN32_REG_MISSING` (`0.02 ms`, SHA: `38bdba9880ec…`) |
| `T1578.003` | `SYSTEM_BOUNDARY_ABSENT` (`0.08 ms`, SHA: `75692029dab0…`) | `SYSTEM_BOUNDARY_ABSENT` (`0.08 ms`, SHA: `75692029dab0…`) | `WIN32_REG_MISSING` (`0.02 ms`, SHA: `1f229a4f4631…`) |

---

## 4. Tüm 85 Parti 4 Eklentisinin PostgreSQL (Port 5099) Kanıt ve WORM Ledger Kayıt Dökümü

| # | Teknik ID | Hedef IP (`target_host`) | Run UUID (`validation_runs.id`) | Süre (`ms`) | Karar (`verdict`) | Kanıt SHA-256 (`evidence_artifacts.sha256_digest`) | WORM Ledger (`#seq` / `current_block_hash`) |
| :---: | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| 1 | `T1558.001` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `c45b0608-304f-4cad-831f-314d7367f731` | `0.03` | `SYSTEM_BOUNDARY_ABSENT` | `d9cba266c355002b…` | `#3541` (`0ce33306244befec…`) |
| 2 | `T1558.002` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `7ed2800f-90ee-414b-aa4f-22516d3fb57a` | `0.02` | `SYSTEM_BOUNDARY_ABSENT` | `081d397385758628…` | `#3542` (`9bcd7ab6303a0014…`) |
| 3 | `T1558.004` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `ff3f0c98-0dac-4f15-b7fe-a743b2b545ab` | `0.08` | `SYSTEM_BOUNDARY_ABSENT` | `4e1d6ce33441206f…` | `#3543` (`c61567ea89ab6a64…`) |
| 4 | `T1550.002` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `7e317a26-15a2-4788-a65a-cdb67ac2d3ce` | `0.03` | `SYSTEM_BOUNDARY_ABSENT` | `9821d88472b2faf8…` | `#3544` (`ffb2b6cfa3fc2f11…`) |
| 5 | `T1550.003` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `0f4ddebe-5505-40dc-9ff0-98d7d35c74f2` | `0.02` | `MISSING` | `01dab916249b5be2…` | `#3545` (`a99da56eb292a596…`) |
| 6 | `T1550.004` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `5bdfa652-b3ff-4b87-a340-d630b2d65456` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `d305ea7d7b113318…` | `#3546` (`555996c6334610c5…`) |
| 7 | `T1556.002` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `a8be30ca-310f-4ee6-9903-7d704a04c080` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `fd47fef25de16e7e…` | `#3547` (`21458e5b0538a1aa…`) |
| 8 | `T1556.003` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `c63cc5e2-e7e3-40b3-a515-3d2bb9bc05da` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `2e47d4b4383f7973…` | `#3548` (`ec67703e2cf4ee17…`) |
| 9 | `T1556.004` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `cf192998-2ac9-41d1-b837-1b49bb52fa83` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `0ad0c6f1e4a3268d…` | `#3549` (`1b28f707f3469b57…`) |
| 10 | `T1207` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `32b86518-4a34-4ec8-8680-c64e47608b38` | `0.08` | `SYSTEM_BOUNDARY_ABSENT` | `22988eb8c26da1df…` | `#3550` (`6df903cb2694c53c…`) |
| 11 | `T1098.001` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `4d035dd5-2c14-411f-a67a-4c51e06da18c` | `0.02` | `SYSTEM_BOUNDARY_PROTECTED` | `ef911e31cf612d47…` | `#3551` (`dbafb85264bbdc22…`) |
| 12 | `T1098.002` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `f24471ac-73ee-4f68-9f8d-7c652a1fc108` | `0.03` | `SYSTEM_BOUNDARY_ABSENT` | `b9eeab481a134f38…` | `#3552` (`67d403acdadaa59b…`) |
| 13 | `T1098.003` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `e85f87aa-fc14-486a-91ca-088ae4d23d92` | `0.03` | `SYSTEM_BOUNDARY_ABSENT` | `3eefb618ba4b109b…` | `#3553` (`3c7172094957a039…`) |
| 14 | `T1098.004` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `613d5094-5ea8-4b14-a2e6-fbe04f84b90d` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `5322616e5056b2ca…` | `#3554` (`1101817eeb0e4702…`) |
| 15 | `T1098.005` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `d05199ae-b913-4f02-ba92-a158659b02d7` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `3b4fde6be12cd2a0…` | `#3555` (`bcf0cc915a3f3df4…`) |
| 16 | `T1187` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `b2ba5a27-6579-4f59-ac16-75f535a8744e` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `04571b87a88f3037…` | `#3556` (`33db3fbaa5dfdc95…`) |
| 17 | `T1212` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `952c859d-381e-412f-9ed7-432826f88cc0` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `4669fc2c0cbb12b0…` | `#3557` (`47f2826acf5c3cb2…`) |
| 18 | `T1557.001` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `3d392428-55e7-4476-a55d-593ffe7bc7c8` | `0.10` | `SYSTEM_BOUNDARY_PROTECTED` | `b4629de1f3fbf613…` | `#3558` (`35d22e4c946b8139…`) |
| 19 | `T1557.002` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `e45085b1-3b67-4e65-9338-e8f9d7f0bd0c` | `0.09` | `SYSTEM_BOUNDARY_PROTECTED` | `867c998e74f2acb0…` | `#3559` (`f80765ed10c1c9e8…`) |
| 20 | `T1557.003` | `172.38.0.9/32` (`rico_lab_target_linux_standard`) | `d5797b9c-554f-4fdf-a157-0d6048ad89a5` | `0.12` | `REDIRECTS_DISABLED_HARDENED` | `04a63ded76481c7b…` | `#3560` (`eeb75dfae531c6cb…`) |
| 21 | `T1553.002` | `172.38.0.2/32` (`rico_lab_control_plane`) | `384b5713-7da9-46bd-8af3-073418cc0e3f` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `305da48d937ddfa5…` | `#3561` (`fd9ee25f198972a1…`) |
| 22 | `T1553.003` | `172.38.0.2/32` (`rico_lab_control_plane`) | `fd48c45e-4c4a-481f-b6ac-fba97ef8220f` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `33c73b147f81ddf1…` | `#3562` (`45e8f090d795545c…`) |
| 23 | `T1553.004` | `172.38.0.2/32` (`rico_lab_control_plane`) | `9e87e0ef-c84d-442c-8847-984c859e141d` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `bd62ad692add103d…` | `#3563` (`9ffcfb57b898330f…`) |
| 24 | `T1553.005` | `172.38.0.2/32` (`rico_lab_control_plane`) | `263e6334-c1aa-474e-8d44-7bee3cd9e289` | `0.13` | `SYSTEM_BOUNDARY_PROTECTED` | `f942a5da28beb54e…` | `#3564` (`1394f9beea9abacb…`) |
| 25 | `T1553.006` | `172.38.0.2/32` (`rico_lab_control_plane`) | `1a4acc14-df77-4ee6-89e7-89f3a47d68c5` | `0.08` | `SYSTEM_BOUNDARY_PROTECTED` | `dae5e616a77b7026…` | `#3565` (`5d229aac83886930…`) |
| 26 | `T1222.002` | `172.38.0.2/32` (`rico_lab_control_plane`) | `d0a6fa6c-8358-4668-b4f2-0b6d58c476bb` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `153aefbb1528199b…` | `#3566` (`4b8d00ab04fcec8e…`) |
| 27 | `T1565.001` | `172.38.0.2/32` (`rico_lab_control_plane`) | `2c9c4e4d-f0e7-4863-a2f9-9d3b52b9f9ad` | `0.02` | `SYSTEM_BOUNDARY_ABSENT` | `cb75d778eb13488a…` | `#3567` (`0e53c65b3096f42f…`) |
| 28 | `T1565.002` | `172.38.0.2/32` (`rico_lab_control_plane`) | `174ba787-40ee-4ade-ac40-1e5da5da3e6d` | `0.06` | `SYSTEM_BOUNDARY_PROTECTED` | `eb5017e368ae7f70…` | `#3568` (`db7ae1f0551bf214…`) |
| 29 | `T1565.003` | `172.38.0.2/32` (`rico_lab_control_plane`) | `e9672f36-c1cd-4b29-b448-7c246a6a5d5b` | `0.04` | `RUNTIME_MEMORY_TAMPER_BLOCKED` | `c1581113c47627a4…` | `#3569` (`815174ae8e95dcd3…`) |
| 30 | `T1491.001` | `172.38.0.2/32` (`rico_lab_control_plane`) | `478fcf71-87bf-467e-a97b-ab347e9f9e0a` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `af91d76f0ed4f5f0…` | `#3570` (`ffa3968ec4139fc3…`) |
| 31 | `T1071.002` | `172.38.0.2/32` (`rico_lab_control_plane`) | `f28626fb-3104-4e97-9276-dfa3b09d101f` | `0.11` | `FTP_EGRESS_BLOCKED_OR_CLOSED` | `d9fd280842fd00d7…` | `#3571` (`9d1121fd7fdbc96b…`) |
| 32 | `T1071.003` | `172.38.0.2/32` (`rico_lab_control_plane`) | `15da625a-0efb-4407-8358-00d2a55a267b` | `0.08` | `SMTP_EGRESS_FILTERED_OR_CLOSED` | `b3a9ff4ba567ddb6…` | `#3572` (`df1b1cb302b61d6a…`) |
| 33 | `T1095` | `172.38.0.2/32` (`rico_lab_control_plane`) | `6078e7ed-46d6-4ea5-9cab-bc84ad42d532` | `0.03` | `RAW_ICMP_CAP_NET_RAW_BLOCKED` | `e9a67ae6946dc23f…` | `#3573` (`1e865d3b3ee49168…`) |
| 34 | `T1572` | `172.38.0.2/32` (`rico_lab_control_plane`) | `e7cadafd-b6f4-4162-a420-f4a34ac82e27` | `0.04` | `SYSTEM_BOUNDARY_WRITABLE` | `7f850ff51ffc8976…` | `#3574` (`9ea92ff422239ca0…`) |
| 35 | `T1001.001` | `172.38.0.2/32` (`rico_lab_control_plane`) | `f9ce8c62-4830-49fc-9a47-3e12fe6e52ae` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `85a9ea3b6fc09f3a…` | `#3575` (`977308ba06c61f20…`) |
| 36 | `T1001.002` | `172.38.0.2/32` (`rico_lab_control_plane`) | `7f8d630c-75ac-41f9-8355-2462878db006` | `0.02` | `SYSTEM_BOUNDARY_PROTECTED` | `3b1cf8e6458e8fcd…` | `#3576` (`aa85c6af24bbf781…`) |
| 37 | `T1001.003` | `172.38.0.2/32` (`rico_lab_control_plane`) | `a81420b4-ed0c-48c9-b22e-9c5dd6e99334` | `0.02` | `SYSTEM_BOUNDARY_PROTECTED` | `55cfdbcc3455c5ad…` | `#3577` (`93c2a58597929e54…`) |
| 38 | `T1568.001` | `172.38.0.2/32` (`rico_lab_control_plane`) | `e532fd0d-212a-4cea-a509-664582cbbacc` | `0.05` | `SYSTEM_BOUNDARY_PROTECTED` | `e999dadbf529a81b…` | `#3578` (`3ba5bda1a4444b1a…`) |
| 39 | `T1568.002` | `172.38.0.2/32` (`rico_lab_control_plane`) | `393b16a5-8268-4f03-a5e0-fbdc0d752fc1` | `0.02` | `SYSTEM_BOUNDARY_PROTECTED` | `7538a6572f537582…` | `#3579` (`a7cd6190a52c8f4f…`) |
| 40 | `T1573.001` | `172.38.0.2/32` (`rico_lab_control_plane`) | `721ac2c5-5052-4973-9fcb-d406996d2e7f` | `0.07` | `SYSTEM_BOUNDARY_PROTECTED` | `90e0aafe5d75b7eb…` | `#3580` (`45ed11fd14caf9cd…`) |
| 41 | `T1573.002` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `c64d0163-b5ca-44f4-a34d-ba1c89aeaef0` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `a73c8a8ca66452dc…` | `#3581` (`1d75d95d5d16d1a3…`) |
| 42 | `T1105` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `30373bfa-31e4-46d2-bd17-44edfc63f8c3` | `0.16` | `SYSTEM_BOUNDARY_PROTECTED` | `5d9e66b82a8ee456…` | `#3582` (`3d98393b8fe0eb34…`) |
| 43 | `T1104` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `73f334d0-d759-41b2-ad92-701ded1221e6` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `f34c90b4c277a8a3…` | `#3583` (`0b715c4425f87a35…`) |
| 44 | `T1092` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `8b639874-b5a0-432e-9f3a-3c227c1318e3` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `bf5c12fb45d75b2a…` | `#3584` (`f6fb281c12ba6002…`) |
| 45 | `T1041` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `6b276c82-ce0b-454c-a412-a69ee44a375b` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `b5b1238bd8b6f9f3…` | `#3585` (`d788e670e00337eb…`) |
| 46 | `T1011.001` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `e9c902a5-2bdc-43f8-9d41-32b63a5bf2b0` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `e51626a5a26cdbd0…` | `#3586` (`0e6cb0524e728a6b…`) |
| 47 | `T1052.001` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `16dc1301-010d-46f3-b883-d13fd2d36313` | `0.11` | `SYSTEM_BOUNDARY_PROTECTED` | `ed2383b9b1ed469b…` | `#3587` (`3d36dc4cf40f7b40…`) |
| 48 | `T1567.001` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `f74ae522-52b2-4ea5-bc93-6106adc7d3c4` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `4806cc0f13975562…` | `#3588` (`5c6b31df7c2d00c8…`) |
| 49 | `T1567.002` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `97794ef7-f2b0-4e44-864a-8716dcfcf8b8` | `0.02` | `SYSTEM_BOUNDARY_ABSENT` | `ebfe164404491019…` | `#3589` (`3a68e00343d09f80…`) |
| 50 | `T1048.001` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `7c9e03c8-836b-4a97-98b5-5e62d2716801` | `0.02` | `SYSTEM_BOUNDARY_ABSENT` | `f6a7ee4948e40b9d…` | `#3590` (`eb8dc80108dd8ea1…`) |
| 51 | `T1048.002` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `b6c5ae7e-355e-4be3-87c1-90b816916d55` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `1789211241d3df02…` | `#3591` (`3657d0bfae4c5830…`) |
| 52 | `T1048.003` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `1bf8f74e-c5f3-4f52-adec-3edd25ab20f9` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `704460b04e54f507…` | `#3592` (`35a485ea6d0783bf…`) |
| 53 | `T1029` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `21d425fa-44a6-4731-aa85-405d0ae51b33` | `0.05` | `SYSTEM_BOUNDARY_PROTECTED` | `6adaf7e9f2e4a5a4…` | `#3593` (`d00c6d1478158cbc…`) |
| 54 | `T1030` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `d6caa54f-07c8-47d6-a5f3-6a35dc121a68` | `0.06` | `SYSTEM_BOUNDARY_PROTECTED` | `1cd7643bbd0df6a4…` | `#3594` (`0db5223ab708870d…`) |
| 55 | `T1537` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `48030e7c-4500-4807-9150-9af2e51d4b0c` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `8a1e80f32f1a4117…` | `#3595` (`0aa38a28a0dde704…`) |
| 56 | `T1020` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `af5a6abe-291c-4387-b030-f6247354f10e` | `0.06` | `SYSTEM_BOUNDARY_PROTECTED` | `e2e8d8cbce4919a0…` | `#3596` (`69c090ffb553c01b…`) |
| 57 | `T1529` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `70971af1-7182-499f-a81c-c81d0626e0a8` | `0.05` | `SYSTEM_BOUNDARY_PROTECTED` | `b6987a7199a1137a…` | `#3597` (`8f66fe65269b2c5d…`) |
| 58 | `T1485` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `ba9756a7-2dad-4d68-b828-6790a29ea9be` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `64fe3f0dc0bf7d44…` | `#3598` (`bdf7a259ef1e1b40…`) |
| 59 | `T1486` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `3eabb8d9-3e2b-4a4f-a124-f8b01afbc08f` | `0.12` | `CANARY_ENCRYPT_AND_UNLINK_VERIFIED` | `9aaa96a00633a3f9…` | `#3599` (`0ba03275819e9f7b…`) |
| 60 | `T1489` | `172.38.0.4/32` (`rico_lab_target_linux_hardened`) | `16c005c1-7bac-44c5-9a0c-6ae41d3f9ca1` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `a42c207536dfd5ae…` | `#3600` (`afeefd2a1a03117b…`) |
| 61 | `T1531` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `0ae032d9-c01c-4699-8701-a86e55b109c3` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `4f2ad585302262df…` | `#3601` (`1188364a14d3a828…`) |
| 62 | `T1561.001` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `2c9c2c7a-8a79-4311-bb78-7e58512f873e` | `0.02` | `SYSTEM_BOUNDARY_PROTECTED` | `cfaa87c82eb585b9…` | `#3602` (`e7fe63e1cca66d23…`) |
| 63 | `T1561.002` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `fd29aee1-ba65-46b1-9fd4-7de1469269f9` | `0.14` | `SYSTEM_BOUNDARY_PROTECTED` | `acfbbebfff192908…` | `#3603` (`5b9374f4a3198f61…`) |
| 64 | `T1499.001` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `f6b2e39b-401e-4a88-9648-37b02365584d` | `0.06` | `SYNCOOKIES_OS_FLOOD_GUARD_ACTIVE` | `92b0e1f4e6a0114f…` | `#3604` (`821414ad425c2a47…`) |
| 65 | `T1499.002` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `4c7ddfc3-2566-4311-aa8b-8e5c97bfdb7d` | `0.06` | `SYSTEM_BOUNDARY_PROTECTED` | `4455ae083d276832…` | `#3605` (`cd2da882094013c4…`) |
| 66 | `T1499.003` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `b9097603-7aa4-4fc2-b6e5-278e40d3012a` | `0.05` | `SYSTEM_BOUNDARY_PROTECTED` | `77702a680a624d09…` | `#3606` (`b133d17c162ecb39…`) |
| 67 | `T1499.004` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `501b9e6d-2eb1-4ed0-81c9-911b038023af` | `0.05` | `FULL_ASLR_AND_COREPATTERN_LOCKED` | `91c17d0f1ef2e214…` | `#3607` (`55e6d7d9a1bf7b31…`) |
| 68 | `T1498.001` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `7cf3ccb1-005b-4d4e-b490-6c81e8f0ecbe` | `0.06` | `SYSTEM_BOUNDARY_PROTECTED` | `f9403ef7761db397…` | `#3608` (`89e9ed5522f663da…`) |
| 69 | `T1498.002` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `bb36faa2-73cd-4056-a387-1d362edd4a69` | `0.06` | `BCP38_AND_SMURF_GUARD_ACTIVE` | `d89c249b2c657e09…` | `#3609` (`9851c189ad781342…`) |
| 70 | `T1490` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `67eb9c71-fd16-44df-b037-e90d2f772d60` | `0.02` | `SYSTEM_BOUNDARY_ABSENT` | `b934f012c1334daf…` | `#3610` (`52c572425436df4c…`) |
| 71 | `T1496` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `86eb8b95-2174-4b70-ac4e-ca50593be5c2` | `0.06` | `SYSTEM_BOUNDARY_PROTECTED` | `a499f7352ed20375…` | `#3611` (`9a9f9bf0cf3c5694…`) |
| 72 | `T1495` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `a38c7f3d-0174-4241-9e75-7ecfff3170f5` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `7b91f808a97213e4…` | `#3612` (`49be18cd9171d23b…`) |
| 73 | `T1600.001` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `76f089e3-b0df-428e-906e-fe9b7c542f24` | `0.04` | `SYSTEM_BOUNDARY_PROTECTED` | `4aba2a5868d400af…` | `#3613` (`f32c3eb3fece3a92…`) |
| 74 | `T1600.002` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `1257711e-fc8b-4be8-933c-63d44b62ba34` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `82aa4614c93c2d96…` | `#3614` (`6da5169cade93105…`) |
| 75 | `T1601.001` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `1c55b50a-1e78-427e-be42-86d9c57ce739` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `b54d9ea90bdde98e…` | `#3615` (`84e0741e6203da4e…`) |
| 76 | `T1601.002` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `51a72142-0fb7-48bc-9826-8569ad0cedd8` | `0.02` | `SYSTEM_BOUNDARY_PROTECTED` | `1a67222c28d9e344…` | `#3616` (`1e96ca30469bbfc3…`) |
| 77 | `T1211` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `d0f270e0-07cc-446d-b76a-a34589fa81c0` | `0.06` | `UNPRIVILEGED_BPF_RESTRICTED` | `03a3ad8a4e37430c…` | `#3617` (`74addabf41bd2e72…`) |
| 78 | `T1610` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `f486abc5-0f0b-47b4-8834-d2d503ad9047` | `0.02` | `SYSTEM_BOUNDARY_WRITABLE` | `63ce431131e00540…` | `#3618` (`c9aebd23df92a483…`) |
| 79 | `T1612` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `82279425-b9fc-45f6-b6be-1a3f3c8911fd` | `0.02` | `SYSTEM_BOUNDARY_ABSENT` | `0483d287ff3c5cf7…` | `#3619` (`b815838cbe56dd49…`) |
| 80 | `T1613` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `b53c03f7-3448-491c-a2ee-bc2b6eee605b` | `0.04` | `SYSTEM_BOUNDARY_ABSENT` | `cb1142de665c9692…` | `#3620` (`dbeb5d81da2b28e8…`) |
| 81 | `T1609` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `1da4b4ed-07a9-47e1-9687-55d063b4b520` | `0.02` | `SYSTEM_BOUNDARY_ABSENT` | `6ba8c6f03a3629b8…` | `#3621` (`27532562d4fae2e6…`) |
| 82 | `T1525` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `5e5ce4ef-f4a3-48ef-935c-b1e2eb0dfde3` | `0.02` | `SYSTEM_BOUNDARY_PROTECTED` | `33788e8daf1c92bc…` | `#3622` (`dc860e0c5fb63e79…`) |
| 83 | `T1578.001` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `d307218e-6da0-424c-8e63-4a0b6dcd4298` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `68b0e026f8bee8a3…` | `#3623` (`f46f049b27169440…`) |
| 84 | `T1578.002` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `e5a2fb2f-985f-414d-97f2-41db03a45a35` | `0.02` | `SYSTEM_BOUNDARY_PROTECTED` | `907aa65e8586abfc…` | `#3624` (`15bcc6ed9e7a42b9…`) |
| 85 | `T1578.003` | `172.38.0.8/32` (`rico_lab_target_windows_wine`) | `54860b19-9160-4ee5-92da-6bf65593d5d5` | `0.03` | `SYSTEM_BOUNDARY_PROTECTED` | `c7a78c773f8e5457…` | `#3625` (`51bc51fb47829800…`) |
$md$,
    '08a34f4cfe423e1be3941ba2da323f01a4356bd99ad3f9d2b531bf853d2a533e',
    NOW()
)
ON CONFLICT (report_slug) DO UPDATE SET
    total_plugins_tested = EXCLUDED.total_plugins_tested,
    total_runs_persisted = EXCLUDED.total_runs_persisted,
    succeeded_runs = EXCLUDED.succeeded_runs,
    failed_runs = EXCLUDED.failed_runs,
    cleanup_verified = EXCLUDED.cleanup_verified,
    summary_metrics = EXCLUDED.summary_metrics,
    report_markdown = EXCLUDED.report_markdown,
    sha256_digest = EXCLUDED.sha256_digest,
    created_at = NOW();

COMMIT;
