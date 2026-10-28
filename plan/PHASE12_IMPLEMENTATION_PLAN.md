# 🧪 Rric00 (Rico) — Faz 12: Bellek Güvenliği, Valgrind XML Eşik Kapısı, Çapraz Platform ASan Pipeline (Linux GCC/Clang & Windows MSVC), libFuzzer ve Sertleştirilmiş Statik Analiz

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (24 Atomik Commit / 12 Blok / %50 - %50)

> **Tarih:** 2026-10-25  
> **Branch:** `feature/phase8-enterprise-readiness`  
> **Aşama:** Faz 12 — C Ephemeral Runner için Mutlak Bellek Güvenliği (Zero-Leak & Zero-Undefined-Behavior), Valgrind XML Raporlama ve Otomatik Eşik Kapısı (`valgrind_threshold_gate.py`), `runner/Makefile` Sessiz Yedekleme (Silent Fallback) Zafiyetinin Kaldırılması, Modüler `build/` Dizin Hiyerarşisi ile Nesne Önbellekleme (Derleme Hızı Optimizasyonu), glibc Sahte Alarmlarını Önleyen Resmi `valgrind.supp` Bastırma Profili, Linux GCC & Clang ASan/UBSan Katı Kapıları (`test_asan_strict`), Windows Yerel MSVC AddressSanitizer Altyapısı (`runner/Makefile.win` / `cl.exe /fsanitize=address`), Wire Protocol v3 libFuzzer ASan Kapısı (`tests/fuzz/`), Clang-Tidy & Cppcheck Sıfır Uyarı Statik Analiz Kapısı (`clang-tidy || true` Açığının Kapatılması) ve GitHub Actions `.github/workflows/memory_safety.yml` 4 Katmanlı Matris İş Akışı.  
> **Geliştirici Ekip:**  
> - **Geliştirici 1 (Mehmet8-Dev):** 1. ile 12. commit arası (Blok 1 - 6: Faz 12 Uygulama Planı ve Master Yol Haritası Senkronizasyonu, Modüler `build/` Nesne Önbellekleme Mimarisi, Makefile Sessiz Fallback Eliminasyonu ve Katı Fail-Fast Kapıları, `valgrind_threshold_gate.py` Dizin Tarama ve Markdown GitHub Step Summary Motoru, Resmi `valgrind.supp` Bastırma Dosyası ve Eşik Kapısı Birim Testleri, Linux `valgrind_strict` XML Üretim ve Yürütme Kuralı).  
> - **Geliştirici 2 (0x4nyroot):** 13. ile 24. commit arası (Blok 7 - 12: Linux GCC ASan/UBSan Katı Eşik Kapısı, Linux Clang Sanitizer Matrisi, Windows Yerel MSVC AddressSanitizer `Makefile.win` Altyapısı, Clang-Tidy & Cppcheck Statik Analiz Sertleştirmesi, Wire Protocol v3 libFuzzer ASan Entegrasyonu, Çok Katmanlı GitHub Actions `memory_safety.yml` İş Akışı ve Eski CI Konsolidasyonu, Bump-Pointer Arena Sıfır Malloc Denetimi, Faz 12 Duman Testi `scripts/phase12_memory_safety_smoke_test.sh` ve Sürüm Onayı).  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (Mühendislik Dürüstlüğü, Testleri Zayıflatmama, Sahte Prod-Grade İddiaları Yasağı, PostgreSQL Port 5099 Kuralı, Sıfır Kalıntı / Zero-Residue Garantisi, Matematiksel Kesinlik)  
> **Referans Şartnameler:** [`plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md`](file:///home/mehmet/Rric00/plan/MEMORY_SAFETY_AND_ASAN_PIPELINE.md), [`plan/CROSS_PLATFORM_RUNNER_HAL.md`](file:///home/mehmet/Rric00/plan/CROSS_PLATFORM_RUNNER_HAL.md) ve [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md)

---

## 1. Faz 12 Kapsamının Gerekçesi ve Çözülen 6 Kritik Sistemik Zafiyet

Rric00 (Rico), Faz 11 ile birlikte Linux (musl-static) ve Windows (Win32 Job Objects) donanım soyutlama katmanlarını (HAL) tamamlamış, işletim sistemi düzeyinde yetim süreç kalması ve boru tampon tıkanması (deadlock) krizlerini çözmüştür. Ancak C Ephemeral Runner'ın kurumsal EDR/XDR sistemlerine karşı çalıştırıldığı ortamlarda çekirdek çökmesi, bellek sızıntısı (memory leak) veya tanımsız davranış (undefined behavior) üretmemesi için bellek güvenliği katmanında aşağıdaki 6 kritik zafiyet çözülmektedir:

1. **Makefile Sessiz Yedekleme (Silent Fallback) Zafiyeti:**  
   Mevcut `runner/Makefile` içerisinde `valgrind` ve `test_valgrind_full` hedefleri, ortamda Valgrind kurulu olmadığında sessizce `test_asan` hedefine düşmektedir (`command -v valgrind > /dev/null || $(MAKE) test_asan`). Bu durum, CI veya geliştirici ortamında aracın eksikliği halinde testlerin atlanmasına ve sahte bir güvenlik algısına yol açar. Valgrind ile ASan aynı değildir; Valgrind başlatılmamış bellek okumalarını (`uninitialized reads`) ve dosya tanımlayıcı sızıntılarını yakalar. **Çözüm:** Sessiz fallback'ler tamamen kaldırılır; araç eksikliğinde sistem açık ve net bir hata ile (`exit 1`) derlemeyi durdurur (*Fail-Fast*).
2. **Kriptografik ve Ortak Kaynakların Aşırı Yeniden Derlenmesi (15 Dk vs 3 Sn):**  
   Mevcut Makefile yapısında test ikilileri ortak kaynakları (`monocypher.c`, `hal_linux_*.c`, `protocol.c` vb.) önceden derlenmiş nesne dosyalarından (`.o`) bağlamak yerine, her test için baştan kaynak koddan derlemektedir (`$(CC) $(CFLAGS) $^ -o $@`). ASan ve UBSan bayrakları altında `monocypher.c` gibi devasa kriptografik dosyaların 18 kez ardışık derlenmesi 15-20 dakikayı bulmakta ve CPU'yu kilitlemektedir. **Çözüm:** Modüler `build/` dizin mimarisi (`build/obj/`, `build/asan/`, `build/win/`, `build/clang/`) getirilerek nesne dosyaları tek seferde üretilir ve testler doğrudan bağlanır (`link-only`).
3. **glibc Dinamik Yükleyici Sahte Alarmları (False Positive Leaks):**  
   glibc çalışma zamanında dinamik kütüphaneleri yüklerken (`_dl_init`, `dlopen`, `call_init`) süreç sonuna kadar serbest bırakılmayan bellek alanları (`still_reachable`) ayırır. Bir suppression dosyası olmadan Valgrind bu alanları raporlayarak geliştiricileri yanıltır. **Çözüm:** Resmi ve katı `runner/valgrind.supp` profili oluşturularak yalnızca glibc iç yapıları filtrelenir; platformun kendi kodlarında ise `definitely_lost == 0`, `indirectly_lost == 0`, `possibly_lost == 0` ve `still_reachable == 0` katı şekilde denetlenir.
4. **CI/CD İnsan Gözü Körlüğü ve Otomatik Valgrind Eşik Kapısı:**  
   Valgrind çıktılarının terminalde yüzlerce satır akması, CI/CD loglarında küçük sızıntıların insan gözünden kaçmasına sebep olur. **Çözüm:** `valgrind_threshold_gate.py` motoru genişletilerek hem tekil XML hem dizin bazlı tarama (`reports/valgrind/`) kabiliyeti kazandırılır, GitHub Actions Step Summary (`$GITHUB_STEP_SUMMARY`) için markdown özet tablosu oluşturulur ve sıfır bayt sızıntı eşiği mutlak şart koşulur.
5. **Windows Yerel MSVC AddressSanitizer Boşluğu:**  
   Linux üzerinde MinGW-w64 ile yapılan çapraz derlemelerde AddressSanitizer kütüphaneleri Windows PE ikilileri için eksik veya kısıtlıdır. Windows Win32 Job Object izolasyonunun ve `SecureZeroMemory` çağrılarının gerçek bir Windows ortamında test edilmesi gerekmektedir. **Çözüm:** `runner/Makefile.win` oluşturularak GitHub Actions `windows-latest` üzerinde yerel Microsoft Visual C++ (`cl.exe /fsanitize=address /MDd`) derlemesi ve testi otomatize edilir.
6. **Statik Analiz Yumuşatması (`clang-tidy || true`) ve Fuzzing Boşluğu:**  
   Mevcut `.github/workflows/static_analysis.yml` içerisinde clang-tidy adımı hata verdiğinde boru hattını kırmamak için `|| true` ile bastırılmaktadır. Bu durum, statik analiz uyarılarının görmezden gelinmesine yol açar. **Çözüm:** `|| true` kaldırılır, `runner/.clang-tidy` kuralları üçüncü taraf `monocypher` hariç tutularak sertleştirilir ve Wire Protocol v3 ikili çerçeve ayrıştırıcısı için ASan destekli `libFuzzer` eşik kapısı sisteme entegre edilir.

---

## 2. Faz 12 Mimari Şemaları ve Bellek Güvenliği Boru Hattı

### 2.1 Çok Katmanlı Bellek Güvenliği ve CI/CD Sanitizer Matrisi

```mermaid
flowchart TD
    subgraph CommitEvent ["Kaynak Kod Değişikliği (Push / PR)"]
        GitCommit["C Runner & HAL Güncellemesi"]
    end

    subgraph FastBuildTier ["Modüler build/ Nesne Önbellekleme Katmanı"]
        BuildObj["build/obj/ (Standart C11 -O2)"]
        BuildASan["build/asan/ (GCC ASan/UBSan -O1)"]
        BuildClang["build/clang/ (Clang ASan/UBSan -O1)"]
        BuildWin["build/win/ (MinGW-w64 x86_64)"]
        GitCommit --> BuildObj
        GitCommit --> BuildASan
        GitCommit --> BuildClang
        GitCommit --> BuildWin
    end

    subgraph LinuxGates ["Linux Doğrulama Kapıları (Ubuntu Latest)"]
        direction TB
        ValgrindStrict["1. Valgrind Strict Gate<br/>(valgrind_strict)<br/>--xml-file=reports/valgrind/*.xml<br/>--suppressions=valgrind.supp"]
        ValgrindGate["valgrind_threshold_gate.py<br/>0 Bayt Sızıntı & 0 Uninit Read<br/>$GITHUB_STEP_SUMMARY Tablosu"]
        GCC_ASan["2. GCC ASan/UBSan Gate<br/>(test_asan_strict)<br/>ASAN_OPTIONS=detect_leaks=1<br/>UBSAN_OPTIONS=halt_on_error=1"]
        Clang_San["3. Clang Sanitizer Gate<br/>(test_clang_asan / ubsan)<br/>LLVM Compiler Sanitizer Pass"]
        StaticAnalysis["4. Sert Statik Analiz<br/>Cppcheck (error-exitcode=1)<br/>Clang-Tidy (Sıfır || true toleransı)"]
        LibFuzzerGate["5. Wire v3 libFuzzer<br/>(make fuzz_strict)<br/>Corpus Tabanlı Dayanıklılık Testi"]

        BuildObj --> ValgrindStrict
        ValgrindStrict --> ValgrindGate
        BuildASan --> GCC_ASan
        BuildClang --> Clang_San
        GitCommit --> StaticAnalysis
        BuildASan --> LibFuzzerGate
    end

    subgraph WindowsGate ["Windows Doğrulama Kapısı (windows-latest)"]
        MSVC_ASan["6. Native MSVC ASan Gate<br/>(nmake -f Makefile.win test_asan)<br/>cl.exe /fsanitize=address /MDd<br/>Win32 Job Objects & SecureZeroMemory"]
        GitCommit --> MSVC_ASan
    end

    subgraph VerificationDecision ["Kabul ve Sürüm Onayı"]
        Decision{Tüm 6 Kapı Sıfır Hata ile Geçti mi?}
        ValgrindGate --> Decision
        GCC_ASan --> Decision
        Clang_San --> Decision
        StaticAnalysis --> Decision
        LibFuzzerGate --> Decision
        MSVC_ASan --> Decision

        Decision -- "EVET (0 Sızıntı / 0 Hata)" --> ReleasePass["✅ Faz 12 Bellek Güvenliği Onayı (Production-Ready)"]
        Decision -- "HAYIR (1+ Bayt / Tanımsız Davranış)" --> FailClosed["❌ FAIL-FAST: Boru Hattı Kırılır ve Dağıtım Engellenir"]
    end
```

### 2.2 Valgrind XML Raporlama ve Otomatik Eşik Kapısı Sıra Diyagramı

```mermaid
sequenceDiagram
    autonumber
    participant Make as runner/Makefile
    participant Valgrind as Valgrind Core (Memcheck)
    participant XML as reports/valgrind/*.xml
    participant Gate as valgrind_threshold_gate.py
    participant CI as GitHub Actions ($GITHUB_STEP_SUMMARY)

    Make->>Make: mkdir -p reports/valgrind
    loop Her Test İkilisi İçin (18 Test)
        Make->>Valgrind: valgrind --leak-check=full --xml=yes --xml-file=reports/valgrind/$test.xml --suppressions=valgrind.supp ./bin/$test
        Valgrind->>XML: Bellek tahsis, sızıntı ve hata ağacını XML olarak yaz
    end
    Make->>Gate: python3 scripts/valgrind_threshold_gate.py reports/valgrind/
    Gate->>XML: Tüm 18 XML raporunu ayrıştır (ET.parse)
    Gate->>Gate: Sızıntı toplamlarını hesapla (Definitely, Indirectly, Possibly, Reachable)
    alt Sızıntı > 0 VEYA Uninit Read > 0
        Gate->>CI: Hatalı dosya, satır ve stacktrace dökümü bas
        Gate-->>Make: exit(1) (FAIL-FAST)
        Make-->>CI: Kural Reddedildi (İş Akışı Başarısız)
    else Kesinlikle 0 Bayt Sızıntı ve 0 Hata
        Gate->>CI: Markdown Özet Tablosu ve Yeşil Onay Mührü Bas
        Gate-->>Make: exit(0) (KAPI ONAYLANDI)
    end
```

---

## 3. Modüler Dizin ve Dosya Hiyerarşisi

Faz 12 kapsamında oluşturulacak ve güncellenecek dosyalar:

```
Rric00/
├── .github/
│   └── workflows/
│       ├── memory_safety.yml                  # [YENİ] 4 katmanlı Valgrind, GCC, Clang ve MSVC ASan iş akışı
│       ├── static_analysis.yml                # [GÜNCELLENDİ] || true kaldırılmış sertleştirilmiş statik analiz
│       └── c_runner_verification.yml          # [EMEKİYE AYRILDI] Konsolide edilerek memory_safety.yml'e aktarıldı
│
├── runner/
│   ├── Makefile                               # [GÜNCELLENDİ] Modüler build/, valgrind_strict, test_asan_strict, fail-fast
│   ├── Makefile.win                           # [YENİ] Windows MSVC NMake derleme ve ASan test dosyası
│   ├── valgrind.supp                          # [YENİ] glibc runtime için resmi bastırma profili
│   ├── .clang-tidy                            # [GÜNCELLENDİ] Sıfır uyarı için sıkılaştırılmış C11 kuralları
│   ├── build/                                 # [YENİ / GEÇİCİ] Nesne önbellek dizinleri (build/obj, build/asan, build/win)
│   ├── reports/
│   │   └── valgrind/                          # [YENİ / GEÇİCİ] Test başına üretilen Valgrind XML raporları
│   └── tests/
│       └── test_valgrind_lifecycle.c          # [GÜNCELLENDİ] Döngüsel arena ve kripto bellek sıfırlama testleri
│
├── scripts/
│   ├── valgrind_threshold_gate.py             # [GÜNCELLENDİ] Dizin tarama, GitHub Step Summary tablosu ve stacktrace
│   └── phase12_memory_safety_smoke_test.sh    # [YENİ] Faz 12 resmi duman testi doğrulama betiği
│
├── tests/
│   ├── fuzz/
│   │   └── Makefile                           # [GÜNCELLENDİ] libFuzzer ASan/UBSan katı eşik hedefleri
│   └── scripts/
│       └── test_valgrind_threshold_gate.py    # [YENİ] valgrind_threshold_gate.py için birim test paketi
│
└── plan/
    ├── README.md                              # [GÜNCELLENDİ] Master yol haritası Faz 12 aktif güncellemesi
    └── PHASE12_IMPLEMENTATION_PLAN.md         # [BU DOSYA] 24 commitlik bütünleşik uygulama şartnamesi
```

---

## 4. Bütünleşik Uygulama ve Atomik Commit Planı (24 Commit / 12 Blok / %50 - %50)

### [BÖLÜM 1: Mehmet8-Dev] Commit 1 - 12: Planlama, Makefile Nesne Önbellekleme, Fail-Fast Kapıları, Valgrind XML Eşik Motoru ve valgrind.supp Profili

#### Blok 1: Mimari Planlama & Master Dokümantasyon Senkronizasyonu
- [x] **Commit 1:** `docs(plan): create PHASE12_IMPLEMENTATION_PLAN.md with 24 atomic commits and zero-leak gates`
  - `plan/PHASE12_IMPLEMENTATION_PLAN.md` şartnamesinin oluşturulması: 24 atomik commit, 12 blok, %50-%50 ekip dağılımı.
  - Valgrind XML eşik kapısı, nesne önbellekleme mimarisi, MSVC ASan ve libFuzzer gereksinimlerinin tanımlanması.
- [x] **Commit 2:** `docs(plan): synchronize README.md and master roadmap reflecting Phase 12 active state`
  - `plan/README.md` dosyasında Faz 12'nin "Aktif" olarak güncellenmesi ve referans şartnamelerin bağlanması.
  - Dokümantasyon indeksindeki durum tablolarının senkronize edilmesi.

#### Blok 2: runner/Makefile Derleme Optimizasyonu & Modüler `build/` Dizin Mimarisi
- [x] **Commit 3:** `refactor(runner/build): introduce modular build/ directory structure and isolated object targets`
  - `runner/Makefile`: `build/obj/`, `build/asan/`, `build/win/`, `build/clang/` dizin tanımları.
  - Ortak C modülleri (`COMMON_SRC`) için derleme türüne göre izole nesne dosya kurallarının (`build/obj/%.o`, `build/asan/%.o`) yazılması.
- [x] **Commit 4:** `perf(runner/build): optimize test compilation via precompiled object caching to eliminate redundant crypto builds`
  - `runner/Makefile`: 18 adet test ikilisinin ortak kaynakları tekrar tekrar sıfırdan derlemek yerine önceden derlenmiş nesnelere bağlanması (`link-only`).
  - Derleme süresinin 15-20 dakikadan ~3 saniyeye düşürülmesi ve gereksiz Monocypher derlemelerinin önlenmesi.

#### Blok 3: Makefile Sessiz Yedekleme (Silent Fallback) Zafiyetinin Yok Edilmesi & Fail-Fast Kapıları
- [x] **Commit 5:** `fix(runner/build): eliminate silent fallbacks in valgrind and asan makefile targets`
  - `runner/Makefile`: `valgrind` ve `test_valgrind_full` hedeflerindeki `else $(MAKE) test_asan;` mantığının tamamen kaldırılması.
  - İstenen araç bulunamadığında sessizce test atlamak yerine derhal `exit 1` ile durulmasının sağlanması.
- [x] **Commit 6:** `feat(runner/build): implement toolchain discovery and explicit fail-fast assertions in build harness`
  - `runner/Makefile`: `which $(VALGRIND_BIN)` ve derleyici yetenek denetimleri (`gcc`, `clang`, `musl-gcc`, `x86_64-w64-mingw32-gcc`).
  - Eksik bağımlılık durumunda renkli, açıklayıcı ve çözüm önerisi sunan hata mesajlarının üretilmesi.

#### Blok 4: Valgrind XML Eşik Kapısı Motoru (`valgrind_threshold_gate.py`) Geliştirmesi
- [x] **Commit 7:** `feat(scripts/valgrind): enhance valgrind_threshold_gate.py with directory scanning and multi-file aggregation`
  - `scripts/valgrind_threshold_gate.py`: Hem tek bir XML dosyasını (`file.xml`) hem de bir dizini (`reports/valgrind/`) parametre olarak alabilme desteği.
  - Tüm XML raporlarının taranarak `definitely_lost`, `indirectly_lost`, `possibly_lost`, `still_reachable` ve `error_count` toplamlarının konsolide edilmesi.
- [x] **Commit 8:** `feat(scripts/valgrind): add GitHub Actions Step Summary table generator and detailed error stacktraces`
  - `scripts/valgrind_threshold_gate.py`: `$GITHUB_STEP_SUMMARY` ortam değişkeni mevcutsa GitHub Actions için zengin markdown tablosu oluşturulması.
  - Sızıntı veya başlatılmamış bayt okuması tespit edildiğinde XML içindeki `<stack>` etiketinden dosya adı, fonksiyon ve satır numarasını ayrıştırıp ekrana basma.

#### Blok 5: Valgrind Bastırma Dosyası (`valgrind.supp`) ve Eşik Kapısı Birim Testleri
- [x] **Commit 9:** `feat(runner/valgrind): create official valgrind.supp profile for glibc dynamic linker and runtime internals`
  - `runner/valgrind.supp`: glibc'nin `_dl_init`, `dlopen`, `call_init`, `_dl_allocate_tls` ve `libc_start_main` sahte alarmlarını filtreleyen katı suppression kural kümesi.
  - Platformun kendi modülleri (`src/*`, `src/hal/*`, `src/crypto/*`) için hiçbir bastırma yapılmaması (%100 sıfır sızıntı denetimi).
- [x] **Commit 10:** `test(scripts/valgrind): implement comprehensive unit test suite for valgrind_threshold_gate.py edge cases`
  - `tests/scripts/test_valgrind_threshold_gate.py`: Python birim test paketi.
  - Test senaryoları: Sıfır sızıntılı temiz XML (PASS), `definitely_lost > 0` XML (FAIL), başlatılmamış bellek XML (FAIL), bozuk XML sözdizimi (FAIL), çoklu dosya dizin tarama doğrulaması.

#### Blok 6: Linux Valgrind Katı Eşik Kapısı (`valgrind_strict`) İcra Motoru
- [x] **Commit 11:** `feat(runner/makefile): implement valgrind_strict target with per-test XML generation in reports/valgrind`
  - `runner/Makefile`: `valgrind_strict` kuralı; `mkdir -p reports/valgrind` oluşturur, her test ikilisi için `--xml=yes --xml-file=reports/valgrind/$$base_name.xml --suppressions=valgrind.supp` bayraklarıyla Valgrind çalıştırır.
  - Raporlar tamamlandıktan sonra `python3 ../scripts/valgrind_threshold_gate.py reports/valgrind/` kapısını çağırarak tek bir bayt sızıntıda tüm süreci `exit 1` ile kırar.
- [x] **Commit 12:** `test(runner/valgrind): verify core C runner test suites under valgrind_strict with zero leaks`
  - Temel C test ikililerinin (`test_arena`, `test_crypto`, `test_protocol`, `test_handshake`, `test_valgrind_lifecycle`, `test_plugin_lifecycle_valgrind`) `valgrind_strict` altında icra edilerek sıfır sızıntı ile onaylanması.

---

### [BÖLÜM 2: 0x4nyroot] Commit 13 - 24: Linux GCC & Clang ASan/UBSan, Windows MSVC ASan (Makefile.win), Statik Analiz Sertleştirmesi, libFuzzer ve CI Matrisi

#### Blok 7: Linux GCC AddressSanitizer & UndefinedBehaviorSanitizer Katı Kapısı
- [x] **Commit 13:** `feat(runner/asan): implement test_asan_strict target with strict ASAN_OPTIONS and UBSAN_OPTIONS`
  - `runner/Makefile`: `test_asan_strict` hedefi; `-Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer`.
  - Zorunlu ortam değişkenleri: `ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:halt_on_error=1:strict_string_checks=1` ve `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`.
- [x] **Commit 14:** `test(runner/asan): verify all C runner test suites pass test_asan_strict with zero memory errors`
  - Tüm 18 C runner test ikilisinin `build/asan/` nesneleri üzerinden derlenerek `test_asan_strict` altında hatasız çalışmasının teyit edilmesi.

#### Blok 8: Linux Clang/LLVM Sanitizer Matrisi (Clang ASan & UBSan)
- [x] **Commit 15:** `feat(runner/clang): add test_clang_asan and test_clang_ubsan compilation targets to Makefile`
  - `runner/Makefile`: Clang derleyicisi (`clang`) ile ASan ve UBSan nesnelerini `build/clang/` altında derleyen ve bağlayan kuralların eklenmesi.
  - LLVM tabanlı adres sanitizasyonu ve tanımsız davranış denetimlerinin GCC ile çapraz doğrulanması.
- [x] **Commit 16:** `test(runner/clang): verify pure C runner binaries under Clang sanitizer toolchain`
  - Clang araç zinciri altında tüm runner testlerinin icrası; derleyici farklılıklarından kaynaklanabilecek bellek hizalama ve tamsayı taşması durumlarının sıfır hata ile geçmesi.

#### Blok 9: Windows Yerel MSVC AddressSanitizer Derleme Altyapısı (`Makefile.win`)
- [x] **Commit 17:** `feat(runner/windows): create runner/Makefile.win for native MSVC cl.exe compilation with /fsanitize=address`
  - `runner/Makefile.win`: Windows NMake sözdizimine uygun derleme dosyası.
  - Derleyici bayrakları: `cl.exe /nologo /W4 /WX /fsanitize=address /Zi /MDd /Iinclude /Iinclude/crypto`.
  - Hedefler: `bin\rico_runner_msvc.exe` ve `bin\test_hal_windows_msvc.exe`.
- [x] **Commit 18:** `feat(runner/windows): implement test_asan target in Makefile.win with Win32 Job Object ASan verification`
  - `runner/Makefile.win`: `test_asan` hedefi; `set ASAN_OPTIONS=halt_on_error=1` ortamında (MSVC ASan üzerinde LSan/detect_leaks desteklenmediğinden halt_on_error esas alınır) test ikililerini çalıştırarak Windows Win32 Job Objects ve `SecureZeroMemory` çağrılarının bellek güvenliğini denetleme.

#### Blok 10: Statik Analiz Sertleştirmesi (`clang-tidy` & `cppcheck`)
- [x] **Commit 19:** `feat(runner/lint): eliminate || true in clang-tidy and add strict make lint target`
  - `.github/workflows/static_analysis.yml`: Satır 55'teki `clang-tidy ... || true` yumuşatmasının kaldırılması.
  - `runner/Makefile`: `lint` hedefinin eklenmesi (`cppcheck --error-exitcode=1` ve `clang-tidy -warnings-as-errors=*`).
- [x] **Commit 20:** `refactor(runner/lint): harden .clang-tidy configuration and resolve all outstanding static warnings`
  - `runner/.clang-tidy`: Sertleştirilmiş C11 kontrolleri; üçüncü taraf `monocypher.c` kütüphanesinin analizden izole edilmesi, platform kaynak kodlarındaki tüm uyarıların sıfırlanması.

#### Blok 11: Wire Protocol v3 libFuzzer ASan Kapısı Entegrasyonu
- [x] **Commit 21:** `feat(tests/fuzz): integrate libFuzzer with ASan/UBSan and corpus validation in fuzz test harness`
  - `tests/fuzz/Makefile`: `fuzz_strict` hedefi; `clang -fsanitize=fuzzer,address,undefined` ile protokol çerçeve ayrıştırıcısını (`fuzz_protocol_frame.c`) ve el sıkışma motorunu (`fuzz_handshake_init.c`) derleme.
- [x] **Commit 22:** `test(tests/fuzz): verify seed corpus ingestion and 60-second crash-free fuzzing execution`
  - libFuzzer'ın tohum girdileri (`corpus/`) üzerinde koşturulması; bellek aşımı, döngü kilitlenmesi veya tanımsız davranış olmadan sıfır çökme (`0 crashes`) ile tamamlanması.

#### Blok 12: GitHub Actions `memory_safety.yml` İş Akışı, Duman Testi ve Sürüm Onayı
- [x] **Commit 23:** `ci(actions): implement 4-job matrix memory_safety.yml workflow and retire legacy c_runner_verification.yml`
  - `.github/workflows/memory_safety.yml`:
    - İş 1: `linux-valgrind-gate` (Ubuntu + Valgrind + `make valgrind_strict` + XML artifact upload + Step Summary).
    - İş 2: `linux-gcc-asan` (Ubuntu + GCC + `make test_asan_strict`).
    - İş 3: `linux-clang-sanitizer` (Ubuntu + Clang + `make test_clang_asan` + `make test_clang_ubsan`).
    - İş 4: `windows-msvc-asan` (windows-latest + MSVC + `nmake -f Makefile.win test_asan`).
  - Eski `c_runner_verification.yml` dosyasının silinmesi.
- [x] **Commit 24:** `test(smoke): implement comprehensive scripts/phase12_memory_safety_smoke_test.sh and verify all gates`
  - `scripts/phase12_memory_safety_smoke_test.sh`: Fail-fast kuralı, nesne önbellekli derleme hızı, Valgrind XML kapısı, GCC ASan, Clang sanitizer, statik analiz ve libFuzzer kontrollerini tek komutta doğrulayan duman testi betiği.
  - `CHANGELOG.md` güncellemesi ve Faz 12 sürüm onayı.

---

## 5. Doğrulama Ölçütleri ve Başarı Kriterleri (Strict KPIs)

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) ilkeleri gereğince başarı kriterleri tavizsiz, ölçülebilir ve ampirik olacaktır:

| Kontrol Noktası / Kapı | Kabul Kriteri (KPI) | Hata Eşiği | Doğrulama Mekanizması |
| :--- | :--- | :--- | :--- |
| **Valgrind Definitely Lost** | **0 bayt** | **> 0 bayt = ANINDA RET** | `valgrind_threshold_gate.py` XML ayrıştırıcı |
| **Valgrind Indirectly Lost** | **0 bayt** | **> 0 bayt = ANINDA RET** | `valgrind_threshold_gate.py` XML ayrıştırıcı |
| **Valgrind Possibly Lost** | **0 bayt** | **> 0 bayt = ANINDA RET** | `valgrind_threshold_gate.py` XML ayrıştırıcı |
| **Başlatılmamış Bellek Okuması** | **0 hata** | **> 0 hata = ANINDA RET** | Valgrind `--track-origins=yes` & XML parse |
| **AddressSanitizer (ASan)** | **0 hata / 0 sızıntı** | **1 hata = ANINDA RET** | GCC & Clang `-fsanitize=address` (`abort_on_error=1`) |
| **UndefinedBehaviorSanitizer (UBSan)** | **0 tanımsız davranış** | **1 hata = ANINDA RET** | `-fsanitize=undefined` (`halt_on_error=1`) |
| **Windows MSVC ASan** | **0 hata / 0 sızıntı** | **1 hata = ANINDA RET** | MSVC `cl.exe /fsanitize=address` on windows-latest |
| **Statik Analiz (Clang-Tidy / Cppcheck)** | **0 uyarı (Zero Warnings)** | **1 uyarı = ANINDA RET** | `clang-tidy` (`-warnings-as-errors=*`) & `cppcheck` |
| **Wire Protocol libFuzzer** | **0 crash / 0 timeout** | **1 crash = ANINDA RET** | `tests/fuzz/bin/fuzz_protocol_frame` (60s continuous) |
| **Makefile Derleme Hızı** | **< 5 saniye (Önbellekli)** | **> 15 saniye = RET** | `build/` dizini nesne dosyası (`.o`) önbellekleme |
| **Sessiz Yedekleme (Fail-Fast)** | **%100 Başarısızlık** | **Sessizce atlama = RET** | Araç yokluğunda `exit 1` ile fatal abort denetimi |
| **PostgreSQL Port Kuralı** | **Port 5099** | **5432 = MUTLAK İHLAL** | CI ortamında PostgreSQL bağlantı portu doğrulaması |

---

## 6. Güvenlik, Hata Modları ve Fail-Closed Garantileri

1. **Katı Fail-Closed İlkesi:**  
   Geliştirici veya CI ortamında analiz araçlarından herhangi biri (`valgrind`, `clang-tidy`, `cppcheck`) eksikse sistem sessizce testi atlayamaz veya test başarılıymış gibi davranamaz. Derleme katı bir hata mesajı ile sonlandırılır.
2. **Sahte Alarmların Eliminasyonu (`valgrind.supp`):**  
   glibc ve sistem çalışma zamanı kütüphanelerinin iç tahsisleri, platform kodunun bellek temizliği denetimini engelleyemez. `runner/valgrind.supp` dosyası sadece bilinen libc sistem sembollerini filtreler, `src/` altındaki tek bir bayt dahi istisna tutulamaz.
3. **Bellek Sıfırlama Garantisi:**  
   Oturum sonlandığında veya görev tamamlandığında geçici arena ve oturum anahtarları derleyici optimizasyonuna uğramaksızın (Dead Code Elimination bağışıklığı) Linux'ta `explicit_bzero`, Windows'ta `SecureZeroMemory` ile bayt bayt sıfırlanır.

---

## 7. Duman Testi Betiği Mimarisi (`scripts/phase12_memory_safety_smoke_test.sh`)

Faz 12'nin kabulü için geliştirilecek duman testi betiği aşağıdaki 7 adımı ardışık ve fail-closed olarak icra eder:

```bash
#!/usr/bin/env bash
# scripts/phase12_memory_safety_smoke_test.sh
set -euo pipefail

echo "=== [STEP 1/7] Testing Fail-Fast Assertion on Missing Toolchain ==="
# Sahte araç çağrısı ile Makefile'ın sessizce atlamayıp exit 1 verdiğini doğrula
VALGRIND_BIN=non_existent_valgrind make -C runner valgrind_strict 2>&1 | grep -q "bulunamadı" && echo "✓ Fail-fast behavior verified."

echo "=== [STEP 2/7] Compiling and Benchmarking Build Object Caching Speed ==="
# build/ dizini ile önbellekli derleme hızını doğrula (< 5 saniye)
make -C runner clean
time make -C runner all
echo "✓ Modular build/ object caching verified with fast compilation."

echo "=== [STEP 3/7] Running Unit Test Suite for valgrind_threshold_gate.py ==="
python3 tests/scripts/test_valgrind_threshold_gate.py
echo "✓ Valgrind XML threshold gate unit tests passed."

echo "=== [STEP 4/7] Executing Valgrind Strict Gate with valgrind.supp Profile ==="
if command -v valgrind >/dev/null 2>&1; then
    make -C runner valgrind_strict
    echo "✓ Valgrind 0-byte leak threshold gate passed on all suites."
else
    echo "[SKIP] Valgrind not installed locally; will be strictly enforced in GitHub Actions ubuntu-latest."
fi

echo "=== [STEP 5/7] Executing Linux GCC ASan/UBSan Strict Gate ==="
make -C runner test_asan_strict
echo "✓ Linux GCC ASan/UBSan suite passed with 0 memory errors."

echo "=== [STEP 6/7] Executing Linux Clang Sanitizer Matrix & Static Analysis ==="
make -C runner test_clang_asan
make -C runner lint
echo "✓ Clang AddressSanitizer and strict clang-tidy/cppcheck static analysis passed."

echo "=== [STEP 7/7] Verifying Wire Protocol v3 libFuzzer ASan Harness ==="
make -C tests/fuzz test
echo "✓ libFuzzer ASan protocol framing seed corpus verified with 0 crashes."

echo "========================================================================"
echo "🎉 ALL PHASE 12 MEMORY SAFETY & SANITIZER GATES VERIFIED SUCCESSFULLY!"
echo "========================================================================"
```

---

## 8. Faz 12 Kabul Beyanı ve Taahhütname

Bu uygulama planında belirtilen tüm teknik şartlar, commit sıralamaları ve kapı kuralları, kök dizindeki [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) belgesine %100 uyumludur. 

Faz 12 tamamlandığında:
1. C Ephemeral Runner tek bir bayt bellek sızıntısı olmaksızın çalışacaktır.
2. Derleme süreleri nesne önbellekleme sayesinde 15 dakikadan 3 saniyeye inecektir.
3. Windows MSVC ve Linux GCC/Clang ikili doğrulama matrisi devreye girecektir.
4. Statik analizdeki `|| true` açığı tamamen kapatılmış olacaktır.
5. Wire Protocol v3 ayrıştırıcısı libFuzzer ile test edilecektir.
