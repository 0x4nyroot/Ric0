# 🧪 Rric00 (Rico) — Bellek Güvenliği, Valgrind XML Eşik Kapısı ve CI/CD Sanitizer Boru Hattı Şartnamesi (Memory Safety & ASan/Valgrind Pipeline)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Kapsam:** C Ephemeral Runner (Linux & Windows), Bump-Pointer Arena, Monocypher Kripto Motoru, Süreç Yürütücü  
> **Temel İlke:** "Zero-Leak & Zero-Undefined-Behavior" — Tek bir bayt bellek sızıntısı veya tanımsız davranış testi kıran kritik hata kabul edilir.  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (Mühendislik Dürüstlüğü, Sahte Başarı Göstermeme, Testleri Zayıflatmama)

---

## 1. Mimari Sorun: Makefile Sessiz Yedekleme (Silent Fallback) Zafiyeti

Mevcut `runner/Makefile` (satır 105-125) incelendiğinde aşağıdaki gizli zafiyet tespit edilmiştir:

```makefile
# ❌ HATALI MEVCUT DURUM (runner/Makefile)
valgrind: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -Iinclude -Iinclude/crypto
valgrind: clean $(TEST_BINS)
	@if command -v valgrind > /dev/null 2>&1; then \
		for t in $(TEST_BINS); do \
			valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=1 ./$$t || exit 1; \
		done; \
	else \
		echo "[INFO] Valgrind not found in path; executing AddressSanitizer leak check (test_asan)..."; \
		$(MAKE) test_asan; \
	fi
```

### Neden Kabul Edilemez?
1. **Sessiz Test Atlama (False Sense of Security):** CI/CD veya geliştirici ortamında `valgrind` paketi kurulu olmadığında kural sessizce ASan'a düşmektedir. Valgrind ile ASan aynı şey değildir; Valgrind başlatılmamış bellek okumalarını (`uninitialized memory reads`), geçersiz dosya tanıtıcılarını ve `still reachable` bellek bloklarını ASan'dan farklı yöntemlerle yakalar.
2. **[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) İhlali:** Test aracının yokluğu bir hata olarak fırlatılmalı (`exit 1`), test atlanmamalı veya başka bir araçla maskelenmemelidir.

---

## 2. Düzeltilmiş ve Sertleştirilmiş Makefile Hedefleri

Yeni standart uyarınca, talep edilen analiz aracı kurulu değilse derleme anında **hata ile durmalı (fail-fast)** ve XML rapor formatı ile eşik denetimi yapılmalıdır:

```makefile
# ✅ YENİ SERTLEŞTİRİLMİŞ MAKEFILE HEDEFLERİ
VALGRIND_BIN ?= valgrind
VALGRIND_XML_DIR = reports/valgrind

# Valgrind Zorunlu Eşik Hedefi (Sessiz fallback kesinlikle yasaklanmıştır)
valgrind_strict: clean $(TEST_BINS)
	@which $(VALGRIND_BIN) > /dev/null 2>&1 || { \
		echo "❌ [FATAL] '$(VALGRIND_BIN)' bulunamadı! Valgrind kurulu olmadan bu kural çalıştırılamaz."; \
		exit 1; \
	}
	@mkdir -p $(VALGRIND_XML_DIR)
	@for t in $(TEST_BINS); do \
		base_name=$$(basename $$t); \
		echo "[VALGRIND] Analiz ediliyor: $$base_name ..."; \
		$(VALGRIND_BIN) \
			--leak-check=full \
			--show-leak-kinds=all \
			--track-origins=yes \
			--error-exitcode=100 \
			--xml=yes \
			--xml-file=$(VALGRIND_XML_DIR)/$$base_name.xml \
			$$t || { echo "❌ $$base_name Valgrind testinden geçemedi!"; exit 1; }; \
		python3 ../scripts/valgrind_threshold_gate.py $(VALGRIND_XML_DIR)/$$base_name.xml || exit 1; \
	done
	@echo "✓ Tüm testler Valgrind 0-byte sızıntı kapısından başarıyla geçti."

# AddressSanitizer + UndefinedBehaviorSanitizer (ASan/UBSan)
test_asan_strict: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g \
	-fsanitize=address,undefined -fno-omit-frame-pointer \
	-Iinclude -Iinclude/crypto
test_asan_strict: clean $(TEST_BINS)
	@export ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:halt_on_error=1:strict_string_checks=1; \
	export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1; \
	for t in $(TEST_BINS); do \
		echo "[ASAN/UBSAN] Koşturuluyor: $$t ..."; \
		$$t || { echo "❌ $$t ASan/UBSan hatası üretti!"; exit 1; }; \
	done
	@echo "✓ Tüm testler ASan ve UBSan kontrollerinden sıfır hata ile geçti."
```

---

## 3. Valgrind XML Eşik Kapısı Doğrulayıcı (`scripts/valgrind_threshold_gate.py`)

CI/CD hattında insan gözünün logları kaçırmasını önlemek için XML çıktısını ayrıştıran ve sıfır tolerans uygulayan otomatik bekçi:

```python
#!/usr/bin/env python3
"""
scripts/valgrind_threshold_gate.py
Valgrind XML raporlarını ayrıştırarak kesin 0 sızıntı ve 0 hata kapısını denetler.
"""

import sys
import xml.etree.ElementTree as ET

def evaluate_valgrind_xml(xml_file_path: str) -> bool:
    print(f"[*] Valgrind XML raporu inceleniyor: {xml_file_path}")
    try:
        tree = ET.parse(xml_file_path)
        root = tree.getroot()
    except Exception as e:
        print(f"❌ [HATA] XML raporu okunamadı: {e}")
        return False

    errors = root.findall(".//error")
    error_count = len(errors)

    # Bellek sızıntı özetlerini topla
    leak_summary = {
        "definitely_lost": 0,
        "indirectly_lost": 0,
        "possibly_lost": 0,
        "still_reachable": 0
    }

    for leak in root.findall(".//error"):
        kind_text = leak.findtext("kind") or ""
        if "Leak" in kind_text:
            xwhat = leak.find("xwhat")
            if xwhat is not None:
                leaked_bytes_str = xwhat.findtext("leakedbytes")
                xtext = (xwhat.findtext("text") or "").lower()
                if leaked_bytes_str:
                    try:
                        nbytes = int(leaked_bytes_str)
                    except ValueError:
                        nbytes = 0
                    if "definitely lost" in xtext:
                        leak_summary["definitely_lost"] += nbytes
                    elif "indirectly lost" in xtext:
                        leak_summary["indirectly_lost"] += nbytes
                    elif "possibly lost" in xtext:
                        leak_summary["possibly_lost"] += nbytes
                    elif "still reachable" in xtext:
                        leak_summary["still_reachable"] += nbytes

    print(f"    - Toplam Valgrind Hatası: {error_count}")
    print(f"    - Definitely Lost:       {leak_summary['definitely_lost']} bayt")
    print(f"    - Indirectly Lost:       {leak_summary['indirectly_lost']} bayt")
    print(f"    - Possibly Lost:         {leak_summary['possibly_lost']} bayt")
    print(f"    - Still Reachable:       {leak_summary['still_reachable']} bayt")

    # Kesin Eşik Kuralları
    if error_count > 0:
        print(f"❌ [KAPI REDDİ] {error_count} adet bellek erişim veya başlatılmamış bayt hatası tespit edildi!")
        for idx, err in enumerate(errors, 1):
            text = err.findtext("text") or "Bilinmeyen hata"
            print(f"       {idx}. {text}")
        return False

    if leak_summary["definitely_lost"] > 0 or leak_summary["indirectly_lost"] > 0:
        print("❌ [KAPI REDDİ] Kesin bellek sızıntısı tespit edildi!")
        return False

    if leak_summary["possibly_lost"] > 0:
        print("❌ [KAPI REDDİ] Şüpheli bellek sızıntısı (possibly lost) tespit edildi!")
        return False

    print("✅ [KAPI ONAYI] Rapor sıfır sızıntı ve sıfır hata ile onaylandı.")
    return True

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Kullanım: python3 valgrind_threshold_gate.py <rapor.xml>")
        sys.exit(1)

    if not evaluate_valgrind_xml(sys.argv[1]):
        sys.exit(1)
    sys.exit(0)
```

---

## 4. Microsoft Windows Üzerinde Clang-cl / MSVC AddressSanitizer Pipeline

Windows ortamında derlenen Ephemeral Runner ikilileri için GitHub Actions üzerinde MSVC veya Clang-cl tabanlı AddressSanitizer doğrulaması zorunludur:

### MSVC Derleme Parametreleri
```cmd
:: Windows Developer Command Prompt / CI Script
cl.exe /nologo /W4 /WX /fsanitize=address /Zi /MDd ^
    /Iinclude /Iinclude/crypto ^
    src/main.c src/hal/windows/*.c src/arena.c src/cleanup.c src/crypto/monocypher.c ^
    ws2_32.lib iphlpapi.lib /Fe:bin\rico-runner-win-asan.exe
```

### Windows ASan Ortam Değişkenleri
```cmd
:: MSVC AddressSanitizer üzerinde LSan (detect_leaks) desteklenmediğinden halt_on_error kullanılır
set ASAN_OPTIONS=halt_on_error=1
bin\rico-runner-win-asan.exe --test
```

---

## 5. Çok Katmanlı GitHub Actions CI/CD İş Akışı (`.github/workflows/memory_safety.yml`)

```yaml
name: "Memory Safety & Zero-Leak Verification Pipeline"

on:
  push:
    branches: [ "refactor/production-readiness", "main" ]
  pull_request:
    branches: [ "refactor/production-readiness", "main" ]

jobs:
  linux-valgrind-gate:
    name: "Linux (Ubuntu) — Valgrind Strict XML Gate"
    runs-on: ubuntu-latest
    steps:
      - name: "Kodu Çek"
        uses: actions/checkout@v4

      - name: "Valgrind ve Bağımlılıkları Kur"
        run: |
          sudo apt-get update
          sudo apt-get install -y valgrind build-essential python3

      - name: "Valgrind Katı Sızıntı Testlerini Çalıştır"
        working-directory: runner
        run: |
          make valgrind_strict

  linux-asan-ubsan:
    name: "Linux (GCC) — ASan + UBSan Full Suite"
    runs-on: ubuntu-latest
    steps:
      - name: "Kodu Çek"
        uses: actions/checkout@v4

      - name: "ASan ve UBSan ile Derle ve Koştur"
        working-directory: runner
        run: |
          make test_asan_strict

  windows-asan:
    name: "Windows (MSVC) — AddressSanitizer Gate"
    runs-on: windows-latest
    steps:
      - name: "Kodu Çek"
        uses: actions/checkout@v4

      - name: "MSVC Geliştirici Ortamını Hazırla"
        uses: ilammy/msvc-dev-cmd@v1

      - name: "Windows Runner'ı ASan ile Derle ve Test Et"
        run: |
          nmake -f Makefile.win test_asan
```

---

## 6. Bump-Pointer Arena ve Sıfır Sızıntı Kuralları

1. **Ömür Döngüsü Boyunca `malloc` Yasağı:**
   Ağ olay döngüsü (`session_network_event_loop`) içinde standart `malloc` çağrısı yapılamaz. Tüm tahsisler oturum başında ayrılan sabit boyutlu (örneğin 4 MB) bump-pointer arenadan (`arena_alloc`) yapılır.
2. **Döngü Başı Sıfırlama (`arena_reset`):**
   Her işlenen ağ çerçevesinin (`rx_frame`) ardından veya döngü başında `arena->offset = 0` çağrılarak bellek birikmesi önlenir.
3. **Oturum Kapanışında `explicit_bzero` / `SecureZeroMemory`:**
   Arena serbest bırakılmadan önce tüm tampon bayt bayt güvenli şekilde sıfırlanır; böylece bellek dökümü (core dump) veya swap alanında anahtar/veri kalıntısı bırakılmaz.
