# 🧪 Rric00 (Rico) — Çok Katmanlı Test ve Doğrulama Stratejisi (Testing & Verification Strategy)

> **Standartlar:** LLVM AddressSanitizer, Valgrind, Linux netns, Go Concurrency Race Detector, pytest  
> **Dürüstlük ve Mühendislik Kuralları:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. Dürüstlük ve Bilimsel Doğrulama İlkeleri

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) gereğince, bu projedeki hiçbir performans veya güvenlik iddiası ampirik testlerle kanıtlanmadan kabul edilemez:
1. **Asla Zayıflatılmış Test Kabul Edilmez:** Testlerin geçmesi için toleransları yapay olarak yükseltmek, timeout sürelerini sonsuza çekmek veya başarısız assertion'ları silmek kesinlikle yasaktır.
2. **Matematiksel Tutarlılık:** Doğrulama hızı ve süresi $T = N / \text{OPS}$ formülüyle denetlenir. Ağ RTT süresi (Round Trip Time) hesaba katılmadan "mikrosaniyede bitti" iddiaları üretilemez.
3. **Hedef Sistem Etki Analizi:** Test altındaki hedef makinenin CPU/RAM ve meşru servis gecikmesi ölçülür. Bir test hedef servisi %40 yavaşlattıysa bu durum bir "başarı" değil, "ölçülebilir meşru operasyonel etki (degradation)" olarak raporlanır.

---

## 2. Dört Katmanlı Test Piramidi

```mermaid
flowchart BT
    subgraph L1 ["Katman 1: Birim Testler (Unit Tests)"]
        U_Go["Go Control Plane Birim Testleri\n(go test -v -race)"]
        U_C["C Runner Arena & Kripto Testleri\n(Custom Test Harness)"]
        U_Py["Python Plugin & Manifest Şema Testleri\n(pytest)"]
    end

    subgraph L2 ["Katman 2: Bellek Güvenliği & Sanitizer"]
        S_Valgrind["Valgrind Memcheck\n(--leak-check=full --error-exitcode=1)"]
        S_ASan["Clang/GCC AddressSanitizer & UBSan\n(-fsanitize=address,undefined)"]
    end

    subgraph L3 ["Katman 3: Ağ & Protokol İzolasyonu (netns)"]
        N_Netns["Linux Network Namespaces (veth)\n• Gecikme & Paket Kaybı Enjeksiyonu\n• Wire Protocol v3 Fuzzing"]
    end

    subgraph L4 ["Katman 4: Uçtan Uca Entegrasyon & Stres"]
        E2E_Full["Full E2E: REST -> Go CP -> C Runner -> Postgres 5099\n• Fail-Closed Scope Denetimi\n• Sıfır Kalıntı Doğrulaması"]
    end

    L1 --> L2
    L2 --> L3
    L3 --> L4
```

---

## 3. Bellek Güvenliği ve Kaçak Denetimi (Valgrind & ASan)

C Ephemeral Runner'ın en ufak bir bellek kaçağı yapmadığı CI/CD sürecinde aşağıdaki komutlarla doğrulanır:

### Valgrind Sıfır Kaçak Kuralı
```bash
# Makefile Hedefi: test_runner_valgrind
valgrind \
  --leak-check=full \
  --show-leak-kinds=all \
  --track-origins=yes \
  --verbose \
  --error-exitcode=1 \
  ./bin/test_runner_core
```
*Kural:* 1 bayt dahi sızıntı tespit edilirse (`definitely lost > 0` veya `indirectly lost > 0`), derleme süreci derhal kırılır.

### LLVM AddressSanitizer (ASan) & UndefinedBehaviorSanitizer (UBSan)
```bash
# Makefile Derleme Bayrakları:
CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer -g
```
Bu bayraklar ile buffer overflow, out-of-bounds array access, use-after-free ve alignment hataları derleme ve çalışma anında yakalanır.

---

## 4. İzole Ağ Simülasyonu (Linux Network Namespaces - `netns`)

Gerçek kurumsal ağ ortamını simüle etmek için Docker veya ana makinede izole ağ isim alanları (`ip netns`) oluşturulur:

```bash
#!/usr/bin/env bash
# scripts/setup_test_netns.sh
set -euo pipefail

# Namespaces oluştur
ip netns add ns_control_plane
ip netns add ns_target_host

# Sanal kablo (veth pair) oluştur
ip link add veth_cp type veth peer name veth_target

# Uçları namespaces'lere bağla
ip link set veth_cp netns ns_control_plane
ip link set veth_target netns ns_target_host

# IP adreslerini ata
ip netns exec ns_control_plane ip addr add 10.200.0.10/24 dev veth_cp
ip netns exec ns_control_plane ip link set veth_cp up
ip netns exec ns_control_plane ip link set lo up

ip netns exec ns_target_host ip addr add 10.200.0.20/24 dev veth_target
ip netns exec ns_target_host ip link set veth_target up
ip netns exec ns_target_host ip link set lo up

# Ağ gecikmesi ve paket kaybı simülasyonu (Netem)
# 20ms RTT gecikme ve %1 paket kaybı enjekte et
ip netns exec ns_control_plane tc qdisc add dev veth_cp root netem delay 20ms loss 1%
```

---

## 5. Protokol Fuzzing (Wire Protocol v3)

Ağ üzerinden gelebilecek bozuk, taşan veya manipüle edilmiş paketlere karşı C ayrıştırıcısı `libFuzzer` veya `AFL++` ile test edilir:

```c
// tests/fuzz/fuzz_protocol_frame.c
#include <stdint.h>
#include <stddef.h>
#include "protocol.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    frame_header_t header;
    uint8_t payload_out[65536];

    // Rastgele bayt akışının ayrıştırıcıyı çökertmediği (crash-safe) doğrulanır
    wire_proto_parse_frame(data, size, &header, payload_out, sizeof(payload_out));
    return 0;
}
```

---

## 6. Otomatik Test Matrisi ve CI/CD Pipeline

```yaml
# .github/workflows/production_verification.yml
name: Production-Readiness Verification

on:
  push:
    branches: [ refactor/production-readiness, main ]
  pull_request:
    branches: [ main ]

jobs:
  verify_control_plane:
    name: Go Control Plane (Race & Unit Tests)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.23'
      - name: Run Go Unit Tests with Race Detector
        run: go test -v -race ./...

  verify_ephemeral_runner:
    name: C Runner (Static Musl, ASan & Valgrind)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install Dependencies
        run: sudo apt-get update && sudo apt-get install -y musl-tools valgrind clang
      - name: Compile and Run ASan Tests
        run: make test_asan
      - name: Run Valgrind Leak Verification
        run: make test_valgrind

  verify_plugins_and_db:
    name: Python Plugins & PostgreSQL 5099 Integrity
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
        env:
          POSTGRES_DB: rric00_test_db
          POSTGRES_USER: rric00_test
          POSTGRES_PASSWORD: test_secret_pass
        ports:
          - 5099:5432 # Port kuralı: Dışarıya 5099 olarak açılır!
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - name: Run Plugin Contract Tests
        run: pytest tests/test_plugins.py
```
