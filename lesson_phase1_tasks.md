# 🎓 Rric00 (Rico) — Faz 1 Kapanış Dersi: Wire Protocol v3 ve Dosyasız In-Memory Yürütme

> **Ders Başlığı:** Go Wire Protocol v3 Motoru & C Ephemeral Runner `memfd_create` Yürütme Kovanı  
> **Aşama:** Faz 1 Son Görevleri (Masterclass Düzeyinde Teknik Analiz)  
> **Konular:** Protobuf Sözleşmeleri, 32-Bayt Binary Framing, RFC 8439 Nonce Matematiği, RFC 6479 Anti-Replay, In-Memory Pipes & Deadlock Çözümü, `memfd_create` + `fexecve` Sıfır Disk İzi, Statik Derleme  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 🧭 Giriş: Bu İki Görev Neden Platformun Omurgasıdır?

Rric00 projesinde Faz 1'in temel amacı şuydu:
1. **Control Plane Tarafı:** Hedef makinelerle konuşacak tip-güvenli, düşük gecikmeli ve kriptografik saldırılara (özellikle Replay Attack) karşı bağışık bir ikili ağ protokolü kurmak.
2. **Runner Tarafı:** Hedef kurumsal sistemde çalışırken disk üzerinde **hiçbir geçici dosya veya kalıntı izi (zero filesystem residue)** bırakmadan, bellek arenası içinde izole eklenti çalıştırabilen bir yürütme kovanı inşa etmek.

Bu ders dokümanında, tamamlanan bu iki kritik görevin mimari temellerini, işletim sistemi ve ağ seviyesindeki derinlikleriyle inceliyoruz.

---

## 📡 Bölüm 1: Go Control Plane — Wire Protocol v3 & Protobuf Entegrasyonu

### 1. Neden Hem Protobuf Hem de Wire Protocol v3?

Modern sistem mimarisinde iki farklı iletişim ihtiyacı vardır:
* **Protobuf v3 (`api/proto/v3/`):** Üst seviye servis orkestrasyonu içindir. Görev parametreleri (`TaskAssignment`), kanıt telemetrisi (`EvidenceChunk`) ve el sıkışma sözleşmeleri gRPC ile güçlü tip kontrolü sağlar.
* **Wire Protocol v3 (`control-plane/pkg/protocol/` & `runner/include/protocol.h`):** Ham TCP soketi üzerinde çalışan, kesin bayt hizalamalı (strictly packed) 32-baytlık ikili başlık çerçevesidir. JSON veya metin tabanlı protokollerin yarattığı ayrıştırma (parsing) ek yükünü ve güvenlik açıklarını ortadan kaldırır.

### 2. 32-Baytlık İkili Çerçeve Düzeni (Binary Frame Layout)

C ve Go taraflarının ağ üzerinde bayt-bayt konuşabilmesi için başlık şu düzende paketlenmiştir:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Magic (0x5249434F)                      | -> "RICO" (Big-Endian)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (3)  |   Frame Type  |     Flags     |   Reserved    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Stream ID            |        Padding (0x0000)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        | -> Monotonik Sıra
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Payload Length                        | -> Azami 16 MB
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                       AEAD Nonce / IV                         + -> 12 Bayt (RFC 8439)
|                          (96 bits)                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Payload (N Bayt)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 3. RFC 8439 Nonce Matematiği: Çakışmasızlık Garantisi

ChaCha20-Poly1305 gibi AEAD şifreleme algoritmalarında en ölümcül hata, **aynı anahtar ile aynı nonce değerinin iki farklı pakette kullanılmasıdır (Nonce Reuse Catastrophe)**. Nonce reuse gerçekleştiği anda saldırgan simetrik anahtarı matematiksel olarak çözebilir.

Bu zafiyeti önlemek için Rric00'da deterministik 12-baytlık nonce şu formülle türetilir:

$$\text{Nonce} = \Big[\text{Sender\_Role\_Bit} \,\|\, \text{StreamID}_{(31\text{-bit})}\Big]_{(4\text{ bayt})} \;\|\; \Big[\text{Monotonic\_Counter}_{(64\text{-bit})}\Big]_{(8\text{ bayt})}$$

* **Control Plane Gönderisi:** En yüksek anlamlı bit (MSB) daima `0`dır.
* **Runner Gönderisi:** En yüksek anlamlı bit (MSB) daima `1`dir (`0x80000000`).

**Mühendislik Sonucu:** Control Plane ve Runner aynı TCP akışında (`StreamID`), aynı anda ve aynı sayaç değerinde (`PacketCounter = 42`) paket gönderseler dahi MSB rol biti nedeniyle noncelar asla çakışamaz:
$$P(\text{Collision}) = 0$$

### 4. RFC 6479 Anti-Replay Kayar Penceresi (Sliding Window)

Ağ üzerindeki pasif bir dinleyici (MitM veya ağ tap'i), şifresini çözemediği bir komut paketini yakalayıp 10 dakika sonra ağa tekrar enjekte edebilir (Replay Attack). Bunu önlemek için 64-paketlik kayar pencere algoritması kurduk:

```go
type ReplayWindow struct {
    lastSeq      uint32
    windowBitmap uint64
    initialized  bool
}
```

* **Mantık:** Sıra numarası farkı işaretli tamsayı ile hesaplanır: $\Delta = \text{int32}(\text{seq} - \text{last\_seq})$.
* $\Delta > 0$: Yeni ve ileri bir paket geldiğinde pencere bit haritası $\Delta$ kadar sola kaydırılır (`windowBitmap << diff | 1`) ve en büyük sıra numarası güncellenir.
* $-64 < \Delta \le 0$: Ağda gecikmiş ancak pencere sınırları içindeki bir paket geldiğinde, bit haritasında ilgili pozisyona bakılır (`windowBitmap & (1 << |diff|)`). Eğer bit `1` ise paket **DAHA ÖNCE İŞLENMİŞTİR (DROP)**; `0` ise ilk kez geliyordur, bit `1` yapılır ve **KABUL EDİLİR**.
* $\Delta \le -64$: Paket 64 sıra gerisinde kalmış çok eski bir pakettir; derhal **DROP** edilir.

---

## ⚡ Bölüm 2: C Ephemeral Runner — In-Memory Yürütme ve Sıfır Kalıntı

### 1. `system()` Neden Yasaktır?

Birçok acemi güvenlik aracı hedefte komut çalıştırmak için C `system("sh -c '...'")` fonksiyonunu çağırır. Bu iki büyük felakete yol açar:
1. **Shell Injection:** Parametreler tırnak işaretleriyle kaçırılmazsa ters tırnak veya `; rm -rf` enjeksiyonlarına açık hale gelir.
2. **Süreç Takipsizliği:** `system()` arka planda shell açar; asıl hedef sürecin PID'si bilinmediği için acil iptal veya zaman aşımında alt süreç sistemde zombi kalır.

Rric00'da kesin kural: **Asla `system()` kullanılmaz! Doğrudan `fork()` + `execve()` veya `fexecve()` ile kesin argüman dizisi (`argv[]`) yürütülür.**

### 2. Anonim POSIX Boruları ve Deadlock Tuzağı

Standart çıktı ve hataları diske (`/tmp/output.log`) yazmak, kurumsal testlerde adli iz bırakır ve EDR dosya tarayıcılarını tetikler. Bu nedenle anonim borular (`pipe()`) kullanılarak veriler doğrudan RAM'deki Bounded Memory Arena'ya çekilir.

#### Kritik Deadlock Tuzağı ve Çözümü:
Linux çekirdeğinde bir pipe'ın tampon kapasitesi varsayılan olarak **64 KB**'dir.
* Eğer alt süreç 100 KB çıktı üretirse ve ana süreç sadece `waitpid()` ile sürecin bitmesini beklerse:
  * Alt süreç 64 KB yazdıktan sonra boru dolduğu için `write()` çağrısında **BLOKE OLUR**.
  * Ana süreç alt sürecin çıkmasını beklediği için **BLOKE OLUR**.
  * **Sonuç: Sistem sonsuz kilitlenmeye (Deadlock) girer!**

#### Çözüm: Non-blocking Multiplexed `poll()`
```c
// Okuma uçları non-blocking moda alınır
fcntl(stdout_pipe[0], F_SETFL, flags | O_NONBLOCK);
fcntl(stderr_pipe[0], F_SETFL, flags | O_NONBLOCK);

// poll() ile her iki boru aynı anda dinlenir
int poll_res = poll(fds, 2, remaining_ms);
```
Ana süreç, alt süreç henüz çalışırken borulardaki veriyi sürekli tüketerek arena belleğine çeker; böylece 64 KB sınırı asla tıkanmaz ve deadlock imkansız hale gelir.

### 3. `memfd_create()` + `fexecve()` Mucizesi: Sıfır Dosya Sistemi İzi

Geleneksel testlerde bir script çalıştırılmak istendiğinde geçici bir `.sh` veya `.py` dosyası diske kaydedilir, izinleri `chmod +x` yapılır ve çalıştırılır. Bu yöntem kurumsal adli analizde büyük bir denetim bulgusudur.

Linux Kernel 3.17 ile gelen `memfd_create()` sistem çağrısı bu sorunu kökten çözer:

```mermaid
sequenceDiagram
    autonumber
    participant RAM as Bellek Arenası
    participant Kernel as Linux Çekirdeği
    participant Child as Alt Süreç

    RAM->>Kernel: memfd_create("rico_probe", 0)
    Note over Kernel: Disk üzerinde dosya YOKTUR!<br/>Yalnızca RAM'de anonim bir dosya tanımlayıcısı (fd) açılır.
    RAM->>Kernel: write(memfd, script_bytes, len)
    RAM->>Child: fork() (fd alt sürece miras kalır)
    Child->>Kernel: fexecve(memfd, argv, envp)
    Note over Kernel: Linux çekirdeği yükü doğrudan<br/>RAM dosya tanımlayıcısından execute eder!
    RAM->>Kernel: close(memfd) (Ana süreç tanımlayıcıyı kapatır)
```

**Mühendislik Kazanımı:**
* Hedef dosya sistemine (`ext4`, `xfs`, `/tmp`, `/dev/shm`) **TEK BİR BAYT DAHİ YAZILMAZ**.
* Dosya sistemi erişim zaman damgaları (atime/mtime), inode tahsisatları ve disk günlüğü (journal) tetiklenmez.
* Test bittiğinde dosya tanımlayıcısı kapandığı an Linux çekirdeği RAM alanını işletim sistemine iade eder.

### 4. Watchdog & Yetim Süreç Önleme (`prctl(PR_SET_PDEATHSIG)`)

Alt sürecin sistemde yetim (orphan/zombie) kalmaması için iki katmanlı koruma uygulanır:
1. **Yazılımsal Watchdog:** Görev süresi (örn: 30s) aşıldığında ana süreç alt süreci derhal `kill(pid, SIGKILL)` ile vurur ve `waitpid` ile temizler.
2. **Çekirdek Seviyesi Güvence:**
   ```c
   #ifdef __linux__
   prctl(PR_SET_PDEATHSIG, SIGKILL);
   #endif
   ```
   Eğer ana runner süreci bir `kill -9` veya çekirdek çökmesi ile beklenmedik şekilde aniden ölürse, Linux çekirdeği alt sürece ANINDA `SIGKILL` göndererek yetim kalmasını engeller.

### 5. Sıfır Kalıntı İlkesi: `arena_destroy_and_wipe`

Tüm yürütme tamamlandıktan sonra, hafızada kalan token'lar, komut çıktıları veya hassas anahtarlar `secure_wipe` (`explicit_bzero`) ile RAM üzerinde `0x00` ile ezilir:
```c
static inline void secure_wipe(void *v, size_t n) {
    if (!v || n == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)v;
    while (n--) {
        *p++ = 0;
    }
}
```
Derleyicinin optimizasyon bayrakları (`-O2`) bu sıfırlamayı silemez (`volatile` işaretçi koruması).

---

## 🏗️ Bölüm 3: Musl-Static Derleme Boru Hattı

Geleneksel C programları hedef sistemin `glibc` sürümüne bağımlıdır. Örneğin Ubuntu 24.04 üzerinde derlenen bir ikili dosya, CentOS 7 veya Debian 10 üzerinde çalıştırıldığında `GLIBC_2.34 not found` hatasıyla çöker.

Bu sorunu çözmek için `runner/Makefile` içerisine bağımsız statik derleme hedefleri eklenmiştir:

```makefile
static: CFLAGS += -static
static: clean $(RUNNER_BIN)
	strip $(RUNNER_BIN)

musl: CC = musl-gcc
musl: CFLAGS += -static
musl: clean $(RUNNER_BIN)
	strip $(RUNNER_BIN)
```

`file runner/bin/rico-runner` çıktısı:
```text
runner/bin/rico-runner: ELF 64-bit LSB executable, x86-64, statically linked, stripped
```
`ldd runner/bin/rico-runner` çıktısı:
```text
özdevimli bir çalıştırılabilir değil (not a dynamic executable)
```
Bu sayede üretilen ikili dosya, Linux çekirdeği 3.10+ olan HERHANGİ bir Linux dağıtımında harici hiçbir kütüphane aramaksızın doğrudan çalışır.

---

## 📊 Özet Değerlendirme ve Faz 2'ye Hazırlık

| Mimari Bileşen | Gerçekleştirilen Mühendislik | Sağlanan Güvence |
| :--- | :--- | :--- |
| **Ağ Protokolü** | 32-Bayt Packed Başlık + BigEndian | Düşük gecikme, sıfır serileştirme ek yükü |
| **Replay Koruması** | RFC 6479 64-Paket Kayar Pencere | Ağ üzerinde yakalanan paketlerin tekrar iletiminin %100 engellenmesi |
| **Nonce Türetimi** | RFC 8439 MSB Rol Biti + Monotonik Sayaç | Control Plane ve Runner arasında $P(\text{Collision}) = 0$ |
| **Yürütme Kovanı** | Anonim POSIX Boruları + `poll()` | Sıfır disk izi, pipe buffer kilitlenmelerine (deadlock) karşı tam koruma |
| **In-Memory RAM Yürütme** | `memfd_create()` + `fexecve()` | Hedef dosya sistemine tek bayt yazmadan tamamen RAM üzerinde çalıştırma |
| **Yetim Süreç Önleme** | Watchdog Timer + `PR_SET_PDEATHSIG` | Alt süreçlerin hedefte zombi veya kontrolsüz kalmasını kesin engelleme |
| **Hafıza Temizliği** | `secure_wipe` / `explicit_bzero` | Bellek dökümlerinde (memory dump) hassas kalıntı bırakmama |
| **Taşınabilirlik** | Musl / Static GCC derleme boru hattı | Herhangi bir Linux dağıtımında `.so` bağımlılığı olmadan çalışma |

Bu iki görevin tamamlanmasıyla **Faz 1 resmi olarak %100 kapanmıştır**. Artık veri katmanı olan **Faz 2 (PostgreSQL 5099 DDL, Migrations ve WORM Kanıt Defteri Entegrasyonu)** aşamasına sağlam ve sarsılmaz bir temel üzerinde başlanabilir. 🚀
