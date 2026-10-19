# 🛡️ Rric00 (Rico) — Fail-Closed Kapsam Doğrulama Motoru ve 5099 Port Güvencesi Şartnamesi (Fail-Closed Scope Specification & Port 5099 Enforcement)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Temel İlke:** "Fail-Closed" — Doğrulanamayan, imzalanmamış, zamanı aşmış veya hedef makineyle uyuşmayan her talep istisnasız reddedilir ve bellek sıfırlanır.  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099 Kesin Kuralı, Sıfır Kalıntı / Zero-Residue, Mühendislik Dürüstlüğü)

---

## 1. Mimari Problem ve Güvenlik Açığı Tespiti (Vulnerability & Threat Context)

Rric00 platformunun kod tabanı (`runner/src/scope.c`) üzerinde yapılan derin mimari denetimde iki adet kritik kurumsal güvenlik zaafı tespit edilmiştir:

1. **Hedef Arayüz IP Eşleşmesi Eksikliği (Local Interface Verification Gap):**
   `runner_scope_verify_and_parse_at_time` fonksiyonu, imzalı JSON token içerisindeki `target_ip` alanını başarıyla ayrıştırmakta ve Ed25519 imzasını doğrulamaktadır; **ancak bu IP adresinin gerçekten ajanın (Runner) üzerinde çalıştığı makinenin yerel ağ arayüzlerine (NIC) ait olup olmadığını denetlememektedir.**
   - *Tehdit Senaryosu:* `10.0.1.5` için üretilmiş geçerli bir test token'ı, yanlışlıkla veya yetkisizce `192.168.1.50` IP'sine sahip bir üretim sunucusunda çalıştırılırsa, token imzası geçerli olduğu için Runner testi yetkisiz makinede icra edecektir!
2. **DNS Rebinding & Dinamik Çözümleme Riski:**
   Eğer kapsam token'ı doğrudan literal IP yerine alan adı (hostname) kabul ederse, DNS Rebinding saldırılarıyla izinli bir ad üzerinden kapsam dışı hassas hedeflere yönlendirme yapılabilir.
3. **Zaman Sapması (Clock Drift) Manipülasyonu:**
   Sistem saatinin manipüle edilmesi veya NTP senkronizasyonunun kopması durumunda süresi geçmiş token'ların geçerli sayılması riski.
4. **Veritabanı Port Standart Sapması Riski:**
   [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) 4.1 maddesi uyarınca veritabanı portu **asla standart 5432 olamaz; kesinlikle 5099 olmalıdır.** DSN stringlerinde port unutulduğunda pgx kütüphanesinin varsayılan 5432'ye sessizce düşmesi (silent fallback) engellenmelidir.

---

## 2. İki Aşamalı Fail-Closed Kapsam Mimarisi (Dual-Gate Architecture)

Sistem, iki bağımsız güvenlik kapısı (Gate) ile yetkilendirme sağlar:

```mermaid
flowchart TD
    subgraph Gate1 ["1. Kapı: Control Plane Yetkilendirme Motoru (Admission Gate)"]
        Req["Doğrulama Görev Talebi"] --> CIDRCheck{"Hedef IP, İzinli<br/>CIDR İçinde mi?"}
        CIDRCheck -- Hayır --> Reject1["❌ SCOPE_VIOLATION: CIDR Dışı (Log & Drop)"]
        CIDRCheck -- Evet --> BlacklistCheck{"Kara Liste / Hassas IP mi?<br/>(Örn: 169.254.169.254, Gateway)"}
        BlacklistCheck -- Evet --> Reject2["❌ SCOPE_VIOLATION: Yasaklı IP"]
        BlacklistCheck -- Hayır --> TimeWindowCheck{"Aktif Zaman Penceresinde mi?<br/>(window_start <= t <= window_end)"}
        TimeWindowCheck -- Hayır --> Reject3["❌ SCOPE_VIOLATION: Zaman Penceresi Dışı"]
        TimeWindowCheck -- Evet --> TokenMint["✍️ Ed25519 ile Kapsam Tokenı İmzala<br/>(RFC 8785 Kanonik JSON + Master PrivKey)"]
    end

    subgraph Gate2 ["2. Kapı: Ephemeral Runner Yerinde Doğrulama (In-Situ Host Gate)"]
        TokenMint ==>|"Wire Protocol v3 (FRAME_TASK_ASSIGN)"| RunnerScope
        RunnerScope["Runner Kapsam Motoru"] --> SigCheck{"Ed25519 İmzası Geçerli mi?<br/>(Master PubKey ile)"}
        SigCheck -- Hayır --> Abort1["🛑 RICO_SCOPE_ERR_SIG_FAIL<br/>(Bellek Sıfırla & Çık)"]
        SigCheck -- Evet --> TimeCheck{"Süre Doldu mu? (|t_sys - t_tok| <= 60s)<br/>valid_until >= current_time"}
        TimeCheck -- Hayır --> Abort2["🛑 RICO_SCOPE_ERR_EXPIRED / CLOCK_DRIFT<br/>(Bellek Sıfırla & Çık)"]
        TimeCheck -- Evet --> CRLCheck{"Token Acil İptal Listesinde mi?<br/>(CRL / Revocation Bitmap)"}
        CRLCheck -- Evet --> Abort3["🛑 RICO_SCOPE_ERR_REVOKED<br/>(Killswitch & Sıfırla)"]
        CRLCheck -- Hayır --> NICCheck{"Token'daki target_ip,<br/>Makinenin Yerel NIC'lerinden Birine Ait mi?"}
        NICCheck -- Hayır --> Abort4["🛑 RICO_SCOPE_ERR_HOST_MISMATCH<br/>(Host Uyuşmazlığı, Acil Çıkış)"]
        NICCheck -- Evet --> Exec["✅ Yürütmeye İzin Ver<br/>(Görev İcrası Başlar)"]
    end
```

---

## 3. Runner Yerel Ağ Arayüzü Doğrulama Motoru (NIC IP Matching)

Ajan, görev parametrelerini çalıştırmadan önce `payload.target_ip` adresinin gerçekten **o an üzerinde çalıştığı fiziksel veya sanal işletim sistemi arayüzlerinden birine ait olduğunu** doğrular.

### Linux Uygulaması (`getifaddrs`) & Windows Uygulaması (`GetAdaptersAddresses`)

```c
#include "scope.h"
#include <string.h>
#include <stdbool.h>

#if defined(__linux__)
#include <ifaddrs.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>

int runner_verify_local_interface_ip(const char *target_ip) {
    if (!target_ip || target_ip[0] == '\0') {
        return RICO_SCOPE_ERR_INVALID_ARGS;
    }

    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) == -1) {
        return RICO_SCOPE_ERR_HOST_MISMATCH; // Fail-closed
    }

    bool matched = false;
    char host_ip[INET6_ADDRSTRLEN];

    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;

        // Arayüz aktif olmalı (IFF_UP)
        if (!(ifa->ifa_flags & IFF_UP)) continue;

        int family = ifa->ifa_addr->sa_family;
        if (family == AF_INET) {
            struct sockaddr_in *p = (struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &(p->sin_addr), host_ip, sizeof(host_ip))) {
                if (strcmp(host_ip, target_ip) == 0) {
                    matched = true;
                    break;
                }
            }
        } else if (family == AF_INET6) {
            struct sockaddr_in6 *p = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (inet_ntop(AF_INET6, &(p->sin6_addr), host_ip, sizeof(host_ip))) {
                if (strcmp(host_ip, target_ip) == 0) {
                    matched = true;
                    break;
                }
            }
        }
    }

    freeifaddrs(ifaddr);
    return matched ? RICO_SCOPE_OK : RICO_SCOPE_ERR_HOST_MISMATCH;
}

#elif defined(_WIN32)
#include <winsock2.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#pragma comment(lib, "iphlpapi.lib")

int runner_verify_local_interface_ip(const char *target_ip) {
    if (!target_ip || target_ip[0] == '\0') return RICO_SCOPE_ERR_INVALID_ARGS;

    ULONG buf_len = 15000;
    PIP_ADAPTER_ADDRESSES adapters = (IP_ADAPTER_ADDRESSES *)malloc(buf_len);
    if (!adapters) return RICO_SCOPE_ERR_HOST_MISMATCH;

    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    DWORD ret = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, adapters, &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        free(adapters);
        adapters = (IP_ADAPTER_ADDRESSES *)malloc(buf_len);
        if (!adapters) return RICO_SCOPE_ERR_HOST_MISMATCH;
        ret = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, adapters, &buf_len);
    }

    if (ret != NO_ERROR) {
        if (adapters) free(adapters);
        return RICO_SCOPE_ERR_HOST_MISMATCH;
    }

    bool matched = false;
    char host_ip[INET6_ADDRSTRLEN];

    for (PIP_ADAPTER_ADDRESSES curr = adapters; curr != NULL; curr = curr->Next) {
        if (curr->OperStatus != IfOperStatusUp) continue;

        for (PIP_ADAPTER_UNICAST_ADDRESS u = curr->FirstUnicastAddress; u != NULL; u = u->Next) {
            int family = u->Address.lpSockaddr->sa_family;
            if (family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)u->Address.lpSockaddr;
                if (inet_ntop(AF_INET, &(sin->sin_addr), host_ip, sizeof(host_ip))) {
                    if (strcmp(host_ip, target_ip) == 0) { matched = true; break; }
                }
            } else if (family == AF_INET6) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)u->Address.lpSockaddr;
                if (inet_ntop(AF_INET6, &(sin6->sin6_addr), host_ip, sizeof(host_ip))) {
                    if (strcmp(host_ip, target_ip) == 0) { matched = true; break; }
                }
            }
        }
        if (matched) break;
    }

    free(adapters);
    return matched ? RICO_SCOPE_OK : RICO_SCOPE_ERR_HOST_MISMATCH;
}
#endif
```

---

## 4. DNS Rebinding Önleme ve IP Pinning Kuralı

1. **Alan Adı (FQDN) Kesin Yasağı:**
   Kapsam tanımlarında ve imzalı token yapısında hedef belirteci olarak asla `testserver.corp.local` gibi alan adları kabul edilemez.
2. **Literal IP Sabitleme:**
   Hedef yalnızca standart noktalı ondalık IPv4 (`10.0.4.15`) veya standart RFC 5952 IPv6 (`2001:db8::1`) olmak zorundadır.
3. **Runner İçi DNS Çağrısı Yasağı:**
   Runner kodunda `gethostbyname`, `getaddrinfo` (isim çözümleme amacıyla) veya harici DNS sorgulama fonksiyonlarının çağrılması statik analiz (Clang-Tidy) kuralı ile derleme aşamasında yasaklanmıştır (`-Werror`).

---

## 5. PostgreSQL Port 5099 Mutlak Doğrulama ve Entegrasyon Güvencesi

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) Kural 4.1 gereği, platformun hiçbir bileşeni varsayılan `5432` portuna bağlanamaz veya sessizce düşemez.

### Go Veritabanı Bağlantı Sanitizer'ı (`internal/store/db_sanitizer.go`)

```go
package store

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

const MandatoryDatabasePort = 5099

var (
	ErrInvalidDatabasePort  = errors.New("security violation: database port must strictly be 5099 (GEMINI.md)")
	ErrMissingDatabasePort  = errors.New("security violation: database port cannot be omitted to prevent silent fallback to 5432")
)

// ValidateDatabaseDSN, DSN adresinin kesinlikle 5099 portuna işaret ettiğini teyit eder.
func ValidateDatabaseDSN(connString string) error {
	connString = strings.TrimSpace(connString)
	if strings.HasPrefix(connString, "postgres://") || strings.HasPrefix(connString, "postgresql://") {
		u, err := url.Parse(connString)
		if err != nil {
			return fmt.Errorf("invalid database connection url: %w", err)
		}
		portStr := u.Port()
		if portStr == "" {
			return ErrMissingDatabasePort
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port != MandatoryDatabasePort {
			return fmt.Errorf("%w: received port %s", ErrInvalidDatabasePort, portStr)
		}
		return nil
	}

	// Key-Value formatını ayrıştır (host=... port=...)
	return validateKeyValueDSN(connString)
}

func validateKeyValueDSN(kv string) error {
	parts := strings.Fields(kv)
	hasPort := false
	for _, part := range parts {
		if strings.HasPrefix(part, "port=") {
			hasPort = true
			val := strings.TrimPrefix(part, "port=")
			port, err := strconv.Atoi(val)
			if err != nil || port != MandatoryDatabasePort {
				return fmt.Errorf("%w: received port %s", ErrInvalidDatabasePort, val)
			}
		}
	}
	if !hasPort {
		return ErrMissingDatabasePort
	}
	return nil
}

// NewStrictConnectionPool, 5099 portu doğrulanmadan havuza izin vermez.
func NewStrictConnectionPool(dsn string) (*pgxpool.Pool, error) {
	if err := ValidateDatabaseDSN(dsn); err != nil {
		return nil, err
	}

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}

	if cfg.ConnConfig.Port != MandatoryDatabasePort {
		return nil, fmt.Errorf("%w: pgxpool parsed port %d", ErrInvalidDatabasePort, cfg.ConnConfig.Port)
	}

	return pgxpool.NewWithConfig(context.Background(), cfg)
}
```

---

## 6. Acil Durum Kapsam İptali (Scope Revocation List - SRL / CRL)

Bir doğrulama testi sırasında hedef ortamda beklenmeyen bir yan etki veya operatör acil durdurma emri geldiğinde, henüz süresi (`valid_until`) dolmamış token'ların derhal geçersiz kılınması gerekir:

1. **Ağ İçi (In-Band) İptal:**
   Control Plane, ilgili oturuma `FRAME_SCOPE_REVOKE` (Opcode: `0x1F`) çerçevesi gönderir. Bu çerçeve, Control Plane Master anahtarı ile imzalanmış iptal edilen `task_id` ve `scope_id` değerlerini taşır.
2. **Ağ Dışı / Yerel (Out-of-Band) İptal:**
   Runner, oturum başında Control Plane'den son geçerli CRL özetini çeker. İptal edilen görev kimlikleri bellek içi 64-bit Bloom filtresinde tutulur.
3. **İptal Durumunda Runner Aksiyonu:**
   - İptal edilen bir görevin yürütülmesi anında durdurulur (`SIGKILL` / `TerminateJobObject`).
   - Zorunlu `cleanup` rutini işletilir.
   - Hassas bellek alanları `explicit_bzero` / `SecureZeroMemory` ile temizlenir.
   - Çıkış kodu `RICO_SCOPE_ERR_REVOKED` (-8) ile süreç sonlanır.

---

## 7. Kapsam Motoru Hata Kodları Standartı

```c
typedef enum {
    RICO_SCOPE_OK                     =  0, // Kapsam ve imza %100 doğrulandı
    RICO_SCOPE_ERR_INVALID_ARGS       = -1, // Parametre hatası (NULL işaretçi vb.)
    RICO_SCOPE_ERR_SIG_FAIL           = -2, // Ed25519 dijital imzası geçersiz
    RICO_SCOPE_ERR_MALFORMED          = -3, // JSON şeması veya zorunlu alanlar bozuk
    RICO_SCOPE_ERR_EXPIRED            = -4, // Token süresi (valid_until) dolmuş
    RICO_SCOPE_ERR_TIME_DRIFT         = -5, // Sistem saati güvenli sapma payını (±60s) aşmış
    RICO_SCOPE_ERR_HOST_MISMATCH      = -6, // target_ip hiçbir yerel ağ arayüzü ile eşleşmiyor
    RICO_SCOPE_ERR_PORT_FORBIDDEN     = -7, // Talep edilen test portu kapsam kurallarınca yasaklı
    RICO_SCOPE_ERR_REVOKED            = -8  // Görev acil iptal listesinde (CRL/SRL)
} runner_scope_status_t;
```
