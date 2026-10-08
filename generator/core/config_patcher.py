"""
Konfigürasyon ve Derleyici Parametre Yöneticisi (Config Patcher)
config_patcher.py

Bu modül, C kaynak kodlarını fiziksel olarak kopyalamadan veya çoğaltmadan,
GCC/MinGW preprocessor bayrakları (-D) aracılığıyla LHOST, LPORT, SILENT_MODE,
ENABLE_CRYPTO gibi ayarları derleme anında doğrudan enjekte eder (Single Source of Truth).
"""

import ipaddress
import re
from typing import List, Optional, Tuple


class ConfigPatcher:
    """
    Rric00 C kodundaki #ifndef ile korunan makroları ezmek (override)
    için derleme bayraklarını (-D) üreten ve yöneten sınıf.
    """

    # RFC 1123 uyumlu hostname/domain kontrol regex'i
    HOSTNAME_REGEX = re.compile(
        r"^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$"
    )

    def __init__(self):
        pass

    def build_compiler_defines(
        self,
        lhost: str,
        lport: int,
        silent: bool = True,
        enable_crypto: bool = False,
        enable_stealth: bool = False,
        enable_filetransfer: bool = False,
        enable_persistence: bool = False,
        enable_commands: bool = False,
        heartbeat_interval: Optional[int] = None,
        max_reconnect: Optional[int] = None,
    ) -> List[str]:
        """
        Derleyiciye (gcc / mingw) geçirilecek -D makro tanımlama bayraklarını üretir.

        Örnek Çıktı:
          ['-DDEFAULT_HOST="192.168.1.100"', '-DDEFAULT_PORT=4444', '-DSILENT_MODE', ...]

        :param lhost: Dinleyici IP adresi veya alan adı
        :param lport: Dinleyici Port numarası
        :param silent: Sessiz mod (konsol çıktılarını susturur)
        :param enable_crypto: AES-256 şifrelemeyi etkinleştir
        :param enable_stealth: Gizleme / anti-analiz özelliklerini etkinleştir
        :param enable_filetransfer: Dosya transfer özelliğini etkinleştir
        :param enable_persistence: Kalıcılık özelliğini etkinleştir
        :param enable_commands: Gelişmiş komut setini etkinleştir
        :param heartbeat_interval: Heartbeat sinyal aralığı (saniye)
        :param max_reconnect: Yeniden bağlanma deneme sayısı (0 = sınırsız)
        :return: gcc/mingw için bayrak listesi
        """
        clean_host = lhost.strip().replace('"', "")

        defines = [
            f'-DDEFAULT_HOST="{clean_host}"',
            f"-DDEFAULT_PORT={int(lport)}",
            f"-DENABLE_CRYPTO={1 if enable_crypto else 0}",
            f"-DENABLE_STEALTH={1 if enable_stealth else 0}",
            f"-DENABLE_FILETRANSFER={1 if enable_filetransfer else 0}",
            f"-DENABLE_PERSISTENCE={1 if enable_persistence else 0}",
            f"-DENABLE_COMMANDS={1 if enable_commands else 0}",
        ]

        if silent:
            defines.append("-DSILENT_MODE")

        if heartbeat_interval is not None:
            defines.append(f"-DHEARTBEAT_INTERVAL={int(heartbeat_interval)}")

        if max_reconnect is not None:
            defines.append(f"-DMAX_RECONNECT_ATTEMPTS={int(max_reconnect)}")

        return defines

    def validate_config(self, lhost: str, lport: int) -> Tuple[bool, str]:
        """
        IP/Domain ve Port değerlerinin güvenliğini ve geçerliliğini denetler.
        Makro enjeksiyonunu engellemek için zararlı karakterleri reddeder.
        """
        # Port denetimi
        try:
            port_num = int(lport)
            if not (1 <= port_num <= 65535):
                return False, f"Geçersiz port numarası: {lport} (1-65535 arasında olmalı)"
        except (ValueError, TypeError):
            return False, f"Geçersiz port formatı: {lport}"

        # Host denetimi
        if not lhost or not isinstance(lhost, str) or len(lhost.strip()) == 0:
            return False, "LHOST boş bırakılamaz"

        clean_host = lhost.strip()

        # Preprocessor ve komut satırı enjeksiyonuna karşı karakter denetimi
        if any(c in clean_host for c in ['"', "'", "\\", ";", "\n", "\r", " ", "$", "`"]):
            return False, f"LHOST zararlı veya geçersiz karakterler içeriyor: {clean_host}"

        # IP adresi veya geçerli hostname doğrulaması
        is_ip = False
        try:
            ipaddress.ip_address(clean_host)
            is_ip = True
        except ValueError:
            is_ip = False

        if not is_ip:
            # Sayısal bloklar içeren ama geçersiz IP olan girdileri reddet (örn: 999.999.999.999)
            if re.match(r"^[\d\.]+$", clean_host):
                return False, f"Geçersiz IP adresi formatı: {clean_host}"
            if len(clean_host) > 253 or not self.HOSTNAME_REGEX.match(clean_host):
                return False, f"LHOST geçerli bir IPv4/IPv6 adresi veya RFC-1123 hostname olmalıdır: {clean_host}"

        return True, "Konfigürasyon geçerli."
