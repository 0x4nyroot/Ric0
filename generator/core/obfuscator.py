"""
Kod Gizleme ve Karıştırma Modülü (Payload Obfuscator)
obfuscator.py

Bu modül, derleme öncesinde C kaynak kodundaki hassas dizgileri (string literals),
IP adreslerini veya komut isimlerini XOR şifrelemesi ve bayt dizileriyle maskeleyerek
statik analizi (strings, YARA, AV motorları) zorlaştırır.
"""

from typing import List, Tuple
import secrets


class PayloadObfuscator:
    """
    Rric00 kaynak kodlarındaki dizgileri ve sembolleri gizleyen
    obfuscation (karıştırma) sınıfı.
    """

    DEFAULT_XOR_KEY = 0xAA

    def __init__(self, default_key: int = DEFAULT_XOR_KEY):
        """
        PayloadObfuscator başlatıcı.

        :param default_key: Varsayılan XOR anahtarı (0-255 arası tamsayı).
        """
        self.default_key = default_key & 0xFF

    def xor_encrypt_string(self, text: str, key: int = None) -> List[int]:
        """
        Verilen metni tek baytlık XOR anahtarıyla şifreler ve bayt listesi döndürür.

        :param text: Şifrelenecek düz metin (plaintext)
        :param key: Kullanılacak XOR anahtarı (None ise varsayılan kullanılır)
        :return: Şifrelenmiş baytlar listesi
        """
        k = (key if key is not None else self.default_key) & 0xFF
        raw_bytes = text.encode("utf-8")
        return [b ^ k for b in raw_bytes]

    def generate_c_xor_array(self, var_name: str, text: str, key: int = None) -> str:
        """
        C kaynak koduna doğrudan yerleştirilebilecek bir XOR şifreli karakter dizisi
        ve açma makrosu üretir.

        Örnek Çıktı:
            char cmd[] = { 0xdf, 0xda, 0xc6, 0x00 };
            crypto_xor_string(cmd, sizeof(cmd), 0xAA);

        :param var_name: C değişken adı (örn. 'cmd_download')
        :param text: Gizlenecek metin
        :param key: Kullanılacak XOR anahtarı
        :return: C kod bloğu (string)
        """
        k = (key if key is not None else self.default_key) & 0xFF
        enc_bytes = self.xor_encrypt_string(text, k)
        # Null-terminator ekle
        enc_bytes.append(0x00 ^ k)

        hex_list = ", ".join(f"0x{b:02x}" for b in enc_bytes)
        c_code = (
            f"/* '{text}' dizgisinin 0x{k:02X} ile XOR maskeli hali */\n"
            f"char {var_name}[] = {{ {hex_list} }};\n"
            f"crypto_xor_string({var_name}, sizeof({var_name}) - 1, 0x{k:02X});"
        )
        return c_code

    def generate_random_key(self) -> int:
        """
        0x01 ile 0xFE arasında rastgele kriptografik güvenli bir XOR anahtarı üretir.
        (0x00 etkisiz, 0xFF ise basit NOT işlemi olduğu için elenir)
        """
        while True:
            k = secrets.randbelow(255)
            if k not in (0, 255):
                return k
