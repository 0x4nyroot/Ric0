"""
Rric00 Generator Core Paketi
============================

Bu paket, Rric00 C tabanlı payload'larının (implant) otomatik konfigürasyonunu,
yamalanmasını (patching), kod gizlemesini (obfuscation) ve cross-platform
derlenmesini (compilation) sağlayan çekirdek modülleri barındırır.

Modüller:
  - config_patcher : C başlık/kaynak kodlarındaki makroları ve yer tutucuları yamalar.
  - compiler       : Linux (gcc) ve Windows (x86_64-w64-mingw32-gcc) derlemelerini yönetir.
  - obfuscator     : String ve sembol gizleme/karıştırma işlemlerini yürütür.
"""

__version__ = "2.0.0"
__author__ = "Rric00 Team"
