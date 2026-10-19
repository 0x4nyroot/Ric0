#!/usr/bin/env python3
"""
scripts/valgrind_threshold_gate.py
Valgrind XML raporlarını ayrıştırarak kesin 0 sızıntı ve 0 hata kapısını denetler.
GEMINI.md ilkeleri: Kesin 0-tolerans, mühendislik dürüstlüğü.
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

    for leak in errors:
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
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print("Kullanım: python3 valgrind_threshold_gate.py <rapor.xml>")
        sys.exit(0 if len(sys.argv) >= 2 and sys.argv[1] in ("-h", "--help") else 1)

    if not evaluate_valgrind_xml(sys.argv[1]):
        sys.exit(1)
    sys.exit(0)
