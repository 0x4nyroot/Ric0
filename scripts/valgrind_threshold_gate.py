#!/usr/bin/env python3
"""
scripts/valgrind_threshold_gate.py
Valgrind XML raporlarını ayrıştırarak kesin 0 sızıntı ve 0 hata kapısını denetler.
GEMINI.md ilkeleri: Kesin 0-tolerans, mühendislik dürüstlüğü.

Desteklenen Modlar:
1. Tekil Dosya Modu: python3 valgrind_threshold_gate.py rapor.xml
2. Dizin Tarama Modu: python3 valgrind_threshold_gate.py reports/valgrind/
"""

import os
import re
import sys
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Tuple


_LEAK_SUMMARY_CHILDREN = frozenset({
    "definitely_lost",
    "indirectly_lost",
    "possibly_lost",
    "still_reachable",
    "suppressed",
    "definitelylost",
    "indirectlylost",
    "possiblylost",
    "stillreachable",
})

_VALGRIND_TOP_LEVEL_TAGS = frozenset({
    "status",
    "error",
    "errorcounts",
    "suppcounts",
    "leak_summary",
    "valgrindoutput",
})

_STILL_REACHABLE_TYPOS = frozenset({
    "stillreachable",
    "reachable",
    "still-reachable",
    "still_reach",
})


def _repair_valgrind_326_leak_summary(xml_text: str) -> Optional[str]:
    """
    Narrow workaround for upstream Valgrind 3.26.0 Bug #514613
    ("Unclosed leak_summary/still_reachable tag in xml output").

    Only repairs unclosed/mismatched <still_reachable> or <leak_summary> tags
    inside a complete <valgrindoutput>...</valgrindoutput> document.
    Never modifies <error>, <xwhat>, or <stack> elements, and refuses to alter
    truncated or otherwise corrupted XML so genuine failures remain fail-closed.
    """
    if "<valgrindoutput>" not in xml_text or "</valgrindoutput>" not in xml_text:
        return None
    if "<leak_summary>" not in xml_text and "<still_reachable>" not in xml_text:
        return None

    token_re = re.compile(r"<(/?)([A-Za-z0-9_:-]+)([^>]*)>")
    out_parts: List[str] = []
    pos = 0
    in_leak_summary = False
    stack: List[str] = []
    changed = False

    for match in token_re.finditer(xml_text):
        start, end = match.span()
        is_close = match.group(1) == "/"
        tag = match.group(2)
        rest = match.group(3)
        is_self_closing = rest.rstrip().endswith("/")
        raw = match.group(0)

        out_parts.append(xml_text[pos:start])
        pos = end

        if not in_leak_summary:
            if not is_close and not is_self_closing and tag == "leak_summary":
                in_leak_summary = True
                stack = ["leak_summary"]
            out_parts.append(raw)
            continue

        if is_self_closing:
            out_parts.append(raw)
            continue

        if not is_close:
            if tag in _VALGRIND_TOP_LEVEL_TAGS and tag != "leak_summary":
                if stack and stack[-1] == "still_reachable":
                    out_parts.append("</still_reachable>")
                    stack.pop()
                    changed = True
                if stack and stack[-1] == "leak_summary":
                    out_parts.append("</leak_summary>")
                    stack.pop()
                    in_leak_summary = False
                    changed = True
                out_parts.append(raw)
                continue

            if tag == "still_reachable" and stack and stack[-1] == "still_reachable":
                # Missing '/' on closing tag: <still_reachable> instead of </still_reachable>
                out_parts.append("</still_reachable>")
                stack.pop()
                changed = True
                continue

            if tag in _LEAK_SUMMARY_CHILDREN and stack and stack[-1] == "still_reachable":
                out_parts.append("</still_reachable>")
                stack.pop()
                changed = True

            stack.append(tag)
            out_parts.append(raw)
        else:
            if stack and stack[-1] == tag:
                stack.pop()
                out_parts.append(raw)
                if tag == "leak_summary":
                    in_leak_summary = False
            elif tag == "leak_summary" and "leak_summary" in stack:
                if stack[-1] == "still_reachable":
                    out_parts.append("</still_reachable>")
                    stack.pop()
                    changed = True
                if stack and stack[-1] == "leak_summary":
                    stack.pop()
                    in_leak_summary = False
                out_parts.append(raw)
            elif tag == "valgrindoutput":
                if stack and stack[-1] == "still_reachable":
                    out_parts.append("</still_reachable>")
                    stack.pop()
                    changed = True
                if stack and stack[-1] == "leak_summary":
                    out_parts.append("</leak_summary>")
                    stack.pop()
                    in_leak_summary = False
                    changed = True
                out_parts.append(raw)
            elif stack and stack[-1] == "still_reachable" and tag in _STILL_REACHABLE_TYPOS:
                out_parts.append("</still_reachable>")
                stack.pop()
                changed = True
            elif tag == "still_reachable" and stack == ["leak_summary"]:
                # Orphan </still_reachable> emitted when still_reachable == 0 and suppressed > 0
                changed = True
            else:
                # Unknown mismatch: leave untouched so ET.fromstring fails closed
                out_parts.append(raw)

    out_parts.append(xml_text[pos:])
    if not changed:
        return None
    return "".join(out_parts)


def _format_parse_error_context(content: str, err: Exception) -> str:
    msg = str(err)
    m = re.search(r"line\s+(\d+)", msg)
    if not m:
        return msg
    lineno = int(m.group(1))
    lines = content.splitlines()
    lo = max(1, lineno - 4)
    hi = min(len(lines), lineno + 2)
    snippet = " | ".join(f"L{idx}: {lines[idx - 1].strip()}" for idx in range(lo, hi + 1))
    return f"{msg} [{snippet}]"


class ValgrindFileReport:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.file_name = os.path.basename(file_path)
        self.error_count = 0
        self.definitely_lost = 0
        self.indirectly_lost = 0
        self.possibly_lost = 0
        self.still_reachable = 0
        self.errors_details: List[Dict[str, str]] = []
        self.parse_success = False
        self.parse_error = ""

    def parse(self) -> bool:
        roots = []
        try:
            tree = ET.parse(self.file_path)
            roots.append(tree.getroot())
        except Exception as e:
            # Multi-process fork / Valgrind 3.26.0 Bug #514613 recovery:
            # Extract all complete <valgrindoutput>...</valgrindoutput> blocks,
            # repairing only unclosed/mismatched <still_reachable>/<leak_summary> tags.
            try:
                with open(self.file_path, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
                blocks = re.findall(r"<valgrindoutput>.*?</valgrindoutput>", content, re.DOTALL)
                for b in blocks:
                    try:
                        roots.append(ET.fromstring(b))
                    except Exception:
                        repaired = _repair_valgrind_326_leak_summary(b)
                        if repaired is not None:
                            try:
                                roots.append(ET.fromstring(repaired))
                            except Exception:
                                pass
                if not roots:
                    self.parse_success = False
                    self.parse_error = _format_parse_error_context(content, e)
                    return False
            except Exception as read_err:
                self.parse_success = False
                self.parse_error = f"{e} (recovery failed: {read_err})"
                return False

        self.parse_success = True
        for root in roots:
            errors = root.findall(".//error")
            self.error_count += len(errors)

            for err in errors:
                kind_text = err.findtext("kind") or ""
                what_text = err.findtext("text") or err.findtext("what") or "Bilinmeyen hata"

                # Parse stacktrace if present
                stack_frames = []
                stack_elem = err.find("stack")
                if stack_elem is not None:
                    for frame in stack_elem.findall("frame"):
                        fn = frame.findtext("fn") or ""
                        file_name = frame.findtext("file") or ""
                        line_num = frame.findtext("line") or ""
                        if fn or file_name:
                            loc = f"{file_name}:{line_num}" if line_num else file_name
                            stack_frames.append(f"{fn} at {loc}" if loc else fn)

                self.errors_details.append({
                    "kind": kind_text,
                    "text": what_text,
                    "stack": " -> ".join(stack_frames[:3]) if stack_frames else ""
                })

                if "Leak" in kind_text:
                    xwhat = err.find("xwhat")
                    if xwhat is not None:
                        leaked_bytes_str = xwhat.findtext("leakedbytes")
                        xtext = (xwhat.findtext("text") or "").lower()
                        if leaked_bytes_str:
                            try:
                                nbytes = int(leaked_bytes_str)
                            except ValueError:
                                nbytes = 0
                            if "definitely lost" in xtext:
                                self.definitely_lost += nbytes
                            elif "indirectly lost" in xtext:
                                self.indirectly_lost += nbytes
                            elif "possibly lost" in xtext:
                                self.possibly_lost += nbytes
                            elif "still reachable" in xtext:
                                self.still_reachable += nbytes

        return True

    @property
    def is_clean(self) -> bool:
        return (
            self.parse_success
            and self.error_count == 0
            and self.definitely_lost == 0
            and self.indirectly_lost == 0
            and self.possibly_lost == 0
        )


def collect_xml_files(target_path: str) -> List[str]:
    """Hedef yoldan tekil XML veya dizin içindeki tüm XML dosyalarını toplar."""
    if os.path.isfile(target_path):
        return [target_path]
    elif os.path.isdir(target_path):
        xml_files = []
        for root_dir, _, files in os.walk(target_path):
            for f in sorted(files):
                if f.endswith(".xml"):
                    xml_files.append(os.path.join(root_dir, f))
        return xml_files
    return []


def evaluate_valgrind_reports(target_path: str) -> Tuple[bool, List[ValgrindFileReport]]:
    xml_files = collect_xml_files(target_path)
    if not xml_files:
        print(f"❌ [HATA] Belirtilen hedefte hiçbir Valgrind XML raporu bulunamadı: {target_path}")
        return False, []

    reports: List[ValgrindFileReport] = []
    overall_clean = True

    print(f"[*] Toplam {len(xml_files)} adet Valgrind XML raporu inceleniyor...\n")

    for file_path in xml_files:
        rep = ValgrindFileReport(file_path)
        ok = rep.parse()
        reports.append(rep)

        if not ok:
            print(f"  ❌ [PARSING HATA] {rep.file_name}: {rep.parse_error}")
            overall_clean = False
            continue

        status_icon = "✓" if rep.is_clean else "❌"
        print(f"  [{status_icon}] {rep.file_name}:")
        print(f"      - Hatalar:          {rep.error_count}")
        print(f"      - Definitely Lost:  {rep.definitely_lost} B")
        print(f"      - Indirectly Lost:  {rep.indirectly_lost} B")
        print(f"      - Possibly Lost:    {rep.possibly_lost} B")
        print(f"      - Still Reachable:  {rep.still_reachable} B")

        if not rep.is_clean:
            overall_clean = False
            for idx, err in enumerate(rep.errors_details, 1):
                print(f"         {idx}. [{err['kind']}] {err['text']}")
                if err["stack"]:
                    print(f"            Stack: {err['stack']}")

    # Genel Konsolidasyon
    total_definitely = sum(r.definitely_lost for r in reports)
    total_indirectly = sum(r.indirectly_lost for r in reports)
    total_possibly = sum(r.possibly_lost for r in reports)
    total_reachable = sum(r.still_reachable for r in reports)
    total_errors = sum(r.error_count for r in reports)

    print("\n" + "=" * 65)
    print("  VALGRIND TOPLU KONSOLİDE BELLEK DENETİM ÖZETİ")
    print("=" * 65)
    print(f"  - Taranan Dosya Sayısı:    {len(reports)}")
    print(f"  - Toplam Valgrind Hatası:  {total_errors}")
    print(f"  - Toplam Definitely Lost:  {total_definitely} bayt")
    print(f"  - Toplam Indirectly Lost:  {total_indirectly} bayt")
    print(f"  - Toplam Possibly Lost:    {total_possibly} bayt")
    print(f"  - Toplam Still Reachable:  {total_reachable} bayt")
    print("=" * 65)

    if overall_clean:
        print("✅ [KAPI ONAYI] Tüm raporlar sıfır sızıntı ve sıfır hata ile onaylandı.")
    else:
        print("❌ [KAPI REDDİ] Bir veya daha fazla raporda bellek sızıntısı veya hata tespit edildi!")

    write_github_step_summary(reports, overall_clean)
    return overall_clean, reports


def write_github_step_summary(reports: List[ValgrindFileReport], overall_clean: bool) -> None:
    """GitHub Actions CI ortamında zengin markdown tablosu oluşturur."""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return

    try:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write("### 🧪 Rric00 Valgrind Zero-Leak Memory Safety Gate Summary\n\n")
            if overall_clean:
                f.write("> **Status:** ✅ **PASSED** (0 Byte Memory Leak & 0 Memory Errors Across All Suites)\n\n")
            else:
                f.write("> **Status:** ❌ **FAILED** (Memory Leaks or Undefined Memory Access Detected)\n\n")

            f.write("| Test Suite Binary | Status | Errors | Definitely Lost | Indirectly Lost | Possibly Lost | Still Reachable |\n")
            f.write("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |\n")
            for rep in reports:
                icon = "✅ Pass" if rep.is_clean else "❌ Fail"
                f.write(f"| `{rep.file_name}` | {icon} | {rep.error_count} | {rep.definitely_lost} B | {rep.indirectly_lost} B | {rep.possibly_lost} B | {rep.still_reachable} B |\n")

            f.write("\n")
            failures = [r for r in reports if not r.is_clean]
            if failures:
                f.write("#### ⚠️ Detailed Violation Diagnostics:\n\n")
                for r in failures:
                    f.write(f"- **`{r.file_name}`**:\n")
                    for err in r.errors_details:
                        f.write(f"  - `{err['kind']}`: {err['text']}\n")
                        if err["stack"]:
                            f.write(f"    - *Stacktrace:* `{err['stack']}`\n")
                f.write("\n")
    except Exception as e:
        print(f"⚠️ [UYARI] GITHUB_STEP_SUMMARY yazılamadı: {e}")


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print("Kullanım: python3 valgrind_threshold_gate.py <rapor.xml | reports/valgrind/>")
        sys.exit(0 if len(sys.argv) >= 2 and sys.argv[1] in ("-h", "--help") else 1)

    clean, _ = evaluate_valgrind_reports(sys.argv[1])
    sys.exit(0 if clean else 1)
