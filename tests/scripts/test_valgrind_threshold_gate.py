#!/usr/bin/env python3
"""
tests/scripts/test_valgrind_threshold_gate.py
Automated Unit Test Suite for scripts/valgrind_threshold_gate.py
Strict GEMINI.md Compliance: Verify 0-tolerance gate rejects all leaks and memory errors.
"""

import os
import sys
import tempfile
import unittest

# Add scripts directory to module search path
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts"))

from valgrind_threshold_gate import (
    ValgrindFileReport,
    evaluate_valgrind_reports,
    write_github_step_summary,
)

SAMPLE_CLEAN_XML = """<?xml version="1.0"?>
<valgrindoutput>
  <protocolversion>4</protocolversion>
  <protocoltool>memcheck</protocoltool>
  <preamble><line>Valgrind memcheck clean test</line></preamble>
  <pid>12345</pid>
  <ppid>12344</ppid>
  <tool>memcheck</tool>
  <args><argv><exe>./bin/test_clean</exe></argv></args>
  <status><state>FINISHED</state></status>
</valgrindoutput>
"""

SAMPLE_DEFINITE_LEAK_XML = """<?xml version="1.0"?>
<valgrindoutput>
  <error>
    <unique>0x1</unique>
    <tid>1</tid>
    <kind>Leak_DefinitelyLost</kind>
    <xwhat>
      <text>128 bytes in 1 blocks are definitely lost in loss record 1 of 1</text>
      <leakedbytes>128</leakedbytes>
      <leakedblocks>1</leakedblocks>
    </xwhat>
    <stack>
      <frame>
        <ip>0x4848899</ip>
        <obj>/usr/libexec/valgrind/vgpreload_memcheck-amd64-linux.so</obj>
        <fn>malloc</fn>
      </frame>
      <frame>
        <ip>0x109204</ip>
        <obj>./bin/test_leak</obj>
        <fn>trigger_leak</fn>
        <file>test_leak.c</file>
        <line>42</line>
      </frame>
    </stack>
  </error>
</valgrindoutput>
"""

SAMPLE_UNINIT_VALUE_XML = """<?xml version="1.0"?>
<valgrindoutput>
  <error>
    <unique>0x2</unique>
    <tid>1</tid>
    <kind>UninitValue</kind>
    <what>Use of uninitialised value of size 8</what>
    <stack>
      <frame>
        <ip>0x109310</ip>
        <obj>./bin/test_uninit</obj>
        <fn>read_uninit_memory</fn>
        <file>test_uninit.c</file>
        <line>88</line>
      </frame>
    </stack>
  </error>
</valgrindoutput>
"""

SAMPLE_CORRUPT_XML = """<?xml version="1.0"?>
<valgrindoutput>
  <error>
    <kind>Unfinished...
"""


class TestValgrindThresholdGate(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _write_file(self, filename: str, content: str) -> str:
        filepath = os.path.join(self.temp_dir.name, filename)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(content)
        return filepath

    def test_clean_xml_report_passes(self):
        xml_path = self._write_file("clean.xml", SAMPLE_CLEAN_XML)
        report = ValgrindFileReport(xml_path)
        ok = report.parse()
        self.assertTrue(ok)
        self.assertTrue(report.is_clean)
        self.assertEqual(report.error_count, 0)
        self.assertEqual(report.definitely_lost, 0)

        overall_clean, reports = evaluate_valgrind_reports(xml_path)
        self.assertTrue(overall_clean)
        self.assertEqual(len(reports), 1)

    def test_definite_leak_fails_gate(self):
        xml_path = self._write_file("leak.xml", SAMPLE_DEFINITE_LEAK_XML)
        report = ValgrindFileReport(xml_path)
        ok = report.parse()
        self.assertTrue(ok)
        self.assertFalse(report.is_clean)
        self.assertEqual(report.error_count, 1)
        self.assertEqual(report.definitely_lost, 128)
        self.assertIn("trigger_leak at test_leak.c:42", report.errors_details[0]["stack"])

        overall_clean, _ = evaluate_valgrind_reports(xml_path)
        self.assertFalse(overall_clean)

    def test_uninitialized_value_read_fails_gate(self):
        xml_path = self._write_file("uninit.xml", SAMPLE_UNINIT_VALUE_XML)
        report = ValgrindFileReport(xml_path)
        ok = report.parse()
        self.assertTrue(ok)
        self.assertFalse(report.is_clean)
        self.assertEqual(report.error_count, 1)
        self.assertEqual(report.definitely_lost, 0)
        self.assertEqual(report.errors_details[0]["kind"], "UninitValue")

        overall_clean, _ = evaluate_valgrind_reports(xml_path)
        self.assertFalse(overall_clean)

    def test_corrupted_xml_fails_gate(self):
        xml_path = self._write_file("corrupt.xml", SAMPLE_CORRUPT_XML)
        report = ValgrindFileReport(xml_path)
        ok = report.parse()
        self.assertFalse(ok)
        self.assertFalse(report.is_clean)
        self.assertNotEqual(report.parse_error, "")

        overall_clean, _ = evaluate_valgrind_reports(xml_path)
        self.assertFalse(overall_clean)

    def test_directory_scan_multiple_clean_passes(self):
        self._write_file("clean1.xml", SAMPLE_CLEAN_XML)
        self._write_file("clean2.xml", SAMPLE_CLEAN_XML)
        self._write_file("clean3.xml", SAMPLE_CLEAN_XML)

        overall_clean, reports = evaluate_valgrind_reports(self.temp_dir.name)
        self.assertTrue(overall_clean)
        self.assertEqual(len(reports), 3)
        for r in reports:
            self.assertTrue(r.is_clean)

    def test_directory_scan_with_one_leak_fails(self):
        self._write_file("clean1.xml", SAMPLE_CLEAN_XML)
        self._write_file("leak.xml", SAMPLE_DEFINITE_LEAK_XML)
        self._write_file("clean2.xml", SAMPLE_CLEAN_XML)

        overall_clean, reports = evaluate_valgrind_reports(self.temp_dir.name)
        self.assertFalse(overall_clean)
        self.assertEqual(len(reports), 3)

    def test_concatenated_xml_recovery(self):
        # Concatenated XML documents simulating fork without child-silent
        concatenated_xml = SAMPLE_CLEAN_XML + "\n" + SAMPLE_CLEAN_XML
        self._write_file("concatenated.xml", concatenated_xml)
        overall_clean, reports = evaluate_valgrind_reports(self.temp_dir.name)
        self.assertTrue(overall_clean)
        self.assertEqual(len(reports), 1)
        self.assertTrue(reports[0].is_clean)

    def test_valgrind_326_bug_514613_unclosed_still_reachable_clean_passes(self):
        # Valgrind 3.26.0 Bug #514613: unclosed <still_reachable> before <suppressed>
        bug_xml = """<?xml version="1.0"?>
<valgrindoutput>
  <protocolversion>6</protocolversion>
  <protocoltool>memcheck</protocoltool>
  <status><state>FINISHED</state></status>
  <errorcounts/>
  <suppcounts>
    <pair><count>1</count><name>openssl_libcrypto_init_reachable</name></pair>
  </suppcounts>
  <leak_summary>
    <definitely_lost><bytes>0</bytes><blocks>0</blocks></definitely_lost>
    <indirectly_lost><bytes>0</bytes><blocks>0</blocks></indirectly_lost>
    <possibly_lost><bytes>0</bytes><blocks>0</blocks></possibly_lost>
    <still_reachable>
      <bytes>0</bytes>
      <blocks>0</blocks>
    <suppressed>
      <bytes>56</bytes>
      <blocks>1</blocks>
    </suppressed>
  </leak_summary>
</valgrindoutput>
"""
        xml_path = self._write_file("vg326_clean.xml", bug_xml)
        report = ValgrindFileReport(xml_path)
        self.assertTrue(report.parse())
        self.assertTrue(report.is_clean)
        self.assertEqual(report.error_count, 0)

    def test_valgrind_326_bug_514613_with_real_leak_still_fails(self):
        # Bug #514613 recovery must NEVER hide a real leak in <error>
        bug_with_leak_xml = """<?xml version="1.0"?>
<valgrindoutput>
  <protocolversion>6</protocolversion>
  <protocoltool>memcheck</protocoltool>
  <error>
    <unique>0x1</unique>
    <tid>1</tid>
    <kind>Leak_DefinitelyLost</kind>
    <xwhat>
      <text>64 bytes in 1 blocks are definitely lost in loss record 1 of 1</text>
      <leakedbytes>64</leakedbytes>
      <leakedblocks>1</leakedblocks>
    </xwhat>
  </error>
  <leak_summary>
    <still_reachable>
      <bytes>0</bytes>
      <blocks>0</blocks>
    <still_reachable>
  </leak_summary>
</valgrindoutput>
"""
        xml_path = self._write_file("vg326_leak.xml", bug_with_leak_xml)
        report = ValgrindFileReport(xml_path)
        self.assertTrue(report.parse())
        self.assertFalse(report.is_clean)
        self.assertEqual(report.error_count, 1)
        self.assertEqual(report.definitely_lost, 64)

    def test_valgrind_326_bug_514613_orphan_still_reachable_close_passes(self):
        # Valgrind 3.26.0 Bug #514613 variant: orphan </still_reachable> when still_reachable == 0 and suppressed > 0
        bug_xml = """<?xml version="1.0"?>
<valgrindoutput>
  <protocolversion>6</protocolversion>
  <protocoltool>memcheck</protocoltool>
  <status><state>FINISHED</state></status>
  <errorcounts/>
  <suppcounts>
    <pair><count>1</count><name>openssl_libcrypto_init_reachable</name></pair>
  </suppcounts>
  <leak_summary>
    <definitely_lost><bytes>0</bytes><blocks>0</blocks></definitely_lost>
    <indirectly_lost><bytes>0</bytes><blocks>0</blocks></indirectly_lost>
    <possibly_lost><bytes>0</bytes><blocks>0</blocks></possibly_lost>
  </still_reachable>
    <suppressed><bytes>56</bytes><blocks>1</blocks></suppressed>
  </leak_summary>
</valgrindoutput>
"""
        xml_path = self._write_file("vg326_orphan_close.xml", bug_xml)
        report = ValgrindFileReport(xml_path)
        self.assertTrue(report.parse())
        self.assertTrue(report.is_clean)
        self.assertEqual(report.error_count, 0)

    def test_non_bug514613_malformed_error_tag_still_fails_closed(self):
        bad_xml = """<?xml version="1.0"?>
<valgrindoutput>
  <error>
    <kind>Leak_DefinitelyLost</kind>
</valgrindoutput>
"""
        xml_path = self._write_file("bad_error.xml", bad_xml)
        report = ValgrindFileReport(xml_path)
        self.assertFalse(report.parse())
        self.assertFalse(report.is_clean)

    def test_github_step_summary_output(self):
        xml_clean = self._write_file("clean.xml", SAMPLE_CLEAN_XML)
        xml_leak = self._write_file("leak.xml", SAMPLE_DEFINITE_LEAK_XML)
        summary_file = os.path.join(self.temp_dir.name, "step_summary.md")

        os.environ["GITHUB_STEP_SUMMARY"] = summary_file
        try:
            overall_clean, reports = evaluate_valgrind_reports(self.temp_dir.name)
            self.assertFalse(overall_clean)
            self.assertTrue(os.path.exists(summary_file))
            with open(summary_file, "r", encoding="utf-8") as f:
                content = f.read()
            self.assertIn("Rric00 Valgrind Zero-Leak Memory Safety Gate Summary", content)
            self.assertIn("| `clean.xml` | ✅ Pass |", content)
            self.assertIn("| `leak.xml` | ❌ Fail |", content)
            self.assertIn("Detailed Violation Diagnostics", content)
        finally:
            del os.environ["GITHUB_STEP_SUMMARY"]


if __name__ == "__main__":
    unittest.main()
