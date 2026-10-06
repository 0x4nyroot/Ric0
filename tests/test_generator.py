"""
Rric00 Generator Test Süiti (Unit & Integration Tests)
tests/test_generator.py
"""

import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path

# Proje kök dizinini Python yoluna ekle
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "generator"))

from generator.core.config_patcher import ConfigPatcher
from generator.core.compiler import PayloadCompiler
from generator.core.obfuscator import PayloadObfuscator
from generator.builder import parse_arguments


class TestConfigPatcher(unittest.TestCase):
    def setUp(self):
        self.patcher = ConfigPatcher()

    def test_valid_ipv4_and_port(self):
        valid, msg = self.patcher.validate_config("192.168.1.100", 4444)
        self.assertTrue(valid)
        self.assertIn("geçerli", msg.lower())

    def test_valid_domain_and_port(self):
        valid, msg = self.patcher.validate_config("c2.example.com", 8080)
        self.assertTrue(valid)

    def test_valid_ipv6(self):
        valid, msg = self.patcher.validate_config("::1", 5099)
        self.assertTrue(valid)

    def test_invalid_ports(self):
        invalid_ports = [0, -1, 65536, 100000, "abc", None]
        for port in invalid_ports:
            valid, msg = self.patcher.validate_config("127.0.0.1", port)
            self.assertFalse(valid, f"Port {port} geçersiz olmalıydı ama kabul edildi")

    def test_empty_host(self):
        valid, _ = self.patcher.validate_config("", 4444)
        self.assertFalse(valid)
        valid, _ = self.patcher.validate_config("   ", 4444)
        self.assertFalse(valid)

    def test_injection_rejection(self):
        malicious_hosts = [
            '127.0.0.1"; system("calc");',
            '127.0.0.1\n-DFOO=1',
            '127.0.0.1`whoami`',
            '127.0.0.1$USER',
            '127.0.0.1 -DEXTRA',
            '127.0.0.1\\0',
        ]
        for host in malicious_hosts:
            valid, msg = self.patcher.validate_config(host, 4444)
            self.assertFalse(valid, f"Zararlı host kabul edilmemeliydi: {host}")

    def test_build_compiler_defines_default(self):
        defines = self.patcher.build_compiler_defines(
            lhost="127.0.0.1",
            lport=4444,
            silent=True
        )
        self.assertIn('-DDEFAULT_HOST="127.0.0.1"', defines)
        self.assertIn("-DDEFAULT_PORT=4444", defines)
        self.assertIn("-DSILENT_MODE", defines)
        self.assertIn("-DENABLE_CRYPTO=0", defines)
        self.assertIn("-DENABLE_STEALTH=0", defines)
        self.assertIn("-DENABLE_FILETRANSFER=0", defines)
        self.assertIn("-DENABLE_PERSISTENCE=0", defines)
        self.assertIn("-DENABLE_COMMANDS=0", defines)

    def test_build_compiler_defines_no_silent_and_features(self):
        defines = self.patcher.build_compiler_defines(
            lhost="10.0.0.1",
            lport=5099,
            silent=False,
            enable_crypto=True,
            enable_stealth=True,
            enable_filetransfer=True,
            enable_persistence=True,
            enable_commands=True,
            heartbeat_interval=15,
            max_reconnect=5
        )
        self.assertNotIn("-DSILENT_MODE", defines)
        self.assertIn("-DENABLE_CRYPTO=1", defines)
        self.assertIn("-DENABLE_STEALTH=1", defines)
        self.assertIn("-DENABLE_FILETRANSFER=1", defines)
        self.assertIn("-DENABLE_PERSISTENCE=1", defines)
        self.assertIn("-DENABLE_COMMANDS=1", defines)
        self.assertIn("-DHEARTBEAT_INTERVAL=15", defines)
        self.assertIn("-DMAX_RECONNECT_ATTEMPTS=5", defines)


class TestPayloadObfuscator(unittest.TestCase):
    def setUp(self):
        self.obfuscator = PayloadObfuscator()

    def test_random_key_bounds(self):
        for _ in range(50):
            key = self.obfuscator.generate_random_key()
            self.assertTrue(1 <= key <= 254)
            self.assertNotEqual(key, 0)
            self.assertNotEqual(key, 255)

    def test_xor_encryption_decryption(self):
        plaintext = "Rric00_SUPER_SECRET_PAYLOAD"
        key = 0x5C
        encrypted = self.obfuscator.xor_encrypt_string(plaintext, key)
        decrypted = bytes([b ^ key for b in encrypted]).decode("utf-8")
        self.assertEqual(plaintext, decrypted)

    def test_c_xor_array_null_terminator_safety(self):
        plaintext = "HEARTBEAT"
        key = 0xAA
        c_code = self.obfuscator.generate_c_xor_array("hb_msg", plaintext, key)

        # C kodunda sizeof(hb_msg) kullanılmalı (sizeof - 1 DEĞİL)
        self.assertIn("crypto_xor_string(hb_msg, sizeof(hb_msg), 0xAA);", c_code)
        self.assertNotIn("sizeof(hb_msg) - 1", c_code)

        # Son bayt 0x00 ^ key olmalı, böylece XOR edilince 0x00 (null-terminator) olur
        expected_last_byte = f"0x{0x00 ^ key:02x}"
        self.assertIn(expected_last_byte, c_code)


class TestPayloadCompiler(unittest.TestCase):
    def setUp(self):
        self.compiler = PayloadCompiler()
        self.test_output = PROJECT_ROOT / "generator" / "output" / "test_unit_payload"

    def tearDown(self):
        if self.test_output.exists():
            self.test_output.unlink()

    def test_check_dependencies(self):
        deps = self.compiler.check_dependencies()
        self.assertIn("gcc", deps)
        self.assertIn("mingw", deps)
        self.assertIn("strip", deps)
        self.assertTrue(deps["gcc"], "Sistemde gcc kurulu olmalıdır")

    def test_get_client_sources(self):
        sources = self.compiler.get_client_sources()
        self.assertGreater(len(sources), 0)
        for s in sources:
            self.assertTrue(s.exists(), f"Kaynak dosya mevcut değil: {s}")

    def test_compile_invalid_os(self):
        success, msg = self.compiler.compile("freebsd", str(self.test_output))
        self.assertFalse(success)
        self.assertIn("Desteklenmeyen", msg)

    def test_compile_linux_e2e(self):
        patcher = ConfigPatcher()
        defines = patcher.build_compiler_defines(
            lhost="127.0.0.1",
            lport=5099,
            silent=True
        )
        success, msg = self.compiler.compile(
            target_os="linux",
            output_binary=str(self.test_output),
            defines=defines,
            strip=True
        )
        self.assertTrue(success, f"Linux derlemesi başarısız: {msg}")
        self.assertTrue(self.test_output.exists())
        self.assertGreater(self.test_output.stat().st_size, 0)
        # Çalıştırılabilir izin kontrolü
        file_mode = self.test_output.stat().st_mode
        self.assertTrue(bool(file_mode & stat.S_IXUSR))


class TestBuilderCLI(unittest.TestCase):
    def test_cli_silent_toggle(self):
        # Varsayılan: silent=True
        orig_argv = sys.argv
        try:
            sys.argv = ["builder.py", "--lhost", "127.0.0.1", "--lport", "4444"]
            args = parse_arguments()
            self.assertTrue(args.silent)

            # --no-silent verildiğinde: silent=False
            sys.argv = ["builder.py", "--no-silent"]
            args = parse_arguments()
            self.assertFalse(args.silent)

            # --silent verildiğinde: silent=True
            sys.argv = ["builder.py", "--silent"]
            args = parse_arguments()
            self.assertTrue(args.silent)
        finally:
            sys.argv = orig_argv


if __name__ == "__main__":
    unittest.main()
