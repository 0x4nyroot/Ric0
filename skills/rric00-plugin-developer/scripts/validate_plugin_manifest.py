#!/usr/bin/env python3
"""
Rric00 Plugin Developer — Strict Manifest and Code Schema Validator.
Strictly mirrors Go control-plane/internal/manifest/manifest.go ParseYAMLStrict logic.
Detects unknown/hallucinated fields, unsupported schema versions, and invalid SDK calls.
"""

import argparse
import ast
import os
import sys
from typing import Any
import yaml

SUPPORTED_SCHEMA_VERSIONS = {"3.0", "3.1"}

ALLOWED_ROOT_KEYS = {
    "schema_version",
    "metadata",
    "mitre_attack",
    "requirements",
    "safety_contract",
    "parameters",
    "cleanup",
    "evidence_contract",
    "execution",
}

ALLOWED_EXECUTION_KEYS = {
    "engine",
    "symbol",
    "source",
}

ALLOWED_METADATA_KEYS = {
    "id",
    "name",
    "version",
    "author",
    "description",
    "category",
    "domain_family",
    "execution_layer",
}

ALLOWED_MITRE_KEYS = {
    "tactic",
    "technique_id",
    "subtechnique_id",
    "matrix",
}

ALLOWED_REQUIREMENTS_KEYS = {
    "target_os",
    "architectures",
    "privileges_required",
    "binaries_required",
}

ALLOWED_SAFETY_KEYS = {
    "timeout_seconds",
    "reversibility",
    "impact_level",
    "requires_network",
    "safety_tier",
    "requires_scope_flag",
    "dry_run_supported",
}

ALLOWED_PARAMETER_KEYS = {
    "type",
    "description",
    "default",
    "required",
    "min",
    "max",
    "regex",
    "allowed_values",
}

ALLOWED_CLEANUP_KEYS = {
    "mandatory",
    "action_type",
    "description",
    "cleanup_commands",
}

ALLOWED_EVIDENCE_KEYS = {
    "expected_keys",
    "sha256_hashing",
    "fp_fn_calibrated",
}

FORBIDDEN_PYTHON_CALLS = {
    "register_file",
    "register_command",
    "register_action",
    "execute_command",
    "run_command",
}

MANDATORY_LIFECYCLE_METHODS = {
    "pre_check",
    "execute",
    "gather_evidence",
    "cleanup",
}

MANDATORY_C_LIFECYCLE_METHODS = {
    "pre_check",
    "execute",
    "gather_evidence",
    "cleanup",
    "verify_zero_residue",
}

FORBIDDEN_C_CALLS = {
    "system(": "Raw shell execution via system() is strictly forbidden per GEMINI.md",
    "popen(": "Raw shell pipeline via popen() is strictly forbidden per GEMINI.md",
    "execvp(": "Spawning external process via execvp() is strictly forbidden per GEMINI.md",
    "execl(": "Spawning external process via execl() is strictly forbidden per GEMINI.md",
    "execv(": "Spawning external process via execv() is strictly forbidden per GEMINI.md",
}


class ValidationError(Exception):
    """Raised when a manifest or plugin violates strict schema rules."""
    pass


def validate_dict_keys(data: dict[str, Any], allowed_keys: set[str], context_name: str) -> None:
    if not isinstance(data, dict):
        raise ValidationError(f"{context_name} must be a dictionary, got {type(data).__name__}")
    unknown = set(data.keys()) - allowed_keys
    if unknown:
        raise ValidationError(f"{context_name} contains unknown/hallucinated fields: {sorted(list(unknown))}")


def validate_manifest_file(file_path: str) -> tuple[bool, list[str]]:
    """Validate a single plugin.yaml manifest file against strict Schema Version 3.0."""
    errors: list[str] = []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if not data:
            return False, ["Manifest is empty"]

        # 1. Root keys check
        validate_dict_keys(data, ALLOWED_ROOT_KEYS, "Root manifest")

        # 2. Schema version check
        schema_version = str(data.get("schema_version", ""))
        if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            errors.append(f"Unsupported schema_version: got '{schema_version}', expected one of {sorted(SUPPORTED_SCHEMA_VERSIONS)}")

        # 3. Sub-object validations
        if "metadata" not in data:
            errors.append("Missing mandatory 'metadata' block")
        else:
            validate_dict_keys(data["metadata"], ALLOWED_METADATA_KEYS, "metadata")
            for req in ["id", "name", "version", "description"]:
                if not data["metadata"].get(req):
                    errors.append(f"metadata missing required field: '{req}'")

        if "mitre_attack" not in data:
            errors.append("Missing mandatory 'mitre_attack' block")
        else:
            validate_dict_keys(data["mitre_attack"], ALLOWED_MITRE_KEYS, "mitre_attack")
            for req in ["tactic", "technique_id", "matrix"]:
                if not data["mitre_attack"].get(req):
                    errors.append(f"mitre_attack missing required field: '{req}'")

        if "requirements" not in data:
            errors.append("Missing mandatory 'requirements' block")
        else:
            validate_dict_keys(data["requirements"], ALLOWED_REQUIREMENTS_KEYS, "requirements")
            for req in ["target_os", "architectures", "privileges_required"]:
                if not data["requirements"].get(req):
                    errors.append(f"requirements missing required field: '{req}'")

        if "safety_contract" not in data:
            errors.append("Missing mandatory 'safety_contract' block")
        else:
            validate_dict_keys(data["safety_contract"], ALLOWED_SAFETY_KEYS, "safety_contract")
            for req in ["timeout_seconds", "reversibility", "impact_level"]:
                if req not in data["safety_contract"]:
                    errors.append(f"safety_contract missing required field: '{req}'")

        if "cleanup" not in data:
            errors.append("Missing mandatory 'cleanup' block")
        else:
            validate_dict_keys(data["cleanup"], ALLOWED_CLEANUP_KEYS, "cleanup")
            if "mandatory" not in data["cleanup"]:
                errors.append("cleanup missing required field: 'mandatory'")

        if "evidence_contract" not in data:
            errors.append("Missing mandatory 'evidence_contract' block")
        else:
            validate_dict_keys(data["evidence_contract"], ALLOWED_EVIDENCE_KEYS, "evidence_contract")
            if "expected_keys" not in data["evidence_contract"]:
                errors.append("evidence_contract missing required field: 'expected_keys'")

        if "parameters" in data and isinstance(data["parameters"], dict):
            for param_name, param_cfg in data["parameters"].items():
                if isinstance(param_cfg, dict):
                    validate_dict_keys(param_cfg, ALLOWED_PARAMETER_KEYS, f"parameters.{param_name}")

        if "execution" in data and data["execution"] is not None:
            validate_dict_keys(data["execution"], ALLOWED_EXECUTION_KEYS, "execution")
            for req in ["engine", "symbol", "source"]:
                if not data["execution"].get(req):
                    errors.append(f"execution missing required field: '{req}'")

    except ValidationError as ve:
        errors.append(str(ve))
    except Exception as ex:
        errors.append(f"YAML parsing error: {ex}")

    return len(errors) == 0, errors


def validate_python_file(file_path: str) -> tuple[bool, list[str]]:
    """Validate a companion plugin.py against hallucinated calls and mandatory lifecycle methods."""
    errors: list[str] = []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            source = f.read()

        parsed = ast.parse(source, filename=file_path)

        # Check for forbidden hallucinated call names
        for node in ast.walk(parsed):
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                elif isinstance(node.func, ast.Name):
                    func_name = node.func.id

                if func_name in FORBIDDEN_PYTHON_CALLS:
                    errors.append(
                        f"Line {node.lineno}: Disallowed hallucinated API call '{func_name}' detected."
                    )

        # Check for class implementing SecurityValidationPlugin
        methods_found: set[str] = set()
        for node in ast.walk(parsed):
            if isinstance(node, ast.FunctionDef):
                methods_found.add(node.name)

        missing_methods = MANDATORY_LIFECYCLE_METHODS - methods_found
        if missing_methods:
            errors.append(f"Missing mandatory lifecycle methods: {sorted(list(missing_methods))}")

    except Exception as ex:
        errors.append(f"Python AST error: {ex}")

    return len(errors) == 0, errors


def validate_c_file(file_path: str) -> tuple[bool, list[str]]:
    """Validate a companion native C probe against forbidden shell calls and 5-phase lifecycle contracts."""
    errors: list[str] = []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        content = "".join(lines)

        # 1. Check for forbidden shell/process invocation
        for forbidden_call, reason in FORBIDDEN_C_CALLS.items():
            if forbidden_call in content:
                for line_num, line in enumerate(lines, 1):
                    if forbidden_call in line:
                        errors.append(f"Line {line_num}: Forbidden call '{forbidden_call}' detected: {reason}")

        # 2. Check for inclusion of rico_probe.h or rico_probe_v4.h
        if "rico_probe.h" not in content and "rico_probe_v4.h" not in content:
            errors.append("Missing mandatory inclusion of 'rico_probe.h' or 'rico_probe_v4.h' SDK header")

        # 3. Check for 5 mandatory lifecycle functions
        for method in MANDATORY_C_LIFECYCLE_METHODS:
            if method not in content:
                errors.append(f"Missing mandatory 5-phase lifecycle implementation: '{method}'")

    except Exception as ex:
        errors.append(f"C source reading error: {ex}")

    return len(errors) == 0, errors


def scan_directory(base_dir: str) -> tuple[int, int, list[str]]:
    """Scan directory recursively for plugin.yaml and companion C/Python probe files."""
    total_manifests = 0
    passed_manifests = 0
    all_errors: list[str] = []

    for root, _, files in os.walk(base_dir):
        if "plugin.yaml" in files:
            total_manifests += 1
            yaml_path = os.path.join(root, "plugin.yaml")
            ok_yaml, errs_yaml = validate_manifest_file(yaml_path)

            ok_code = True
            errs_code: list[str] = []

            probe_c = os.path.join(root, "probe.c")
            plugin_c = os.path.join(root, "plugin.c")
            plugin_py = os.path.join(root, "plugin.py")

            if os.path.isfile(probe_c):
                ok_code, errs_code = validate_c_file(probe_c)
            elif os.path.isfile(plugin_c):
                ok_code, errs_code = validate_c_file(plugin_c)
            elif os.path.isfile(plugin_py):
                ok_code, errs_code = validate_python_file(plugin_py)
            else:
                ok_code = False
                errs_code.append("Missing code entrypoint: no 'probe.c', 'plugin.c', or 'plugin.py' found in plugin directory")

            if ok_yaml and ok_code:
                passed_manifests += 1
            else:
                for err in errs_yaml:
                    all_errors.append(f"[{yaml_path}] {err}")
                for err in errs_code:
                    all_errors.append(f"[{root}] {err}")

    return total_manifests, passed_manifests, all_errors


def main():
    parser = argparse.ArgumentParser(
        description="Rric00 Strict Manifest and Code Schema Validator (Schema v3.0 & Pure C/Python Contracts)"
    )
    parser.add_argument("path", nargs="?", default="plugins", help="File or directory to validate")
    parser.add_argument("--all", action="store_true", help="Recursively validate all plugins in target directory")

    args = parser.parse_args()
    target_path = os.path.abspath(args.path)

    if os.path.isfile(target_path):
        if target_path.endswith(".c"):
            ok, errs = validate_c_file(target_path)
            if ok:
                print(f"[+] VALID: {target_path} strictly conforms to Native C Probe 5-phase lifecycle contracts.")
                sys.exit(0)
            else:
                print(f"[-] FAILED: {target_path} violates Native C probe rules:")
                for e in errs:
                    print(f"    - {e}")
                sys.exit(1)
        elif target_path.endswith(".py"):
            ok, errs = validate_python_file(target_path)
            if ok:
                print(f"[+] VALID: {target_path} strictly conforms to Python SDK lifecycle contracts.")
                sys.exit(0)
            else:
                print(f"[-] FAILED: {target_path} violates SDK code rules:")
                for e in errs:
                    print(f"    - {e}")
                sys.exit(1)
        else:
            ok, errs = validate_manifest_file(target_path)
            companion_dir = os.path.dirname(target_path)
            probe_c = os.path.join(companion_dir, "probe.c")
            plugin_c = os.path.join(companion_dir, "plugin.c")
            companion_py = os.path.join(companion_dir, "plugin.py")

            code_ok = True
            code_errs: list[str] = []
            if os.path.isfile(probe_c):
                code_ok, code_errs = validate_c_file(probe_c)
            elif os.path.isfile(plugin_c):
                code_ok, code_errs = validate_c_file(plugin_c)
            elif os.path.isfile(companion_py):
                code_ok, code_errs = validate_python_file(companion_py)
            else:
                code_ok = False
                code_errs.append("No companion 'probe.c', 'plugin.c', or 'plugin.py' found")

            ok = ok and code_ok
            errs.extend(code_errs)

            if ok:
                print(f"[+] VALID: {target_path} strictly conforms to Schema Version 3.0.")
                sys.exit(0)
            else:
                print(f"[-] FAILED: {target_path} violates schema rules:")
                for e in errs:
                    print(f"    - {e}")
                sys.exit(1)

    elif os.path.isdir(target_path):
        total, passed, errs = scan_directory(target_path)
        print(f"[*] Scanned {total} plugin(s) under '{target_path}'. Passed: {passed}/{total}")
        if errs:
            print("[-] Violations detected:")
            for e in errs:
                print(f"    - {e}")
            sys.exit(1)
        else:
            print(f"[+] All {total} plugins strictly conform to Schema Version 3.0 and SDK contracts.")
            sys.exit(0)
    else:
        print(f"[-] Error: Target path '{target_path}' does not exist.")
        sys.exit(1)


if __name__ == "__main__":
    main()
