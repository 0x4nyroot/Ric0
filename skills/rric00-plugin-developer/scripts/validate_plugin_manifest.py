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

SUPPORTED_SCHEMA_VERSION = "3.0"

ALLOWED_ROOT_KEYS = {
    "schema_version",
    "metadata",
    "mitre_attack",
    "requirements",
    "safety_contract",
    "parameters",
    "cleanup",
    "evidence_contract",
}

ALLOWED_METADATA_KEYS = {
    "id",
    "name",
    "version",
    "author",
    "description",
    "category",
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
        if schema_version != SUPPORTED_SCHEMA_VERSION:
            errors.append(f"Unsupported schema_version: got '{schema_version}', expected '{SUPPORTED_SCHEMA_VERSION}'")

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


def scan_directory(base_dir: str) -> tuple[int, int, list[str]]:
    """Scan directory recursively for plugin.yaml and plugin.py files."""
    total_manifests = 0
    passed_manifests = 0
    all_errors: list[str] = []

    for root, _, files in os.walk(base_dir):
        if "plugin.yaml" in files:
            total_manifests += 1
            yaml_path = os.path.join(root, "plugin.yaml")
            ok_yaml, errs_yaml = validate_manifest_file(yaml_path)

            ok_py = True
            errs_py: list[str] = []
            py_path = os.path.join(root, "plugin.py")
            if os.path.isfile(py_path):
                ok_py, errs_py = validate_python_file(py_path)

            if ok_yaml and ok_py:
                passed_manifests += 1
            else:
                for err in errs_yaml:
                    all_errors.append(f"[{yaml_path}] {err}")
                for err in errs_py:
                    all_errors.append(f"[{py_path}] {err}")

    return total_manifests, passed_manifests, all_errors


def main():
    parser = argparse.ArgumentParser(
        description="Rric00 Strict Manifest and Code Schema Validator (Schema v3.0)"
    )
    parser.add_argument("path", nargs="?", default="plugins", help="File or directory to validate")
    parser.add_argument("--all", action="store_true", help="Recursively validate all plugins in target directory")

    args = parser.parse_args()
    target_path = os.path.abspath(args.path)

    if os.path.isfile(target_path):
        if target_path.endswith(".py"):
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
            companion_py = os.path.join(os.path.dirname(target_path), "plugin.py")
            if os.path.isfile(companion_py):
                py_ok, py_errs = validate_python_file(companion_py)
                ok = ok and py_ok
                errs.extend(py_errs)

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
