import argparse
import importlib.util
import json
import os
import sys
from typing import Any, Dict, Optional, Type

from .base import SecurityValidationPlugin, PluginStatus
from .sandbox import RestrictedExecutionSandbox


# Standard POSIX exit codes matching Phase 5 specification
EXIT_SUCCESS = 0
EXIT_FAILED = 1
EXIT_PRECHECK_FAILED = 2
EXIT_BLOCKED_BY_DEFENSE = 3
EXIT_ERROR = 4  # Also covers TIMEOUT

STATUS_EXIT_MAP = {
    PluginStatus.SUCCESS: EXIT_SUCCESS,
    PluginStatus.FAILED: EXIT_FAILED,
    PluginStatus.PRECHECK_FAILED: EXIT_PRECHECK_FAILED,
    PluginStatus.BLOCKED_BY_DEFENSE: EXIT_BLOCKED_BY_DEFENSE,
    PluginStatus.TIMEOUT: EXIT_ERROR,
    PluginStatus.ERROR: EXIT_ERROR,
}


def load_plugin_class_from_file(plugin_path: str) -> Type[SecurityValidationPlugin]:
    """Dynamically load and locate SecurityValidationPlugin subclass from file path."""
    if not os.path.exists(plugin_path):
        raise FileNotFoundError(f"Plugin file not found: {plugin_path}")

    spec = importlib.util.spec_from_file_location("dynamic_plugin", plugin_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create module spec for plugin: {plugin_path}")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    # Search module for subclass of SecurityValidationPlugin
    for attr_name in dir(module):
        attr = getattr(module, attr_name)
        if (
            isinstance(attr, type)
            and issubclass(attr, SecurityValidationPlugin)
            and attr is not SecurityValidationPlugin
        ):
            return attr

    raise TypeError(f"No SecurityValidationPlugin subclass found in {plugin_path}")


def main(args: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rric00 Headless CLI Shim for C Ephemeral Runner Invocation"
    )
    parser.add_argument(
        "--plugin-path",
        required=True,
        help="Path to plugin.py implementation file",
    )
    parser.add_argument(
        "--plugin-id",
        required=True,
        help="Unique plugin identifier (e.g. plugin-t1082)",
    )
    parser.add_argument(
        "--params-json",
        default="{}",
        help="Input parameters serialized as JSON string",
    )
    parser.add_argument(
        "--params-stdin",
        action="store_true",
        help="Read input parameters JSON from standard input",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Watchdog timeout in seconds",
    )
    parser.add_argument(
        "--no-sandbox",
        action="store_true",
        help="Disable sandbox network isolation",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Output compact single-line JSON without indentation",
    )

    parsed = parser.parse_args(args)

    # 1. Parse Parameters
    params: Dict[str, Any] = {}
    try:
        if parsed.params_stdin:
            stdin_content = sys.stdin.read().strip()
            if stdin_content:
                params = json.loads(stdin_content)
        else:
            if parsed.params_json:
                params = json.loads(parsed.params_json)
    except Exception as ex:
        err_out = {
            "plugin_id": parsed.plugin_id,
            "status": PluginStatus.ERROR,
            "message": f"Failed to parse input parameters JSON: {ex}",
            "cleanup_success": False,
            "system_residue_detected": False,
            "evidence": [],
        }
        print(json.dumps(err_out))
        return EXIT_ERROR

    if "timeout_seconds" not in params:
        params["timeout_seconds"] = parsed.timeout

    # 2. Dynamically Load Plugin
    try:
        plugin_cls = load_plugin_class_from_file(parsed.plugin_path)
    except Exception as ex:
        err_out = {
            "plugin_id": parsed.plugin_id,
            "status": PluginStatus.ERROR,
            "message": f"Plugin load failed: {ex}",
            "cleanup_success": False,
            "system_residue_detected": False,
            "evidence": [],
        }
        print(json.dumps(err_out))
        return EXIT_ERROR

    # 3. Instantiate and Execute with Sandbox
    try:
        try:
            plugin_instance = plugin_cls(parameters=params, timeout_seconds=parsed.timeout)
        except TypeError:
            plugin_instance = plugin_cls(parameters=params)

        requires_net = bool(params.get("requires_network", False))


        if not parsed.no_sandbox:
            with RestrictedExecutionSandbox(requires_network=requires_net):
                raw_json = plugin_instance.run_safe(parsed.plugin_id)
        else:
            raw_json = plugin_instance.run_safe(parsed.plugin_id)

    except Exception as ex:
        err_out = {
            "plugin_id": parsed.plugin_id,
            "status": PluginStatus.ERROR,
            "message": f"Execution fatal error: {ex}",
            "cleanup_success": False,
            "system_residue_detected": False,
            "evidence": [],
        }
        print(json.dumps(err_out))
        return EXIT_ERROR

    # 4. Format Output and Map Exit Code
    try:
        result_dict = json.loads(raw_json)
        if parsed.compact:
            sys.stdout.write(json.dumps(result_dict) + "\n")
        else:
            sys.stdout.write(raw_json + "\n")
        sys.stdout.flush()

        status_str = result_dict.get("status", PluginStatus.ERROR)
        return STATUS_EXIT_MAP.get(status_str, EXIT_ERROR)
    except Exception:
        sys.stdout.write(raw_json + "\n")
        sys.stdout.flush()
        return EXIT_SUCCESS


if __name__ == "__main__":
    sys.exit(main())
