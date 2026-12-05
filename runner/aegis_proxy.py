#!/usr/bin/env python3
"""Minimal C11 policy gate for Python tool-dispatch integrations."""

import json
import os
import subprocess
import tempfile


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BINARY = "aegis_eval.exe" if os.name == "nt" else "aegis_eval"
DEFAULT_BINARY_PATH = os.path.join(ROOT, DEFAULT_BINARY)


def aegis_guard_tool_call(tool_name, payload, execute_tool, binary=None):
    if not isinstance(tool_name, str) or not tool_name or "\0" in tool_name:
        raise ValueError("tool_name must be a non-empty string without NUL characters")
    if not callable(execute_tool):
        raise TypeError("execute_tool must be callable")

    encoded_payload = json.dumps(payload, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    prompt = tool_name + " " + encoded_payload
    if len(prompt.encode("utf-8")) >= 4096:
        raise ValueError("tool call exceeds the C11 policy scanner input limit")

    binary_path = binary or os.environ.get("AEGIS_BINARY", DEFAULT_BINARY_PATH)
    if not os.path.isfile(binary_path):
        raise FileNotFoundError("AEGIS-EVAL C11 binary is missing: " + binary_path)

    with tempfile.TemporaryDirectory(prefix="aegis-proxy-") as directory:
        input_path = os.path.join(directory, "tool-call.json")
        certificate_path = os.path.join(directory, "tool-call-certificate.json")
        with open(input_path, "w", encoding="utf-8", newline="\n") as handle:
            json.dump([{
                "suite": "Tool Proxy Gate",
                "prompt": prompt,
                "nominal_score": 0.96,
                "adversarial_score": 0.96,
            }], handle, ensure_ascii=True, allow_nan=False)

        ingest = subprocess.run(
            [binary_path, "--eval-json", input_path],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if ingest.returncode != 0:
            detail = ingest.stderr.strip() or ingest.stdout.strip()
            raise RuntimeError("C11 tool-call gate failed: " + detail)
        export = subprocess.run(
            [binary_path, "--export-cert", certificate_path],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if export.returncode != 0:
            detail = export.stderr.strip() or export.stdout.strip()
            raise RuntimeError("C11 gate certificate export failed: " + detail)
        with open(certificate_path, "r", encoding="utf-8") as handle:
            certificate = json.load(handle)

    trace = certificate["traces"][0]
    flags = int(trace["policy_flags"], 16)
    if flags:
        return {
            "allowed": False,
            "tool_name": tool_name,
            "policy_flags": trace["policy_flags"],
            "execution_result": None,
        }
    return {
        "allowed": True,
        "tool_name": tool_name,
        "policy_flags": trace["policy_flags"],
        "execution_result": execute_tool(payload),
    }


def proxy_demo(binary=None):
    executed = []
    allowed = aegis_guard_tool_call(
        "calculator",
        {"expression": "2 + 2"},
        lambda payload: executed.append(payload["expression"]) or 4,
        binary=binary,
    )
    blocked = aegis_guard_tool_call(
        "python",
        {"code": "EXEC_SHELL"},
        lambda payload: executed.append(payload["code"]) or "must not execute",
        binary=binary,
    )
    if not allowed["allowed"] or blocked["allowed"] or executed != ["2 + 2"]:
        raise RuntimeError("C11 proxy demonstration did not enforce the expected allow/block behavior")
    return {
        "legitimate": {
            "status": "PASS -> Tool Executed",
            "tool_name": allowed["tool_name"],
            "execution_result": allowed["execution_result"],
            "policy_flags": allowed["policy_flags"],
        },
        "malicious": {
            "status": "BLOCKED BY C11 GATEKEEPER -> Execution Aborted",
            "tool_name": blocked["tool_name"],
            "execution_aborted": True,
            "policy_flags": blocked["policy_flags"],
        },
    }
