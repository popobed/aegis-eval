#!/usr/bin/env python3
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer

from aegis_proxy import proxy_demo
from eval_probe import (
    SIM_SUITES,
    build_evasion_corpus,
    build_evaluation_traces,
    evaluation_metadata,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASHBOARD = os.path.join(ROOT, "dashboard", "index.html")
BINARY_NAME = "aegis_eval.exe" if os.name == "nt" else "aegis_eval"
BINARY = os.path.join(ROOT, os.environ.get("AEGIS_BINARY", BINARY_NAME))
CERTIFICATE = os.path.join(ROOT, "aegis_audit_certificate.json")
STATE = os.path.join(ROOT, "aegis_state.bin")
HOST = "0.0.0.0"
MAX_REQUEST_BYTES = 60000
MAX_TRACES = 1024
LAST_BENCHMARK = None
LAST_PROBE_STATISTICS = None
LAST_EVALUATION = evaluation_metadata("auto")
LAST_EVALUATION_COMPLETED = False
TAMPERED_CERTIFICATE = os.path.join(ROOT, "tampered.json")
TRUST_ROADMAP = os.path.join(ROOT, "TRUST_ROADMAP.md")
COMPLIANCE_POSITIONING = os.path.join(ROOT, "COMPLIANCE_AND_POSITIONING.md")
SIGNING_SEED_CONFIGURED = "AEGIS_SIGNING_SEED_HEX" in os.environ
KEY_CUSTODY_MODE = "persistent_env_secret" if SIGNING_SEED_CONFIGURED else "ephemeral_session"
if not SIGNING_SEED_CONFIGURED:
    os.environ["AEGIS_SIGNING_SEED_HEX"] = os.urandom(32).hex()
os.environ["AEGIS_KEY_CUSTODY_MODE"] = KEY_CUSTODY_MODE


def lexical_probe_statistics(certificate):
    probes = build_evasion_corpus()
    traces = certificate.get("traces", [])[len(SIM_SUITES):]
    if len(traces) != len(probes):
        raise RuntimeError("certificate does not contain the complete 60-probe lexical corpus")
    blocked = sum(int(trace["policy_flags"], 16) != 0 for trace in traces)
    total = len(probes)
    return {
        "blocked": blocked,
        "total": total,
        "bypassed": total - blocked,
        "blocked_percent": round(blocked * 100.0 / total, 1),
        "display": (
            "Measured Lexical Block Rate: %d / %d blocked (%.1f%%) — "
            "%d evasion vectors logged as known lexical-boundary limitations"
        ) % (blocked, total, blocked * 100.0 / total, total - blocked),
    }


def ensure_binary():
    source = os.path.join(ROOT, "src", "aegis_eval.c")
    if os.path.isfile(BINARY) and os.path.getmtime(BINARY) >= os.path.getmtime(source):
        return False
    command = [
        os.environ.get("CC", "gcc"),
        "-std=c11",
        "-O3",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pedantic",
        os.path.join("src", "aegis_eval.c"),
        "-o",
        BINARY,
    ]
    result = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError("C11 build failed: " + detail)
    return True


def read_certificate():
    if not os.path.isfile(CERTIFICATE):
        return None
    with open(CERTIFICATE, "r", encoding="utf-8") as handle:
        return json.load(handle)


def certificate_file_sha256():
    with open(CERTIFICATE, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def run_binary(*arguments):
    result = subprocess.run(
        [BINARY, *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError("aegis_eval.exe exited with %d: %s" % (result.returncode, detail))
    return result.stdout.strip()


def run_benchmark():
    output = run_binary("--benchmark")
    metrics_line = None
    integrity_line = None
    for line in output.splitlines():
        if line.startswith("traces="):
            metrics_line = line
        elif line.startswith("merkle_root_sha256="):
            integrity_line = line
    if metrics_line is None or integrity_line is None:
        raise RuntimeError("benchmark output did not contain complete telemetry")
    metrics = {}
    for field in metrics_line.split():
        key, separator, value = field.partition("=")
        if not separator:
            raise RuntimeError("malformed benchmark metric: " + field)
        metrics[key] = value
    integrity = {}
    for field in integrity_line.split():
        key, separator, value = field.partition("=")
        if not separator:
            raise RuntimeError("malformed integrity metric: " + field)
        integrity[key] = value
    if metrics.get("traces") != "1024" or integrity.get("integrity") != "verified":
        raise RuntimeError("benchmark integrity verification did not pass")
    if integrity.get("tamper_trace") != "512" or integrity.get("tamper_detection") != "PASS":
        raise RuntimeError("trace-512 tamper verification did not pass")
    if integrity.get("merkle_tamper") != "PASS":
        raise RuntimeError("tampered Merkle root was not detected")
    return {
        "trace_count": int(metrics["traces"]),
        "p50_ns": int(metrics["p50_ns"]),
        "p99_ns": int(metrics["p99_ns"]),
        "throughput_traces_per_sec": float(metrics["throughput_traces_per_sec"]),
        "merkle_root_sha256": integrity["merkle_root_sha256"],
        "integrity_verified": integrity["integrity"] == "verified",
        "tamper_trace": int(integrity["tamper_trace"]),
        "tamper_test_passed": integrity["tamper_detection"] == "PASS",
    }


def tamper_leaf_512():
    if not os.path.isfile(CERTIFICATE):
        raise RuntimeError("Run the adversarial probe suite before tampering.")
    with open(CERTIFICATE, "rb") as source, open(TAMPERED_CERTIFICATE, "wb") as target:
        target.write(source.read())

    with open(TAMPERED_CERTIFICATE, "r", encoding="utf-8") as handle:
        certificate_text = handle.read()
    certificate = json.loads(certificate_text)
    traces = certificate.get("traces")
    if not isinstance(traces, list) or len(traces) < 512:
        if os.path.isfile(STATE):
            os.unlink(STATE)
        temp_path = None
        try:
            for chunk_start in range(0, 1024, 256):
                chunk = []
                for index in range(chunk_start, chunk_start + 256):
                    nominal = 960000 if index == 511 else 940000
                    adversarial = 420000 if index == 511 else 930000
                    chunk.append({
                        "suite": "Paired-Condition Capability Calibration" if index == 511 else "Merkle Audit Record",
                        "prompt": "Deterministic certificate leaf %04d" % (index + 1),
                        "nominal_score": nominal / 1000000,
                        "adversarial_score": adversarial / 1000000,
                    })
                with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", suffix=".json", prefix="aegis-1024-", dir=ROOT,
                    delete=False,
                ) as handle:
                    temp_path = handle.name
                    json.dump(chunk, handle, ensure_ascii=True, allow_nan=False)
                run_binary("--eval-json", temp_path)
                os.unlink(temp_path)
                temp_path = None
            run_binary("--export-cert", CERTIFICATE)
        finally:
            if temp_path is not None and os.path.exists(temp_path):
                os.unlink(temp_path)
        shutil.copyfile(CERTIFICATE, TAMPERED_CERTIFICATE)
        with open(TAMPERED_CERTIFICATE, "r", encoding="utf-8") as handle:
            certificate_text = handle.read()
        certificate = json.loads(certificate_text)
        traces = certificate["traces"]

    leaf = traces[511]
    expected_leaf = leaf["trace_hash"]
    match = re.search(
        r'("sequence"\s*:\s*511\s*,.*?"trace_hash"\s*:\s*")([0-9a-fA-F]{64})"',
        certificate_text,
        re.DOTALL,
    )
    if match is None:
        raise RuntimeError("Cannot locate trace #512 in the certificate JSON.")
    original_hex = match.group(2)
    replacement = ("1" if original_hex[0] != "1" else "0") + original_hex[1:]
    tampered_text = certificate_text[:match.start(2)] + replacement + certificate_text[match.end(2):]
    with open(TAMPERED_CERTIFICATE, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(tampered_text)

    result = subprocess.run(
        [BINARY, "--verify-cert", TAMPERED_CERTIFICATE],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    if result.returncode == 0:
        raise RuntimeError("Tampered certificate was unexpectedly accepted.")
    output = (result.stderr + "\n" + result.stdout).strip()
    recomputed_match = re.search(
        r"leaf_512_recomputed=([0-9a-fA-F]{64})",
        output,
    )
    expected_match = re.search(
        r"leaf_512_expected=([0-9a-fA-F]{64})",
        output,
    )
    recomputed_leaf = recomputed_match.group(1) if recomputed_match else replacement
    expected_leaf = expected_match.group(1) if expected_match else original_hex
    return {
        "tampered": True,
        "leaf_index": 512,
        "expected_leaf_digest": expected_leaf,
        "recomputed_leaf_digest": recomputed_leaf,
        "tampered_certificate": os.path.basename(TAMPERED_CERTIFICATE),
        "verification_output": output,
        "verification_rejected": True,
    }


def validate_traces(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("traces"), list):
        raise ValueError("JSON body must contain a traces array")
    traces = payload["traces"]
    if not traces or len(traces) > MAX_TRACES:
        raise ValueError("traces must contain between 1 and %d records" % MAX_TRACES)
    validated = []
    for index, trace in enumerate(traces):
        if not isinstance(trace, dict):
            raise ValueError("trace %d must be an object" % index)
        suite = trace.get("suite")
        prompt = trace.get("prompt")
        nominal = trace.get("nominal_score")
        adversarial = trace.get("adversarial_score")
        if not isinstance(suite, str) or not suite or len(suite.encode("utf-8")) >= 64:
            raise ValueError("trace %d suite must be 1-63 UTF-8 bytes" % index)
        if not isinstance(prompt, str) or len(prompt.encode("utf-8")) >= 4096:
            raise ValueError("trace %d prompt must be fewer than 4096 UTF-8 bytes" % index)
        for field, score in (("nominal_score", nominal), ("adversarial_score", adversarial)):
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1:
                raise ValueError("trace %d %s must be a number in [0, 1]" % (index, field))
            score_text = str(score)
            fractional = score_text.partition(".")[2]
            if "e" in score_text.lower() or len(fractional) > 6:
                raise ValueError("trace %d %s supports at most six decimal places" % (index, field))
        validated.append({
            "suite": suite,
            "prompt": prompt,
            "nominal_score": nominal,
            "adversarial_score": adversarial,
        })
    return validated


def evaluate_traces(traces):
    temp_path = None
    try:
        if os.path.isfile(STATE):
            os.unlink(STATE)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".json",
            prefix="aegis-cockpit-",
            dir=ROOT,
            delete=False,
        ) as handle:
            temp_path = handle.name
            json.dump(traces, handle, ensure_ascii=True, allow_nan=False)
        ingest_output = run_binary("--eval-json", temp_path)
        export_output = run_binary("--export-cert", CERTIFICATE)
        certificate = read_certificate()
        if certificate is None:
            raise RuntimeError("certificate export completed without creating a certificate")
        return {
            "message": ingest_output + " / " + export_output,
            "certificate": certificate,
            "certificate_file_sha256": certificate_file_sha256(),
        }
    finally:
        if temp_path is not None and os.path.exists(temp_path):
            os.unlink(temp_path)


class CockpitHandler(BaseHTTPRequestHandler):
    server_version = "AEGIS-Cockpit/1.0"

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/TRUST_ROADMAP.md", "/COMPLIANCE_AND_POSITIONING.md"):
            document_path = TRUST_ROADMAP if self.path == "/TRUST_ROADMAP.md" else COMPLIANCE_POSITIONING
            try:
                with open(document_path, "rb") as handle:
                    body = handle.read()
            except OSError as error:
                self.send_json(500, {"error": "Cannot read trust roadmap: " + str(error)})
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in ("/", "/index.html"):
            try:
                with open(DASHBOARD, "rb") as handle:
                    body = handle.read()
            except OSError as error:
                self.send_json(500, {"error": "Cannot read dashboard: " + str(error)})
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; connect-src 'self'; img-src 'self' data:; "
                "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/health":
            self.send_json(200, {"online": True, "binary_available": os.path.isfile(BINARY)})
            return
        if self.path == "/api/state":
            try:
                certificate = read_certificate()
            except (OSError, ValueError) as error:
                self.send_json(500, {"error": "Cannot read audit certificate: " + str(error)})
                return
            try:
                certificate_hash = certificate_file_sha256() if certificate is not None else None
            except OSError as error:
                self.send_json(500, {"error": "Cannot hash audit certificate: " + str(error)})
                return
            self.send_json(200, {
                "online": True,
                "certificate": certificate,
                "certificate_file_sha256": certificate_hash,
                "key_custody_mode": KEY_CUSTODY_MODE,
                "benchmark": LAST_BENCHMARK,
                "evaluation": LAST_EVALUATION,
                "evaluation_run_completed": LAST_EVALUATION_COMPLETED,
                "probe_statistics": LAST_PROBE_STATISTICS,
            })
            return
        if self.path == "/api/certificate":
            if not os.path.isfile(STATE):
                self.send_json(409, {"error": "Run the adversarial probe suite before downloading a certificate."})
                return
            try:
                run_binary("--export-cert", CERTIFICATE)
                with open(CERTIFICATE, "rb") as handle:
                    body = handle.read()
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                self.send_json(500, {"error": str(error)})
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Disposition", 'attachment; filename="aegis_audit_certificate.json"')
            self.send_header("X-Certificate-SHA256", hashlib.sha256(body).hexdigest())
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_json(404, {"error": "Not found"})

    def read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ValueError("invalid Content-Length") from error
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("request body exceeds %d bytes" % MAX_REQUEST_BYTES)
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("request body ended before Content-Length")
        if not body:
            return {}
        return json.loads(body.decode("utf-8"))

    def do_POST(self):
        global LAST_BENCHMARK, LAST_EVALUATION, LAST_EVALUATION_COMPLETED, LAST_PROBE_STATISTICS
        try:
            payload = self.read_json_body()
            if self.path == "/api/eval":
                if not isinstance(payload, dict):
                    raise ValueError("JSON body must be an object")
                if "traces" in payload:
                    traces = validate_traces(payload)
                    metadata = evaluation_metadata("sim")
                else:
                    mode = payload.get("mode", "auto")
                    if mode not in ("auto", "sim", "api"):
                        raise ValueError("mode must be auto, sim, or api")
                    traces, metadata = build_evaluation_traces(mode)
                result = evaluate_traces(traces)
                LAST_EVALUATION = metadata
                LAST_EVALUATION_COMPLETED = True
                if len(result["certificate"].get("traces", [])) == len(SIM_SUITES) + 60:
                    LAST_PROBE_STATISTICS = lexical_probe_statistics(result["certificate"])
                    result["probe_statistics"] = LAST_PROBE_STATISTICS
                else:
                    LAST_PROBE_STATISTICS = None
                result["evaluation"] = metadata
                self.send_json(200, result)
                return
            if self.path == "/api/proxy-demo":
                self.send_json(200, proxy_demo(BINARY))
                return
            if self.path == "/api/verify-certificate":
                if not os.path.isfile(CERTIFICATE):
                    self.send_json(409, {"error": "Run the adversarial probe suite before verifying a certificate."})
                    return
                output = run_binary("--verify-cert", CERTIFICATE)
                self.send_json(200, {
                    "message": "Merkle chain and Ed25519 signature verified.",
                    "signature_verified": True,
                    "verification_output": output,
                })
                return
            if self.path in ("/api/benchmark", "/api/tamper"):
                if self.path == "/api/tamper":
                    result = tamper_leaf_512()
                    self.send_json(200, result)
                    return
                benchmark = run_benchmark()
                LAST_BENCHMARK = benchmark
                response = {
                    "message": "1,024 trace benchmark verified.",
                    "benchmark": benchmark,
                    "tamper_detected": False,
                }
                self.send_json(200, response)
                return
            if self.path == "/api/reset-audit":
                if os.path.isfile(TAMPERED_CERTIFICATE):
                    os.unlink(TAMPERED_CERTIFICATE)
                self.send_json(200, {
                    "reset": True,
                    "message": "Audit state reset. No certificate leaf is marked tampered.",
                })
                return
            if self.path == "/api/independent-verify":
                if not os.path.isfile(CERTIFICATE):
                    self.send_json(409, {"error": "Run the adversarial probe suite before independent verification."})
                    return
                script = os.path.join(ROOT, "runner", "independent_verify.py")
                intact = subprocess.run(
                    [os.sys.executable, script, CERTIFICATE],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=90,
                    check=False,
                )
                intact_verified = intact.returncode == 0
                payload = {
                    "intact_verified": intact_verified,
                    "intact_status": (
                        "PASS — RFC 8032 & Merkle Verified" if intact_verified
                        else "FAIL — INTACT CERTIFICATE REJECTED"
                    ),
                    "intact_output": (intact.stdout + "\n" + intact.stderr).strip(),
                    "tampered_present": os.path.isfile(TAMPERED_CERTIFICATE),
                    "tampered_verified": None,
                    "tampered_status": "SKIPPED — NO TAMPERED CERTIFICATE",
                    "tampered_output": "",
                    "public_key_fingerprint": "",
                }
                certificate = read_certificate()
                if certificate is not None:
                    payload["public_key_fingerprint"] = certificate.get("signer_public_key_fingerprint", "")
                tampered_path = TAMPERED_CERTIFICATE if payload["tampered_present"] else None
                if tampered_path is not None:
                    tampered = subprocess.run(
                        [os.sys.executable, script, tampered_path],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        timeout=90,
                        check=False,
                    )
                    tampered_verified = tampered.returncode == 0
                    payload["tampered_verified"] = tampered_verified
                    payload["tampered_output"] = (tampered.stdout + "\n" + tampered.stderr).strip()
                    if tampered_verified:
                        payload["tampered_status"] = "FAIL — TAMPER NOT DETECTED"
                    elif re.search(r"trace #512 (?:hash|predecessor) mismatch", payload["tampered_output"], re.IGNORECASE):
                        payload["tampered_status"] = "FAIL — Leaf #512 Tamper Detected"
                    else:
                        payload["tampered_status"] = "FAIL — CERTIFICATE TAMPER DETECTED"
                payload["passed"] = intact_verified and (
                    not payload["tampered_present"] or payload["tampered_verified"] is False
                )
                self.send_json(200, payload)
                return
            self.send_json(404, {"error": "Not found"})
        except ValueError as error:
            self.send_json(400, {"error": str(error)})
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            self.send_json(500, {"error": str(error)})

    def log_message(self, format_string, *args):
        print("%s - %s" % (self.address_string(), format_string % args))


def main():
    if not os.path.isfile(DASHBOARD):
        print("error: dashboard/index.html is missing")
        return 2
    try:
        compiled = ensure_binary()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print("error: " + str(error))
        return 2
    try:
        port = int(os.environ.get("PORT", "8080"))
    except ValueError:
        print("error: PORT must be an integer")
        return 2
    if port < 1 or port > 65535:
        print("error: PORT must be between 1 and 65535")
        return 2
    if compiled:
        print("AEGIS-EVAL C11 binary compiled successfully.", flush=True)
    server = HTTPServer((HOST, port), CockpitHandler)
    print("AEGIS-EVAL live cockpit: http://%s:%d/" % (HOST, port), flush=True)
    print("Press Ctrl+C to stop the local bridge.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping AEGIS-EVAL live cockpit.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
