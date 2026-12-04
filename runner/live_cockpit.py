#!/usr/bin/env python3
import json
import os
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer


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
if "AEGIS_SIGNING_SEED_HEX" not in os.environ:
    os.environ["AEGIS_SIGNING_SEED_HEX"] = os.urandom(32).hex()


def ensure_binary():
    if os.path.isfile(BINARY):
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
            self.send_json(200, {"online": True, "certificate": certificate, "benchmark": LAST_BENCHMARK})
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
        global LAST_BENCHMARK
        try:
            payload = self.read_json_body()
            if self.path == "/api/eval":
                traces = validate_traces(payload)
                self.send_json(200, evaluate_traces(traces))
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
                benchmark = run_benchmark()
                LAST_BENCHMARK = benchmark
                is_tamper_action = self.path == "/api/tamper"
                response = {
                    "message": "1,024 trace benchmark verified." if not is_tamper_action
                    else "Bit-flip tamper attempt detected at trace 512.",
                    "benchmark": benchmark,
                    "tamper_detected": is_tamper_action and benchmark["tamper_test_passed"],
                }
                self.send_json(200, response)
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
