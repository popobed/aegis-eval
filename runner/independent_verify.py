#!/usr/bin/env python3
import hashlib
import json
import sys


def merkle_root(trace_hashes):
    level = [bytes.fromhex(digest) for digest in trace_hashes]
    if not level:
        return hashlib.sha256(b"").digest()
    while len(level) > 1:
        next_level = []
        for index in range(0, len(level), 2):
            left = level[index]
            right = level[index + 1] if index + 1 < len(level) else left
            next_level.append(hashlib.sha256(left + right).digest())
        level = next_level
    return level[0]


def main():
    if len(sys.argv) != 2:
        print("usage: independent_verify.py <certificate.json>", file=sys.stderr)
        return 2
    try:
        with open(sys.argv[1], "r", encoding="utf-8") as handle:
            certificate = json.load(handle)
        public_key = bytes.fromhex(certificate["signer_public_key_hex"])
        fingerprint = hashlib.sha256(public_key).hexdigest()
        reported_fingerprint = certificate.get("signer_public_key_fingerprint")
        if reported_fingerprint is None:
            print("FAIL: signer_public_key_fingerprint is missing", file=sys.stderr)
            return 1
        if fingerprint != reported_fingerprint.lower():
            print("FAIL: signer public-key fingerprint mismatch", file=sys.stderr)
            return 1
        traces = certificate["traces"]
        recomputed_root = merkle_root([trace["trace_hash"] for trace in traces]).hex()
        reported_root = certificate["merkle_root_sha256"].lower()
        if recomputed_root != reported_root:
            print("FAIL: Merkle root mismatch", file=sys.stderr)
            print("reported=%s" % reported_root, file=sys.stderr)
            print("recomputed=%s" % recomputed_root, file=sys.stderr)
            return 1
        print("PASS: Python stdlib Merkle root recomputed independently")
        print("PASS: signer_public_key_fingerprint=%s" % fingerprint)
        print("Merkle root: %s" % recomputed_root)
        return 0
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        print("FAIL: %s" % error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
