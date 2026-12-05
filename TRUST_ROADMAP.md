# AEGIS-EVAL Trust Roadmap

This roadmap describes target controls, not capabilities currently provided by the demonstration cockpit. Each stage requires a documented threat model, independent review, and operational procedures before it can support authoritative evaluations.

## 1. Key Custody & Hardware Isolation

**Current boundary:** the bridge holds the signing seed in process memory. `AEGIS_SIGNING_SEED_HEX` supports a stable secret supplied by the deployment environment, but this is not hardware isolation.

**Target architecture:**

- Move private-key operations to AWS KMS or GCP Cloud KMS, or to a PKCS#11-compatible HSM or TPM 2.0.
- Keep private key material non-exportable; the evaluator should request a signature from the protected key service rather than receive the seed.
- Identify each key by a stable key ID and include that ID, algorithm, and custody mode in signed audit metadata.
- Define access policies, least-privilege service identities, rotation and revocation procedures, backup/recovery controls, and auditable key-use logs.
- Pin the expected public-key fingerprint out of band and verify it during certificate validation.

**Acceptance evidence:** documented key lifecycle, successful signing without exposing private key bytes to the application, tested rotation/revocation, and independent verification of key identity.

## 2. Trusted Third-Party Timestamping

**Current boundary:** trace timestamps use a local monotonic clock. The benchmark uses deterministic logical timestamps so repeated runs have identical Merkle roots; these timestamps do not prove wall-clock time.

**Target architecture:**

- Submit each completed Merkle root to an RFC 3161 Time-Stamping Authority (TSA), retaining and verifying the returned signed timestamp token.
- Alternatively, anchor roots in a public append-only transparency log such as Sigstore Rekor or a Certificate Transparency-style log.
- Store inclusion proofs, log checkpoints, TSA certificates, and verification results alongside the audit record.
- Define retry, outage, privacy, retention, and independent log-monitoring procedures.

**Acceptance evidence:** an external verifier can validate the timestamp or log inclusion proof and detect omitted, reordered, or rewritten roots.

## 3. Runtime Attestation

**Current boundary:** a valid signature proves consistency with the embedded public key; it does not prove which executable produced the signature.

**Target architecture:**

- Attest the evaluator environment using an appropriate TEE or confidential-computing platform, such as AMD SEV-SNP or AWS Nitro Enclaves.
- Bind a fresh verifier nonce, the measured C11 binary digest, build configuration, signer key identity, and certificate Merkle root into the attestation evidence.
- Verify quotes against the platform endorsement chain and an independently maintained allowlist of approved measurements.
- Use reproducible builds and signed release artifacts so the attested measurement maps to reviewed source.

**Acceptance evidence:** an independent verifier validates the quote, nonce freshness, approved binary measurement, and binding between runtime evidence and the signed certificate.

## Governance and rollout

1. Establish an explicit trust model and document which claims each certificate does and does not support.
2. Introduce controls in stages, retaining the current offline verifier as a baseline and failure fallback.
3. Require independent cryptographic and operational review before promoting a stage to production.
4. Publish versioned verification instructions, key-rotation policy, incident handling, and evidence-retention requirements.
