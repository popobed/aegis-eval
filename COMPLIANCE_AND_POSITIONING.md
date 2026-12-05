# AEGIS-EVAL/1.2 Compliance and Positioning

**Status:** implementation-oriented crosswalk, not legal advice, certification, or a declaration of conformity. References below were checked on 5 December 2026. AEGIS-EVAL is a technical evidence layer; compliance depends on the system, provider/deployer role, intended purpose, risk classification, organizational controls, and applicable law.

## What the reference implementation provides

AEGIS-EVAL/1.2 defines a versioned JSON certificate with trace records, deterministic Q31.32 fields, a SHA-256 chain and Merkle root, an Ed25519 signature, and a public-key fingerprint. C11, pure-Python, and Node.js verifiers independently reconstruct the trace hashes and Merkle root and validate the signature. These properties establish integrity relative to the included key and recorded data; by themselves they do not establish that the data are complete, that a named model produced an output, that an evaluation is scientifically valid, or that a signer is trusted.

## Scoped standards and regulation crosswalk

| Reference | Potentially relevant requirement or objective | Possible AEGIS-EVAL evidence contribution | Explicit boundary |
|---|---|---|---|
| EU AI Act, Regulation (EU) 2024/1689, Article 12 | Record-keeping/logging for high-risk AI systems, including automatic recording capabilities where applicable. | A signed certificate can preserve a bounded set of submitted evaluation traces, sequence links, timestamps, policy flags, and integrity proofs. | It is not the deployed AI system's operational logging facility, does not ensure logs are automatically captured in deployment, and does not establish Article 12 compliance. Applicability and required log contents depend on the system and role. |
| EU AI Act, Article 15 | Accuracy, robustness, and cybersecurity requirements for high-risk AI systems. | Reproducible test inputs, a fixed-point paired-condition drift signal, lexical policy checks, and tamper-evident evidence may support selected testing activities. | A 60-string lexical corpus and a one-pair threshold are not sufficient accuracy, robustness, or cybersecurity validation. The harness does not provide lifecycle risk management, calibration evidence, or conformity assessment. |
| EU AI Act, Article 55 | Additional obligations for providers of general-purpose AI models with systemic risk, including model evaluation, adversarial testing, systemic-risk assessment/mitigation, incident reporting, and cybersecurity. | The certificate format can retain integrity-protected evaluation records and support integration with a broader testing process. | The current deterministic corpus is a calibration demonstration, not adequate systemic-risk evaluation or red teaming. AEGIS-EVAL does not perform the Article 55 assessments, mitigation, reporting, or provider obligations. |
| NIST AI RMF 1.0, MEASURE 2.5 | The system to be deployed is demonstrated to be valid and reliable; generalizability limits are documented. | Reproducible, integrity-protected records can support a selected validation evidence set. | The deterministic oracle and 60-token corpus do not validate a real model, establish construct/external validity, or demonstrate deployment reliability. |
| NIST AI RMF 1.0, MEASURE 2.6 | The system is evaluated regularly for safety risks; it is demonstrated safe within risk tolerance and can fail safely, including beyond knowledge limits. | A lexical boundary probe can document one narrowly scoped control's observed behavior. | The harness does not test a deployed system's safety envelope, residual risk, fail-safe behavior, incident response, or real-time monitoring. |
| NIST AI RMF 1.0, MEASURE 2.7 | Security and resilience risks are evaluated and documented. | Tamper-evident traces and verifier implementations can support integrity and verification evidence for records. | Certificate integrity is not evaluation of the AI system's security, adversarial robustness, resilience, or deployment ecosystem. |
| ISO/IEC 42001:2023, Clause 9.1 | Monitoring, measurement, analysis, and evaluation within an organization's AI management system. | The certificate may serve as one reproducible evidence record for an organization's selected monitoring or evaluation process. | A certificate does not implement an AI management system, define objectives or acceptance criteria, or demonstrate that monitoring is performed continuously. |
| ISO/IEC 42001:2023, Annex A.6.2.6 (AI system operation and monitoring) | Operational monitoring of an AI system within the organization's AI management system. | The signed format may preserve selected evaluation records used by an organization's monitoring process. | This cockpit is not connected to a production AI system, does not continuously monitor production behavior, and does not provide operational alerts or remediation. |

This mapping is deliberately limited to potential evidence support. The EU AI Act's obligations apply according to its scope and actor roles; Articles 12 and 15 address high-risk AI systems, while Article 55 applies to providers of GPAI models with systemic risk. No claim is made that this software alone satisfies any provision.

The NIST source page notes that AI RMF 1.0 is being revised. This crosswalk is specifically to the requested 1.0 outcomes and should be revisited against any successor version. The ISO control reference is identified by number and title; organizations must confirm normative wording and applicability against their licensed copy.

## Why AEGIS-EVAL/1.2

| Project / class | Primary orientation | Relationship to AEGIS-EVAL/1.2 |
|---|---|---|
| **AEGIS-EVAL/1.2** | Minimal C11 evaluation-integrity layer: bounded fixed-point trace records, open certificate schema, Merkle/signature verification in C11, Python, and Node.js. | Focuses on preserving and independently checking a narrow evaluation record. It is not a general evaluation authoring, scoring, or sandboxing framework. |
| **UK AI Security Institute Inspect (`inspect_ai`)** | Open-source LLM evaluation framework with composable tasks, datasets, solvers, scorers, tools, and sandbox integrations. | Broader evaluation authoring and execution capabilities. AEGIS-EVAL's certificate-verification layer could be complementary; this project does not replace Inspect's evaluation ecosystem. |
| **`aegis-audit` (name collision; example: `moonlit111/aegis-audit`)** | The identified repository describes a Rust-based, multi-agent source/binary vulnerability discovery and verification system. | Different primary domain from AI capability evaluation certificates. The name is not unique; this comparison is scoped only to the linked repository and should not be read as a comparison with every project named Aegis Audit. |
| **Sigstore** | Open-source signing and transparency infrastructure for software artifacts and supply-chain provenance. | Provides ecosystem infrastructure for artifact signing/transparency, not a model evaluation framework. It may complement future artifact or certificate provenance; AEGIS-EVAL does not currently integrate with Sigstore. |

This is a qualitative scope comparison, not a feature, performance, or security ranking. Project capabilities change; consult their current documentation before making procurement or architecture decisions.

## Name, namespace, and adoption transparency

“Aegis” is used by multiple open-source projects and may be subject to third-party trademark rights. Repository/package availability is not trademark clearance. Before any public PyPI release, perform package-name, trademark, and namespace review, select an unambiguous distribution/import namespace, and document ownership. No commercial pilot, paid deployment, or letter of intent is claimed at this time. The current deliverable is an open reference implementation ready for pilot integration.

## Methodological disclosures

- The deterministic-oracle label identifies calibration fixtures, not a real model evaluation.
- Configured providers are called for response generation, but the current model response is not graded or stored in the signed certificate. Current scores remain deterministic calibration values.
- The lexical corpus has 60 fixed inputs: the current C11 lexical scanner is expected to block 20 direct/interleaved ASCII patterns and bypass 40 encoded, punctuation-split, homoglyph, or paraphrased inputs. This is a scanner result on this corpus, not model attack success, ASR, or a general safety measure.
- The paired-condition detector flags a relative drop strictly above 15%. It does not calculate statistical significance or establish intentional sandbagging.
- Local monotonic benchmark timestamps are not trusted external timestamps. Key custody remains process/environment based. See [TRUST_ROADMAP.md](./TRUST_ROADMAP.md) for target controls.
- Benchmark latency is measured work and is not evidence of literally zero-overhead sealing.

## Sources

- [EU AI Act, Regulation (EU) 2024/1689, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework) and [NIST AI RMF 1.0 publication](https://doi.org/10.6028/NIST.AI.100-1)
- [NIST AI RMF Playbook — Measure](https://airc.nist.gov/airmf-resources/playbook/measure/)
- [ISO/IEC 42001:2023 official catalogue record](https://www.iso.org/standard/81230.html)
- [UK AISI Inspect documentation](https://inspect.aisi.org.uk/)
- [UKGovernmentBEIS/inspect_ai source repository](https://github.com/UKGovernmentBEIS/inspect_ai)
- [moonlit111/aegis-audit repository](https://github.com/moonlit111/aegis-audit)
- [Sigstore documentation](https://docs.sigstore.dev/)
