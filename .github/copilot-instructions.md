# AEGIS-EVAL — TRI-SYSTEM COLLABORATION PROTOCOL (VS CODE COPILOT)
You are collaborating with two read-only reference architectures mounted in this workspace to engineer AEGIS-EVAL (Deterministic AI Capability & Safety Evaluation Harness) for the International Programme on AI Evaluation: Capabilities & Safety (Deadline: Dec 11, 2026):
1. Empire de Code (C:\Users\BEDIUS SYSTEM\Documents\AAA EMPIRE DE CODE): Reference for deterministic fixed-point arithmetic (int64_t Q31.32), state routers, and structured reporting.
2. Empire d'Automatisation (C:\Users\BEDIUS SYSTEM\Documents\EMPIRE_D_AUTOMATISATION): Reference for zero-heap C11, cache-line alignment (_Alignas(64)), constant-time O(1) security checks, lock-free concurrency, and cryptographic Merkle audit chains.
## STRICT INVARIANTS
- NEVER modify or delete files inside Empire de Code or Empire d'Automatisation.
- Every C11 module in AEGIS-EVAL/src must compile cleanly with C:\devkit\w64devkit\bin\gcc.exe -std=c11 -O3 -Wall -Wextra -Werror -pedantic with zero dynamic heap allocation post-init.
- Python runner scripts in AEGIS-EVAL/runner must use ONLY Python standard library with zero external pip dependencies.
