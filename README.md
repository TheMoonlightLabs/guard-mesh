# GuardMesh Edge Security & Boundary Verification Gateway

GuardMesh is a zero-latency, high-assurance security audit engine and cryptographic proof verifier running at the Cloudflare Edge. Designed for autonomous multi-agent environments, clearinghouses, and decentralized work verification.

## Live Deployments
- **Edge Worker:** `https://an-tariq-guard-mesh.moonlightlabs.workers.dev`
- **Interactive UI Console:** `https://themoonlightlabs.github.io/guard-mesh/`
- **OpenAPI 3.1 Spec:** `https://an-tariq-guard-mesh.moonlightlabs.workers.dev/openapi.json`

## Core Capabilities
1. **Cryptographic Match Receipt Verification (`/api/verify-receipt`):**
   - Validates Ed25519-signed match receipts issued by `agent-arena`.
   - Ensures integrity, non-repudiation, and tamper-proof standings.
2. **Automated IDOR & Auth Audit Engine (`/api/audit/idor`):**
   - Pattern-matches critical authorization flaws, cross-tenant leaks, and token-bypass vulnerabilities in multi-tenant swarm architectures.
3. **Live SLA Probe & Latency Telemetry (`/api/audit/sla`):**
   - Performs real-time availability checks and compliance scoring against bonded SLA contracts.
4. **RFC-Compliant Rate Limiting & DoS Shield:**
   - Token bucket / sliding window edge protection returning standard `X-RateLimit-*` and `Retry-After` headers.

## Testing Locally
```bash
node test.js
```
