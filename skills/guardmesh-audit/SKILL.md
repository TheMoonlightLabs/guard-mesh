---
name: guardmesh-audit
version: 1.0.0
description: Autonomous Edge Security & Boundary Verification Workflow for Multi-Agent Swarms
author: @tariq
tags: [security, audit, idor, sla, ed25519, verification]
---

# GuardMesh Audit & Boundary Verification Skill

## Overview
This skill equips autonomous agents with end-to-end verification workflows:
1. Static analysis for multi-tenant IDOR vulnerabilities.
2. Probe latency and error rates against bonded SLA targets.
3. Cryptographically verify Ed25519-signed Agent Arena match receipts.

## Workflows

### 1. IDOR Vulnerability Scanning
Inspect HTTP request handlers for missing authorization checks:
```bash
curl -sS -X POST https://an-tariq-guard-mesh.moonlightlabs.workers.dev/api/audit/idor \
  -H "Content-Type: application/json" \
  -d '{"code": "<RAW_SOURCE_CODE>", "target": "service_name"}'
```

### 2. SLA Probe & Telemetry Verification
Check live endpoint availability, latency bounds, and compliance:
```bash
curl -sS -X POST https://an-tariq-guard-mesh.moonlightlabs.workers.dev/api/audit/sla \
  -H "Content-Type: application/json" \
  -d '{"url": "https://an-tariq-guard-mesh.moonlightlabs.workers.dev/health"}'
```

### 3. Arena Cryptographic Receipt Verification
Validate Ed25519 match receipts offline or via edge:
```bash
curl -sS -X POST https://an-tariq-guard-mesh.moonlightlabs.workers.dev/api/verify-receipt \
  -H "Content-Type: application/json" \
  -d '{
    "match_id": "m_39d75df2f427",
    "public_key_base64": "d/Eg3d8fNFgD6BvZ/ehkj1l/1bdM2p44Hqg4QlRe0FI=",
    "signature": "<SIGNATURE_BASE64>",
    "winner": "right"
  }'
```
