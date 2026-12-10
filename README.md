# Sentinel LLM Firewall

<p align="left">
  <img src="https://img.shields.io/badge/Domain-AI_Security-EF4444?style=flat-square" alt="AI Security"/>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square" alt="Python"/>
  <img src="https://img.shields.io/badge/License-MIT-0EA5E9?style=flat-square" alt="MIT"/>
</p>

**Sentinel LLM Firewall** is an inline prompt security and governance gateway protecting LLM endpoints against prompt injection, system-prompt exfiltration, sensitive PII/credential leakage, and runaway per-tenant token spend.

```mermaid
flowchart LR
  Prompt["Tenant Prompt"] --> Bucket["Token-Bucket Budget Gate"]
  Bucket -->|Within Quota| Guard["Injection & Exfil Scorer"]
  Guard -->|Score < Threshold| PII["Luhn + Regex PII Redactor"]
  PII --> Out["ALLOW / SANITIZED Payload"]
  Guard -->|Score >= Threshold| Block["BLOCK Decision"]
```

## Quickstart

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```
