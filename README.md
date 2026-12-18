# SecureAI Platform

![CI](https://github.com/JayKnowSo/secureai-platform/actions/workflows/security.yml/badge.svg)
![Tests](https://img.shields.io/badge/tests-36%20passing-brightgreen)
![OWASP LLM](https://img.shields.io/badge/OWASP%20LLM-Top%2010%20Coverage-blue)
![License](https://img.shields.io/badge/license-MIT-blue)

AI-powered cloud security auditing platform. Combines static infrastructure scanning with Claude AI analysis to surface exploitability — not just vulnerability lists.

---

## Threat Coverage

| OWASP LLM Risk | ID (v1.1, 2023) | ID (2025) | Control |
|---|---|---|---|
| Prompt Injection | LLM01 | LLM01 | Pattern detection on user-controlled input reaching model context |
| Insecure Output Handling | LLM02 | LLM05 (Improper Output Handling) | Output validation — detects unsanitized model responses piped to shell/eval |
| Sensitive Information Disclosure | LLM06 | LLM02 | PII regex scan on prompts before model submission |
| Excessive Agency | LLM08 | LLM06 | Detects autonomous action patterns without human-in-the-loop gates |

The scanner reports v1.1 IDs; the 2025 column maps them to the current OWASP edition.

---

## Security Scanners

| Scanner | Target | Detections |
|---|---|---|
| Docker | Dockerfile + compose | Root execution, missing digest pins, exposed ports, hardcoded secrets, missing resource limits |
| Secrets | Full codebase | API keys, AWS credentials, private keys, database connection strings |
| CVE Analysis | Any CVE ID | Exploitability against your stack, blast radius, AI-generated remediation path |
| OWASP LLM | LLM application code | LLM01, LLM02, LLM06, LLM08 — static pattern analysis |

---

## Architecture

```
secureai/
├── cli.py
├── scanners/
│   ├── docker.py          # Dockerfile + compose static analysis
│   ├── llm_scanner.py     # OWASP LLM Top 10 static analysis
│   └── secrets.py         # Secrets detection engine
├── analyzers/
│   └── cve.py             # AI CVE analysis via Claude API
├── reporters/
│   └── html.py            # HTML report generator
├── rules/
│   └── local_rules.yaml   # Detection rule definitions
└── utils/
    ├── severity.py        # CVSS-aligned severity scoring
    └── output.py          # Terminal output formatting
```

---

## Usage

```
secureai scan docker --path ./
secureai scan secrets --path ./
secureai scan llm --path ./
secureai analyze cve CVE-2024-23342
secureai sbom --path ./
secureai report --output reports/
```

---

## Stack

Python 3.12 · Claude API (claude-sonnet-5-5, override with `SECUREAI_MODEL`) · Click · Pytest · pip-audit · Docker (non-root)

---

## Test Suite

36 tests — TDD-first. Word boundary assertions enforce false-positive prevention on output path detection (LLM02).

```
pytest tests/ -v
```

---

## Decisions

- [ADR-001 — CLI Architecture](docs/adr/ADR-001-cli-architecture.md)
- [ADR-002 — AI Integration Approach](docs/adr/ADR-002-ai-integration.md)
- [ADR-003 — Secrets Detection Patterns](docs/adr/ADR-003-secrets-detection.md)
- [ADR-004 — OWASP LLM Top 10 Implementation](docs/adr/ADR-004-owasp-llm-scanner.md)

---

## Roadmap

- [x] Docker infrastructure scanner
- [x] Secrets detection engine
- [x] AI CVE analysis
- [x] OWASP LLM Top 10 scanner (LLM01, LLM02, LLM06, LLM08)
- [ ] AWS infrastructure auditor
- [x] SBOM generation (CycloneDX JSON/XML, `secureai sbom`)
- [ ] Real-time CVE monitoring
- [ ] Security dashboard

## License

MIT
