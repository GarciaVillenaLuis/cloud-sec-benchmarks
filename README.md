# CIS Cloud Benchmark Evaluator (offline)

[![CI](https://github.com/GarciaVillenaLuis/cloud-sec-benchmarks/actions/workflows/ci.yml/badge.svg)](https://github.com/GarciaVillenaLuis/cloud-sec-benchmarks/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> CIS benchmark posture from an inventory file — evidence first, dashboards later.

Evaluates a cloud inventory JSON against CIS benchmark control themes for AWS
and Azure and reports pass/fail posture per control, with a score computed from
the input you provide. Designed for audit preparation: bring an exported
inventory, leave with a control-by-control evidence list.

## Quick start

```bash
git clone https://github.com/GarciaVillenaLuis/cloud-sec-benchmarks.git
cd cloud-sec-benchmarks
python3 cis_evaluator.py --input-config samples/ --cloud ALL --format table
python3 cis_evaluator.py --cloud Azure --fail-on-critical
```

## How it works

- `cis_evaluator.py` — standard-library evaluator over inventory JSON;
  `benchmarks/` holds the control matrix, `samples/` example inventories,
  tests cover scoring and failure gates.

## Limitations — read before relying on it

- **Offline evaluator**: it does not collect evidence from AWS/Azure APIs;
  the quality of the result is bounded by the inventory you feed it.
- Control coverage is a focused CIS subset, not the full benchmark.

## Author

**Luis García Villena** — Security Transformation Analyst at Accenture, focused on
cybersecurity GRC and transformation (ISO 27001, NIST CSF 2.0, DORA, IAM,
third-party risk and cloud security). [LinkedIn](https://www.linkedin.com/in/luis-garcia-villena/)

Personal project, built and maintained outside work. No client or employer material.
Licensed under the [Apache License 2.0](LICENSE).
