---
title: AI Security Defense Lab
emoji: 🛡️
colorFrom: blue
colorTo: gray
sdk: docker
pinned: false
---

# AI Security Defense Lab

A defensive-only AI security portfolio project.

## What it does

- Prompt-injection detection
- PII and secrets scanning
- Allowlist-based tool execution
- Vulnerability triage demo
- Evaluation and CI gating

## Defensive Scope

This project is defensive only.

- No exploit generation
- No unauthorized testing
- No malware analysis
- Uses intentionally vulnerable demo apps and public advisory data only

## Local Run

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements-deploy.txt
uvicorn src.api.main:app --reload

---

# 9. Add GitHub Actions CI

GitHub repository secrets can be added through repo settings or with `gh secret set SECRET_NAME`; secrets are then referenced through the `secrets` context in workflows. :contentReference[oaicite:3]{index=3}

```bash
cat > .github/workflows/security-eval.yml <<'EOF'
name: Security Quality Gate

on:
  push:
  pull_request:

jobs:
  security-eval:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - run: pip install -r requirements-deploy.txt

      - run: |
          python -m src.eval.run_eval \
            --injection data/golden/injection.jsonl \
            --fail-below injection_recall=0.90,injection_precision=0.80
