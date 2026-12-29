# Contributing to Quesitor

Thank you for helping improve **Quesitor**.

## Scope & Principles
- All discovery providers must query **legal, publicly documented APIs or public RSS feeds** — no private-account scraping, no login/CAPTCHA bypass, no breach databases, and no data brokers.
- All security modules must be **strictly defensive, passive, and authorization-gated**.
- Never commit `.env`, API keys, cookies, SQLite databases, or captured runtime data.

## Development Workflow
1. Create a virtual environment and install dependencies from `requirements.txt`.
2. Make focused changes with clear docstrings and tests.
3. Run all three pytest suites before opening a pull request:
   ```bash
   pytest -q tests/
   pytest -q osint-workbench/tests/
   pytest -q browser-recon-demo/tests/
   ```
4. Ensure any new API keys are documented in `.env.example` and optional (honestly reporting `unconfigured` when unset).
