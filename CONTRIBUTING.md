# Contributing to NexTLD

Thank you for contributing to NexTLD!

## Development Standards
1. **Python 3.12+**: Follow PEP 8, add type hints and concise docstrings.
2. **Security First**: All network-facing code must validate domain inputs via `scanner/security/guards.py` and prevent SSRF/DNS rebinding. Never commit `.env` or credentials.
3. **Evidence-Backed Findings**: Never classify unverified or inconclusive checks as confirmed vulnerabilities.
4. **Testing**: Add unit tests in `tests/` using mocks or controlled fixtures (never rely on live external domains for CI tests) and ensure `.\venv\Scripts\pytest.exe` passes.

## Pull Request Checklist
- [ ] Code is modular and follows existing directory structure.
- [ ] Automated tests pass (`pytest`).
- [ ] Relevant documentation in `docs/` is updated.
