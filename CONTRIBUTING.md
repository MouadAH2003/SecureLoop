# Contributing to SecureLoop

First off — thank you for taking the time to contribute! SecureLoop is a prototype pipeline for fixing security findings, and every contribution helps make software more secure.

## Ways to Contribute

- 🐛 **Report a bug** — Open an issue with clear reproduction steps
- 💡 **Suggest a feature** — Open an issue describing the use case
- 🔧 **Submit a fix** — Fork → branch → PR (see workflow below)
- 📖 **Improve docs** — Fix typos, add examples, clarify setup steps
- 🛡️ **Add compliance mappings** — Extend `agents/compliance_mapper/frameworks/` with new CWE/control mappings

## Development Setup

```bash
git clone https://github.com/your-username/SecureLoop.git
cd SecureLoop

# Install dependencies
pip install -r requirements.txt

# Run the test suite (all tests should pass)
python -m pytest tests/ -v

# Launch the interactive dashboard
python dashboard.py  # open http://127.0.0.1:5000

# Or run the terminal CLI
python demo_runner.py
```

## Pull Request Workflow

1. **Fork** the repository and create a branch: `git checkout -b feat/your-feature-name`
2. Make your changes — keep commits atomic and descriptive
3. **Add or update tests** in `tests/` for any new logic
4. Run `python -m pytest tests/ -v` — all tests must pass
5. Open a Pull Request with a clear description of the change

## Project Structure

```
SecureLoop/
├── agents/          # GitLab Duo Agent YAML definitions & system prompts
├── flows/           # Agent orchestration flow YAML configs
├── tools/           # Python modules (compliance engine, GitLab API, scorers, output checks)
├── tests/           # pytest suite for the tools, the demo and the prompt examples
├── demo/            # Sample findings and an intentionally vulnerable Express.js app
├── docs/            # Architecture, setup, blog post
├── dashboard.py     # Web version of the simulated demo (Flask)
├── demo_runner.py   # Terminal version of the same demo (Rich)
└── requirements.txt
```

## Code Style

- Python: Follow PEP 8. Use type hints where practical.
- Docstrings: Use Google-style docstrings (matching existing codebase).
- Tests: Use pytest with descriptive class and method names.

## Adding a New Compliance Framework

1. Add your JSON mapping to `agents/compliance_mapper/frameworks/`
2. Update `tools/compliance_engine.py` to load and index the new framework
3. Add tests in `tests/test_compliance_mapper.py`

## Questions?

Open a [GitHub Discussion](https://github.com/your-username/SecureLoop/discussions) or tag the issue with `question`.
