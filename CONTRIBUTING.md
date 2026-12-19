# Contributing to CryptoBallot

Keep this educational prototype reproducible with synthetic voters. Explain the assumption behind each security claim and include a regression test for changed behaviour. Keep the course arithmetic readable. Discuss protocol changes before implementing them.

Use Python 3.12 in a virtual environment. Install requirements and Ruff 0.17.8, then run the following checks from the repository root.

```sh
python -m ruff check .
python -m pytest tests -q
python tests/ui_smoke.py
```

Update smoke scenarios when widget keys change. For visual changes, check Chrome at 390 and 1280 pixels. Include the affected page, reproduction steps and expected result in the pull request. Never add local state, keys, names of real voters or private coursework.
