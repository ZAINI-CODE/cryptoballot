# Release checklist

**Educational prototype.** Use only synthetic voters and small classroom exports. [GitHub repository](https://github.com/ZAINI-CODE/cryptoballot) · [Workflow runs](https://github.com/ZAINI-CODE/cryptoballot/actions). The hosted Streamlit demo is pending.

## What was checked

| Area | Local result |
|---|---|
| Baseline | 34 passed, 2 failed on Windows paths. Original UTF-8 smoke completed with three unused actions. |
| Clean clone | Python 3.12.16 on Windows. Fresh environment installed from requirements. pip check passed. 51 pytest cases passed, including the existing 80 mutation trials. |
| Streamlit | The clean-environment AppTest built a 20-voter demo with 14 ballots. The full fake-Streamlit smoke run passed with button assertions and all four exercises. |
| Browser | Headless Chrome visited all ten pages at 1280 × 920 and 390 × 844. No Streamlit exceptions or main-panel horizontal overflow during the page sweep. Mobile checks used viewport resizing. |
| Manual election paths | Created 3-, 4- and 5-candidate elections through the browser. Registered, audited, cast, bulk voted, removed one trustee from a 2-of-3 tally, verified and reset. Checked all four roles, the explain toggle and encrypted refresh, unlock and resave. |
| Public board | Downloaded and uploaded a demo board, verified the upload, switched back to live verification, ran the scenario batches and compared a re-signed edited count with the original. |
| Packaging | Ruff passed. Checked tracked paths and text for private state, key headers, registration identifiers and phone patterns. Visually reviewed the included diagrams and five screenshots. |

This is functional QA. It does not certify the cryptography, cover every widget combination, test physical phones or establish production safety. The CI badge reports the latest GitHub workflow status. Python 3.10 uses separate Streamlit and pandas pins, pending matrix verification.

## Release tasks

- [ ] Confirm the MIT grant and rights to all course assets with any coauthors. Review the [portfolio wording](PORTFOLIO.md) for personal attribution.
- [x] Create the public repository and publish the reviewed project files. Keep the original coursework archive, runtime state and local workspace outside it.
- [ ] Inspect the GitHub Actions matrix and container health job. Docker was unavailable locally. To reproduce, run `make docker` or `run.bat docker` with Docker installed and open [the local app](http://127.0.0.1:8501).
- [x] Link the README badge to the main branch workflow.
- [ ] In Streamlit Community Cloud select the repository and branch, set the entry point to `app.py` at the repository root and choose Python 3.12. Leave `BALLOT_LOCAL` unset. No secrets are required. Keep `src/cryptoballot/groups.json` and `docs/VIVA_QA.md` in the checkout.
- [ ] Open the hosted URL in two separate browser sessions. Build a demo in one and verify that the other starts empty. Recheck the demo after a refresh. Add the verified URL to the README.
- [ ] Follow the [recording script](DEMO_SCRIPT.md), add the GIF and replace the preview. The five still images are already included.
