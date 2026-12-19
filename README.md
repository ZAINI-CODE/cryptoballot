# CryptoBallot

Follow an encrypted vote from registration to a public tally, then change the published result and see which check catches it.

![Local tests](https://img.shields.io/badge/local_tests-51_passed-20775B)
![Python 3.10–3.12](https://img.shields.io/badge/Python-3.10%E2%80%933.12-5251B5)
[![CI](https://github.com/ZAINI-CODE/cryptoballot/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ZAINI-CODE/cryptoballot/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-20775B)](LICENSE)

**Educational prototype for CC6306 Information Security at Lahore Garrison University. Use synthetic data only. Unsuitable for real elections.**

<!-- Replace this still with docs/screenshots/demo.gif after recording. -->
[![A changed count passes the signature checks and fails the decryption comparison](docs/screenshots/04-editor.png)](docs/DEMO_SCRIPT.md)

In this run the administrator signed a result of **8, 5, 3**. The public evidence still yielded **7, 5, 3**. The editor changes a copy, so you can compare both results.

## Why it matters

A signature tells observers who signed a record. How can they check the arithmetic independently? CryptoBallot publishes encrypted ballots, proofs and trustee contributions together. You can export the board as JSON and run the same verifier without private keys.

## Quick start

Clone the repository with `git clone https://github.com/ZAINI-CODE/cryptoballot.git` and run `cd cryptoballot`. Run these three commands from the repository root in a terminal with Python 3.12. On Windows use `.venv\Scripts\python.exe` in place of `.venv/bin/python`.

```sh
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1
```

Open [localhost on port 8501](http://127.0.0.1:8501). In an activated environment, Windows users can run `run.bat` and Unix users can run `make run`. The container shortcut is `make docker` or `run.bat docker`.

### Try it in two minutes

1. Choose **Take the tour** for Ali’s ten-step election. The tour creates its own example and keeps it separate from your dashboard.
2. Choose **Build demo election**. The [overview](docs/screenshots/01-overview.png) starts with 20 registered voters and 14 ballots. Request a token, encrypt, audit, encrypt again and cast. Find your [receipt](docs/screenshots/02-receipt.png) on the board.
3. Close voting, deselect one trustee, tally and [verify](docs/screenshots/03-verification.png). Copy the published head to compare with a later export.
4. In **Attack Lab → Be the attacker**, increase the first count. Compare the first failed check with and without re-signing. Try a deletion or swap. There are also 13 scripted scenarios.
5. In **Math Lab → Shamir**, change the [threshold](docs/screenshots/05-shamir.png) and remove shares. Open **Viva practice** to self-score 25 questions sourced from [the study sheet](docs/VIVA_QA.md).

## How the pieces fit

The original course diagram shows the eight core pages. The tour and quiz add two learning views.

![Application and cryptography modules](docs/images/arch_dark.png)

[Follow the voter workflow](docs/images/wf_voter_dark.png) · [Follow the tally](docs/images/wf_tally_dark.png)

| Question | Mechanism | Evidence or boundary |
|---|---|---|
| Who may participate? | X.509 mini-CA, roll, signed request and revocation checks | The issuer checks at issuance. Public observers cannot independently repeat every identity check. |
| Can a credential vote twice? | One issuance per voter, blind RSA signature on a fresh P-256 key, spent-token tracking | The verifier checks repeated tokens and ballot volume. |
| Is each vote well formed? | Exponential ElGamal with OR proofs and a sum proof | Each component encodes zero or one and the vector totals one. |
| Did the board change? | SHA-256 chain, ECDSA signatures, closing Merkle root | Pin an independently obtained head and CA fingerprint to establish external trust. |
| Do the totals follow? | Ciphertext products, Shamir shares, Feldman commitments and Chaum–Pedersen proofs | The verifier checks trustee contributions and compares the published counts. |
| Can the voter inspect the device? | Cast-or-audit | Opening a prepared ballot spoils it. Auditing one encryption gives no guarantee about the next. |

## Limitations

- The default 512-bit group and pure Python arithmetic are teaching tools. Arithmetic is variable-time. A trusted dealer creates the polynomial and discards the secret.
- Authorities, voters and trustees share one process. Ballots are prepared server-side. Roles filter navigation only. This simulation offers no separation from the server operator.
- The issuance record includes synthetic voter IDs. Timing can link issuance to submission without a mix-net. There is no coercion resistance or receipt-freeness.
- A dishonest issuer can mint credentials. A ballot count above the issuance count is detectable. Counts alone cannot reveal every forgery.
- A valid prefix can pass verification without a pinned head. The verifier checks the supplied record under its assumptions. Treat uploads as small, trusted classroom exports.
- The Shamir display uses a toy field modulo 23 and deliberately shows the polynomial. Real elections would need independent review and substantially different infrastructure.

## Storage and testing

By default each browser session starts fresh. Refresh or sleep can clear it. For **single-user local use only**, set `BALLOT_LOCAL=1` before launch or use `run.bat local`. This writes private keys to `data/election_state.json`. Set a password before creating the election or use the save button. A blank password writes plaintext. Password protection uses AES-256-GCM with PBKDF2-HMAC-SHA256 and 200,000 iterations. Reset deletes the local save. Never publish it.

Run `python -m pytest tests -q` and `python tests/ui_smoke.py` in the activated environment. [CI](.github/workflows/ci.yml) includes Python 3.10, 3.11 and 3.12, Ruff and a Docker health check. See [actual local results and release tasks](docs/RELEASE.md).

## Project map

| Path | Purpose |
|---|---|
| `app.py`, `views.py` | Streamlit pages, navigation and exercises |
| `src/cryptoballot/` | Course arithmetic, PKI, protocols, election state, verifier and exercises |
| `tests/` | Unit, integration, mutation and simulated UI checks |
| `docs/` | [90-second demo](docs/DEMO_SCRIPT.md), [portfolio copy](docs/PORTFOLIO.md), [changes](docs/CHANGELOG.md) and diagrams |

## Acknowledgements and reading

Related voting projects include [Helios](https://vote.heliosvoting.org/), [Belenios](https://www.belenios.org/) and [ElectionGuard](https://www.electionguard.vote/). Background reading includes Shamir, *How to Share a Secret* (1979), Chaum, *Blind Signatures for Untraceable Payments* (1982), ElGamal, *A Public Key Cryptosystem and a Signature Scheme Based on Discrete Logarithms* (1985), and Adida, *Helios: Web-based Open-Audit Voting* (2008).

[MIT license](LICENSE) · [Contributing](CONTRIBUTING.md) · [Roadmap](ROADMAP.md)
