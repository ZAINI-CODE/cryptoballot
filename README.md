# CryptoBallot: Verifiable E-Voting System

Course: CC6306 Information Security (Lab) · Lahore Garrison University · Group 9

A verifiable e-voting prototype built from the course's cryptography:
exponential **ElGamal** (homomorphic tally), **RSA blind signatures** (anonymous eligibility),
**ECDSA P-256** signatures, an **X.509 mini-CA** (CSR, certificates, CRL),
**zero-knowledge proofs** (ballot validity, correct decryption), **Shamir t-of-n trustees**,
**cast-or-audit**, a **hash-chained, signed bulletin board with Merkle inclusion proofs**, and a **universal verifier**.
Saved state can be encrypted with **AES-256-GCM**. Math Lab covers weeks 3-5 (Caesar, ARC4/OTP, AES).
A Streamlit dashboard with an Attack Lab demonstrates 13 attacks and how each is stopped or detected.

## 1. Install and run (Python 3.10+)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python -m pytest tests -q          # 36 tests incl. fuzzing, takes about 1.5 minutes
streamlit run app.py
```

The dashboard opens in the browser. Fonts (Sora, Inter, JetBrains Mono) load from Google Fonts, so an internet connection gives the intended look; it still works offline with fallback fonts.
The election is auto-saved to `data/election_state.json` and restored after a refresh. Use **Reset** in the sidebar to start over.

## 2. Quick demo path (about 6 minutes)

1. Sidebar: **Build demo election** (20 voters, 14 ballots, voting open).
2. **Cast a Vote**: request a token (blind signature), choose a candidate, submit, copy the receipt.
3. **Bulletin Board**: show the chain, paste the receipt, open an entry (no voter identity inside).
4. **Attack Lab**: run the "Stopped at the door" attacks, then **Close voting and tally** and run the board attacks.
5. **Tally & Verify**: results chart, then **Verify this election**. Download the board JSON and verify it again by upload.
6. **Math Lab**: Euclid, Miller-Rabin vs Carmichael 561, DH + MITM, ElGamal homomorphism.

## 3. Project layout

```
app.py                      Streamlit dashboard (8 pages)
src/cryptoballot/
  modmath.py                Week 10  gcd, egcd, modinv, square-and-multiply, Miller-Rabin, Fermat, totient, safe primes
  elgamal.py                Week 9/11  safe-prime group, exponential ElGamal, homomorphic add
  blind_rsa.py              Week 12  RSA keygen from scratch, Chaum blind signature
  zkp.py                    Schnorr, Chaum-Pedersen, OR-proof (Fiat-Shamir)
  threshold.py              Shamir sharing + Feldman commitments (t-of-n trustees)
  merkle.py                 Merkle tree and inclusion proofs
  keystore.py               AES-256-GCM + PBKDF2 encrypted state file
  pki.py                    Week 13/15  P-256 keys, CSR, X.509, CRL (cryptography library)
  ballot.py                 ballot build + verify
  board.py                  Week 6/7  hash chain + signatures
  election.py               CA + Election Authority + trustees + voters, save/load
  verifier.py               universal verifier (public data only)
  attacks.py                13 attack scenarios
  labs.py                   Math Lab demos
  groups.json               precomputed safe-prime groups (256/512/1024 bit)
tests/test_core.py          math, ElGamal, blind signature
tests/test_engine.py        ZK proofs, PKI, full election, every attack
tests/ui_smoke.py           headless dashboard dry-run (optional)
docs/                       viva sheet, UI design notes, HD diagrams (docs/images)
submission/                 SRS, proposal, presentation (NOT pushed to GitHub: see .gitignore)
```

## 4. Design decisions worth knowing

* Number theory (primes, inverses, modular exponentiation, RSA keygen, blind signatures) is written from scratch; X.509 and ECDSA use the `cryptography` library.
* 2 to 5 trustees hold Shamir shares of the ElGamal key; any t of n decrypt, fewer than t learn nothing, and an offline trustee does not block the tally. A setup dealer generates the polynomial and discards the secret (distributed key generation is future work).
* The token is a fresh ephemeral P-256 public key. The EA blind-signs it, and the ballot is signed by that key, so the ballot is authenticated without identifying the voter.
* Educational prototype: 512-bit groups, pure-Python arithmetic, no coercion resistance. See the Limitations tab in the app.

## 5. Dashboard roles

The sidebar offers Examiner (all pages), Administrator, Voter and Observer views, plus an **Explain mode** toggle that shows the cryptography next to each step. Enter a password in the sidebar to save the election encrypted; the app asks for it on the next start.

## 6. Push to GitHub

```bash
git init
git add .
git commit -m "CryptoBallot: verifiable e-voting prototype"
git branch -M main
git remote add origin https://github.com/<your-username>/cryptoballot.git
git push -u origin main
```

Create the empty repository on github.com first (no README). `.gitignore` keeps `data/` (private keys) and `submission/` (names, phone numbers) out of the repository.
