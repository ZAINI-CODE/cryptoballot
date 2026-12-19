# CryptoBallot: Viva Preparation Sheet

## 30-second pitch
CryptoBallot is an e-voting system where a voter proves they are eligible without revealing who they are, their vote is encrypted but still countable, and anyone can re-check the whole election from public data. It combines ElGamal, RSA blind signatures, ECDSA, X.509 certificates, zero-knowledge proofs and a hash-chained bulletin board.

## Core questions
**1. Why ElGamal and not RSA for votes?**
ElGamal in exponent form, Enc(m) = (g^r, g^m h^r), is additively homomorphic: multiplying ciphertexts adds the votes. We tally 1000 encrypted ballots by multiplying, and decrypt only the total. RSA is multiplicative only on the whole message and gives us no way to add.

**2. How does the blind signature work?**
Voter picks token t, computes m = FDH(t) and sends m·r^e mod n. The EA returns (m·r^e)^d = m^d · r. The voter multiplies by r^-1 to get m^d, a normal RSA signature on t. The EA only ever saw m·r^e, which is uniformly random without r, so it cannot link the signature to the voter.

**3. Why is the token an ephemeral public key?**
It lets the ballot carry an ECDSA signature (week 14) that proves the ballot came from the token holder and was not modified, without naming the voter.

**4. What stops someone voting twice?**
The EA issues one token per certificate, logged on the board (TOKEN_ISSUED), and a token can appear in only one accepted ballot. A replayed ballot is rejected as a duplicate token.

**5. What if a voter encrypts "5" for one candidate?**
Ciphertexts hide values, so the tally could be poisoned. Each candidate ciphertext carries a Cramer-Damgard-Schoenmakers OR-proof that it encrypts 0 or 1, and a Chaum-Pedersen proof that the ciphertexts sum to exactly 1. Attack Lab: "Cheating ballot".

**6. What is zero-knowledge about these proofs?**
The verifier learns only that the statement is true. In the OR-proof the prover simulates the false branch, so the transcript looks identical for a 0 and a 1.

**7. What is Fiat-Shamir?**
It makes the proof non-interactive by computing the verifier's random challenge as a hash of the statement and commitments.

**8. Why several trustees, and what is t-of-n?**
The key x is the constant term of a random polynomial f of degree t-1 over Z_q (Shamir). Trustee j holds s_j = f(j). Each online trustee publishes d_j = A1^(s_j) with a Chaum-Pedersen proof, and Lagrange interpolation in the exponent gives A1^x without anyone holding x. Fewer than t shares reveal nothing (Attack Lab: "Open an individual ballot"). Feldman commitments C_k = g^(a_k) let anyone check each trustee's public key. Limitation: a dealer generates the polynomial at setup and discards it; distributed key generation would remove that trust.

**9. How does the verifier catch a malicious administrator who re-signs everything?**
Hashes and signatures only prove who published, not that the numbers are right. The verifier recomputes the ciphertext product itself and checks g^count = A2 / ∏ d_j with the trustees' proofs. A faked count fails (Attack Lab: "Edit the result and re-sign").

**10. Can the administrator stuff ballots?**
He owns the blind-signing key, so he can forge valid tokens. But every issued token is a public TOKEN_ISSUED entry, and the verifier requires ballots ≤ tokens. It is detected, not made impossible.

**11. Where is the hash chain's weakness?**
Truncating the end leaves a valid chain. Observers must pin the published head hash (the verifier supports this).

**12. Role of the CA, CSR and CRL?**
The voter proves key possession through the CSR; the CA checks the roll and signs an X.509 certificate. The EA checks the chain, validity dates and CRL before issuing a token. A rogue CA's certificate fails signature verification.

**13. Why does revoking a certificate after token issue not cancel the vote?**
That is the price of anonymity: the token cannot be tied back to the certificate. Revocation works before issuing.

**14. Why a safe prime p = 2q+1?**
It gives a subgroup of prime order q, so every non-identity element is a generator, small-subgroup attacks are avoided, and we can verify subgroup membership with x^q = 1.

**15. Why are 512-bit groups acceptable here?**
Demo speed in pure Python (about 5 ms per ballot proof). Production needs 2048-bit or elliptic curves. This is stated in the limitations.

**16. Why is vote decryption a small search?**
We recover g^m, and m is at most the number of ballots, so a linear search up to N is enough (exponential ElGamal).

**17. Diffie-Hellman and MITM connection?**
ElGamal is DH with a fixed public key. Unauthenticated DH is open to MITM (Math Lab); here every key is bound to an identity by certificates and proofs of knowledge (Schnorr for trustees).

**18. Why Miller-Rabin and not Fermat?**
Carmichael numbers such as 561 pass Fermat for all coprime bases. Miller-Rabin is not fooled (Math Lab).

**19. How is voter privacy affected by timing?**
If someone votes right after getting a token, an observer could correlate. The simulation issues tokens first and shuffles casting; a real system needs a mix-net or delay.

**20. What is out of scope?**
Coercion resistance and receipt-freeness, t-of-n threshold decryption, denial-of-service, endpoint security, constant-time arithmetic.

**21. What is cast-or-audit?**
After the device encrypts and shows a commitment hash, the voter can audit: the device reveals the vote and randomness, anyone recomputes the ciphertexts, and the ballot is discarded (the token stays valid). A cheating device cannot know which ballots will be audited, so it risks being caught. Tick "corrupt device" on the Cast page to see it.

**22. What does the Merkle tree add to the hash chain?**
The closing entry commits to the root of all ballot hashes. A voter proves inclusion with about log2(N) hashes instead of downloading the whole board. Leaves and inner nodes use different prefixes (0x00 and 0x01) to prevent second-preimage tricks.

**23. How are saved keys protected?**
AES-256-GCM with a key derived from the password by PBKDF2-HMAC-SHA256 (200,000 iterations). GCM authenticates the file, so a wrong password or any modification is rejected.

**24. How did you test that the verifier cannot be fooled?**
Besides 13 attack scenarios, fuzz tests change one random field of the board 80 times: 40 naively, and 40 with the attacker re-hashing and re-signing everything. The verifier must fail every time.

**25. Which course weeks are covered?**
All of 1 to 15. Weeks 3 to 5 appear as Math Lab labs (Caesar frequency analysis, ARC4 and keystream reuse, AES-ECB versus GCM) and the AES-GCM keystore.

## Tough "what if" questions
* *What if the EA and a trustee collude?* One trustee is not enough. At least t trustees plus the ballots would be needed to read a vote. A trustee that is offline does not block the tally (untick it on the Tally page).
* *What if the CA issues a certificate to someone not on the roll?* The EA also checks the roll; the CA is a trusted root in this model.
* *Can I verify my own vote?* Yes: the receipt hash lets you find your ballot on the board (still encrypted).
* *Why not blockchain?* A signed hash chain gives tamper evidence with one writer. PoW or consensus is unnecessary here and would not add trust over the trustees' proofs.

## Demo script cheat-sheet
Build demo election → cast one vote with receipt → bulletin board (no identity inside) → run door attacks → close + tally → board attacks (note "Edit result and re-sign" passes the chain but fails the tally check) → Verify all green → Math Lab.
