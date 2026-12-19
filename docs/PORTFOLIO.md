# Portfolio copy

## GitHub listing

**Repository** `cryptoballot`

**Description** Educational e-voting prototype with encrypted ballots, threshold tallying and an interactive public verifier.

**Topics** `cryptography` `e-voting` `zero-knowledge-proofs` `elgamal` `shamir-secret-sharing` `streamlit` `python` `information-security`

## Resume

- Built a Python election simulator for 3–5 candidates and 2–5 trustees, combining blind RSA credentials, exponential ElGamal ballots and threshold decryption.
- Tested public verification against 13 simulated attack scenarios and 80 board mutations, including 40 cases with recomputed hashes and signatures.
- Benchmarked 512-bit educational OR proofs at approximately 5.4 ms to construct and 6.9 ms to verify, and verified 20 ballots in approximately 0.9 seconds in the original course measurements.

Use the performance bullet only if you performed those course measurements. The figures come from the original project brief and were not remeasured for this release.

## Four-line summary

CryptoBallot is a Python and Streamlit classroom simulation of a verifiable election.  
Voters can audit an encrypted ballot, cast a fresh one and locate it by receipt.  
Trustees cooperate to decrypt totals, and observers can independently check the public evidence.  
The interactive editor shows why a signed result can still fail verification.

## LinkedIn

What happens if an election administrator changes a final count and signs it again?

I explored that question in CryptoBallot, my educational e-voting prototype for Information Security at Lahore Garrison University. In one demonstration, the published result changed from 7, 5, 3 to 8, 5, 3. Every board signature still verified. The independent tally check caught the extra vote.

I built the dashboard in Python and Streamlit so classmates can follow the evidence themselves. You can register a synthetic voter, audit an encrypted ballot, cast a fresh one and find its receipt on the public board. You can also take one trustee offline and see whether the remaining shares are enough to decrypt the total.

The most useful lesson was learning to explain what each check can establish. The simulation runs the authorities and voters in one process, uses small demonstration parameters and leaves timing information visible. Those limitations matter.

I’d be interested to hear how other students explain verifiable tallying to someone seeing public-key cryptography for the first time.

#Python #Cryptography #InformationSecurity #Streamlit #EVoting

## Two-minute pitch

Imagine a student election where the administrator publishes a total and signs it. The signature checks out. How do we know the administrator counted correctly?

That question motivated CryptoBallot, my Information Security course project. It is a classroom simulation where you can inspect the evidence at each stage.

Let’s follow Ali. He registers and receives a certificate. The authority checks eligibility and signs a blinded request. Ali unblinds the signature and can use a fresh public key to authorize one ballot.

Now Ali makes a choice. The dashboard encrypts one value per candidate. Proofs let a verifier check that each value represents zero or one and that exactly one candidate received a vote. Ali can open the prepared ballot to check the device. That spoils it, so he encrypts again before casting. He gets a receipt that identifies his encrypted ballot on the board.

When voting closes, the system combines ciphertexts by candidate. Two of our three trustees can cooperate to decrypt the totals. Each publishes evidence for its contribution. An observer can download the public board and repeat the checks.

Here’s the part I like to demonstrate. I increase a candidate’s count on a copy and sign the board again. The signatures pass, but the published result disagrees with the decryption. You can see exactly where the verifier objects.

I would never use this for a real election. The server plays every role, the groups are small and timing can reveal links. My next step would be to separate the voter client from the authorities and test those trust boundaries independently.
