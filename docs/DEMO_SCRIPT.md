# CryptoBallot in 90 seconds

Use Examiner mode at 1280 × 920. Start in a new, session-only window. Record synthetic data only. Trim key generation and verification waits in the edit.

| Time | Action | Narration |
|---|---|---|
| 0–8 s | Build demo election. Hold on the Overview counters. | “This classroom election starts with twenty voters and fourteen encrypted ballots.” |
| 8–18 s | Cast a Vote → Request token → Encrypt and commit ballot. | “The voter gets a blind signature and commits to a choice before deciding whether to audit.” |
| 18–29 s | Audit, inspect the opening, encrypt again and cast. | “The first ballot is spoiled. A fresh encryption produces this receipt.” |
| 29–36 s | Copy the receipt into Bulletin Board. Verify the chain. | “The hash locates the encrypted ballot without displaying its choice.” |
| 36–46 s | Attack Lab → Stopped at the door → Double voting and ballot replay → Run attack. | “A spent credential cannot submit a second ballot in this simulation.” |
| 46–55 s | Tally & Verify → Close voting. Remove trustee 3 and run tally. | “Two trustees meet the threshold. The third is offline.” |
| 55–64 s | Attack Lab → Caught on the board → Modify a stored ballot. | “The verifier detects an altered record.” |
| 64–75 s | Be the attacker → Increase first count → Re-sign → Verify edited copy. | “Even an administrator’s valid signature cannot make these counts agree with the verified decryption.” |
| 75–83 s | Tally & Verify → Verify this election. Scroll through green checks. | “The original record still passes. The edits stayed on a copy.” |
| 83–90 s | Math Lab → Shamir. Deselect a cooperating trustee. | “Below the threshold, the remaining points do not determine the secret.” |

For a short GIF, use the 64–83 s segment and save it as `docs/screenshots/demo.gif`. Replace the README preview once recorded.

## Captured stills

[Overview](screenshots/01-overview.png) · [Receipt](screenshots/02-receipt.png) · [Verification](screenshots/03-verification.png) · [Edited count](screenshots/04-editor.png) · [Shamir](screenshots/05-shamir.png)

For a retake, center the receipt, verification banner, first failure and share chart respectively. Counts and hashes change on every run.
