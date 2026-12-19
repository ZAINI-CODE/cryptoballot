"""Small, independent exercises on top of the course engine."""

import copy
import re
import secrets

from .board import rechain
from .election import Election
from .threshold import lagrange_at_zero
from .verifier import verify_board

Q = 23


def edit_board(entries, index, action, *, field=None, value=None, other=None, signing_key=None):
    """Apply a single edit to an independent board snapshot."""
    if not 0 <= index < len(entries):
        raise ValueError("Choose an existing entry.")
    result = copy.deepcopy(entries)
    row = result[index]
    if action == "Delete":
        del result[index]
    elif action == "Swap":
        if other is None or not 0 <= other < len(result) or other == index:
            raise ValueError("Choose two different entries.")
        result[index], result[other] = result[other], row
    elif action == "Increase first count" and row["t"] == "TALLY":
        row["p"]["counts"][0] += 1
    elif action == "Edit field" and field in row["p"]:
        row["p"][field] = copy.deepcopy(value)
    else:
        raise ValueError("Choose a valid field or a tally entry.")
    return rechain(signing_key, result) if signing_key else result


def polynomial(t):
    if not 2 <= t <= 8:
        raise ValueError("Threshold must be between 2 and 8.")
    return [secrets.randbelow(Q) for _ in range(t - 1)] + [1 + secrets.randbelow(Q - 1)]


def evaluate(coefficients, x):
    return sum(c * pow(x, i, Q) for i, c in enumerate(coefficients)) % Q


def reconstruct(shares, t):
    if not 2 <= t <= 8 or any(not 1 <= j <= 8 for j in shares):
        raise ValueError("Invalid threshold or trustee index.")
    if len(shares) < t:
        return None
    return sum(y * lagrange_at_zero(Q, shares, j) for j, y in shares.items()) % Q


def quiz(markdown):
    return [
        (q, a.strip())
        for q, a in re.findall(
            r"^\*\*\d+\. (.+?)\*\*\s*\n(.*?)(?=^\*\*\d+\. |^## |\Z)", markdown, re.M | re.S
        )
    ]


def tour():
    """Generate a self-contained walkthrough, retaining only display data."""
    e = Election("Ali's tour", ["River", "Hill", "Lake"], ["Ali"], threshold=2)
    cert = e.register_voter("Ali")
    e.open_voting()
    token = e.request_token("Ali")["token"]
    first = e.prepare_ballot("Ali", 0)["hash"]
    audit = e.audit_pending("Ali")
    cast = e.cast_vote("Ali", 0)
    receipt = e.wallets["Ali"]["receipt"]
    e.close_voting()
    proof = e.inclusion_proof(receipt)
    counts = e.tally([1, 3])
    report = verify_board(e.board)
    changed = edit_board(e.board, len(e.board) - 1, "Increase first count", signing_key=e.ea_key)
    failed = [c["name"] for c in verify_board(changed)["checks"] if not c["ok"]]
    return [
        (
            "Registration",
            "The CA certifies Ali after checking the roll.",
            {"Certificate serial": str(cert.serial_number)},
            1,
        ),
        (
            "Blind token",
            "Ali unblinds a signature on a fresh public key for this vote.",
            {"Token": token.hex()},
            2,
        ),
        (
            "Encryption",
            "Ali commits to an encrypted choice before deciding whether to audit.",
            {"Commitment": first},
            2,
        ),
        ("Audit", "Ali opens this ballot to check the device and discards it.", audit, 2),
        (
            "Cast",
            "A fresh encryption goes on the board without Ali’s name.",
            {"Entry": cast["i"], "Entry hash": cast["hash"]},
            2,
        ),
        ("Receipt", "Ali keeps the ballot hash to find the encrypted vote later.", {"Receipt": receipt}, 3),
        ("Close", "The closing entry commits to the ballot list with a Merkle root.", proof, 3),
        (
            "Tally",
            "Trustees 1 and 3 decrypt the total while trustee 2 is offline.",
            {"Online": [1, 3], "Counts": dict(zip(e.candidates, counts))},
            4,
        ),
        (
            "Verify",
            "An observer checks the public record independently.",
            {"Passed": report["ok"], "Checks": len(report["checks"]), "Head": report["head"]},
            4,
        ),
        (
            "Change the result",
            "Re-signing the edited copy repairs its links but the counts disagree with the decryption.",
            {"Edited counts": changed[-1]["p"]["counts"], "Failed": failed},
            5,
        ),
    ]
