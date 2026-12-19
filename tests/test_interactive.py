import copy
from pathlib import Path

import pytest

from cryptoballot import interactive as lab
from cryptoballot.election import build_demo_election
from cryptoballot.verifier import verify_board


def test_editor():
    e = build_demo_election(3, 2, group_bits=256)
    e.close_voting()
    e.tally()
    original = copy.deepcopy(e.board)
    last = len(original) - 1
    plain = lab.edit_board(e.board, last, "Increase first count")
    assert verify_board(plain)["first_bad"] == last
    signed = lab.edit_board(e.board, last, "Increase first count", signing_key=e.ea_key)
    r = verify_board(signed)
    assert r["checks"][0]["ok"] and not r["ok"]
    assert "Published result" in next(c["name"] for c in r["checks"] if not c["ok"])
    assert not verify_board(lab.edit_board(e.board, 1, "Swap", other=2))["ok"]
    assert not verify_board(lab.edit_board(e.board, 0, "Delete"))["ok"]
    assert not verify_board(lab.edit_board(e.board, last, "Edit field", field="counts", value=[]))["ok"]
    with pytest.raises(ValueError):
        lab.edit_board(e.board, 1, "Swap", other=1)
    assert e.board == original


@pytest.mark.parametrize("t", range(2, 9))
def test_toy(t):
    poly = lab.polynomial(t)
    shares = {j: lab.evaluate(poly, j) for j in range(1, 9)}
    assert lab.reconstruct(shares, t) == poly[0]
    assert lab.reconstruct(dict(list(shares.items())[: t - 1]), t) is None
    assert lab.evaluate([22, 2], 1) == 1


def test_viva():
    pairs = lab.quiz(Path("docs/VIVA_QA.md").read_text(encoding="utf8"))
    assert len(pairs) == 25 and all(q and a and "## " not in a for q, a in pairs)


def test_story():
    steps = lab.tour()
    assert steps[3][2]["ok"]
    assert steps[2][2]["Commitment"] != steps[5][2]["Receipt"]
    assert steps[8][2]["Passed"] and steps[9][2]["Failed"]
