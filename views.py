"""Streamlit controls for the four classroom exercises."""

import json
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st

from cryptoballot import interactive as lab
from cryptoballot.verifier import verify_board


def editor(e, render):
    state = st.session_state
    st.subheader("Be the attacker")
    st.caption(
        "Each experiment starts from the live board and changes a separate copy. Entry numbers start at zero."
    )
    version = (e.board[-1]["hash"], state.get("revision", 0))
    if state.get("trial_version") != version:
        state.pop("trial", None)
        state["trial_version"] = version
    if st.button("Reset my edits", key="edit_reset"):
        state["revision"] = version[1] + 1
        st.rerun()
    st.dataframe([{"Entry": x["i"], "Type": x["t"], "Hash": x["hash"][:16]} for x in e.board])
    prefix = f"edit_{version[0]}_{version[1]}"
    i = st.selectbox(
        "Entry",
        range(len(e.board)),
        index=len(e.board) - 1,
        format_func=lambda j: f"#{j} · {e.board[j]['t']}",
        key=prefix,
    )
    row = e.board[i]
    actions = ["Edit field", "Delete"]
    if len(e.board) > 1:
        actions.append("Swap")
    if row["t"] == "TALLY":
        actions.insert(0, "Increase first count")
    action = st.selectbox("Change", actions, key=f"{prefix}_{i}")
    field = raw = other = None
    if action == "Edit field":
        field = st.selectbox("Payload field", list(row["p"]), key=f"{prefix}_field{i}")
        raw = st.text_area(
            "Replacement value (JSON)", json.dumps(row["p"][field]), key=f"{prefix}_{i}_{field}"
        )
    elif action == "Swap":
        other = st.selectbox("Swap with", [j for j in range(len(e.board)) if j != i], key=f"{prefix}_swap{i}")
    admin = st.checkbox("Re-sign everything as a simulated administrator", key=prefix + "_sign")
    if st.button("Verify edited copy", key="edit_verify", type="primary"):
        state.pop("trial", None)
        try:
            value = json.loads(raw) if raw is not None else None
            changed = lab.edit_board(
                e.board,
                i,
                action,
                field=field,
                value=value,
                other=other,
                signing_key=e.ea_key if admin else None,
            )
            report = verify_board(changed)
            label = f"{action} · #{i}" + (f" ↔ #{other}" if other is not None else "")
            state["trial"] = (label, report, changed)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError, ArithmeticError, RecursionError):
            st.error(f"Entry #{i} could not be read. Check the JSON and payload type.")
    if "trial" in state:
        label, report, changed = state["trial"]
        st.caption("Last verified edit · " + label)
        first = next((c for c in report["checks"] if not c["ok"]), None)
        if first:
            st.error(f"{label} · First failure · {first['name']} — {first['detail']}")
        else:
            st.warning(
                "The copy passed these checks. An earlier valid prefix can pass without a separately pinned head."
            )
        render(report)
        with st.expander("Inspect edited board"):
            st.json(changed, expanded=1)


def shamir(style):
    st.subheader("Shamir playground")
    st.caption("Toy numbers · arithmetic modulo 23. Each dot is a field value. Lines only guide the eye.")
    n = st.slider("Trustees", 2, 8, 5, key="toy_n")
    t = st.slider("Required shares", 2, n, min(n, 3), key=f"toy_t{n}") if n > 2 else 2
    ss = st.session_state
    if st.button("New polynomial", key="toy_new") or len(ss.get("coeff", [])) != t:
        ss["coeff"] = lab.polynomial(t)
    coeff = ss["coeff"]
    ys = [lab.evaluate(coeff, x) for x in range(lab.Q)]
    st.code(
        "f(z) = ("
        + " + ".join([str(coeff[0])] + [f"{c}z^{k}" for k, c in enumerate(coeff[1:], 1)])
        + ") mod 23"
    )
    chosen = {}
    cols = st.columns(min(4, n))
    for j in range(1, n + 1):
        if cols[(j - 1) % len(cols)].checkbox(
            f"T{j} · ({j}, {ys[j]})", value=j <= t, key=f"share_{n}_{t}_{j}"
        ):
            chosen[j] = ys[j]
    fig = go.Figure()
    fig.add_scatter(x=list(range(23)), y=ys, mode="lines+markers", name="f(z)", line_color="#7C5CFF")
    for active, name, color in [(True, "Online", "#34D399"), (False, "Offline", "#FBBF24")]:
        xs = [j for j in range(1, n + 1) if (j in chosen) == active]
        fig.add_scatter(
            x=xs, y=[ys[j] for j in xs], mode="markers", name=name, marker=dict(size=13, color=color)
        )
    fig.update_layout(xaxis_title="z", yaxis_title="f(z)", legend_orientation="h")
    st.plotly_chart(style(fig))
    result = lab.reconstruct(chosen, t)
    if result is None:
        st.warning(
            f"{len(chosen)} of {t} required. Multiple polynomials fit these shares, so the intercept is undetermined."
        )
    else:
        st.success(
            f"{len(chosen)} shares · Lagrange interpolation gives f(0) = {result}, matching the secret {ys[0]}."
        )


def guided(pages):
    ss = st.session_state
    st.title("Take the tour")
    st.caption(
        "Ali’s synthetic election runs separately. Opening a dashboard page returns to your own election."
    )
    if "story" not in ss:
        with st.spinner("Preparing Ali’s election…"):
            ss["story"] = lab.tour()
    steps = ss["story"]
    i = ss.get("step", 0)
    name, why, data, target = steps[i]
    st.progress((i + 1) / len(steps))
    st.subheader(f"{i + 1} / {len(steps)} · {name}")
    st.write(why)
    st.json(data)
    a, b, c = st.columns(3)
    if a.button("Back", key="tour_back", disabled=i == 0):
        ss["step"] = i - 1
        st.rerun()
    if b.button("Next" if i + 1 < len(steps) else "Restart", key="tour_next", type="primary"):
        ss["step"] = (i + 1) % len(steps)
        st.rerun()
    c.button("Open " + pages[target], key="tour_open", on_click=ss.update, args=({"nav": pages[target]},))


def practice():
    st.title("Viva practice")
    questions = lab.quiz(Path("docs/VIVA_QA.md").read_text(encoding="utf8"))
    ss = st.session_state
    scores = ss.setdefault("scores", [])
    i = len(scores)
    st.caption(f"Answered {i} / {len(questions)} · Self-score {sum(scores)}")
    if i < len(questions):
        question, answer = questions[i]
        st.subheader(question)
        st.text_area("Your explanation", key=f"draft_{i}")
        if st.button("Reveal answer", key="reveal"):
            ss["revealed"] = i
        if ss.get("revealed") == i:
            st.markdown(answer)
            for label, key, point in [("Got it", "correct", 1), ("Needs practice", "review", 0)]:
                if st.button(label, key=key):
                    scores.append(point)
                    ss.pop("revealed", None)
                    st.rerun()
    else:
        st.success(f"Completed · {sum(scores)} / {i}")
        for j, score in enumerate(scores):
            if not score:
                st.write(questions[j][0])
    if st.button("Restart quiz", key="quiz_reset"):
        ss.pop("revealed", None)
        ss["scores"] = []
        for k in list(ss.keys()):
            if k.startswith("draft_"):
                ss.pop(k)
        st.rerun()
