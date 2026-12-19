"""CryptoBallot dashboard (Streamlit).  Run:  streamlit run app.py"""
import json
import os
import sys
import time
from html import escape

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "src"))

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

import views
from cryptoballot import attacks, labs, merkle, pki, zkp
from cryptoballot import elgamal as eg
from cryptoballot.ballot import ballot_hash
from cryptoballot.election import DEFAULT_CANDIDATES, Election, ElectionError, build_demo_election
from cryptoballot.modmath import euler_totient, mod_exp
from cryptoballot.verifier import verify_board

LOCAL = os.environ.get("BALLOT_LOCAL") == "1"
STATE_PATH = os.path.join(os.getenv("BALLOT_STATE_DIR", os.path.join(ROOT, "data")), "election_state.json")
ss = st.session_state

st.set_page_config(page_title="CryptoBallot", page_icon="🗳️", layout="wide", initial_sidebar_state="auto")

# ----------------------------------------------------------------------------- theme
ACCENT, CYAN, GREEN, AMBER, RED = "#7C5CFF", "#22D3EE", "#34D399", "#FBBF24", "#F87171"
PALETTE = [ACCENT, CYAN, GREEN, AMBER, "#F472B6"]
PHASE_COLOR = {"REGISTRATION": CYAN, "VOTING": GREEN, "CLOSED": AMBER, "TALLIED": ACCENT}

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Sora:wght@400;600;700;800&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');
html, body, [class*="css"], .stApp { font-family: 'Inter', system-ui, sans-serif; }
h1, h2, h3, h4 { font-family: 'Sora', 'Inter', sans-serif !important; letter-spacing: -0.02em; }
code, pre, .mono { font-family: 'JetBrains Mono', ui-monospace, monospace !important; }
.stApp { background: radial-gradient(1200px 600px at 85% -10%, rgba(124,92,255,.18), transparent 60%),
                     radial-gradient(900px 500px at -10% 10%, rgba(34,211,238,.10), transparent 60%), #0B0F1A; }
section[data-testid="stSidebar"] { background: #0E1424; border-right: 1px solid #1F2942; }
.block-container { padding-top: 1.6rem; max-width: 1280px; }
.hero { padding: 28px 32px; border-radius: 22px; border: 1px solid #25304d;
        background: linear-gradient(135deg, rgba(124,92,255,.22), rgba(34,211,238,.08) 60%, rgba(18,24,41,.6)); margin-bottom: 18px; }
.hero h1 { font-size: 2.6rem; margin: 0 0 6px 0; font-weight: 800;
           background: linear-gradient(90deg, #fff, #B8A8FF 55%, #22D3EE); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
.hero p { color: #AEB8D4; margin: 0; font-size: 1.02rem; }
.tag { display:inline-block; padding: 3px 10px; margin: 10px 6px 0 0; border-radius: 999px; font-size: .74rem;
       background: rgba(124,92,255,.16); border: 1px solid rgba(124,92,255,.4); color: #CFC4FF; }
.kpi { background: #121829; border: 1px solid #1F2942; border-radius: 16px; padding: 16px 18px; }
.kpi .l { color: #8C97B8; font-size: .76rem; text-transform: uppercase; letter-spacing: .08em; }
.kpi .v { font-family: 'Sora'; font-size: 2rem; font-weight: 700; line-height: 1.2; }
.kpi .s { color: #6F7BA0; font-size: .78rem; }
.pill { display:inline-block; padding: 3px 12px; border-radius: 999px; font-size: .78rem; font-weight: 600; letter-spacing: .04em; }
.card { background: #121829; border: 1px solid #1F2942; border-left: 4px solid var(--a, #7C5CFF); border-radius: 14px; padding: 14px 18px; margin-bottom: 12px; }
.card h4 { margin: 0 0 4px 0; font-size: 1.02rem; }
.card p { margin: 0; color: #AEB8D4; font-size: .9rem; }
.step { background:#121829; border:1px solid #1F2942; border-radius:14px; padding:14px 16px; height:100%; }
.step .n { font-family:'Sora'; color:#7C5CFF; font-weight:800; font-size:1.3rem; }
.step b { display:block; margin: 2px 0; }
.step span { color:#98A3C4; font-size:.85rem; }
.life { display:flex; gap:8px; margin: 6px 0 16px 0; }
.life div { flex:1; text-align:center; padding:9px 4px; border-radius:12px; font-size:.82rem; font-weight:600;
            border:1px solid #1F2942; color:#6F7BA0; background:#0F1526; }
.life div.on { color:#fff; border-color: transparent; }
.banner { border-radius:14px; padding:14px 18px; margin: 8px 0 12px 0; border:1px solid; }
.banner.ok { background: rgba(52,211,153,.10); border-color: rgba(52,211,153,.45); }
.banner.bad { background: rgba(248,113,113,.10); border-color: rgba(248,113,113,.5); }
.banner.info { background: rgba(124,92,255,.10); border-color: rgba(124,92,255,.45); }
.banner b { font-family:'Sora'; }
.chk { display:flex; gap:12px; align-items:flex-start; padding:9px 12px; border-radius:10px; margin-bottom:6px; background:#101627; border:1px solid #1B2540; }
.chk .i { font-size:1.05rem; }
.chk .t { font-weight:600; font-size:.92rem; }
.chk .d { color:#8C97B8; font-size:.8rem; }
.kv { display:flex; justify-content:space-between; gap:20px; padding:7px 0; border-bottom:1px solid #1B2540; font-size:.88rem; }
.kv span:first-child { color:#8C97B8; }
.kv span:last-child { font-family:'JetBrains Mono'; font-size:.8rem; text-align:right; word-break:break-all; }
div.stButton > button { border-radius: 12px; font-weight: 600; border: 1px solid #2B3760; }
div.stButton > button[kind="primary"] { background: linear-gradient(90deg, #7C5CFF, #5B7CFF); border: none; }
section[data-testid="stSidebar"] div[role="radiogroup"] label { padding: 7px 12px; border-radius: 10px; width: 100%; }
section[data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) { background: #7C5CFF; color: #fff; }
</style>
"""
CSS += """<style>.life {flex-wrap:wrap} .mono, [data-testid="stMarkdownContainer"] {overflow-wrap:anywhere}
@media(max-width:640px){.block-container{padding:4rem 1rem 2rem!important}}</style>"""
st.markdown(CSS, unsafe_allow_html=True)


def html(s):
    st.markdown(s, unsafe_allow_html=True)


def kpi(label, value, sub="", color=ACCENT):
    return f'<div class="kpi"><div class="l">{label}</div><div class="v" style="color:{color}">{value}</div><div class="s">{sub}</div></div>'


def pill(text, color):
    return f'<span class="pill" style="background:{color}26;border:1px solid {color}88;color:{color}">{text}</span>'


def card(title, body, accent=ACCENT):
    return f'<div class="card" style="--a:{accent}"><h4>{title}</h4><p>{body}</p></div>'


def banner(kind, title, body=""):
    html(f'<div class="banner {kind}"><b>{title}</b><div style="color:#AEB8D4;font-size:.9rem">{body}</div></div>')


def check_row(ok, name, detail):
    icon = "✅" if ok else "❌"
    return f'<div class="chk"><div class="i">{icon}</div><div><div class="t">{name}</div><div class="d">{escape(str(detail))}</div></div></div>'


def hero(title, sub, tags=()):
    t = "".join(f'<span class="tag">{x}</span>' for x in tags)
    html(f'<div class="hero"><h1>{title}</h1><p>{sub}</p>{t}</div>')


def page_title(icon, title, sub):
    html(f'<h2 style="margin-bottom:0">{icon} {title}</h2><p style="color:#98A3C4;margin-top:2px">{sub}</p>')


def short(v, n=14):
    s = str(v)
    return s if len(s) <= n * 2 else f"{s[:n]}…{s[-6:]}"


def trunc_obj(o):
    if isinstance(o, dict):
        return {k: trunc_obj(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [trunc_obj(v) for v in o]
    if isinstance(o, int) and o > 10 ** 12:
        return f"{short(o, 8)}  ({o.bit_length()}-bit)"
    if isinstance(o, str) and len(o) > 60 and not o.startswith("-----"):
        return short(o, 20)
    if isinstance(o, str) and o.startswith("-----"):
        return "(PEM certificate)"
    return o


def plot_style(fig, h=340):
    fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(family="Inter", color="#C9D1EA"), height=h, margin=dict(l=10, r=10, t=30, b=10))
    return fig


# ----------------------------------------------------------------------------- state
def flash(kind, msg):
    ss["flash"] = (kind, msg)


def show_flash():
    f = ss.pop("flash", None)
    if f:
        {"ok": st.success, "bad": st.error, "info": st.info}[f[0]](f[1])


def persist():
    ss.pop("last_report", None)
    if not LOCAL:
        return
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    ss["election"].save(STATE_PATH, ss.get("pw") or None)


def set_election(el):
    ss["election"] = el
    ss["attack_results"] = {}
    ss["last_receipt"] = None
    ss["audit_report"] = None
    persist()


if "boot" not in ss:
    ss["boot"] = True
    if LOCAL and os.path.exists(STATE_PATH):
        try:
            if Election.is_encrypted(STATE_PATH):
                ss["locked"] = True
            else:
                ss["election"] = Election.load(STATE_PATH)
        except Exception:
            ss["unreadable"] = True
if ss.get("unreadable"):
    st.error("Local state could not be read. Back up the file and restore a valid copy before refreshing.")
    st.stop()
ss.setdefault("attack_results", {})


def need_election():
    e = ss.get("election")
    if e is None:
        banner("info", "No election yet", "Create one on the Overview page, or press <b>⚡ Build demo election</b> in the sidebar.")
        st.stop()
    return e


def why(title, body):
    """Explain mode: a short crypto note shown next to the feature it describes."""
    if ss.get("explain"):
        html(card("💡 " + title, body, CYAN))


def guarded(fn, *args, success=None):
    """Run an action; show a rejection (ElectionError) as a friendly error."""
    try:
        r = fn(*args)
        if success:
            flash("ok", success)
        return True, r
    except ElectionError as ex:
        flash("bad", f"Rejected by the system: {ex}")
        return False, None


# ----------------------------------------------------------------------------- sidebar
PAGES = ["🏠 Overview", "🪪 Registration & CA", "🗳️ Cast a Vote", "📜 Bulletin Board",
         "🧮 Tally & Verify", "⚔️ Attack Lab", "🧪 Math Lab", "📚 Syllabus & Security Model", "🎬 Take the tour", "🎓 Viva practice"]

if "restore_pw" in ss:
    ss["pw_in"] = ss.pop("restore_pw")
if not LOCAL and not ss.get("election"):
    st.info("Educational prototype. State resets when the app sleeps. Refreshing also starts a new session.")
with st.sidebar:
    html('<div style="font-family:Sora;font-weight:800;font-size:1.5rem;background:linear-gradient(90deg,#fff,#B8A8FF);'
         '-webkit-background-clip:text;-webkit-text-fill-color:transparent">🗳️ CryptoBallot</div>'
         '<div style="color:#8C97B8;font-size:.8rem;margin-bottom:10px">Educational prototype · CC6306</div>')
    ROLE_PAGES = {"Examiner (all pages)": PAGES,
                  "Administrator": [PAGES[i] for i in (0, 1, 3, 4, 5, 7)],
                  "Voter": [PAGES[i] for i in (2, 3, 7)],
                  "Observer": [PAGES[i] for i in (3, 4, 5, 6, 7)]}
    role = st.selectbox("Role", list(ROLE_PAGES), key="role")
    page = st.radio("Navigate", ROLE_PAGES[role], label_visibility="collapsed", key="nav")
    st.toggle("💡 Explain mode", value=True, key="explain")
    if LOCAL and not ss.get("locked"):
        ss["pw"] = st.text_input("State password (optional)", type="password", key="pw_in", help="If set, the saved election file is encrypted with AES-256-GCM.")
        if ss.get("election") and st.button("Save with current password settings", key="save_now"):
            persist()
            st.success("Encrypted save" if ss["pw"] else "Saved without encryption")
    st.divider()
    el = ss.get("election")
    if el:
        stt = el.stats()
        html(pill(stt["phase"], PHASE_COLOR[stt["phase"]]) +
             f'<div style="margin-top:10px;color:#AEB8D4;font-size:.85rem">{escape(el.name)}<br>'
             f'{stt["certified"]}/{stt["on_roll"]} certified · {stt["tokens"]} tokens · {stt["ballots"]} ballots</div>')
    else:
        html('<div style="color:#8C97B8;font-size:.85rem">No election loaded</div>')
    if not ss.get("locked") and (not LOCAL or not el) and st.button("⚡ Build demo election", key="side_demo"):
        with st.spinner("Generating keys, certificates and 14 encrypted ballots…"):
            set_election(build_demo_election(20, 14, 3, 512, 3))
        flash("ok", "Demo election ready: 20 voters, 14 ballots cast, voting still open.")
        st.rerun()
    if el and st.button("🗑️ Reset (delete election)", key="side_reset"):
        ss["election"] = None
        if LOCAL and os.path.exists(STATE_PATH):
            os.remove(STATE_PATH)
        st.rerun()

show_flash()

if ss.get("locked"):
    hero("🔐 Saved election is encrypted", "Enter the password to unlock it (AES-256-GCM, key from PBKDF2).")
    pw = st.text_input("Password", type="password", key="unlock_pw")
    if st.button("Unlock", key="unlock_go", type="primary"):
        try:
            ss["election"] = Election.load(STATE_PATH, pw)
            ss["restore_pw"], ss["locked"] = pw, False
            st.rerun()
        except ElectionError as ex:
            st.error(str(ex))
    if st.button("Discard the saved election", key="unlock_discard"):
        os.remove(STATE_PATH)
        ss["locked"] = False
        st.rerun()
    st.stop()


# ============================================================================= pages
def page_overview():
    hero("CryptoBallot", "A verifiable e-voting system built from the cryptography taught in this course. "
         "Explore encrypted votes, single-use tokens and a publicly checkable tally using synthetic voters only.",
         ["ElGamal (homomorphic tally)", "RSA blind signatures", "ECDSA P-256", "X.509 mini-CA + CRL",
          "Zero-knowledge proofs", "Hash-chained board + Merkle proofs", "t-of-n Shamir trustees", "Cast-or-audit"])
    e = ss.get("election")
    if e is None:
        st.subheader("Create an election")
        c1, c2 = st.columns([1.2, 1])
        with c1:
            name = st.text_input("Election name", "Student Council Election 2026", key="new_name")
            n = st.slider("Number of candidates", 3, 5, 3, key="new_n")
            names = [st.text_input(f"Candidate {i + 1}", DEFAULT_CANDIDATES[i], key=f"cand_{i}") for i in range(n)]
        with c2:
            nv = st.number_input("Voters on the electoral roll", 5, 200, 20, key="new_voters")
            bits = st.selectbox("ElGamal group size (bits)", eg.available_sizes(), index=1, key="new_bits",
                                help="256 is for quick tests only. 512 is the demo default. 1024 is slower but stronger.")
            nt = st.slider("Trustees (key shares)", 2, 5, 3, key="new_trustees")
            thr = st.slider("Threshold: trustees needed to decrypt", 2, nt, min(2, nt), key="new_thr") if nt > 2 else 2
            st.caption(f"Any {thr} of {nt} trustees can decrypt the tally; fewer learn nothing. An outage is tolerated only while enough trustees remain.")
        if st.button("Create election", type="primary", key="create_el"):
            clean = [x.strip() for x in names]
            if "" in clean or len(set(clean)) != len(clean):
                st.error("Candidate names must be non-empty and unique.")
            else:
                with st.spinner("Generating CA, trustee keys, blind-signing key…"):
                    set_election(Election(name, clean, [f"V{str(i + 1).zfill(3)}" for i in range(int(nv))], int(bits), nt, threshold=thr))
                flash("ok", "Election created. Next: register voters on the Registration page.")
                st.rerun()
        return

    s = e.stats()
    life = "".join(f'<div class="on" style="background:{PHASE_COLOR[p]}">{i + 1}. {p.title()}</div>'
                   if p == s["phase"] else f'<div>{i + 1}. {p.title()}</div>' for i, p in enumerate(e.PHASES))
    html(f'<div class="life">{life}</div>')
    cols = st.columns(5)
    data = [("On roll", s["on_roll"], "eligible voters", ACCENT), ("Certified", s["certified"], f'{s["revoked"]} revoked', CYAN),
            ("Tokens", s["tokens"], "blind-signed", GREEN), ("Ballots", s["ballots"], "on the board", AMBER),
            ("Board entries", s["entries"], "hash-chained", "#F472B6")]
    for c, (l, v, sub, col) in zip(cols, data):
        c.markdown(kpi(l, v, sub, col), unsafe_allow_html=True)

    st.markdown("#### How the protocol works")
    steps = [("Register", "Voter makes a P-256 key + CSR. The CA checks the roll and issues an X.509 certificate."),
             ("Get a token", "Voter blinds a fresh token. The EA signs it without seeing it (RSA blind signature)."),
             ("Encrypt", "Vote is exponential-ElGamal encrypted per candidate, with zero-knowledge proofs of validity."),
             ("Sign & post", "Ballot is signed by the token key and appended to the hash-chained, signed board."),
             ("Tally", "Ciphertexts are multiplied. Trustees jointly decrypt only the total, with proofs."),
             ("Verify", "Anyone re-checks the chain, proofs and result using only public data.")]
    cols = st.columns(6)
    for i, (c, (t, d)) in enumerate(zip(cols, steps)):
        c.markdown(f'<div class="step"><div class="n">0{i + 1}</div><b>{t}</b><span>{d}</span></div>', unsafe_allow_html=True)

    st.markdown("#### System architecture")
    st.graphviz_chart('''digraph G { rankdir=LR; bgcolor="transparent";
      node [shape=box, style="rounded,filled", fontname="Helvetica", fontcolor="white", color="#2B3760", fillcolor="#161E36"];
      edge [color="#7C5CFF", fontcolor="#98A3C4", fontname="Helvetica", fontsize=10];
      Voter -> CA [label="CSR"]; CA -> Voter [label="X.509"];
      Voter -> EA [label="blinded token + cert sig"]; EA -> Voter [label="blind signature"];
      Voter -> Board [label="encrypted ballot + ZK proofs"];
      EA -> Board [label="signs entries"]; Board -> Trustees [label="ciphertext totals"];
      Trustees -> Board [label="partial decryptions + proofs"]; Board -> Verifier [label="public data only"];
      CA [fillcolor="#2A1F5C"]; EA [fillcolor="#2A1F5C"]; Board [fillcolor="#0F3B46"]; Verifier [fillcolor="#123D2F"]; }''')

    left, right = st.columns([1.3, 1])
    with left:
        st.markdown("#### Latest board activity")
        rows = [{"#": x["i"], "Type": x["t"], "Time": x["ts"][11:19], "What": entry_summary(x)} for x in e.board[-8:][::-1]]
        st.dataframe(pd.DataFrame(rows), hide_index=True)
    with right:
        st.markdown("#### Refusals logged by the system")
        rej = e.rejections[-6:][::-1]
        if rej:
            st.dataframe(pd.DataFrame([{"Time": r["time"][11:19], "Reason": r["reason"][:70]} for r in rej]), hide_index=True)
        else:
            st.caption("Nothing refused yet. Try the Attack Lab.")

    if s["phase"] == "VOTING":
        st.markdown("#### Simulate more voters")
        free = [v for v, w in e.wallets.items() if w["cert"] is not None and v not in e.issued]
        if free:
            k = st.slider("Voters to cast random votes", 1, len(free), min(5, len(free)), key="bulk_k") if len(free) > 1 else 1
            if st.button("Cast random votes", key="bulk_go"):
                import random
                chosen = free[:k]
                with st.spinner(f"Casting {k} encrypted, proven, signed ballots…"):
                    for v in chosen:
                        e.request_token(v)
                    random.shuffle(chosen)
                    for v in chosen:
                        e.cast_vote(v, random.randrange(len(e.candidates)))
                persist()
                flash("ok", f"{k} ballots cast (tokens were issued first and casting shuffled, to blur timing links).")
                st.rerun()
        else:
            st.caption("Every certified voter already has a token.")


def entry_summary(x):
    t, p = x["t"], x["p"]
    if t == "GENESIS":
        return f'{len(p["candidates"])} candidates · {p["n_trustees"]} trustees · {p["group"]["p"].bit_length()}-bit group'
    if t == "TOKEN_ISSUED":
        return f'token issued to {p["voter_id"]}'
    if t == "BALLOT":
        return f'anonymous ballot · token {p["token"][:12]}…'
    if t == "VOTING_OPEN":
        return "voting opened"
    if t == "VOTING_CLOSED":
        return f'voting closed · {p["ballots"]} ballots'
    if t == "TALLY":
        return f'tally published · counts {p["counts"]}'
    return ""


def page_registration():
    page_title("🪪", "Registration & Certificate Authority", "Week 15: CSR → X.509 certificate → CRL. Week 13: P-256 ECDSA identity keys.")
    e = need_election()
    rows = []
    for v in e.roll:
        w = e.wallets[v]
        rows.append({"Voter": v, "Certificate": e.cert_status(v),
                     "Serial": format(w["cert"].serial_number, "x")[:12] + "…" if w["cert"] else "–",
                     "Token issued": "✓" if v in e.issued else "–", "Voted": "✓" if w["voted"] else "–"})
    df = pd.DataFrame(rows)
    left, right = st.columns([1.4, 1])
    with left:
        st.dataframe(df, hide_index=True, height=360)
    with right:
        todo = [v for v in e.roll if e.wallets[v]["cert"] is None]
        st.markdown("**Issue certificates**")
        if todo:
            sel = st.selectbox("Voter", todo, key="reg_sel")
            c1, c2 = st.columns(2)
            if c1.button("Issue one", key="reg_one", type="primary"):
                ok, _ = guarded(e.register_voter, sel, success=f"Certificate issued to {sel}.")
                persist(); st.rerun()
            if c2.button(f"All ({len(todo)})", key="reg_all"):
                for v in todo:
                    e.register_voter(v)
                persist(); flash("ok", f"{len(todo)} certificates issued."); st.rerun()
        else:
            st.caption("Everyone on the roll is certified.")
        valid = [v for v in e.roll if e.cert_status(v) == "valid"]
        st.markdown("**Revoke a certificate**")
        if valid:
            rv = st.selectbox("Voter", valid, key="rev_sel")
            if st.button("Revoke (add to CRL)", key="rev_go"):
                e.revoke_voter(rv); persist(); flash("ok", f"{rv} revoked. The EA will refuse tokens to this certificate."); st.rerun()
        newv = st.text_input("Add a voter to the roll", "", key="add_voter", placeholder="e.g. V021")
        if st.button("Add", key="add_go") and newv.strip():
            e.add_to_roll(newv.strip()); persist(); st.rerun()
    if e.phase == "REGISTRATION":
        st.divider()
        if st.button("▶ Close registration and OPEN VOTING", key="open_voting", type="primary"):
            guarded(e.open_voting, success="Voting is open.")
            persist(); st.rerun()

    st.markdown("### Certificate inspector")
    certified = [v for v in e.roll if e.wallets[v]["cert"] is not None]
    if certified:
        v = st.selectbox("Inspect certificate of", certified, key="insp_sel")
        c = e.wallets[v]["cert"]
        kv = [("Subject (CN)", pki.common_name(c)), ("Issuer", pki.common_name(e.ca.cert)), ("Serial", format(c.serial_number, "x")),
              ("Valid from", str(pki.not_before(c))[:19]), ("Valid to", str(pki.not_after(c))[:19]),
              ("Public key", f"ECDSA {c.public_key().curve.name}"), ("Signature", f"ECDSA with {c.signature_hash_algorithm.name}"),
              ("SHA-256 fingerprint", pki.fingerprint(c)[:32] + "…"), ("Status", e.cert_status(v))]
        a, b = st.columns([1.2, 1])
        a.markdown("".join(f'<div class="kv"><span>{k}</span><span>{x}</span></div>' for k, x in kv), unsafe_allow_html=True)
        with b:
            ok, why = pki.validate_certificate(c, e.ca.cert, e.ca.build_crl())
            banner("ok" if ok else "bad", "Chain + CRL check: " + ("VALID" if ok else "REFUSED"), why)
            st.download_button("Download certificate (PEM)", pki.cert_to_pem(c), file_name=f"{v}.pem", key="dl_cert")
    st.markdown("### Certificate Revocation List (CRL)")
    crl = e.ca.build_crl()
    c1, c2, c3 = st.columns(3)
    c1.markdown(kpi("Revoked", len(e.ca.revoked), "serials in CRL", RED), unsafe_allow_html=True)
    c2.markdown(kpi("CRL signature", "valid" if crl.is_signature_valid(e.ca.cert.public_key()) else "INVALID", "signed by root CA", GREEN), unsafe_allow_html=True)
    c3.markdown(kpi("CA fingerprint", pki.fingerprint(e.ca.cert)[:10] + "…", "pin this value", CYAN), unsafe_allow_html=True)
    if e.ca.revoked:
        st.dataframe(pd.DataFrame([{"Serial": format(k, "x"), "Revoked at": v[:19]} for k, v in e.ca.revoked.items()]), hide_index=True)


def page_cast():
    page_title("🗳️", "Cast a Vote", "Anonymous eligibility (blind signature) + encrypted, proven, signed ballot.")
    e = need_election()
    if e.phase != "VOTING":
        banner("info", f"Voting is {e.phase.lower()}", "Open voting on the Registration page (after issuing certificates)." if e.phase == "REGISTRATION"
               else "This election is no longer accepting ballots.")
        st.stop()
    eligible = [v for v, w in e.wallets.items() if w["cert"] is not None and not w["voted"]]
    if not eligible:
        banner("info", "No eligible voters left", "Everyone certified has voted. Add voters or close the election.")
        st.stop()
    v = st.selectbox("Voter (client side)", eligible, key="cast_voter")
    w = e.wallets[v]
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### Step 1 · Get an anonymous voting token")
        html(card("What happens", "The voter creates a fresh ephemeral key, <b>blinds</b> its public key and sends it with a signed request. "
                  "The EA checks the certificate chain, CRL, roll and 'one token per voter', then signs the <b>blinded</b> value. "
                  "The voter un-blinds it. The EA never saw the token.", CYAN))
        if w["credential"] is None:
            if st.button("Request token", key="req_tok", type="primary"):
                with st.spinner("Blinding, signing, un-blinding…"):
                    ok, _ = guarded(e.request_token, v, success="Token obtained and verified.")
                persist(); st.rerun()
        else:
            cr = w["credential"]
            banner("ok", "Token ready", "Blind signature verified under the EA's public key.")
            st.markdown("".join(f'<div class="kv"><span>{k}</span><span>{x}</span></div>' for k, x in [
                ("Token (ephemeral pubkey)", cr["token"].hex()[:34] + "…"), ("Blinded value sent to EA", short(cr["blinded"], 10)),
                ("EA's blind signature", short(cr["blind_sig"], 10)), ("Un-blinded signature", short(cr["sig"], 10)),
                ("Blinding factor r", "kept secret by voter")]), unsafe_allow_html=True)
    with c2:
        st.markdown("#### Step 2 · Prepare, then audit or cast")
        pend = w.get("pending")
        disabled = w["credential"] is None
        lock = disabled or pend is not None
        choice = st.radio("Candidate", e.candidates, key="cast_choice", disabled=lock)
        corrupt = st.checkbox("Simulate a corrupt voting device (silently votes for someone else)", key="cast_corrupt", disabled=lock)
        if pend is None:
            if st.button("Encrypt and commit ballot", key="prep_go", type="primary", disabled=disabled):
                ss["audit_report"] = None
                with st.spinner("Encrypting and building zero-knowledge proofs…"):
                    guarded(e.prepare_ballot, v, e.candidates.index(choice), corrupt,
                            success="Ballot prepared. Its commitment is shown: now audit it or cast it.")
                persist(); st.rerun()
            if disabled:
                st.caption("Get a token first.")
        else:
            html(card("Commitment (hash of the encrypted ballot)", f'<span class="mono">{pend["hash"]}</span>', AMBER))
            a1, a2 = st.columns(2)
            if a1.button("🔍 Audit (spoil this ballot)", key="audit_go"):
                ok, rep = guarded(e.audit_pending, v)
                ss["audit_report"] = rep
                persist(); st.rerun()
            if a2.button("✅ Cast this ballot", key="cast_final", type="primary"):
                ok, entry = guarded(e.cast_pending, v, success="Ballot accepted onto the bulletin board.")
                if ok:
                    ss["last_receipt"] = {"voter": v, "entry": entry["i"], "hash": ballot_hash(entry["p"]), "ballot": entry["p"]}
                persist(); st.rerun()
    why("Cast-or-audit (Benaloh challenge)", "How does a voter know their device encrypted <i>their</i> choice? After the commitment is shown, the voter may "
        "<b>audit</b>: the device reveals the vote and randomness so anyone can recompute every ciphertext. An audited ballot is thrown away and the token stays "
        "valid, so the device can never know which ballots will be audited. Tick 'corrupt device' to watch the audit catch it.")
    rep = ss.get("audit_report")
    if rep:
        if rep["ok"]:
            banner("ok", "Audit passed", f"The device opened the ballot: it encrypted <b>{rep['revealed']}</b>, exactly what you chose. This ballot is now spoiled; prepare a fresh one to cast.")
        else:
            banner("bad", "AUDIT FAILED: the device cheated", f"You chose <b>{rep['intended']}</b> but the device encrypted <b>{rep['revealed']}</b>. The ciphertexts match the opening, so the lie is exposed.")
    r = ss.get("last_receipt")
    if r:
        st.divider()
        banner("ok", f"Receipt for {r['voter']}", f"Your ballot is board entry #{r['entry']}. Receipt hash: <span class='mono'>{r['hash']}</span><br>"
               "The entry contains <b>no voter identity</b> and only encrypted vote values.")
        with st.expander("Ballot anatomy (what is actually on the board)"):
            b = r["ballot"]
            st.dataframe(pd.DataFrame([{"Candidate": e.candidates[i], "c1 = g^r": short(ct[0], 10), "c2 = g^m·h^r": short(ct[1], 10),
                                        "0/1 OR-proof z": short(b["bit_proofs"][i]["z"][0], 8)} for i, ct in enumerate(b["cts"])]), hide_index=True)
            st.caption("Every ciphertext looks random. The OR-proofs show each is an encryption of 0 or 1; the sum proof shows exactly one is 1. Nothing says which.")
            st.json(trunc_obj({k: b[k] for k in ("election_id", "token", "token_sig", "sum_proof", "sig")}))


def page_board():
    page_title("📜", "Public Bulletin Board", "Weeks 6-7: every entry is SHA-256 chained to the previous one and signed by the Election Authority.")
    e = need_election()
    types = sorted({x["t"] for x in e.board})
    pick = st.multiselect("Show entry types", types, default=types, key="bb_types")
    rows = [{"#": x["i"], "Type": x["t"], "Time": x["ts"][11:19], "Hash": x["hash"][:16] + "…", "Prev": x["prev"][:10] + "…",
             "Summary": entry_summary(x)} for x in e.board if x["t"] in pick]
    left, right = st.columns([2.2, 1])
    with left:
        st.dataframe(pd.DataFrame(rows), hide_index=True, height=420)
    with right:
        counts = pd.Series([x["t"] for x in e.board]).value_counts()
        fig = go.Figure(go.Pie(labels=list(counts.index), values=list(counts.values), hole=.62,
                               marker=dict(colors=PALETTE + ["#64748B", "#F472B6"])))
        st.plotly_chart(plot_style(fig, 300))
        st.markdown("**Head hash** (publish this widely)")
        st.code(e.board[-1]["hash"], language=None)
    c1, c2 = st.columns(2)
    with c1:
        if st.button("🔗 Verify hash chain now", key="bb_verify"):
            res = verify_board(e.board)
            chain = res["checks"][0]
            banner("ok" if chain["ok"] else "bad", chain["name"], chain["detail"])
    with c2:
        st.download_button("⬇ Download board (JSON)", json.dumps(e.export_public()), file_name="bulletin_board.json", key="dl_board")
    st.markdown("#### Receipt checker")
    rc = st.text_input("Paste your ballot receipt hash", key="rc_in")
    if rc.strip():
        hit = next((x for x in e.ballots() if ballot_hash(x["p"]) == rc.strip()), None)
        if hit:
            banner("ok", f"Found: ballot is on the board as entry #{hit['i']}", "Your vote is included in the tally (still encrypted).")
            ip = e.inclusion_proof(rc.strip())
            if ip:
                good = merkle.verify(rc.strip(), ip["path"], ip["root"])
                banner("ok" if good else "bad", "Merkle inclusion proof " + ("verified" if good else "FAILED"),
                       f"{len(ip['path'])} sibling hashes link your ballot (leaf {ip['index'] + 1} of {ip['leaves']}) to the committed root <span class='mono'>{ip['root'][:24]}…</span>")
            else:
                st.caption("A compact Merkle inclusion proof becomes available once voting is closed.")
        else:
            banner("bad", "Receipt not found on the board", "This ballot was not recorded.")
    st.markdown("#### Entry inspector")
    idx = st.number_input("Entry #", 0, len(e.board) - 1, min(1, len(e.board) - 1), key="bb_idx")
    x = e.board[int(idx)]
    st.json(trunc_obj({k: x[k] for k in ("i", "t", "ts", "prev", "hash", "sig", "p")}), expanded=1)


def render_report(res):
    ok = res["ok"]
    banner("ok" if ok else "bad", "BOARD CHECKS PASSED ✔" if ok else "VERIFICATION FAILED ✘  the board cannot be trusted",
           f'{res["n_ballots"]} ballots · {res["n_tokens"]} tokens · head <span class="mono">{(res["head"] or "")[:16]}…</span>')
    html("".join(check_row(c["ok"], c["name"], c["detail"]) for c in res["checks"]))


def page_tally():
    page_title("🧮", "Tally & Universal Verification", "Homomorphic tally decrypted by trustees; anyone can verify using public data only.")
    e = need_election()
    s = e.stats()
    a, b, c = st.columns(3)
    a.markdown(kpi("Phase", e.phase.title(), "", PHASE_COLOR[e.phase]), unsafe_allow_html=True)
    b.markdown(kpi("Ballots", s["ballots"], f'{s["tokens"]} tokens issued', AMBER), unsafe_allow_html=True)
    c.markdown(kpi("Turnout", f'{round(100 * s["ballots"] / max(1, s["on_roll"]))}%', f'of {s["on_roll"]} on roll', GREEN), unsafe_allow_html=True)
    st.write("")
    if e.phase == "VOTING":
        if st.button("⏹ Close voting", key="close_v", type="primary"):
            guarded(e.close_voting, success="Voting closed. No more ballots can be added.")
            persist(); st.rerun()
    elif e.phase == "CLOSED":
        online = st.multiselect("Trustees online", [t["index"] for t in e.trustees], default=[t["index"] for t in e.trustees],
                                format_func=lambda j: f"Trustee {j}", key="online_tr")
        st.caption(f"Threshold: any {e.threshold} of {e.n_trustees} trustees. Untick a trustee to simulate an outage; unticking below the threshold is refused.")
        why("Threshold decryption", "The ElGamal key x was split with Shamir sharing: trustee j holds s<sub>j</sub> = f(j). Each online trustee publishes d<sub>j</sub> = A1<sup>s_j</sup> with a "
            "Chaum-Pedersen proof; Lagrange interpolation in the exponent gives A1<sup>x</sup> without anyone ever holding x.")
        if st.button("🔓 Run tally (trustees decrypt the total)", key="run_tally", type="primary"):
            with st.spinner("Multiplying ciphertexts and collecting trustee proofs…"):
                guarded(e.tally, online, success="Tally published to the board.")
            persist(); st.rerun()
    elif e.phase == "REGISTRATION":
        banner("info", "Election has not started", "Open voting first.")
    res = e.result()
    if res:
        names, vals = list(res.keys()), list(res.values())
        total = max(1, sum(vals))
        top = max(vals)
        winners = [n for n, v in res.items() if v == top]
        banner("ok", ("Winner: " + winners[0]) if len(winners) == 1 else "Tie: " + ", ".join(winners),
               f"{top} of {sum(vals)} votes ({round(100 * top / total)}%)")
        l, r = st.columns([1.4, 1])
        with l:
            fig = go.Figure(go.Bar(x=names, y=vals, marker_color=PALETTE[:len(names)], text=vals, textposition="outside"))
            fig.update_yaxes(gridcolor="#1F2942", dtick=1)
            st.plotly_chart(plot_style(fig, 360))
        with r:
            fig = go.Figure(go.Pie(labels=names, values=vals, hole=.6, marker=dict(colors=PALETTE[:len(names)])))
            st.plotly_chart(plot_style(fig, 360))
        with st.expander("Trustee partial decryptions and proofs (published on the board)"):
            t = next(x for x in e.board if x["t"] == "TALLY")["p"]
            st.dataframe(pd.DataFrame([{"Candidate": names[i], "Trustee": p["j"], "d = A1^sⱼ": short(p["d"], 8),
                                        "Proof z": short(p["proof"]["z"], 8)} for i in range(len(names)) for p in t["partials"][i]]), hide_index=True)
    st.markdown("### Independent verification")
    st.caption("This runs the same code any outsider would run on the downloaded board. It uses no secret key.")
    pin = st.text_input("Optional: pinned head hash (detects truncation)", "", key="pin_head")
    cA, cB = st.columns([1, 2])
    verify_live = cA.button("✔ Verify this election", key="verify_go", type="primary")
    if verify_live:
        ss["source"] = "Current election"
        t0 = time.time()
        with st.spinner("Re-checking chain, signatures, ZK proofs and tally…"):
            ss["last_report"] = verify_board(e.board, expected_head=pin.strip() or None)
            ss["last_report_time"] = time.time() - t0
    up = cB.file_uploader("…or verify an exported board file", type=["json"], key="up_board")
    if up is not None and not verify_live:
        ss.pop("last_report", None)
        ss.pop("last_report_time", None)
        ss["source"] = "Uploaded board"
        try:
            data = json.loads(up.getvalue())
            ss["last_report"] = verify_board(data["board"] if isinstance(data, dict) else data, expected_head=pin.strip() or None)
        except Exception as ex:
            st.error(f"Could not read file: {ex}")
    if up is None and ss.get("source") == "Uploaded board":
        ss.pop("last_report", None)
    if ss.get("last_report"):
        st.caption(ss["source"])
        render_report(ss["last_report"])
        if ss.get("last_report_time"):
            st.caption(f"Verification took {ss['last_report_time']:.2f}s")


def page_attack():
    page_title("⚔️", "Attack Lab", "Every attack runs against the real system. Green = the cryptography defended it.")
    e = need_election()
    top = st.columns([1, 1, 1, 2])
    done = ss["attack_results"]
    top[0].markdown(kpi("Attacks run", len(done), f"of {len(attacks.ATTACKS)}", ACCENT), unsafe_allow_html=True)
    top[1].markdown(kpi("Defended", sum(r.defended for r in done.values()), "", GREEN), unsafe_allow_html=True)
    top[2].markdown(kpi("Breaches", sum(not r.defended for r in done.values()), "", RED), unsafe_allow_html=True)
    with top[3]:
        if e.phase == "VOTING" and st.button("Close voting and tally (unlock board attacks)", key="atk_tally"):
            e.close_voting(); e.tally(); persist(); st.rerun()
        if st.button("▶ Run every available attack", key="atk_all", type="primary"):
            with st.spinner("Attacking the system…"):
                for a in attacks.ATTACKS:
                    if a["requires"](e) is None:
                        ss["attack_results"][a["key"]] = a["run"](e)
            persist(); st.rerun()
    st.caption("Door attacks need an open election. Tally attacks need a tallied election. Board attacks work on a copy, so your real election is never damaged.")
    tabs = st.tabs(["🚪 Stopped at the door", "🧾 Caught on the board", "🕶️ Privacy", "✏️ Be the attacker"])
    with tabs[-1]:
        views.editor(e, render_report)
    for tab, group in zip(tabs, ["Stopped at the door", "Caught on the board", "Privacy"]):
        with tab:
            for a in [x for x in attacks.ATTACKS if x["group"] == group]:
                miss = a["requires"](e)
                html(card(a["title"], f'<b>Attack:</b> {a["story"]}<br><b>Defence:</b> {a["defence"]} <span style="color:#7C5CFF">· {a["weeks"]}</span>',
                          GREEN if a["key"] in done and done[a["key"]].defended else (RED if a["key"] in done else ACCENT)))
                c1, c2 = st.columns([1, 4])
                if c1.button("Run attack", key=f"atk_{a['key']}", disabled=miss is not None):
                    with st.spinner("Attacking…"):
                        ss["attack_results"][a["key"]] = a["run"](e)
                    persist(); st.rerun()
                if miss:
                    c2.caption("🔒 " + miss)
                r = done.get(a["key"])
                if r:
                    banner("ok" if r.defended else "bad", ("🛡️ DEFENDED · " if r.defended else "🚨 BREACH · ") + r.summary)
                    st.code("\n".join(r.evidence), language=None)


def page_math():
    page_title("🧪", "Math Lab", "Weeks 3-6 and 9-11: the cryptography under the project, with live numbers.")
    grp = eg.get_group(256)
    t = st.tabs(["Euclid & inverse", "Primality", "Totient & Fermat", "Diffie-Hellman & MITM", "ElGamal homomorphism", "Birthday attack", "Benchmark", "Classical cipher", "Stream cipher & OTP", "AES", "Shamir"])
    with t[-1]:
        views.shamir(plot_style)
    with t[0]:
        a = st.number_input("a", 2, 10 ** 12, 240, key="m_a")
        b = st.number_input("b", 2, 10 ** 12, 46, key="m_b")
        rows, g, x, y = labs.euclid_steps(int(a), int(b))
        st.dataframe(pd.DataFrame(rows).rename(columns={"a": "a", "b": "b", "q": "quotient", "r": "remainder"}), hide_index=True)
        st.success(f"gcd = {g}.  Bézout: {a}·({x}) + {b}·({y}) = {g}")
        if g == 1:
            st.info(f"Modular inverse of {a} mod {b} = {pow(int(a), -1, int(b))}  (used in ElGamal decryption and RSA)")
        else:
            st.warning("gcd ≠ 1, so no modular inverse exists.")
    with t[1]:
        raw = st.text_input("Test n for primality (any size)", "561", key="m_n")
        try:
            n = int(raw)
            st.write(labs.prime_tests(n) if n > 1 else "Enter an integer greater than 1.")
        except ValueError:
            st.warning("Enter a whole number.")
        st.caption("561 = 3·11·17 is a Carmichael number: Fermat's test often says 'prime', Miller-Rabin does not.")
    with t[2]:
        n = st.number_input("n", 2, 10 ** 7, 36, key="m_tn")
        st.metric("Euler totient φ(n)", euler_totient(int(n)))
        p = st.number_input("Prime p for Fermat's little theorem", 3, 10 ** 6, 101, key="m_fp")
        st.write(f"2^(p−1) mod p = {mod_exp(2, int(p) - 1, int(p))}  (equals 1 when p is prime)")
    with t[3]:
        d = labs.dh_exchange(grp)
        st.write("**Honest exchange**: both sides derive the same secret:", d["alice_secret"] == d["bob_secret"])
        m = labs.dh_mitm(grp)
        banner("bad", "Man-in-the-middle on unauthenticated DH",
               f"Mallory shares one key with Alice and one with Bob. She can read Alice's traffic: {m['mallory_reads_alice']}; Bob's: {m['mallory_reads_bob']}.")
        banner("ok", "With certificates (this project)", labs.dh_mitm(grp, True)["note"])
    with t[4]:
        v1 = st.radio("Vote A", [0, 1], horizontal=True, key="m_v1")
        v2 = st.radio("Vote B", [0, 1], horizontal=True, key="m_v2", index=1)
        r = labs.elgamal_homomorphism(grp, v1, v2)
        st.write(f"Enc({v1}) × Enc({v2}) decrypts to **{r['decrypted_sum']}** without opening either ciphertext. This is how the tally works.")
        st.json(trunc_obj({"Enc(A)": list(r["c1"]), "Enc(B)": list(r["c2"]), "product": list(r["product"])}))
    with t[5]:
        bits = st.slider("Truncated hash length (bits)", 12, 32, 24, key="m_bits")
        if st.button("Find a collision", key="m_bday"):
            r = labs.birthday_collision(bits)
            st.success(f"Collision after {r['tries']:,} tries (theory ≈ {r['expected']:,}). Prefix {r['digest_prefix']}: '{r['m1']}' and '{r['m2']}'")
        st.caption("Collisions need about 2^(n/2) tries, not 2^n. This is why the board uses full 256-bit SHA-256.")
    with t[6]:
        if st.button("Run benchmark", key="m_bench"):
            rows = []
            for bits in eg.available_sizes():
                g = eg.get_group(bits)
                x, h = eg.keygen(g)
                t0 = time.perf_counter()
                for _ in range(10):
                    mod_exp(g.g, eg.rand_exp(g), g.p)
                me = (time.perf_counter() - t0) / 10 * 1000
                c1, c2, rr = eg.encrypt(g, h, 1)
                t0 = time.perf_counter()
                pr = zkp.or_prove(g, h, (c1, c2), 1, rr, "b")
                tp = (time.perf_counter() - t0) * 1000
                t0 = time.perf_counter()
                zkp.or_verify(g, h, (c1, c2), pr, "b")
                tv = (time.perf_counter() - t0) * 1000
                rows.append({"Group bits": bits, "modexp ms": round(me, 2), "OR-prove ms": round(tp, 1), "OR-verify ms": round(tv, 1)})
            df = pd.DataFrame(rows)
            st.dataframe(df, hide_index=True)
            fig = go.Figure([go.Bar(name=c, x=df["Group bits"].astype(str), y=df[c], marker_color=col)
                             for c, col in zip(["modexp ms", "OR-prove ms", "OR-verify ms"], [ACCENT, CYAN, GREEN])])
            fig.update_layout(barmode="group")
            st.plotly_chart(plot_style(fig, 320))
            st.caption("Cost grows roughly cubically with key size, which is why the demo uses 512 bits. Real deployments use 2048+.")
    page_math_extra(t)


def page_math_extra(t):
    with t[7]:
        msg = st.text_input("Plaintext", "MEET ME AFTER THE TOGA PARTY TONIGHT AT THE OLD LIBRARY", key="m_cp")
        k = st.slider("Caesar shift", 1, 25, 7, key="m_ck")
        ct = labs.caesar(msg, k)
        st.code(ct, language=None)
        rows = labs.caesar_break(ct)[:3]
        st.dataframe(pd.DataFrame([{"shift": r["shift"], "chi² vs English": r["chi2"], "plaintext": r["plaintext"][:48]} for r in rows]), hide_index=True)
        st.success(f"Frequency analysis recovers shift {rows[0]['shift']} without knowing the key: only 26 keys exist (Week 3).")
    with t[8]:
        m1 = st.text_input("Message 1", "attack at dawn", key="m_o1")
        m2 = st.text_input("Message 2", "retreat at six", key="m_o2")
        if st.button("Encrypt both with the SAME pad", key="m_otp"):
            r = labs.keystream_reuse(m1, m2)
            st.json(r)
            st.error("c1 XOR c2 = m1 XOR m2: the pad cancels out. Knowing one message reveals the other. Never reuse a keystream (Week 4).")
        st.caption("ARC4 check (RFC 6229 style test vector, key 'Key', plaintext 'Plaintext'): " + labs.arc4(b"Key", b"Plaintext").hex())
    with t[9]:
        if st.button("Run AES demo", key="m_aes"):
            r = labs.aes_demo()
            st.write("AES-ECB encrypts three identical plaintext blocks to:", r["ecb_blocks"])
            st.warning("Identical blocks give identical ciphertext: patterns leak." if r["ecb_repeats_visible"] else "")
            st.success("AES-GCM detected a single flipped bit (authentication tag mismatch)." if r["gcm_tamper_detected"] else "Tamper NOT detected")
        st.caption("This project stores its saved election with AES-256-GCM (key from PBKDF2). Week 5.")


def page_syllabus():
    page_title("📚", "Syllabus Map & Security Model", "Where each course topic appears in the project.")
    t = st.tabs(["Syllabus coverage", "Security model", "Limitations & future work"])
    with t[0]:
        rows = [("1-2", "Python programming", "Entire code base, dashboard, tests", "src/cryptoballot/*"),
                ("3", "Classical ciphers", "Caesar cipher and frequency-analysis break", "labs.py, Math Lab"),
                ("4", "Stream ciphers, ARC4, OTP", "ARC4 from scratch, keystream-reuse attack", "labs.py, Math Lab"),
                ("5", "Block ciphers, AES", "AES-256-GCM encrypted state file (PBKDF2), ECB-vs-GCM demo", "keystore.py, Math Lab"),
                ("6", "Hash functions, HMAC, birthday attack", "SHA-256 chain, Merkle tree, challenge hashing, full-domain hash, collision demo", "board.py, zkp.py, Math Lab"),
                ("7", "Blockchain: distributed ledger, block structure", "Hash-chained signed bulletin board; Merkle root and inclusion proofs; tamper detection", "board.py, merkle.py"),
                ("9", "Diffie-Hellman, MITM", "Safe-prime group, DH demo, MITM fixed by certificates", "elgamal.py, Math Lab"),
                ("10", "Modular arithmetic, GCD, Euclid, primes, Fermat, Euler", "Written from scratch: egcd, modinv, square-and-multiply, Miller-Rabin, safe primes", "modmath.py"),
                ("11", "ElGamal, discrete log", "Exponential ElGamal, homomorphic tally, Shamir t-of-n threshold keys, ZK proofs", "elgamal.py, threshold.py, zkp.py"),
                ("12", "RSA", "RSA key generation from scratch + Chaum blind signatures (token issuing)", "blind_rsa.py"),
                ("13", "Elliptic curve cryptography, NIST P-256", "P-256 ECDSA keys for CA, EA, voters and ephemeral token keys", "pki.py, ballot.py"),
                ("14", "Digital signatures", "ECDSA on ballots and every board entry; Schnorr / Chaum-Pedersen proofs", "ballot.py, board.py, zkp.py"),
                ("15", "Certificates, CA, CSR, CRL", "Mini root CA, X.509 issuance from CSR, CRL checks, rogue-CA defence", "pki.py, Registration page")]
        st.dataframe(pd.DataFrame(rows, columns=["Week", "Course topic", "Where it appears", "Code / page"]), hide_index=True)
        st.caption("Weeks 1 to 15 are all covered; weeks 3-5 appear as Math Lab labs and in the encrypted state file.")
    with t[1]:
        st.markdown("""
**Goals and the mechanism that provides each**

| Property | Mechanism |
|---|---|
| Eligibility | X.509 certificate chain + CRL + roll, then RSA blind-signed token |
| One voter, one vote | One token per certificate; each token usable once |
| Ballot secrecy | ElGamal encryption; key shared t-of-n (Shamir + Feldman) |
| Voter anonymity | Blind signature: EA cannot link token to voter; ballot has no identity |
| Ballot validity | Zero-knowledge OR-proofs (0/1) and sum proof (exactly one vote) |
| Integrity of the record | SHA-256 hash chain + ECDSA signature on every entry |
| Universal verifiability | Public verifier re-checks proofs, Merkle root and the homomorphic tally |
| Device honesty | Cast-or-audit (Benaloh challenge) |
| Data at rest | AES-256-GCM state file, PBKDF2 key |
| Correct decryption | Chaum-Pedersen proof from each trustee |

**Trust assumptions:** the root CA is honest about who is on the roll; fewer than t trustees collude; the setup dealer is honest and discards the key; observers pin the CA fingerprint and the head hash.
""")
    with t[2]:
        st.markdown("""
- **Educational prototype, not a real election system.** Pure-Python number theory is not constant-time; 512-bit groups are for demos (use 2048+ in practice).
- **Coercion-resistance and receipt-freeness** are out of scope: a voter could prove how they voted by revealing their randomness.
- **Trusted dealer:** the threshold key is generated by one setup routine that discards it. Distributed key generation would remove this trust.
- **Timing correlation:** if a voter casts immediately after getting a token, an observer can guess the link. The simulation issues tokens first and shuffles casting; a real system needs mixing.
- **Revocation after token issue** cannot cancel an already-issued anonymous token (that is the cost of anonymity).
- **Admin ballot stuffing** is bounded, not impossible: the public token log limits ballots to issued tokens, and the Attack Lab shows it is detected.
- **Future work:** distributed key generation, mix-net shuffling, elliptic-curve ElGamal, receipt-freeness.
""")


# ----------------------------------------------------------------------------- router
{"🏠 Overview": page_overview, "🪪 Registration & CA": page_registration, "🗳️ Cast a Vote": page_cast,
 "📜 Bulletin Board": page_board, "🧮 Tally & Verify": page_tally, "⚔️ Attack Lab": page_attack,
 "🧪 Math Lab": page_math, "📚 Syllabus & Security Model": page_syllabus, PAGES[8]: lambda: views.guided(PAGES), PAGES[9]: views.practice}[page]()
