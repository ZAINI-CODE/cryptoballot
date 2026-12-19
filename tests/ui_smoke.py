"""Headless UI dry-run: executes app.py against a fake `streamlit` to catch exceptions on
every page and every button handler. Not needed by end users."""
import os
import runpy
import sys
import tempfile
import time
import types
from unittest.mock import MagicMock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
os.chdir(ROOT)
sys.stdout.reconfigure(encoding="utf8")
sys.path.insert(0, ROOT)


class Rerun(Exception): pass
class Stop(Exception): pass


class Dummy:
    def __init__(self, st): self._st = st
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def __getattr__(self, n): return getattr(self._st, n)


class SS(dict):
    __getattr__ = dict.get
    def __setattr__(self, k, v): self[k] = v


class FakeSt:
    def __init__(self):
        self.session_state = SS(); self.sidebar = Dummy(self); self.press = set(); self.page = "🏠 Overview"; self.calls = 0
    def __getattr__(self, n):
        if n.startswith("_"): raise AttributeError(n)
        return lambda *a, **k: None   # markdown, write, dataframe, ...
    def button(self, label, key=None, **k):
        self.calls += 1
        if k.get("disabled"): return False
        if key in self.press:
            self.press.discard(key); return True
        return False
    def radio(self, label, options, index=0, key=None, **k): return self.page if key == "nav" else options[index]
    def selectbox(self, label, options, index=0, key=None, **k): return list(options)[index] if len(list(options)) else None
    def multiselect(self, label, options, default=None, key=None, **k): return default or []
    def text_input(self, label, value="", key=None, **k): return value
    def checkbox(self,label,value=False,**k): return value
    def text_area(self,label,value="",**k): return value
    def number_input(self, label, min_value=None, max_value=None, value=None, key=None, **k): return value
    def slider(self, label, a, b, value, key=None, **k): return value
    def columns(self, spec, **k): return [Dummy(self) for _ in range(spec if isinstance(spec, int) else len(spec))]
    def tabs(self, labels): return [Dummy(self) for _ in labels]
    def expander(self, *a, **k): return Dummy(self)
    def spinner(self, *a, **k): return Dummy(self)
    def file_uploader(self, *a, **k): return None
    def rerun(self): raise Rerun()
    def stop(self): raise Stop()
    def set_page_config(self, **k): pass


fake = FakeSt()
mod = types.ModuleType("streamlit"); mod.__dict__.update({k: getattr(fake, k) for k in dir(fake) if not k.startswith("_")})
sys.modules["streamlit"] = types.ModuleType("streamlit")
st_mod = sys.modules["streamlit"]
class Proxy(types.ModuleType):
    def __getattr__(self, n): return getattr(fake, n)
sys.modules["streamlit"] = Proxy("streamlit")
sys.modules["plotly"] = MagicMock(); sys.modules["plotly.graph_objects"] = MagicMock()
import plotly.graph_objects  # noqa

sandbox = tempfile.TemporaryDirectory()
os.environ["BALLOT_STATE_DIR"] = sandbox.name
os.environ["BALLOT_LOCAL"] = "1"


def run(page, press=()):
    fake.page, fake.press = page, set(press)
    for _ in range(6):
        try:
            runpy.run_path("app.py", run_name="__main__")
            break
        except Rerun:
            assert not fake.press, fake.press
        except Stop:
            break
    leftover = fake.press
    assert not leftover, leftover
    print(("OK   " if not leftover else "UNUSED ") + page, list(press))


P = ["🏠 Overview", "🪪 Registration & CA", "🗳️ Cast a Vote", "📜 Bulletin Board", "🧮 Tally & Verify", "⚔️ Attack Lab", "🧪 Math Lab", "📚 Syllabus & Security Model"]
t0 = time.time()
for p in P: run(p)                                      # no election yet (guards)
run(P[0], ["create_el"])
run(P[1], ["reg_all"]); run(P[1], ["add_go"]); run(P[1])
run(P[2])                                               # voting not open yet
run(P[1], ["open_voting"])
run(P[2], ["req_tok"]); run(P[2], ["prep_go"]); run(P[2], ["audit_go"]); run(P[2], ["prep_go"]); run(P[2], ["cast_final"]); run(P[2])
run(P[0], ["bulk_go"])
run(P[1], ["rev_go"])
run(P[2], ["req_tok"])                                  # revoked voter -> rejection path
run(P[3], ["bb_verify"]); run(P[3])
run(P[5])
run(P[5], ["atk_double"])

run(P[4], ["verify_go"])
run(P[4], ["close_v"]); run(P[4], ["run_tally"]); run(P[4], ["verify_go"]); run(P[4])
run(P[5], ["atk_all"]); run(P[5])
run(P[5], ["atk_tamper"])
run(P[6], ["m_bday", "m_bench"])
run(P[7]); run(P[0]); run(P[3])
run(P[0], ["side_reset"]); run(P[0], ["side_demo"]); run(P[5], ["atk_all"])
run(P[5], ["atk_tally"])
print("UI smoke finished in", round(time.time() - t0, 1), "s")

# fresh flow: demo election -> close -> tally -> verify through the Tally page, then pinned head
run(P[0], ["side_reset"]); run(P[0], ["side_demo"])
run(P[4], ["close_v"]); run(P[4], ["run_tally"]); run(P[4], ["verify_go"]); run(P[0])
res = fake.session_state["election"].result(); print("final result:", res)
assert fake.session_state["last_report"]["ok"], fake.session_state["last_report"]
print("TALLY FLOW OK")
run(P[5], ["atk_all"])
run(P[6], ["m_otp", "m_aes", "m_bday"]); print("MATH LAB v2 OK")
run(P[5], ["edit_verify"])
assert not fake.session_state.trial[1]["ok"]
run(P[5], ["edit_reset"])
assert "trial" not in fake.session_state
run(P[6], ["toy_new"])
run("🎬 Take the tour", ["tour_next"])
assert fake.session_state.step == 1
run("🎬 Take the tour", ["tour_back"])
for _ in range(10):
    run("🎬 Take the tour", ["tour_next"])
assert fake.session_state.step == 0
run("🎓 Viva practice", ["reveal"])
run("🎓 Viva practice", ["correct"])
run("🎓 Viva practice", ["reveal"])
run("🎓 Viva practice", ["review"])
assert fake.session_state.scores == [1,0]
run("🎓 Viva practice", ["quiz_reset"])
assert fake.session_state.scores == []
sandbox.cleanup()
print("EXERCISES OK")

