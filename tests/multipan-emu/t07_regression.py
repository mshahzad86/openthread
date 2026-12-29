"""Stage 1, no regression: `t01_baseline.py` against the baseline recorded at 79402c7 (status document, section 3).

Run 1, every pair of networks linked: every result must equal the baseline.
Run 2, no links: only the results that depend on traffic between networks may differ, and they must be "refused".

One baseline value changed on purpose in Stage 2: a per-PAN child that asks to become commissioner now gets no response
at all instead of a rejection (see `adv_commissioner_state_on_a` below).
"""
import json, os, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

HERE = os.path.dirname(os.path.abspath(__file__))
PANS = {"a": "0x1001", "b": "0x1002", "g1": "0x1003", "g2": "0x1003", "m": "0x1004", "s": "0x1005"}
VIEW = {"has_main_key": False, "has_pskc": False, "has_main_pan_tlv": False, "len": 81}
CROSS = [
    "ping_a_to_b", "ping_b_to_a", "ping_a_to_g1", "ping_g1_to_b", "ping_a_to_m", "ping_m_to_a", "ping_a_to_s",
    "ping_s_to_a", "ping_m_to_s", "ping_a_to_g1_after_revoke"
]

# The baseline, as recorded on c3c92b8 (router code of 79402c7) before any isolation code was written.
BASELINE = {f"onboard_{n}": {"ok": True, "panid": p, "key": p[2:] * 8} for n, p in PANS.items()}
BASELINE.update({f"dataset_{n}": VIEW for n in PANS})
BASELINE.update({k: [5, 5] for k in CROSS + ["ping_a_to_router", "ping_g1_to_g2"]})
BASELINE.update({
    "child_table_pans": PANS,
    "mcast_ff03::1_from_a": ["b", "g1", "g2", "m", "router"],
    "mcast_ff03::1_from_g1": ["a", "b", "g2", "m", "router"],
    "mcast_ff03::1_from_router": ["a", "b", "g1", "g2", "m"],
    "mcast_ff02::1_from_a": 1,  # number of devices that answered (the router)
    "mcast_ff02::1_from_g1": 1,
    "mcast_ff02::1_from_router": 5,  # every rx-on device
    # Stage 2: the petition of a per-PAN child is refused by the one TMF check and gets no response, so the child is
    # still waiting 8 s later (at 79402c7 it got a rejection and was `disabled`). The log line changed with it.
    "adv_commissioner_state_on_a": ["petitioning"],
    "router_commissioner_state": ["active"],
    "router_refusal_logs": True,  # the petition of a per-PAN child is refused and logged
    "revoke_b_gone_after_s": True,  # gone within 1 s
    "revoke_others_same_pan": True,
    "revoke_router_ping_b": [3, 0],
    "revoke_b_states_after_restart_60s": ["detached"],
})
# The intended changes when no link exists.
ISOLATED = dict(BASELINE)
ISOLATED.update({k: [5, 0] for k in CROSS})
ISOLATED.update({"mcast_ff03::1_from_a": ["router"], "mcast_ff03::1_from_g1": ["g2", "router"]})


def normalise(res):
    out = {}
    for k, v in res.items():
        if k.startswith("onboard_"):
            v = {f: v[f] for f in ("ok", "panid", "key")}
        elif k.startswith("mcast_ff02"):
            v = len(v)
        elif k == "router_refusal_logs":
            v = any("TMF request c/lp from PAN 0x1001 refused" in line for line in v)
        elif k == "revoke_b_gone_after_s":
            v = v is not None and v <= 1.0
        out[k] = v
    return out


def run_t01(link_all):
    env = dict(os.environ, MULTIPAN_T01_LINK_ALL="1" if link_all else "0")
    return subprocess.Popen([sys.executable, os.path.join(HERE, "t01_baseline.py")],
                            env=env,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)


c = Checks(f"{RUNS_ROOT}/t07")
procs = [run_t01(True), run_t01(False)]
for p in procs:
    p.wait()
for label, folder, want in (("all networks linked", "t01_linked", BASELINE), ("no links", "t01", ISOLATED)):
    got = normalise(json.load(open(f"{RUNS_ROOT}/{folder}/result.json")))
    c.note(f"{label}: router", got.pop("router_version", None))
    got.pop("links_added", None)
    for key in want:
        c.check(f"{label}: {key}", got.get(key), want[key])
    c.check(f"{label}: no result outside the baseline list", sorted(set(got) - set(want)), [])
changed = sorted(k for k in BASELINE if BASELINE[k] != ISOLATED[k])
c.note("results that differ from the baseline when no link exists", changed)
sys.exit(c.finish())
