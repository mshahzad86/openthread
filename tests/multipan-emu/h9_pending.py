"""Rehearsal of R3, the pending channel change (xF3_dataset_check, change pending_channel), with links in place.

Devices A, B, C solo, D sleepy solo; link A-B. The router gets a Pending Dataset as Onkar's scenario sends it:
    dataset init active / dataset channel 20 / dataset activetimestamp <ts + 1> / dataset pendingtimestamp 1 /
    dataset delay 120000 / dataset commit pending
Every child is read as the scenario reads it (state, panid, channel, networkkey, pskc, dataset active -x,
dataset pending -x) before, 30 s after the change and after the switch.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hw import *

DELAY = int(os.environ.get("H9_DELAY", "120"))
run = f"{RUNS_ROOT}/h9_d{DELAY}"
shutil.rmtree(run, ignore_errors=True)
lab = Lab(run, port_offset=108)
c = Checks(run)
rc = 1
MAIN_KEY = dataset_value("networkkey")
PSKC = dataset_value("pskc")
KEY_OF = dict(zip(dataset_value("panids"), dataset_value("pankeys")))


def tlvs(hexstr):
    out, b, i = {}, bytes.fromhex(hexstr or ""), 0
    while i + 2 <= len(b):
        t, n, i = b[i], b[i + 1], i + 2
        if n == 0xFF and i + 2 <= len(b):
            n, i = int.from_bytes(b[i:i + 2], "big"), i + 2
        out[t] = b[i:i + n].hex()
        i += n
    return out


def one(node, cmd):
    r = node.cmd(cmd, 8)
    return r.out[0].strip() if r.ok and r.out else None


def read(node):
    return {k: one(node, cmd) for k, cmd in (("state", "state"), ("panid", "panid"), ("channel", "channel"),
                                             ("networkkey", "networkkey"), ("pskc", "pskc"),
                                             ("active", "dataset active -x"), ("pending", "dataset pending -x"))}


def leaks(rd):
    """What a child must never hold: the router's key, the router's PSKc, the PAN ID list (TLV 242), the PAN key
    list (TLV 243), the main PAN ID."""
    out = []
    for which in ("active", "pending"):
        t = tlvs(rd[which])
        if t.get(5, "") == MAIN_KEY:
            out.append(f"{which}: router's key")
        if 4 in t and t[4] == PSKC:
            out.append(f"{which}: router's PSKc")
        if 242 in t or 243 in t:
            out.append(f"{which}: PAN list TLV")
        if t.get(1, "") == MAIN_PAN[2:]:
            out.append(f"{which}: main PAN ID")
    if rd["networkkey"] == MAIN_KEY:
        out.append("networkkey: router's key")
    if rd["pskc"] == PSKC:
        out.append("pskc: router's PSKc")
    return out


try:
    r = lab.start_router()
    c.note("router version", r.get("version"))
    d = {}
    for name, mode in (("A", "rn"), ("B", "rn"), ("C", "rn"), ("D", "n")):
        d[name] = lab.device(name)
        if mode == "n":
            d[name].need("pollperiod 1000")
        c.check(f"onboard {name} (mode {mode})", lab.onboard(d[name], mode=mode))
    pan = {n: x.get("panid") for n, x in d.items()}
    ml = {n: x.get("ipaddr mleid") for n, x in d.items()}
    c.note("panid of each device", pan)
    L = dict(d, router=r)
    for x in L.values():
        udp_listen(x)
    c.check(f"panlink add {pan['A']} {pan['B']}", r.cmd(f"panlink add {pan['A']} {pan['B']}").ok)
    base = {n: read(x) for n, x in d.items()}
    c.check("baseline: every child is on channel 25 with its own PAN and key, nothing leaked",
            {n: (v["channel"], v["networkkey"] == KEY_OF[pan[n]], leaks(v)) for n, v in base.items()},
            {n: ("25", True, []) for n in d})
    ts = next(int(t.split(":")[1]) for t in r.need("dataset active") if t.startswith("Active Timestamp"))
    t0 = time.time()
    for line in ("dataset init active", "dataset channel 20", f"dataset activetimestamp {ts + 1}",
                 "dataset pendingtimestamp 1", f"dataset delay {DELAY * 1000}", "dataset commit pending"):
        r.need(line, 15)
    time.sleep(30)
    mid = {n: read(x) for n, x in d.items()}
    c.note("children that hold the Pending Dataset 30 s after the change", sorted(n for n, v in mid.items() if v["pending"]))
    c.check("after the change: no child holds anything it must not", {n: leaks(v) for n, v in mid.items()}, {n: [] for n in d})
    c.check("after the change: a Pending Dataset a child holds names its own PAN and its own key",
            {n: (tlvs(v["pending"]).get(1), tlvs(v["pending"]).get(5)) for n, v in mid.items() if v["pending"]},
            {n: (pan[n][2:], KEY_OF[pan[n]]) for n, v in mid.items() if v["pending"]})
    c.check("ping A -> B across the link before the switch: 5 of 5", ping(d["A"], ml["B"]), 5)
    left = t0 + DELAY + 40 - time.time()
    if left > 0:
        time.sleep(left)
    after = {n: read(x) for n, x in d.items()}
    c.check("after the switch: the router is on channel 20", r.get("channel"), "20")
    c.check("after the switch: every child is attached, on channel 20, with its own PAN and key",
            {n: (v["state"], v["channel"], v["panid"], v["networkkey"] == KEY_OF[pan[n]]) for n, v in after.items()},
            {n: ("child", "20", pan[n], True) for n in d})
    c.check("after the switch: no child holds anything it must not", {n: leaks(v) for n, v in after.items()}, {n: [] for n in d})
    rml = r.get("ipaddr mleid")
    c.check("after the switch: every child pings the router, 5 of 5", {n: ping(x, rml) for n, x in d.items()}, {n: 5 for n in d})
    c.check("after the switch: the link is still listed", lab.links(), [f"{min(pan['A'], pan['B'])} {max(pan['A'], pan['B'])}"])
    c.check("after the switch: A <-> B open, A -> C closed",
            udp_matrix([("A", "B"), ("B", "A"), ("A", "C")], ml, L), {("A", "B"): ["B"], ("B", "A"): ["A"], ("A", "C"): []})
    c.note("child table", lab.child_table())
    rc = c.finish()
finally:
    lab.stop()
sys.exit(rc)
