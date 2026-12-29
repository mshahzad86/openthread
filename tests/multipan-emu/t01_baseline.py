"""Baseline: the behaviour of the Multi-PAN router at feature/ot-multipan-v10 @ 79402c7, with emulated devices.

Since the links between networks exist (default: deny), set MULTIPAN_T01_LINK_ALL=1 to link every pair of networks
first; the router must then behave as it did at 79402c7. Without it, traffic between networks is refused.
`t07_regression.py` runs both and compares them with the recorded baseline.
"""
import json, os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

LINK_ALL = os.environ.get("MULTIPAN_T01_LINK_ALL") == "1"
run = f"{RUNS_ROOT}/t01" + ("_linked" if LINK_ALL else "")
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=25 if LINK_ALL else 20, num_pans=8)
res = {}

def show(k, v):
    res[k] = v
    print(f"{k}: {v}", flush=True)

try:
    r = net.start_router()
    show("router_version", r.get("version"))
    devs = {}
    plan = [("a", STOCK_FTD, None, "rn"), ("b", STOCK_FTD, None, "rn"), ("g1", STOCK_FTD, 1, "rn"),
            ("g2", STOCK_FTD, 1, "rn"), ("m", STOCK_MTD, None, "rn"), ("s", STOCK_MTD, None, "-")]
    for name, binary, group, mode in plan:
        d = net.device(name, binary)
        if mode == "-":
            d.need("pollperiod 500")
        t0 = time.time()
        ok = net.onboard(d, group=group, mode=mode)
        devs[name] = d
        show(f"onboard_{name}", {"ok": ok, "s": round(time.time() - t0, 1), "panid": d.get("panid"),
                                 "key": d.get("networkkey"), "version": d.get("version")})
    ct = net.child_table()
    show("child_table_pans", {n: hex(ct[d.get("extaddr")]["pan"]) for n, d in devs.items()})

    if LINK_ALL:
        nets = ["main"] + sorted({d.get("panid") for d in devs.values()})
        for i, x in enumerate(nets):
            for y in nets[i + 1:]:
                r.need(f"panlink add {x} {y}")
        show("links_added", len(r.need("panlink")))

    # B2 dataset view on each child
    main_pan_le = "2c1d"
    for n, d in devs.items():
        hexds = d.get("dataset active -x")
        show(f"dataset_{n}", {"has_main_key": MAIN_KEY in hexds, "has_pskc": "c23a76e98f1a6483639b1ac1271e2e27" in hexds,
                               "has_main_pan_tlv": "01021d2c" in hexds, "len": len(hexds) // 2})

    ml = {n: d.addr("mleid") for n, d in devs.items()}
    ml["router"] = r.addr("mleid")
    rev = {v: k for k, v in ml.items()}

    # B3 unicast
    pairs = [("a", "router"), ("a", "b"), ("b", "a"), ("a", "g1"), ("g1", "g2"), ("g1", "b"), ("a", "m"), ("m", "a"),
             ("a", "s"), ("s", "a"), ("m", "s")]
    for src, dst in pairs:
        show(f"ping_{src}_to_{dst}", devs[src].ping(ml[dst], count=5, interval=0.3, timeout=2.0))

    # B4 multicast
    for src in ("a", "g1", "router"):
        node = r if src == "router" else devs[src]
        for group in ("ff03::1", "ff02::1"):
            who = node.ping_who(group, count=3)
            show(f"mcast_{group}_from_{src}", sorted(rev.get(w, w) for w in who))

    # B5 control plane from a per-PAN child
    mark = r.mark()
    a = devs["a"]
    a.cmd("commissioner start")
    time.sleep(8)
    show("adv_commissioner_state_on_a", a.cmd("commissioner state").out)
    show("router_commissioner_state", r.cmd("commissioner state").out)
    show("router_refusal_logs", r.grep("refused", since=mark)[:4])
    a.cmd("commissioner stop")

    # B6 revoke b's PAN
    b = devs["b"]
    bpan = int(b.get("panid"), 16)
    ids = [pan_id(i) for i in range(1, 9) if pan_id(i) != bpan]
    keys = [pan_key(i) for i in range(1, 9) if pan_id(i) != bpan]
    before = net.child_table()
    for c in ("dataset init active", "dataset panids " + " ".join(f"0x{p:04x}" for p in ids),
              "dataset pankeys " + " ".join(keys), "dataset activetimestamp 2"):
        r.need(c)
    bext = b.get("extaddr")
    t0 = time.time()
    r.need("dataset commit active")
    gone = None
    while time.time() - t0 < 30:
        if bext not in net.child_table():
            gone = round(time.time() - t0, 2)
            break
        time.sleep(0.1)
    show("revoke_b_gone_after_s", gone)
    time.sleep(5)
    after = net.child_table()
    show("revoke_others_same_pan", all(after.get(e, {}).get("pan") == v["pan"] for e, v in before.items() if e != bext))
    show("revoke_router_ping_b", r.ping(ml["b"], count=3))
    b.restart(); b.need("version"); b.need("ifconfig up"); b.need("thread start")
    seen = set()
    t0 = time.time()
    while time.time() - t0 < 60:
        seen.add(b.get("state")); time.sleep(1)
    show("revoke_b_states_after_restart_60s", sorted(seen))
    show("ping_a_to_g1_after_revoke", a.ping(ml["g1"], count=5, interval=0.3, timeout=2.0))
finally:
    net.stop()
    json.dump(res, open(run + "/result.json", "w"), indent=1)
