"""Rehearsal: links between PANs at high positions of the 63-entry PAN ID list.

The pool hands out PANs from the start of the list, so the small tests only use the first positions. Here four devices
are put on chosen PANs with a typed-in dataset (PAN i with the key of PAN i, as the control tries of xB1): W on 0x1001
(position 1), Z on 0x1020 (32), Y on 0x1021 (33), X on 0x103f (63, the last).
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hw import *

run = f"{RUNS_ROOT}/h10"
shutil.rmtree(run, ignore_errors=True)
lab = Lab(run, port_offset=110)
c = Checks(run)
rc = 1
KEY_OF = dict(zip(dataset_value("panids"), dataset_value("pankeys")))
PAN = {"W": "0x1001", "Z": "0x1020", "Y": "0x1021", "X": "0x103f"}
try:
    r = lab.start_router()
    d = {}
    for n, p in PAN.items():
        d[n] = lab.device(n)
        c.check(f"{n} attaches on {p} with that PAN's key (typed-in dataset)", lab.hand_config(d[n], p, KEY_OF[p]), "child")
    ext = {n: x.get("extaddr") for n, x in d.items()}
    c.check("the child table shows each device on its PAN", {n: lab.child_table()[ext[n]]["pan"] for n in d}, PAN)
    ml = {n: x.get("ipaddr mleid") for n, x in d.items()}
    L = dict(d, router=r)
    for x in L.values():
        udp_listen(x)
    names = list(d)
    pairs = [(a, b) for a in names for b in names if a != b]

    def matrix(label, links):
        got_ = udp_matrix(pairs, ml, L)
        want = {(a, b): ([b] if frozenset((a, b)) in links else []) for a, b in pairs}
        c.check(f"{label}: all 12 ordered pairs delivered exactly as the links say",
                {f"{a}->{b}": got_[(a, b)] for a, b in pairs if got_[(a, b)] != want[(a, b)]}, {})

    matrix("no links", set())
    c.check("every device pings the router: 5 of 5", {n: ping(x, r.get("ipaddr mleid")) for n, x in d.items()}, {n: 5 for n in d})
    for line in (f"panlink add {PAN['X']} {PAN['Y']}", f"panlink add {PAN['Z']} {PAN['W']}", f"panlink add main {PAN['X']}"):
        c.check(line, r.cmd(line).ok)
    c.check("`panlink` lists the three links", lab.links(), ["0x1001 0x1020", "0x1021 0x103f", "main 0x103f"])
    links = {frozenset(("X", "Y")), frozenset(("Z", "W"))}
    matrix("links X-Y, Z-W", links)
    r = lab.restart_router()
    L["router"] = r
    udp_listen(r)
    c.check("after a router restart `panlink` lists the same links", lab.links(), ["0x1001 0x1020", "0x1021 0x103f", "main 0x103f"])
    deadline = time.time() + 120
    while time.time() < deadline and not all(e in lab.child_table() for e in ext.values()):
        time.sleep(2)
    c.check("every device is back on its PAN", {n: lab.child_table().get(ext[n], {}).get("pan") for n in d}, PAN)
    matrix("after the restart", links)
    c.check(f"panlink remove {PAN['Y']} {PAN['X']}", r.cmd(f"panlink remove {PAN['Y']} {PAN['X']}").ok)
    matrix("link X-Y removed", {frozenset(("Z", "W"))})
    rc = c.finish()
finally:
    lab.stop()
sys.exit(rc)
