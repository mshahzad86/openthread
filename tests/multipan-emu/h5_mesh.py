"""Rehearsal of plan test I5: mesh-header frames between two full Thread devices on pool PANs.

R1 and R2 are solo devices in `mode rdn` (the end-device build of the lab, router-eligible as it comes). A child in
that mode sends a packet for another device with a mesh header, to the RLOC16 it got from an address query. The router
forwards such a frame without reading the IPv6 packet, and since 994a5dd it sends it on the PAN of the child it goes to.

  no link     pings both ways are not answered (the address query gets no answer)
  link        pings of 64 and of 600 bytes (several frames) are answered both ways
  link removed  the devices still know each other's RLOC16, so their frames now reach the router with a mesh header
              and are refused there: no answer, and `panlink refused` counts every frame
A is a solo device in `mode rn`, linked with R1: a frame of a minimal device for a full Thread device, and back.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hw import *

run = f"{RUNS_ROOT}/h5"
shutil.rmtree(run, ignore_errors=True)
lab = Lab(run, port_offset=112)
c = Checks(run)
rc = 1
try:
    r = lab.start_router()
    c.note("router version", r.get("version"))
    d = {}
    for name, mode in (("R1", "rdn"), ("R2", "rdn"), ("A", "rn")):
        d[name] = lab.device(name)
        c.check(f"onboard {name} (mode {mode})", lab.onboard(d[name], mode=mode))
    c.check("R1 and R2 are in mode rdn and are children", [(d[n].get("mode"), d[n].get("state")) for n in ("R1", "R2")],
            [("rdn", "child")] * 2)
    pan = {n: x.get("panid") for n, x in d.items()}
    ml = {n: x.get("ipaddr mleid") for n, x in d.items()}
    rml = r.get("ipaddr mleid")
    c.note("panid of each device", pan)
    c.check("the three devices are on three pool PANs", len(set(pan.values())) == 3 and MAIN_PAN not in pan.values())
    both = (("R1", "R2"), ("R2", "R1"))

    def pings(size, count=5):
        return {f"{s}->{t}": ping(d[s], ml[t], size=size, count=count) for s, t in both}

    # no link
    c.check("no link: 64-byte pings R1 <-> R2, 0 of 5 each way", pings(64), {"R1->R2": 0, "R2->R1": 0})
    c.check("no link: R1 and R2 ping the router, 64 and 600 bytes, 5 of 5",
            [ping(d[n], rml, size=s) for n in ("R1", "R2") for s in (64, 600)], [5] * 4)
    c.check("no link: the router pings R1 and R2, 64 and 600 bytes, 5 of 5",
            [ping(r, ml[n], size=s) for n in ("R1", "R2") for s in (64, 600)], [5] * 4)
    # link
    c.check(f"panlink add {pan['R1']} {pan['R2']}", r.cmd(f"panlink add {pan['R1']} {pan['R2']}").ok)
    t0 = time.time()
    opened = None
    while time.time() - t0 < 90:  # a stock device waits 15 s or more before it asks again for an address
        if ping(d["R1"], ml["R2"], count=1) == 1 and ping(d["R2"], ml["R1"], count=1) == 1:
            opened = round(time.time() - t0, 1)
            break
        time.sleep(3)
    c.check("link: R1 <-> R2 opens within 90 s", opened is not None)
    c.note("seconds from `panlink add` to the first answered ping both ways", opened)
    before = lab.refused()
    c.check("link: 64-byte pings R1 <-> R2, 5 of 5 each way", pings(64), {"R1->R2": 5, "R2->R1": 5})
    c.check("link: 600-byte pings R1 <-> R2, 5 of 5 each way", pings(600), {"R1->R2": 5, "R2->R1": 5})
    c.check("link: nothing refused", lab.refused() - before, 0)
    c.check("link: R1 knows R2's address with an RLOC16 (its frames carry a mesh header)",
            any(ml["R2"] in t for t in d["R1"].need("eidcache")))
    c.note("eidcache of R1", d["R1"].need("eidcache"))
    c.check("link R1-R2 does not open A: A -> R1, 0 of 5", ping(d["A"], ml["R1"]), 0)
    # minimal device <-> full Thread device
    c.check(f"panlink add {pan['A']} {pan['R1']}", r.cmd(f"panlink add {pan['A']} {pan['R1']}").ok)
    time.sleep(16)
    c.check("link A-R1: A -> R1 and R1 -> A, 64 and 600 bytes, 5 of 5",
            [ping(d[s], ml[t], size=z) for s, t in (("A", "R1"), ("R1", "A")) for z in (64, 600)], [5] * 4)
    c.check("link A-R1: A -> R2 stays closed, 0 of 5", ping(d["A"], ml["R2"]), 0)
    # link removed
    c.check(f"panlink remove {pan['R1']} {pan['R2']}", r.cmd(f"panlink remove {pan['R1']} {pan['R2']}").ok)
    before = lab.refused()
    c.check("link removed: 64-byte pings R1 <-> R2, 0 of 5 each way", pings(64), {"R1->R2": 0, "R2->R1": 0})
    n64 = lab.refused() - before
    c.check("link removed: the 10 packets were refused at the router", n64, 10)
    before = lab.refused()
    c.check("link removed: 600-byte pings R1 <-> R2, 0 of 3 each way", pings(600, count=3), {"R1->R2": 0, "R2->R1": 0})
    n600 = lab.refused() - before
    c.check("link removed: a 600-byte packet is refused frame by frame (more refusals than packets)", n600 > 6)
    c.note("frames refused for the six 600-byte packets", n600)
    c.check("link removed: R1 and R2 still ping the router, 5 of 5", [ping(d[n], rml) for n in ("R1", "R2")], [5, 5])
    c.note("child table", lab.child_table())
    rc = c.finish()
finally:
    lab.stop()
sys.exit(rc)
