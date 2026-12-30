"""Rehearsal of the performance runs that are repeated on the final commit, small, in the form of Onkar's scenarios.

Part 1, exp7_cross_group (R4 "pairs"): A1, A2 = group 1; B1, B2 = group 2; S1, S2 solo. Pairs same_group A1->A2,
        cross_group A1->B1, solo_solo S1->S2: pings of 16, 64 and 256 bytes and a TCP benchmark per pair. First with no
        link (what the old scenario would now measure), then with the two links the pairs need.
Part 2, four solo devices:
        xD1_concurrent (R1): all ping the router at the same time; no link is needed
        exp19_switch (R4 "bulbs", unicast mode, everyone solo): a switch sends `udp send <bulb> 5683 Cnnn` to 3 bulbs
        exp18_scaling (R4 "flows", solo mode): two pairs ping at the same time
        exp16_fill (R4 "fill"): TCP benchmark from a probe to the device that joined before it
"""
import os, shutil, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hw import *

run = f"{RUNS_ROOT}/h8"
shutil.rmtree(run, ignore_errors=True)
c = Checks(run)
rc = 1


def parallel(fn, items):
    res = [None] * len(items)

    def job(i):
        res[i] = fn(items[i])
    ts = [threading.Thread(target=job, args=(i,)) for i in range(len(items))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return res


lab = Lab(run + "/part1", port_offset=106)
try:
    r = lab.start_router()
    c.note("router version", r.get("version"))
    d = {}
    for name, gid in (("A1", 1), ("A2", 1), ("B1", 2), ("B2", 2)):
        d[name] = lab.device(name)
        res = r.cmd(f"commissioner group add {d[name].eui64} {gid}")  # exp7 registers all four before any joins
        c.check(f"commissioner group add {name} {gid}", res.ok)
    for name in ("S1", "S2"):
        d[name] = lab.device(name)
    for name in d:
        c.check(f"onboard {name}", lab.onboard(d[name]))
    pan = {n: x.get("panid") for n, x in d.items()}
    ml = {n: x.get("ipaddr mleid") for n, x in d.items()}
    c.note("panid of each device", pan)
    PAIRS = (("same_group", "A1", "A2"), ("cross_group", "A1", "B1"), ("solo_solo", "S1", "S2"))

    def series(label, want_open):
        for pair, s, t in PAIRS:
            got_ = {size: ping(d[s], ml[t], size=size, count=5) for size in (16, 64, 256)}
            ok = pair in want_open
            c.check(f"{label}: {pair} {s}->{t}, 5 pings each of 16/64/256 bytes: {'all' if ok else 'none'} answered",
                    got_, {size: (5 if ok else 0) for size in (16, 64, 256)})
            g = tcp(d[s], d[t], ml[t])
            c.check(f"{label}: {pair} TCP benchmark {'completes' if ok else 'cannot connect'}",
                    isinstance(g, float) if ok else g, True if ok else "connect failed")

    before = lab.refused()
    series("no links", {"same_group"})
    c.note("packets refused during the series with no links", lab.refused() - before)
    for line in ("panlink add group 1 group 2", f"panlink add {pan['S1']} {pan['S2']}"):
        c.check(line, r.cmd(line).ok)
    c.note("`panlink`", lab.links())
    before = lab.refused()
    series("two links", {"same_group", "cross_group", "solo_solo"})
    c.check("nothing refused during the series with the links", lab.refused() - before, 0)
    c.check("a pair that has no link stays closed: A1 -> S1, 0 of 5", ping(d["A1"], ml["S1"]), 0)
finally:
    lab.stop()

lab = Lab(run + "/part2", port_offset=107)
try:
    r = lab.start_router()
    d = {}
    for name in ("SW", "L1", "L2", "L3"):
        d[name] = lab.device(name)
        c.check(f"onboard {name} (solo)", lab.onboard(d[name]))
    pan = {n: x.get("panid") for n, x in d.items()}
    ml = {n: x.get("ipaddr mleid") for n, x in d.items()}
    rml = r.get("ipaddr mleid")
    c.note("panid of each device", pan)
    # R1 form: every device pings the router at the same time, 20 pings of 64 bytes, 1 s apart
    got_ = parallel(lambda n: ping(d[n], rml, size=64, count=20, interval=1), list(d))
    c.check("R1 form: 4 devices on 4 PANs ping the router at once, 20 each: all answered", got_, [20] * 4)
    c.check("R1 form: no packet refused, no link exists", (lab.refused(), lab.links()), (0, []))
    # bulbs, unicast mode
    bulbs = ["L1", "L2", "L3"]
    d["SW"].cmd("udp open")
    for b in bulbs:
        udp_listen(d[b])
    L = {b: d[b] for b in bulbs}

    def commands(n):
        marks = {b: d[b].mark() for b in bulbs}
        for i in range(1, n + 1):
            for b in bulbs:
                d["SW"].cmd(f"udp send {ml[b]} {UDP_PORT} C{i:03d}")
            time.sleep(1)
        time.sleep(3)
        return {b: sum(1 for i in range(1, n + 1) if got(d[b], f"C{i:03d}", marks[b])) for b in bulbs}

    c.check("bulbs, unicast, no links: no command reaches a bulb", commands(5), {b: 0 for b in bulbs})
    c.check("the 15 commands were refused", lab.refused(), 15)
    for b in bulbs:
        c.check(f"panlink add {pan['SW']} {pan[b]}", r.cmd(f"panlink add {pan['SW']} {pan[b]}").ok)
    c.check("bulbs, unicast, switch linked with each bulb: all 5 commands reach every bulb", commands(5),
            {b: 5 for b in bulbs})
    c.check("a bulb does not reach another bulb (no link between them): L1 -> L2, 0 of 5", ping(d["L1"], ml["L2"]), 0)
    # flows, solo mode: pairs (SW, L1) and (L2, L3)
    c.check(f"panlink add {pan['L2']} {pan['L3']}", r.cmd(f"panlink add {pan['L2']} {pan['L3']}").ok)
    got_ = parallel(lambda p: ping(d[p[0]], ml[p[1]], size=64, count=20, interval=0.5), [("SW", "L1"), ("L2", "L3")])
    c.check("flows, solo: two linked pairs ping at once, 20 each: all answered", got_, [20, 20])
    # fill: TCP from a probe to the device joined before it
    c.check("fill: TCP benchmark L1 -> SW (linked) completes", isinstance(tcp(d["L1"], d["SW"], ml["SW"]), float))
    rc = c.finish()
finally:
    lab.stop()
sys.exit(rc)
