"""Rehearsal of plan tests I3 (links over a router restart and a revocation) and I6 (PAN pool, joiner entries).

Part 1, Onkar's dataset (63 pool PANs). Devices A, B, C solo; G1, G2 group 1. Links A-B, B-C, C-group 1.
  restart     as lib/runner.py restart_commissioner(): process stopped, started with the same settings directory,
              the same dataset.txt sent again
  revocation  as xA3_revoke remove_pan(): B's PAN and key taken out of the lists of the running router
  again       B's PAN is listed again (the original lists, next timestamp); B gets fresh settings and is onboarded
Part 2, the same dataset cut to 3 pool PANs: the fourth device, the wildcard entry, the discerner entry.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hw import *

run = f"{RUNS_ROOT}/h3"
shutil.rmtree(run, ignore_errors=True)
c = Checks(run)
rc = 1


def fresh(lab, name):
    """A new ot-cli process for the device with an empty settings directory (what Onkar's restart_joiner does)."""
    n = lab.nodes[name]
    n.stop()
    time.sleep(2)
    shutil.rmtree(os.path.join(n.dir, "settings"), ignore_errors=True)
    n.start()
    n.need("version", 40)
    return n


lab = Lab(run + "/part1", port_offset=102)
try:
    r = lab.start_router()
    c.note("router version", r.get("version"))
    d = {}
    for name, gid in (("A", None), ("B", None), ("C", None), ("G1", 1), ("G2", 1)):
        d[name] = lab.device(name)
        c.check(f"onboard {name}", lab.onboard(d[name], gid=gid))
    pan = {n: x.get("panid") for n, x in d.items()}
    ext = {n: x.get("extaddr") for n, x in d.items()}
    ml = {n: x.get("ipaddr mleid") for n, x in d.items()}
    c.note("panid of each device", pan)
    L = dict(d, router=r)
    for x in L.values():
        udp_listen(x)
    for line in (f"panlink add {pan['A']} {pan['B']}", f"panlink add {pan['B']} {pan['C']}",
                 f"panlink add {pan['C']} group 1"):
        c.check(line, r.cmd(line).ok)
    links0 = lab.links()
    c.note("`panlink` before the restart", links0)
    probe = [("A", "B"), ("B", "C"), ("C", "G1"), ("A", "C"), ("A", "G1"), ("B", "G2")]
    want0 = {("A", "B"): ["B"], ("B", "C"): ["C"], ("C", "G1"): ["G1"], ("A", "C"): [], ("A", "G1"): [], ("B", "G2"): []}
    c.check("before the restart: linked pairs open, the others closed", udp_matrix(probe, ml, L), want0)

    # ---- restart ----
    t0 = time.time()
    r = lab.restart_router()
    c.note("router ready again after (s)", round(time.time() - t0, 1))
    c.check("after the restart `panlink` lists the same three links", lab.links(), links0)
    back = {}
    deadline = time.time() + 240
    while time.time() < deadline and len(back) < len(d):
        table = lab.child_table()
        for n in d:
            if ext[n] in table and n not in back:
                back[n] = (round(time.time() - t0, 1), table[ext[n]]["pan"])
        time.sleep(2)
    c.note("devices back in the child table (seconds after the stop, PAN)", back)
    c.check("every device is back on its old PAN", {n: v[1] for n, v in back.items()}, pan)
    L["router"] = r
    udp_listen(r)
    c.check("every device pings the router: 5 of 5", {n: ping(x, r.get("ipaddr mleid")) for n, x in d.items()},
            {n: 5 for n in d})
    c.check("after the restart: linked pairs open, the others closed", udp_matrix(probe, ml, L), want0)
    c.check("ping A -> B across the link: 5 of 5", ping(d["A"], ml["B"]), 5)
    c.check("ping A -> C (no link): 0 of 5", ping(d["A"], ml["C"]), 0)

    # ---- revocation of B's PAN ----
    lab.remove_pan(pan["B"])
    t0 = time.time()
    gone = None
    while time.time() - t0 < 60:
        if ext["B"] not in lab.child_table():
            gone = round(time.time() - t0, 2)
            break
        time.sleep(0.2)
    c.check("B is gone from the child table within 60 s", gone is not None)
    c.note("B gone after (s)", gone)
    c.check("`panlink` lists only the link that does not name B's PAN", lab.links(),
            [f"{min(pan['C'], pan['G1'])} {max(pan['C'], pan['G1'])}"])
    c.check("the other devices are still children on their PANs",
            {n: lab.child_table().get(ext[n], {}).get("pan") for n in ("A", "C", "G1", "G2")},
            {n: pan[n] for n in ("A", "C", "G1", "G2")})
    c.check("C <-> group 1 still open, A -> C still closed",
            udp_matrix([("C", "G1"), ("G2", "C"), ("A", "C")], ml, L), {("C", "G1"): ["G1"], ("G2", "C"): ["C"], ("A", "C"): []})
    d["B"].cmd("thread stop")
    d["B"].cmd("thread start")
    c.check("B with its old settings does not attach again (60 s)", d["B"].wait_state(("child",), 60) == "child", False)

    # ---- B's PAN is listed again; B is onboarded again with fresh settings ----
    ts = next(int(t.split(":")[1]) for t in r.need("dataset active") if t.startswith("Active Timestamp"))
    for line in ("dataset init active", "dataset panids " + " ".join(dataset_value("panids")),
                 "dataset pankeys " + " ".join(dataset_value("pankeys")), f"dataset activetimestamp {ts + 1}",
                 "dataset commit active"):
        r.need(line, 15)
    time.sleep(2)
    c.check("the PAN ID list has 63 entries again", len(r.need("dataset panids")), 63)
    c.check("`panlink` still lists only the one link", lab.links(), [f"{min(pan['C'], pan['G1'])} {max(pan['C'], pan['G1'])}"])
    b = fresh(lab, "B")
    c.check("B is onboarded again with fresh settings", lab.onboard(b))
    newpan = b.get("panid")
    c.note("B's new PAN", newpan)
    udp_listen(b)
    ml["B"] = b.get("ipaddr mleid")
    c.check("no link names B's new PAN", [l for l in lab.links() if newpan in l.split()], [])
    c.check("A -> B, B -> A, B -> C closed", udp_matrix([("A", "B"), ("B", "A"), ("B", "C")], ml, L),
            {("A", "B"): [], ("B", "A"): [], ("B", "C"): []})
    c.check("B pings the router: 5 of 5", ping(b, r.get("ipaddr mleid")), 5)
    c.check(f"panlink add {pan['A']} {newpan}", r.cmd(f"panlink add {pan['A']} {newpan}").ok)
    c.check("A <-> B open again after the new link", udp_matrix([("A", "B"), ("B", "A")], ml, L),
            {("A", "B"): ["B"], ("B", "A"): ["A"]})
finally:
    lab.stop()

lab = Lab(run + "/part2", port_offset=103, pans=3)
try:
    r = lab.start_router()
    c.check("the PAN ID list has 3 entries", r.need("dataset panids"), ["0x1001", "0x1002", "0x1003"])
    d = {}
    for name in ("A", "B", "C"):
        d[name] = lab.device(name)
        c.check(f"3 pool PANs: onboard {name}", lab.onboard(d[name]))
    c.check("the three devices hold the three pool PANs", sorted(x.get("panid") for x in d.values()),
            ["0x1001", "0x1002", "0x1003"])
    x = lab.device("X")
    time.sleep(22)  # the joiner entries of A, B, C expire, so a full joiner table is not the reason
    mark = r.mark()
    res = r.cmd(f"commissioner joiner add {x.eui64} {PSKD}")
    c.check("the fourth device: `commissioner joiner add` fails with NoBufs", (res.ok, res.out[-1:]), (False, ["Error 3: NoBufs"]))
    c.note("router log", r.grep("no free PAN", mark))
    c.check("the router logs that no PAN is free", bool(r.grep(rf"Multi-PAN: no free PAN for joiner {x.eui64}", mark)))
    x.need("mode rn")
    x.need("ifconfig up")
    mk = x.mark()
    x.cmd(f"joiner start {PSKD}")
    c.check("the fourth device does not join", "success" in (x.wait_for(r"Join (success|failed)", 40, since=mk) or ""), False)
    c.check("it holds neither the router's key nor a pool key",
            x.get("networkkey") in [dataset_value("networkkey")] + dataset_value("pankeys"), False)
    mark = r.mark()
    res = r.cmd(f"commissioner joiner add * {PSKD}")
    c.check("`commissioner joiner add *` fails with NotCapable", (res.ok, res.out[-1:]), (False, ["Error 27: NotCapable"]))
    res = r.cmd(f"commissioner joiner add 0xabc/12 {PSKD}")
    c.check("a discerner entry fails with NotCapable", (res.ok, res.out[-1:]), (False, ["Error 27: NotCapable"]))
    c.note("router log", r.grep("joiner entry without", mark))
    c.check("no child is on the router's own PAN", [v["pan"] for v in lab.child_table().values() if v["pan"] == MAIN_PAN], [])
    c.check("the three devices still ping the router: 5 of 5", [ping(v, r.get("ipaddr mleid")) for v in d.values()], [5, 5, 5])
    rc = c.finish()
finally:
    lab.stop()
sys.exit(rc)
