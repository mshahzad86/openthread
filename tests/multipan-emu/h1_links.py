"""Rehearsal of plan tests I1 (links, unicast) and I2 (multicast scope), in the form the hardware run will have.

Devices: A, B solo; G1, G2 group 1; S solo and sleepy (`mode n`, `pollperiod 1000`); M on the main network, typed-in
dataset (the router's own PAN ID and key), as xB1 does for its hand-configured devices.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hw import *

run = f"{RUNS_ROOT}/h1"
shutil.rmtree(run, ignore_errors=True)
lab = Lab(run, port_offset=100)
c = Checks(run)
rc = 1
try:
    r = lab.start_router()
    c.note("router version", r.get("version"))
    c.note("router rcp version", r.get("rcp version"))
    c.note("pool PANs in the dataset", len(r.need("dataset panids")))
    d = {}
    for name, gid, mode in (("A", None, "rn"), ("B", None, "rn"), ("G1", 1, "rn"), ("G2", 1, "rn"), ("S", None, "n")):
        n = d[name] = lab.device(name)
        if mode == "n":
            n.need("pollperiod 1000")
        c.check(f"onboard {name} (mode {mode})", lab.onboard(n, gid=gid, mode=mode))
    m = d["M"] = lab.device("M")
    c.check("M attaches to the main network with a typed-in dataset",
            lab.hand_config(m, MAIN_PAN, dataset_value("networkkey")), "child")
    c.note("device version", d["A"].get("version"))
    pan = {n: x.get("panid") for n, x in d.items()}
    c.note("panid of each device", pan)
    c.check("A, B, S and the group are on four pool PANs, M on the router's own PAN",
            len({pan["A"], pan["B"], pan["S"], pan["G1"]}) == 4 and pan["G1"] == pan["G2"] and pan["M"] == MAIN_PAN)
    c.note("child table", lab.child_table())
    net_of = {n: ("main" if n == "M" else pan[n]) for n in d}
    ml = {n: x.get("ipaddr mleid") for n, x in d.items()}
    rml = r.get("ipaddr mleid")
    L = dict(d, router=r)
    for x in L.values():
        udp_listen(x)
    names = list(d)
    pairs = [(x, y) for x in names for y in names if x != y]

    def expected(links):
        return {(x, y): ([y] if net_of[x] == net_of[y] or frozenset((net_of[x], net_of[y])) in links else [])
                for x, y in pairs}

    def matrix(label, links):
        before = lab.refused()
        got_ = udp_matrix(pairs, ml, L)
        want = expected(links)
        wrong = {f"{x}->{y}": (got_[(x, y)], want[(x, y)]) for x, y in pairs if got_[(x, y)] != want[(x, y)]}
        c.check(f"{label}: all 30 ordered pairs delivered exactly as the links say", wrong, {})
        denied = sum(1 for v in want.values() if not v)
        c.check(f"{label}: `panlink refused` grew by the number of refused datagrams ({denied})",
                lab.refused() - before, denied)

    # I1.1 default deny
    c.check("`panlink` lists no link", lab.links(), [])
    mark = r.mark()
    matrix("no links", set())
    c.check("ping A -> B, 5 x 64 bytes: none answered", ping(d["A"], ml["B"]), 0)
    c.check("router log names the two PANs",
            bool(r.grep(rf"Multi-PAN: packet from PAN {pan['A']} to PAN {pan['B']} refused, no link", mark)))
    c.note("a refusal line of the router log", (r.grep("refused, no link", mark) or [None])[0])
    # I1.2 always allowed
    before = lab.refused()
    c.check("ping G1 -> G2 (same group): 5 of 5", ping(d["G1"], ml["G2"]), 5)
    c.check("every device pings the router: 5 of 5 each", {n: ping(x, rml) for n, x in d.items()}, {n: 5 for n in d})
    c.check("the router pings every device: 5 of 5 each (sleepy: 2 s apart)",
            {n: ping(r, ml[n], interval=2 if n == "S" else 1) for n in d}, {n: 5 for n in d})
    c.check("no refusal counted for these", lab.refused() - before, 0)
    # I1.3 one link
    c.check(f"panlink add {pan['A']} {pan['B']}", r.cmd(f"panlink add {pan['A']} {pan['B']}").ok)
    c.check("`panlink` lists that link", lab.links(), [f"{min(pan['A'], pan['B'])} {max(pan['A'], pan['B'])}"])
    ab = frozenset((pan["A"], pan["B"]))
    matrix("link A-B", {ab})
    c.check("ping A -> B: 5 of 5", ping(d["A"], ml["B"]), 5)
    c.check("ping B -> A: 5 of 5", ping(d["B"], ml["A"]), 5)
    c.check("TCP benchmark A -> B across the link gives a goodput", isinstance(tcp(d["A"], d["B"], ml["B"]), float))
    c.check("TCP connect A -> G1 with no link fails", tcp(d["A"], d["G1"], ml["G1"]), "connect failed")
    # I2 multicast with link A-B
    # Two destinations: ff03::1 (all nodes; stock Thread does not queue it for sleepy children) and the realm-local
    # all-Thread-nodes address (`ipmaddr rlatn`), which the router also queues for sleepy children. The router itself
    # always receives a device's multicast (device to router needs no link).
    RLATN = r.get("ipmaddr rlatn")
    c.note("realm-local all-Thread-nodes address", RLATN)

    def mcast(src, label, want):
        for addr, what in (("ff03::1", "ff03::1"), (RLATN, "all Thread nodes")):
            node = r if src == "router" else d[src]
            got_ = [x for x in udp_reach(node, addr, L, wait=5.0) if x != src]
            w = sorted(x for x in set(want) | ({"router"} - {src}) if not (x == "S" and addr == "ff03::1"))
            c.check(f"multicast to {what} from {label}: received by {w}", got_, w)

    mcast("A", "A (linked with B)", ["B"])
    mcast("G1", "G1 (group 1, no link)", ["G2"])
    mcast("S", "S (sleepy, no link)", [])
    mcast("M", "M (main network, no link)", [])
    mcast("router", "the router", ["A", "B", "G1", "G2", "M", "S"])
    # I1.4 remove
    c.check(f"panlink remove {pan['B']} {pan['A']}", r.cmd(f"panlink remove {pan['B']} {pan['A']}").ok)
    c.check("A <-> B closed again", udp_matrix([("A", "B"), ("B", "A")], ml, L), {("A", "B"): [], ("B", "A"): []})
    mcast("A", "A (no link any more)", [])
    # I1.5 names, sleepy, no transitivity
    for line in ("panlink add main group 1", f"panlink add {pan['S']} group 1", f"panlink add {pan['A']} main"):
        c.check(line, r.cmd(line).ok)
    links = {frozenset(("main", pan["G1"])), frozenset((pan["S"], pan["G1"])), frozenset((pan["A"], "main"))}
    c.note("`panlink` output", lab.links())
    matrix("links main-group 1, S-group 1, A-main", links)
    mcast("G1", "G1 (linked with main and S)", ["G2", "M", "S"])
    mcast("S", "S (sleepy, linked with group 1)", ["G1", "G2"])
    mcast("A", "A (linked with main)", ["M"])
    # I1.6 fragments
    c.check("600-byte ping G1 -> S (linked, sleepy): 3 of 3", ping(d["G1"], ml["S"], size=600, count=3, interval=2), 3)
    c.check("600-byte ping A -> M (linked): 3 of 3", ping(d["A"], ml["M"], size=600, count=3), 3)
    before = lab.refused()
    c.check("600-byte ping A -> G1 (not linked): 0 of 3", ping(d["A"], ml["G1"], size=600, count=3), 0)
    c.check("the counter grew by 3", lab.refused() - before, 3)
    # I1.7 clear
    c.check("panlink clear", r.cmd("panlink clear").ok)
    c.check("no link listed", lab.links(), [])
    c.check("A -> M and G1 -> S closed", udp_matrix([("A", "M"), ("G1", "S")], ml, L), {("A", "M"): [], ("G1", "S"): []})
    rc = c.finish()
finally:
    lab.stop()
sys.exit(rc)
