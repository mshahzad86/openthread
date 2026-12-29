"""Stage 1, unicast: no traffic between two networks unless a link exists between them.

Devices: a, b (solo, rx-on), g1 and g2 (group 1, rx-on), s (solo, sleepy), m (on the router's own PAN, the main
network). Every check sends UDP datagrams one way, so each direction of a pair is tested by itself.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t03"
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=40, num_pans=8)
c = Checks(run)
rc = 1
try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    devs = {}
    for name, binary, group, mode in [("a", STOCK_FTD, None, "rn"), ("b", STOCK_FTD, None, "rn"),
                                      ("g1", STOCK_FTD, 1, "rn"), ("g2", STOCK_FTD, 1, "rn"),
                                      ("s", STOCK_MTD, None, "-")]:
        d = net.device(name, binary)
        if mode == "-":
            d.need("pollperiod 500")
        c.check(f"onboard {name}", net.onboard(d, group=group, mode=mode))
        devs[name] = d
    m = devs["m"] = net.device("m", STOCK_MTD)
    c.check("attach m to the main network (pre-configured, no joining)", net.attach_main(m))

    pan = {n: d.get("panid") for n, d in devs.items()}
    c.note("pan of each device", pan)
    c.check(
        "a, b, s and the group are on four different pool PANs; m is on the router's PAN",
        len({pan["a"], pan["b"], pan["s"], pan["g1"]}) == 4 and pan["g1"] == pan["g2"] and
        pan["m"] == f"0x{MAIN_PAN:04x}" and all(pan[n] != pan["m"] for n in ("a", "b", "s", "g1")))
    net_of = {n: ("main" if n == "m" else pan[n]) for n in devs}  # network name as `panlink` prints it

    ml = {n: d.addr("mleid") for n, d in devs.items()}
    L = dict(devs, router=r)
    for node in L.values():
        node.udp_listen()
    names = list(devs)
    all_pairs = [(x, y) for x in names for y in names if x != y]

    def expected(links):
        return {
            (x, y): ([y] if net_of[x] == net_of[y] or frozenset((net_of[x], net_of[y])) in links else [])
            for x, y in all_pairs
        }

    def matrix(label, links):
        before = net.refused()
        got = net.udp_matrix(all_pairs, ml, L)
        want = expected(links)
        wrong = {f"{x}->{y}": (got[(x, y)], want[(x, y)]) for x, y in all_pairs if got[(x, y)] != want[(x, y)]}
        c.check(f"{label}: all {len(all_pairs)} ordered pairs delivered exactly as the links say", wrong, {})
        denied = sum(1 for v in want.values() if not v)
        c.check(f"{label}: refused counter grew by the number of denied datagrams ({denied})",
                net.refused() - before, denied)

    # 1. Default: deny.
    c.check("no links at start", net.links(), set())
    mark = r.mark()
    matrix("default deny", set())
    c.check("ping a -> b is not answered", devs["a"].ping(ml["b"], count=3, timeout=1.5)[1], 0)
    c.check("ping b -> a is not answered", devs["b"].ping(ml["a"], count=3, timeout=1.5)[1], 0)
    c.check("router logs a refusal naming the two PANs (a's and b's)",
            bool(r.grep(rf"packet from PAN {pan['a']} to PAN {pan['b']} refused, no link", mark)))
    c.check("router logs a refusal from the main network to a pool PAN",
            bool(r.grep(rf"packet from PAN {pan['m']} to PAN 0x1[0-9a-f]{{3}} refused, no link", mark)))
    # Uptime stamps in whole milliseconds (hh:mm:ss.mmm); a float would turn a gap of exactly 1 s into 0.9999...
    stamps = [((int(t[:2]) * 60 + int(t[3:5])) * 60 + int(t[6:8])) * 1000 + int(t[9:12])
              for t in r.grep("refused, no link", mark)]
    c.check("refusal log is rate-limited: at least 1 s between two lines, fewer lines than refusals",
            min(y - x for x, y in zip(stamps, stamps[1:])) >= 1000 and len(stamps) < net.refused())

    # 2. Inside a group, and between each device and the router: always allowed.
    before = net.refused()
    c.check("ping g1 -> g2 (same group)", devs["g1"].ping(ml["g2"], count=3)[1], 3)
    for n, d in devs.items():
        t = 2.5 if n == "s" else 1.0
        c.check(f"ping {n} -> router ML-EID", d.ping(r.addr("mleid"), count=3, timeout=t)[1], 3)
        c.check(f"ping {n} -> router RLOC", d.ping(r.addr("rloc"), count=3, timeout=t)[1], 3)
        c.check(f"ping router -> {n}", r.ping(ml[n], count=3, timeout=t)[1], 3)
        c.check(f"UDP {n} -> router", net.udp_reach(d, r.addr("mleid"), L), ["router"])
    c.check("no refusal for traffic inside a group or with the router", net.refused() - before, 0)

    # 3. A link opens exactly that pair, in both directions.
    c.check("panlink add <a> <b>", r.cmd(f"panlink add {pan['a']} {pan['b']}").ok)
    ab = frozenset((pan["a"], pan["b"]))
    c.check("panlink lists the link", net.links(), {ab})
    matrix("link a-b", {ab})
    c.check("ping a -> b answered", devs["a"].ping(ml["b"], count=3)[1], 3)
    c.check("ping b -> a answered", devs["b"].ping(ml["a"], count=3)[1], 3)
    c.check("adding the same link again is not an error", r.cmd(f"panlink add {pan['b']} {pan['a']}").ok)
    c.check("still one link", net.links(), {ab})

    # 4. Removing the link closes the pair.
    c.check("panlink remove <b> <a>", r.cmd(f"panlink remove {pan['b']} {pan['a']}").ok)
    c.check("no links left", net.links(), set())
    c.check("a -> b and b -> a closed again", net.udp_matrix([("a", "b"), ("b", "a")], ml, L), {
        ("a", "b"): [],
        ("b", "a"): []
    })

    # 5. Networks named as `main` and `group <id>`; a sleepy device; links are not transitive.
    c.check("panlink add main group 1", r.cmd("panlink add main group 1").ok)
    c.check("panlink add <s> group 1", r.cmd(f"panlink add {pan['s']} group 1").ok)
    c.check("panlink add <a> main", r.cmd(f"panlink add {pan['a']} main").ok)
    links = {frozenset(("main", pan["g1"])), frozenset((pan["s"], pan["g1"])), frozenset((pan["a"], "main"))}
    c.check("panlink lists the three links", net.links(), links)
    matrix("links main-group, s-group, a-main (a-group and s-main stay closed)", links)

    # 6. Packets that need 6LoWPAN fragmentation (600 bytes).
    c.check("600-byte ping g1 -> s (linked, sleepy destination)", devs["g1"].ping(ml["s"],
                                                                                  count=2,
                                                                                  size=600,
                                                                                  timeout=4)[1], 2)
    c.check("600-byte ping s -> g2 (linked, sleepy sender)", devs["s"].ping(ml["g2"], count=2, size=600, timeout=4)[1],
            2)
    c.check("600-byte ping a -> m (linked)", devs["a"].ping(ml["m"], count=2, size=600, timeout=3)[1], 2)
    before = net.refused()
    c.check("600-byte ping a -> g1 (not linked) is not answered", devs["a"].ping(ml["g1"],
                                                                                 count=2,
                                                                                 size=600,
                                                                                 timeout=2)[1], 0)
    c.check("a refused fragmented packet counts once, not once per fragment", net.refused() - before, 2)

    # 7. Errors of the command.
    c.check("link of a network with itself is refused",
            r.cmd(f"panlink add {pan['a']} {pan['a']}").out, ["Error 7: InvalidArgs"])
    c.check("panlink add main main is refused", r.cmd("panlink add main main").out, ["Error 7: InvalidArgs"])
    c.check("unknown PAN ID is refused", r.cmd(f"panlink add {pan['a']} 0x7777").out, ["Error 23: NotFound"])
    c.check("group without a PAN is refused", r.cmd("panlink add main group 9").out, ["Error 23: NotFound"])
    c.check("removing a link that does not exist is an error",
            r.cmd(f"panlink remove {pan['a']} {pan['b']}").out, ["Error 23: NotFound"])
    c.check("the failed commands changed nothing", net.links(), links)

    # 8. Clear, and the counter.
    c.check("panlink clear", r.cmd("panlink clear").ok)
    c.check("no links after clear", net.links(), set())
    c.check("a -> m and g1 -> s closed after clear", net.udp_matrix([("a", "m"), ("g1", "s")], ml, L), {
        ("a", "m"): [],
        ("g1", "s"): []
    })
    c.check("panlink refused reset", r.cmd("panlink refused reset").ok and net.refused() == 0)
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
