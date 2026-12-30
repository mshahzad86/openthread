"""Stage 1, the two forwarding paths the other tests do not use: frames with a mesh header, and a second router.

f1 and f2 are solo devices that attach as full Thread devices (mode rdn, router role disabled). Such a child sends
packets for other devices with a mesh header, and the router forwards mesh-header frames for a full-Thread-device
child or for another router without going through the IPv6 layer. a is a solo minimal device. r2 is a stock router on
the router's own PAN (the main network), started after the joining is done.

Stage 2: a mesh-header frame for a full-Thread-device child on a pool PAN is sent on that child's PAN. It used to go
out on the router's own PAN, where the child could not read it, and the two allowed cases were notes; they are checks
now. Stage 2 also changed one earlier result: r2 gets no answer to its address query for a device of a network that is
not linked, so it sends nothing that could be refused. Nor does the router's own address query for a packet of a
minimal device go to a network that is not linked.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t06"
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=58, num_pans=8)
c = Checks(run)
rc = 1
try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    devs = {}
    for name in ("f1", "f2"):
        d = net.device(name, STOCK_FTD)
        d.need("routereligible disable")
        c.check(f"onboard {name} as a full Thread device child", net.onboard(d, mode="rdn") and d.get("mode") == "rdn")
        devs[name] = d
    a = devs["a"] = net.device("a", STOCK_MTD)
    c.check("onboard a (minimal device)", net.onboard(a, mode="rn"))
    f1, f2 = devs["f1"], devs["f2"]
    pan = {n: d.get("panid") for n, d in devs.items()}
    c.note("pan of each device", pan)
    L = dict(devs, router=r)
    for node in L.values():
        node.udp_listen()
    ml = {n: d.addr("mleid") for n, d in L.items()}
    rl = {n: d.addr("rloc") for n, d in L.items()}

    # 1. No links.
    mark = r.mark()
    before = net.refused()
    c.check("no links: f1 -> f2 (mesh header, forwarded as a frame) not delivered", net.udp_reach(f1, rl["f2"], L), [])
    c.check("no links: that packet was refused and counted", net.refused() - before, 1)
    c.check("no links: refusal names f1's and f2's PANs",
            bool(r.grep(rf"packet from PAN {pan['f1']} to PAN {pan['f2']} refused, no link", mark)))
    c.check("no links: the frame was dropped in the mesh-header path",
            bool(r.grep("Dropping rx mesh frame, error:Drop", mark)))
    before = net.refused()
    c.check("no links: f1 -> a (mesh header, reassembled by the router) not delivered", net.udp_reach(f1, rl["a"], L),
            [])
    c.check("no links: a -> f1 not delivered", net.udp_reach(a, rl["f1"], L), [])
    c.check("no links: both refused and counted", net.refused() - before, 2)
    c.check("no links: f1 reaches the router", f1.ping(ml["router"], count=3)[1], 3)

    # 2. Link f1-a: the full Thread device child and the minimal device reach each other.
    r.need(f"panlink add {pan['f1']} {pan['a']}")
    c.check("link f1-a: f1 -> a delivered (RLOC address)", net.udp_reach(f1, rl["a"], L), ["a"])
    c.check("link f1-a: f1 -> a delivered (mesh-local address, found by address query)",
            net.udp_reach(f1, ml["a"], L, wait=3), ["a"])
    c.check("link f1-a: a -> f1 delivered", net.udp_reach(a, ml["f1"], L, wait=3), ["f1"])
    c.check("link f1-a: 600-byte ping f1 -> a (fragments with a mesh header)",
            f1.ping(rl["a"], count=2, size=600, timeout=3)[1], 2)
    before = net.refused()
    c.check("link f1-a: f1 -> f2 still not delivered", net.udp_reach(f1, rl["f2"], L), [])
    c.check("link f1-a: f2 -> a still not delivered", net.udp_reach(f2, rl["a"], L), [])
    c.check("link f1-a: both refused and counted", net.refused() - before, 2)
    before = net.refused()
    c.check("link f1-a: 600-byte ping f1 -> f2 not answered", f1.ping(rl["f2"], count=1, size=600, timeout=2)[1], 0)
    c.note("frames refused for one 600-byte packet in the mesh-header path (counted per frame there)",
           net.refused() - before)

    # 3. Link f1-f2: the router forwards the frame (no refusal).
    r.need(f"panlink add {pan['f1']} {pan['f2']}")
    before = net.refused()
    got = net.udp_reach(f1, rl["f2"], L)
    c.check("link f1-f2: f1 -> f2 is not refused any more", net.refused() - before, 0)
    c.check("link f1-f2: f1 -> f2 delivered (mesh-header frame sent on f2's PAN)", got, ["f2"])
    c.check("link f1-f2: f2 -> f1 delivered", net.udp_reach(f2, rl["f1"], L), ["f1"])
    c.check("link f1-f2: f1 -> f2 delivered by mesh-local address (f2 answers the address query itself)",
            net.udp_reach(f1, ml["f2"], L, wait=4), ["f2"])
    c.check("link f1-f2: ping f2 -> f1 by mesh-local address", f2.ping(ml["f1"], count=3, timeout=2)[1], 3)
    c.check("link f1-f2: 600-byte ping f1 -> f2 (fragments with a mesh header, both ways)",
            f1.ping(rl["f2"], count=2, size=600, timeout=3)[1], 2)
    c.check("link f1-f2: f2 -> a still not delivered (no link f2-a)", net.udp_reach(f2, rl["a"], L), [])

    # 4. A second router on the main network.
    r.need("panlink clear")
    r2 = net.device("r2", STOCK_FTD)
    r2.need("routerselectionjitter 1")
    c.check("r2 attaches on the router's own PAN", net.attach_main(r2, mode="rdn"))
    c.check("r2 becomes a router", r2.wait_state(("router",), 150), "router")
    r2.udp_listen()
    L["r2"] = r2
    ml["r2"], rl["r2"] = r2.addr("mleid"), r2.addr("rloc")
    time.sleep(5)
    before = net.refused()
    c.check("no links: a -> r2 not delivered", net.udp_reach(a, ml["r2"], L, wait=3), [])
    c.check("no links: r2 -> a not delivered", net.udp_reach(r2, ml["a"], L, wait=3), [])
    c.check("no links: f1 -> r2 (mesh header to another router) not delivered", net.udp_reach(f1, rl["r2"], L), [])
    c.check("no links: only the packet of f1 was refused and counted; the router's address query for a's packet "
            "does not go to the main network, and r2 found no address to send to", net.refused() - before, 1)
    c.check("no links: a -> r2 and r2 -> a by RLOC address not delivered, refused and counted",
            (net.udp_reach(a, rl["r2"], L), net.udp_reach(r2, rl["a"], L), net.refused() - before), ([], [], 3))
    c.check("no links: ff03::1 from r2 reaches the router only", net.udp_reach(r2, "ff03::1", L, wait=3.5), ["router"])
    c.check("no links: ff03::1 from a reaches the router only", net.udp_reach(a, "ff03::1", L, wait=3.5), ["router"])

    r.need(f"panlink add main {pan['a']}")
    c.check("link main-a: a -> r2 delivered at once (the router asks for r2's address again)",
            net.udp_reach(a, ml["r2"], L, wait=3), ["r2"])
    time.sleep(16)  # r2 is a stock device: after its query with no answer it waits 15 s before it asks again
    c.check("link main-a: r2 -> a delivered", net.udp_reach(r2, ml["a"], L, wait=3), ["a"])
    c.check("link main-a: ping a -> r2", a.ping(ml["r2"], count=3, timeout=2)[1], 3)
    c.check("link main-a: ff03::1 from r2 reaches a and the router", net.udp_reach(r2, "ff03::1", L, wait=3.5),
            ["a", "router"])
    c.check("link main-a: ff03::1 from a reaches r2 and the router", net.udp_reach(a, "ff03::1", L, wait=3.5),
            ["r2", "router"])
    c.check("link main-a: f1 -> r2 still not delivered", net.udp_reach(f1, rl["r2"], L), [])

    r.need(f"panlink add main {pan['f1']}")
    c.check("link main-f1: f1 -> r2 delivered (mesh header forwarded to the other router)",
            net.udp_reach(f1, rl["r2"], L), ["r2"])
    before = net.refused()
    got = net.udp_reach(r2, rl["f1"], L)
    c.check("link main-f1: r2 -> f1 is not refused", net.refused() - before, 0)
    c.check("link main-f1: r2 -> f1 delivered (mesh-header frame from the other router, sent on f1's PAN)", got,
            ["f1"])
    c.check("link main-f1: r2 -> f1 delivered by mesh-local address (f1 answers r2's address query)",
            net.udp_reach(r2, ml["f1"], L, wait=4), ["f1"])
    c.check("link main-f1: ping r2 -> f1 and f1 -> r2",
            (r2.ping(rl["f1"], count=3, timeout=2)[1], f1.ping(ml["r2"], count=3, timeout=2)[1]), (3, 3))
    c.check("link main-f1: 600-byte ping r2 -> f1", r2.ping(rl["f1"], count=2, size=600, timeout=3)[1], 2)
    c.check("link main-f1: r2 -> f2 still not delivered (no link main-f2)", net.udp_reach(r2, rl["f2"], L), [])
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
