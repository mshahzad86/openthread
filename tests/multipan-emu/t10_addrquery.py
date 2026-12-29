"""Stage 2, address queries follow the links.

A full Thread device asks the mesh where an address is (Address Query) before it sends to it. The router answers for
its minimal children; a full-Thread-device child answers for itself (t06_mesh.py has that case). The router must answer
only when the network of the asker is the network of the target or is linked to it. The asker's address cache (`eidcache`) shows whether it got
an answer.

f1 and f2 are solo full-Thread-device children (mode rdn), a and b are solo minimal devices, all on pool PANs. r2 is a
stock router on the router's own PAN (the main network), started after the joining is done.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t10"
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=64, num_pans=8)
c = Checks(run)
rc = 1


def knows(node, addr):
    """The RLOC16 the node's address cache holds for `addr`, or None."""
    for line in node.cmd("eidcache").out:
        cells = line.split()
        if cells and cells[0] == addr and len(cells) > 1 and cells[1] != "fffe":
            return cells[1]
    return None


def ask(node, addr, listeners, wait=4):
    """Make `node` look for `addr` by sending it a datagram. Returns (RLOC16 it learned or None, who received it)."""
    got = net.udp_reach(node, addr, listeners, wait=wait)
    return knows(node, addr), got


try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    devs = {}
    for name in ("f1", "f2"):
        d = devs[name] = net.device(name, STOCK_FTD)
        d.need("routereligible disable")
        c.check(f"onboard {name} as a full Thread device child", net.onboard(d, mode="rdn"))
    for name in ("a", "b"):
        d = devs[name] = net.device(name, STOCK_MTD)
        c.check(f"onboard {name} (minimal device)", net.onboard(d, mode="rn"))
    f1, f2, a, b = (devs[n] for n in ("f1", "f2", "a", "b"))
    pan = {n: d.get("panid") for n, d in devs.items()}
    c.note("pan of each device", pan)
    r2 = net.device("r2", STOCK_FTD)
    r2.need("routerselectionjitter 1")
    c.check("r2 attaches on the router's own PAN", net.attach_main(r2, mode="rdn"))
    c.check("r2 becomes a router", r2.wait_state(("router",), 150), "router")
    L = dict(devs, router=r, r2=r2)
    for node in L.values():
        node.udp_listen()
    ml = {n: d.addr("mleid") for n, d in L.items()}
    r16 = {n: d.get("rloc16") for n, d in L.items()}
    nobody = f"{MLP}:1234:5678:9abc:def0"  # an address that no device has
    time.sleep(5)

    # 1. No links: the router answers no query for a child of another network.
    mark = r.mark()
    c.check("no links: f1 gets no answer for a's address, a receives nothing", ask(f1, ml["a"], L), (None, []))
    c.check("no links: the router logs that it did not answer",
            bool(r.grep(rf"AddrQuery from PAN {pan['f1']} for a child on PAN {pan['a']} not answered, no link",
                        mark)))
    c.check("no links: f1 gets no answer for an address that does not exist either", ask(f1, nobody, L), (None, []))
    c.check("no links: f1 gets no answer for f2's address (f2 never hears the query)", ask(f1, ml["f2"], L),
            (None, []))
    mark = r.mark()
    c.check("no links: r2 on the main network gets no answer for a's address", ask(r2, ml["a"], L), (None, []))
    c.check("no links: the router logs that it did not answer the main network",
            bool(r.grep(rf"AddrQuery from PAN 0x{MAIN_PAN:04x} for a child on PAN {pan['a']} not answered", mark)))
    c.check("no links: f1 finds the router's own address and the router answers a ping",
            (f1.ping(ml["router"], count=3)[1], knows(f1, ml["router"])), (3, r16["router"]))
    c.check("no links: r2 finds the router's own address", r2.ping(ml["router"], count=3)[1], 3)

    # 2. Link f1-a: f1 is answered for a, and for nothing else.
    r.need(f"panlink add {pan['f1']} {pan['a']}")
    c.check("link f1-a: f1 gets the answer for a's address (a is at its parent, the router) and a receives the datagram",
            ask(f1, ml["a"], L), (r16["router"], ["a"]))
    c.check("link f1-a: f1 still gets no answer for b's address", ask(f1, ml["b"], L), (None, []))
    c.check("link f1-a: f2 gets no answer for a's address", ask(f2, ml["a"], L), (None, []))
    c.check("link f1-a: r2 still gets no answer for a's address", ask(r2, ml["a"], L), (None, []))

    # 3. Link main-b: the main network is answered for b only.
    r.need(f"panlink add main {pan['b']}")
    c.check("link main-b: r2 gets the answer for b's address and b receives the datagram", ask(r2, ml["b"], L),
            (r16["router"], ["b"]))
    c.check("link main-b: r2 still gets no answer for a's address", ask(r2, ml["a"], L), (None, []))
    c.check("link main-b: f2 gets no answer for b's address", ask(f2, ml["b"], L), (None, []))

    # 4. Inside a network nothing changed: a minimal device needs no query, its parent forwards.
    c.check("a reaches the router", a.ping(ml["router"], count=2)[1], 2)
    c.check("link f1-a: a reaches f1 (the router finds f1 by a query of its own)",
            net.udp_reach(a, ml["f1"], L, wait=4), ["f1"])
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
