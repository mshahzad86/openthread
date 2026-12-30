"""Stage 2, a device cannot take over an address that a device of another network holds.

A minimal device registers its addresses with its parent, the router. In stock Thread the last registration of an
address wins, which is right for one network: a device that comes back with a new extended address gets its address
back. Between networks the first holder keeps it. The router's `childip` command shows who holds an address.

v and x are solo minimal devices on two pool PANs; w is linked to v. g1 and g2 are one group. x tries to take v's
addresses with the standard `ipaddr add` command.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t12"
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=68, num_pans=8)
c = Checks(run)
rc = 1
A, B = "fd00:9:0:0:0:0:0:5", "fd00:9:0:0:0:0:0:6"  # addresses outside the mesh-local prefix


def holders(addr):
    """RLOC16s of the children that hold `addr`, from the router's `childip`."""
    return sorted(line.split(":")[0] for line in net.router.need("childip") if line.endswith(": " + addr))


try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    devs = {}
    for name, group in (("v", None), ("x", None), ("w", None), ("g1", 3), ("g2", 3)):
        d = devs[name] = net.device(name, STOCK_MTD)
        c.check(f"onboard {name}", net.onboard(d, group=group))
    v, x, w, g1, g2 = (devs[n] for n in ("v", "x", "w", "g1", "g2"))
    pan = {n: d.get("panid") for n, d in devs.items()}
    c.note("pan of each device", pan)
    L = dict(devs, router=r)
    for node in L.values():
        node.udp_listen()
    ml = {n: d.addr("mleid") for n, d in L.items()}
    r16 = {n: d.get("rloc16") for n, d in L.items()}
    r.need(f"panlink add {pan['v']} {pan['w']}")
    REFUSED = r"child 0x{} may not register {}, held on another network"

    # 1. v's mesh-local address.
    c.check("v holds its mesh-local address", holders(ml["v"]), [r16["v"]])
    mark = r.mark()
    x.need(f"ipaddr add {ml['v']}")
    time.sleep(4)  # x tells its parent
    c.check("x adds v's mesh-local address: the router refuses the registration",
            bool(r.grep(REFUSED.format(r16["x"], ml["v"]), mark)))
    c.check("v still holds its mesh-local address, x does not", holders(ml["v"]), [r16["v"]])
    c.check("w, which is linked to v, still reaches v at that address", net.udp_reach(w, ml["v"], L, wait=2), ["v"])
    c.check("v still sends from that address", v.ping(ml["router"], count=2, src=ml["v"])[1], 2)
    c.check("x gets no reply when it sends from that address", x.ping(ml["router"], count=2, src=ml["v"])[1], 0)
    x.need(f"ipaddr del {ml['v']}")

    # 2. An address outside the mesh-local prefix.
    v.need(f"ipaddr add {A}")
    time.sleep(4)
    c.check("v registers a second address", holders(A), [r16["v"]])
    mark = r.mark()
    x.need(f"ipaddr add {A}")
    time.sleep(4)
    c.check("x adds the same address: the router refuses the registration",
            bool(r.grep(REFUSED.format(r16["x"], A), mark)))
    c.check("v still holds the second address, x does not", holders(A), [r16["v"]])
    c.check("x keeps the address it had before", holders(ml["x"]), [r16["x"]])

    # 3. The first holder gives the address up: it is free.
    v.need(f"ipaddr del {A}")
    time.sleep(4)
    x.need(f"ipaddr del {A}")
    time.sleep(2)
    mark = r.mark()
    x.need(f"ipaddr add {A}")
    time.sleep(4)
    c.check("after v has given the address up, x can register it", (holders(A), bool(r.grep("may not register", mark))),
            ([r16["x"]], False))
    x.need(f"ipaddr del {A}")

    # 4. The router's own address.
    mark = r.mark()
    x.need(f"ipaddr add {ml['router']}")
    time.sleep(4)
    c.check("x adds the router's mesh-local address: the router refuses the registration",
            bool(r.grep(REFUSED.format(r16["x"], ml["router"]), mark)))
    c.check("v still reaches the router at that address", v.ping(ml["router"], count=2)[1], 2)
    x.need(f"ipaddr del {ml['router']}")

    # 5. Inside one network nothing changed: the last registration wins, as in stock Thread.
    g1.need(f"ipaddr add {B}")
    time.sleep(4)
    c.check("g1 registers an address", holders(B), [r16["g1"]])
    mark = r.mark()
    g2.need(f"ipaddr add {B}")
    time.sleep(4)
    c.check("g2, of the same group, registers it too: it moves to g2 and nothing is refused",
            (holders(B), bool(r.grep("may not register", mark))), ([r16["g2"]], False))

    # 6. Every device still works with its own addresses.
    c.check("all five devices reach the router from their mesh-local addresses",
            [d.ping(ml["router"], count=2, src=ml[n])[1] for n, d in devs.items()], [2] * 5)
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
