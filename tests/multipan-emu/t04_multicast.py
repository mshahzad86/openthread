"""Stage 1, multicast: a multicast from a device stays in its network and the networks linked to it.

Devices: a, b (solo, rx-on), g1 and g2 (group 1, rx-on), s and s2 (solo, sleepy), m (on the router's own PAN, the main
network). Two destinations are used:
  ff03::1                  realm-local all nodes: reaches rx-on devices (broadcast copies, one per PAN)
  ff33:40:<prefix>::1      realm-local all Thread nodes: also queued by the router for sleepy children
  ff05::abcd               site-local group that every device joins. A scope larger than realm-local is sent as
                           IPv6-in-IPv6: the outer packet goes to ff03::fc with the MPL option and the router
                           takes the inner packet out for its sleepy children. The network the packet came from
                           must stay with it through both.
The router always receives a multicast of a device (device to router needs no link).
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t04"
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=45, num_pans=8)
c = Checks(run)
rc = 1
try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    devs = {}
    for name, binary, group, mode in [("a", STOCK_FTD, None, "rn"), ("b", STOCK_FTD, None, "rn"),
                                      ("g1", STOCK_FTD, 1, "rn"), ("g2", STOCK_FTD, 1, "rn"),
                                      ("s", STOCK_MTD, None, "-"), ("s2", STOCK_MTD, None, "-")]:
        d = net.device(name, binary)
        if mode == "-":
            d.need("pollperiod 500")
        c.check(f"onboard {name}", net.onboard(d, group=group, mode=mode))
        devs[name] = d
    m = devs["m"] = net.device("m", STOCK_MTD)
    c.check("attach m to the main network (pre-configured, no joining)", net.attach_main(m))

    pan = {n: d.get("panid") for n, d in devs.items()}
    c.note("pan of each device", pan)
    net_of = {n: ("main" if n == "m" else pan[n]) for n in devs}
    sleepy = {"s", "s2"}
    L = dict(devs, router=r)
    for node in L.values():
        node.udp_listen()
    ALL_NODES = "ff03::1"
    ALL_THREAD = r.get("ipmaddr rlatn")
    SITE = "ff05::abcd"
    c.note("realm-local all Thread nodes address", ALL_THREAD)
    for node in L.values():
        node.need(f"ipmaddr add {SITE}")
    time.sleep(6)  # the sleepy children register the group with the router
    ADDRS = ((ALL_NODES, "ff03::1"), (ALL_THREAD, "all Thread nodes"), (SITE, "ff05::abcd (IPv6-in-IPv6)"))

    def expected(src, addr, links):
        if src == "router":  # a multicast of the router itself goes to all networks
            return sorted(n for n in devs if addr != ALL_NODES or n not in sleepy)
        out = {"router"}
        for n in devs:
            if n == src or (n in sleepy and addr == ALL_NODES):
                continue
            if net_of[n] == net_of[src] or frozenset((net_of[n], net_of[src])) in links:
                out.add(n)
        return sorted(out)

    def reach(label, links, sources=("a", "b", "g1", "s", "m")):
        c.check(f"{label}: panlink lists exactly these links", net.links(), links)
        for src in sources:
            for addr, what in ADDRS:
                c.check(f"{label}: {what} from {src}", net.udp_reach(L[src], addr, L, wait=3.5),
                        expected(src, addr, links))

    # 1. No links: a multicast stays in the sender's network.
    reach("no links", set())
    for addr, what in ADDRS:
        c.check(f"no links: {what} from the router reaches every network", net.udp_reach(r, addr, L, wait=3.5),
                expected("router", addr, set()))
    who = devs["a"].ping_who(ALL_NODES, count=2)
    c.check("no links: only the router answers a's ping to ff03::1", len(who), 1)

    # 2. Links a-b and a-s: rx-on and sleepy devices of linked networks are reached; not transitive (b-s closed).
    r.need(f"panlink add {pan['a']} {pan['b']}")
    r.need(f"panlink add {pan['a']} {pan['s']}")
    links = {frozenset((pan["a"], pan["b"])), frozenset((pan["a"], pan["s"]))}
    reach("links a-b, a-s", links)
    who = devs["a"].ping_who(ALL_NODES, count=2)
    c.check("links a-b, a-s: the router and b answer a's ping to ff03::1", len(who), 2)

    # 3. The main network is a network like the others: linked to a and to s2.
    r.need(f"panlink add main {pan['a']}")
    r.need(f"panlink add main {pan['s2']}")
    links |= {frozenset(("main", pan["a"])), frozenset(("main", pan["s2"]))}
    reach("plus main-a, main-s2", links, sources=("a", "b", "s", "s2", "m"))

    # 4. A removed link closes the multicast path again.
    r.need(f"panlink remove {pan['a']} {pan['b']}")
    links -= {frozenset((pan["a"], pan["b"]))}
    reach("a-b removed", links, sources=("a", "b", "m"))

    # 5. All links cleared: back to one network each.
    r.need("panlink clear")
    reach("cleared", set(), sources=("a", "g1", "s", "m"))
    for addr, what in ADDRS:
        c.check(f"cleared: {what} from the router still reaches every network", net.udp_reach(r, addr, L, wait=3.5),
                expected("router", addr, set()))
    c.check("multicasts kept in their scope are not counted as refused packets", net.refused(), 0)
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
