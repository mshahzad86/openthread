"""Stage 1, life of a link: links survive a router restart and vanish when their PAN stops being that network.

Part 1 (8 pool PANs): a, x, the group g1+g2, b (in this order, so x's PAN is in the middle of the PAN ID list) and m on
the main network. Restart, then x's PAN is revoked, then the PAN is listed again, then the group is deleted.
Part 2 (2 pool PANs): a PAN whose device has left is handed to a new device and must come without links.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t05"
shutil.rmtree(run, ignore_errors=True)
c = Checks(run)
rc = 1


def restart_router(net):
    r = net.router.restart()
    r.need("version")
    r.cmd("log level 4")
    links_before_start = net.links()  # read from settings, before the Thread interface is even up
    r.need("ifconfig up")
    r.need("thread start")
    state = r.wait_state(("leader",), 150)
    r.cmd("commissioner start")
    return links_before_start, state


def wait_children(net, nodes, addr, budget=120):
    """Wait until the router can ping every node again (children re-synchronise after a router restart)."""
    deadline = time.time() + budget
    left = set(nodes)
    while left and time.time() < deadline:
        for n in sorted(left):
            if net.router.ping(addr[n], count=1, timeout=2.0)[1] == 1:
                left.discard(n)
    return sorted(left)


def set_pan_list(r, indices, timestamp):
    for line in ("dataset init active", "dataset panids " + " ".join(f"0x{pan_id(i):04x}" for i in indices),
                 "dataset pankeys " + " ".join(pan_key(i) for i in indices), f"dataset activetimestamp {timestamp}",
                 "dataset commit active"):
        r.need(line)


# ---- Part 1 ---------------------------------------------------------------------------------------------------------
net = Net(run + "/part1", port_offset=50, num_pans=8)
try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    devs = {}
    for name, group in [("a", None), ("x", None), ("g1", 1), ("g2", 1), ("b", None)]:
        d = net.device(name, STOCK_FTD)
        c.check(f"onboard {name}", net.onboard(d, group=group, mode="rn"))
        devs[name] = d
    m = devs["m"] = net.device("m", STOCK_MTD)
    c.check("attach m to the main network", net.attach_main(m))
    pan = {n: d.get("panid") for n, d in devs.items()}
    c.note("pan of each device", pan)
    c.check("x's PAN is the second of the list, before the group's and b's", (pan["a"], pan["x"], pan["g1"], pan["b"]),
            ("0x1001", "0x1002", "0x1003", "0x1004"))
    ml = {n: d.addr("mleid") for n, d in devs.items()}
    L = dict(devs, router=r)
    for node in L.values():
        node.udp_listen()

    for cmd in (f"panlink add {pan['a']} {pan['b']}", "panlink add main group 1", f"panlink add {pan['a']} {pan['x']}",
                f"panlink add {pan['x']} group 1"):
        r.need(cmd)
    ab, mg = frozenset((pan["a"], pan["b"])), frozenset(("main", pan["g1"]))
    ax, xg = frozenset((pan["a"], pan["x"])), frozenset((pan["x"], pan["g1"]))
    c.check("four links set", net.links(), {ab, mg, ax, xg})

    probe = [("a", "b"), ("b", "a"), ("m", "g1"), ("g2", "m"), ("a", "g1"), ("g1", "a"), ("b", "m"), ("b", "g1")]
    open_pairs = {
        ("a", "b"): ["b"],
        ("b", "a"): ["a"],
        ("m", "g1"): ["g1"],
        ("g2", "m"): ["m"],
        ("a", "g1"): [],
        ("g1", "a"): [],
        ("b", "m"): [],
        ("b", "g1"): []
    }
    c.check("before restart: a-b and main-group open, a-group, b-main and b-group closed",
            net.udp_matrix(probe, ml, L), open_pairs)

    # 1. Router restart.
    links_at_boot, state = restart_router(net)
    c.check("after restart: the four links are back before the Thread interface is up", links_at_boot,
            {ab, mg, ax, xg})
    c.check("after restart: router is leader again", state, "leader")
    c.check("after restart: all children reachable again", wait_children(net, devs, ml), [])
    c.check("after restart: same pairs open and closed", net.udp_matrix(probe, ml, L), open_pairs)
    c.check("after restart: a <-> x still open", net.udp_matrix([("a", "x"), ("x", "a")], ml, L), {
        ("a", "x"): ["x"],
        ("x", "a"): ["a"]
    })

    # 2. x's PAN is revoked (removed from the PAN ID list). The PANs after it move up one position.
    xext = devs["x"].get("extaddr")
    mark = r.mark()
    set_pan_list(r, [i for i in range(1, 9) if pan_id(i) != int(pan["x"], 16)], timestamp=2)
    time.sleep(2)
    c.check("revocation: x is gone from the child table", xext in net.child_table(), False)
    c.check("revocation: both links of x's PAN are gone, the other two stay", net.links(), {ab, mg})
    c.check("revocation: router logs the removal of the links",
            len(r.grep(rf"link between PAN .* and PAN .* removed, a PAN left the PAN ID list", mark)), 2)
    time.sleep(8)  # the other children fetch the new dataset
    c.check("revocation: other children still reachable", wait_children(net, [n for n in devs if n != "x"], ml), [])
    c.check("revocation: links followed their PANs to the new positions (same pairs open and closed)",
            net.udp_matrix(probe, ml, L), open_pairs)

    # 3. The state after the revocation is what a restart brings back.
    links_at_boot, state = restart_router(net)
    c.check("restart after revocation: the two links are back, x's are not", links_at_boot, {ab, mg})
    c.check("restart after revocation: children reachable", wait_children(net, [n for n in devs if n != "x"], ml), [])
    c.check("restart after revocation: same pairs open and closed", net.udp_matrix(probe, ml, L), open_pairs)

    # 4. The revoked PAN is put back in the list: it has no links.
    set_pan_list(r, [i for i in range(1, 9) if pan_id(i) != int(pan["x"], 16)] + [int(pan["x"], 16) - 0x1000],
                 timestamp=3)
    time.sleep(2)
    c.check("PAN listed again: it comes back without links", net.links(), {ab, mg})
    c.check("PAN listed again: a link can be added to it",
            r.cmd(f"panlink add {pan['x']} main").ok and net.links() == {ab, mg, frozenset((pan["x"], "main"))})
    r.need(f"panlink remove {pan['x']} main")

    # 5. The group is deleted: its links go.
    r.need(f"panlink add {pan['a']} group 1")
    c.check("group has two links", net.links(), {ab, mg, frozenset((pan["a"], pan["g1"]))})
    c.check("commissioner group delete 1", r.cmd("commissioner group delete 1").ok)
    c.check("group deleted: its links are gone, a-b stays", net.links(), {ab})
finally:
    net.stop()

# ---- Part 2 ---------------------------------------------------------------------------------------------------------
net = Net(run + "/part2", port_offset=55, num_pans=2)
try:
    r = net.start_router()
    a = net.device("a", STOCK_FTD)
    c.check("part 2: onboard a", net.onboard(a, mode="rn"))
    b = net.device("b", STOCK_FTD)
    b.need("childtimeout 12")
    c.check("part 2: onboard b (child timeout 12 s)", net.onboard(b, mode="rn"))
    m = net.device("m", STOCK_MTD)
    c.check("part 2: attach m to the main network (so the router's PAN is in use)", net.attach_main(m))
    pa, pb = a.get("panid"), b.get("panid")
    c.check("part 2: a and b hold the two pool PANs", (pa, pb), ("0x1001", "0x1002"))
    r.need(f"panlink add {pa} {pb}")
    r.need(f"panlink add main {pb}")
    L = {"a": a, "b": b, "m": m, "router": r}
    for node in L.values():
        node.udp_listen()
    ml = {n: d.addr("mleid") for n, d in L.items()}
    c.check("part 2: a <-> b and b <-> m open", net.udp_matrix([("a", "b"), ("b", "a"), ("b", "m"), ("m", "b")], ml,
                                                               L), {
                                                                   ("a", "b"): ["b"],
                                                                   ("b", "a"): ["a"],
                                                                   ("b", "m"): ["m"],
                                                                   ("m", "b"): ["b"]
                                                               })
    bext = b.get("extaddr")
    b.stop()
    deadline = time.time() + 60
    while time.time() < deadline and bext in net.child_table():
        time.sleep(1)
    c.check("part 2: b left and its child entry timed out", bext in net.child_table(), False)
    c.check("part 2: the links of b's PAN are still there while the PAN is not in use", net.links(),
            {frozenset((pa, pb)), frozenset(("main", pb))})
    time.sleep(25)  # b's joiner entry is freed about 20 s after it finished joining
    d = net.device("d", STOCK_FTD)
    c.check("part 2: onboard d", net.onboard(d, mode="rn"))
    c.check("part 2: d was handed b's old PAN", d.get("panid"), pb)
    c.check("part 2: the PAN came without links", net.links(), set())
    L = {"a": a, "d": d, "m": m, "router": r}
    d.udp_listen()
    ml["d"] = d.addr("mleid")
    c.check("part 2: d reaches neither a nor m, and they do not reach d",
            net.udp_matrix([("d", "a"), ("a", "d"), ("d", "m"), ("m", "d")], ml, L), {
                ("d", "a"): [],
                ("a", "d"): [],
                ("d", "m"): [],
                ("m", "d"): []
            })
    c.check("part 2: d reaches the router", d.ping(r.addr("mleid"), count=3)[1], 3)
finally:
    net.stop()
rc = c.finish()
sys.exit(rc)
