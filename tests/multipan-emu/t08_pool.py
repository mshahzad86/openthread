"""Stage 2, the PAN pool: the router's own PAN is never handed out, and an empty pool makes onboarding fail.

Part 1 (3 pool PANs): a, b and c take the three PANs. A fourth device is then refused, as a solo device, as the first
member of a new group and through a wildcard joiner entry. b leaves; the next device gets b's PAN and not the router's
own PAN, which is the pool's last entry and where the round-robin cursor now stands.
Part 2 (no PAN ID list): Multi-PAN is not in use and a joiner gets the router's own PAN and key, as in stock Thread.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t08"
shutil.rmtree(run, ignore_errors=True)
c = Checks(run)
rc = 1
MAIN = f"0x{MAIN_PAN:04x}"


def pans_in_use(net):
    return sorted(f"0x{row['pan']:04x}" for row in net.child_table().values() if row["pan"])


def not_on_main(node):
    """The device holds neither the router's own PAN ID nor the router's own key."""
    return node.get("panid") != MAIN and node.get("networkkey") != MAIN_KEY


# ---- Part 1 ---------------------------------------------------------------------------------------------------------
net = Net(run + "/part1", port_offset=60, num_pans=3)
try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    devs = {}
    for i, name in enumerate(("a", "b", "c"), start=1):
        d = devs[name] = net.device(name, STOCK_FTD)
        if name == "b":
            d.need("childtimeout 12")  # b leaves later; the router then drops it after 12 s
        c.check(f"onboard {name}", net.onboard(d))
        c.check(f"{name} is on pool PAN 0x{pan_id(i):04x} with that PAN's key",
                (d.get("panid"), d.get("networkkey")), (f"0x{pan_id(i):04x}", pan_key(i)))
    c.check("the three pool PANs are in use, the router's own PAN is not", pans_in_use(net),
            [f"0x{pan_id(i):04x}" for i in (1, 2, 3)])

    # The pool is empty. The joiner table is not full (it holds 4 entries), so NoBufs here is the pool.
    d = devs["d"] = net.device("d", STOCK_FTD)
    mark = r.mark()
    res = net.joiner_add(d)
    c.check("pool empty: `commissioner joiner add` for a solo device fails with NoBufs",
            (res.ok, res.out[-1:]), (False, ["Error 3: NoBufs"]))
    c.check("pool empty: the router logs that no PAN is free",
            bool(r.grep(rf"Multi-PAN: no free PAN for joiner {d.eui64}", mark)))
    c.check("pool empty: no joiner entry was left behind", any(d.eui64 in t for t in r.need("commissioner joiner table")),
            False)
    c.check("pool empty: the device does not join", net.join_once(d), False)
    c.check("pool empty: the device has neither the router's PAN ID nor the router's key", not_on_main(d))

    mark = r.mark()
    res = net.joiner_add(d, group=9)
    c.check("pool empty: first member of a new group fails with NoBufs", (res.ok, res.out[-1:]),
            (False, ["Error 3: NoBufs"]))
    c.check("pool empty: the router logs that no PAN is free for the group",
            bool(r.grep(r"Multi-PAN: no free PAN for group 9", mark)))
    c.check("pool empty: the grouped device does not join", net.join_once(d), False)
    r.need(f"commissioner group remove {d.eui64}")

    # A wildcard joiner entry has no PAN until a device asks; the PAN is then taken from the pool.
    mark = r.mark()
    c.check("pool empty: a wildcard joiner entry can be added", r.cmd(f"commissioner joiner add * {PSKD}").ok)
    c.check("pool empty: a device does not join through the wildcard entry", net.join_once(d), False)
    c.check("pool empty: the router logs that the pool is exhausted",
            bool(r.grep(r"PAN pool exhausted, no PAN for the next joiner", mark)))
    c.check("pool empty: the device still has neither the router's PAN ID nor the router's key", not_on_main(d))
    r.need("commissioner joiner remove *")
    c.check("pool empty: no child is on the router's own PAN", MAIN in pans_in_use(net), False)

    # b leaves. Its PAN is free again; the cursor of the pool stands on the router's own PAN.
    devs["b"].need("thread stop")
    devs["b"].need("ifconfig down")
    c.check("b is dropped from the child table after its timeout", net.wait_child_gone(devs["b"], 60))
    c.check("d is onboarded now", net.onboard(d))
    c.check("d got b's old PAN 0x1002 and its key, not the router's own PAN",
            (d.get("panid"), d.get("networkkey")), (f"0x{pan_id(2):04x}", pan_key(2)))
    c.check("the router's own PAN is still not in use", pans_in_use(net), [f"0x{pan_id(i):04x}" for i in (1, 2, 3)])

    e = devs["e"] = net.device("e", STOCK_FTD)
    time.sleep(22)  # let the joiner entries of the devices that joined expire, so the table is not the reason
    res = net.joiner_add(e)
    c.check("pool empty again: the next device is refused with NoBufs", (res.ok, res.out[-1:]),
            (False, ["Error 3: NoBufs"]))
    c.check("the devices that are attached still reach the router",
            [devs[n].ping(r.addr("mleid"), count=2)[1] for n in ("a", "c", "d")], [2, 2, 2])
finally:
    net.stop()

# ---- Part 2 ---------------------------------------------------------------------------------------------------------
net = Net(run + "/part2", port_offset=61, num_pans=0)
try:
    r = net.start_router()
    x = net.device("x", STOCK_FTD)
    c.check("no PAN ID list: a device is onboarded", net.onboard(x))
    c.check("no PAN ID list: it is on the router's own PAN with the router's key, as in stock Thread",
            (x.get("panid"), x.get("networkkey")), (MAIN, MAIN_KEY))
    c.check("no PAN ID list: it reaches the router", x.ping(r.addr("mleid"), count=2)[1], 2)
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
