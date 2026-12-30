"""Stage 3: a joiner entry that names no EUI-64 is refused while a PAN ID list exists.

Such an entry (the wildcard `*`, or a discerner) cannot be bound to one PAN when it is added. Its joiner would be
entrusted with the key of the PAN its frames came in on, and the joiner writes that PAN ID itself.

Part 1 (3 pool PANs): `commissioner joiner add *` and a discerner entry are refused with NotCapable; a device with no
entry of its own does not join; an entry by EUI-64 works as before.
Part 2 (no PAN ID list at first): the wildcard entry is accepted and a device joins through it on the router's own
PAN, as in stock Thread. Then a PAN ID list is committed. The entry is still in the table, but the router no longer
starts a session for it; it can be removed.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t14"
shutil.rmtree(run, ignore_errors=True)
c = Checks(run)
rc = 1
MAIN = f"0x{MAIN_PAN:04x}"
REFUSED = r"Multi-PAN: joiner entry without an EUI-64 refused"
NOT_STARTED = r"Multi-PAN: joiner entry is bound to no PAN, session not started"


def joiner_table(r):
    """The ID column of `commissioner joiner table`."""
    return [t.split("|")[1].strip() for t in r.need("commissioner joiner table") if t.startswith("|")][1:]


def pans_in_use(net):
    return sorted(f"0x{row['pan']:04x}" for row in net.child_table().values() if row["pan"])


def holds_no_key(node):
    """The device was given no key of this network. (The PAN ID it shows is the one of the last Discovery Response it
    heard, which is sent in clear and is no secret.)"""
    return node.get("networkkey") not in [MAIN_KEY] + [pan_key(i) for i in range(1, 9)]


# ---- Part 1 ---------------------------------------------------------------------------------------------------------
net = Net(run + "/part1", port_offset=72, num_pans=3)
try:
    r = net.start_router()
    c.note("router_version", r.get("version"))

    mark = r.mark()
    res = r.cmd(f"commissioner joiner add * {PSKD}")
    c.check("PAN ID list: `commissioner joiner add *` fails with NotCapable", (res.ok, res.out[-1:]),
            (False, ["Error 27: NotCapable"]))
    c.check("PAN ID list: the router logs the refusal", bool(r.grep(REFUSED, mark)))
    c.check("PAN ID list: no wildcard entry is in the joiner table", joiner_table(r), [])

    mark = r.mark()
    res = r.cmd(f"commissioner joiner add 0xabc/12 {PSKD}")
    c.check("PAN ID list: a discerner entry fails with NotCapable", (res.ok, res.out[-1:]),
            (False, ["Error 27: NotCapable"]))
    c.check("PAN ID list: the router logs that refusal too", bool(r.grep(REFUSED, mark)))
    c.check("PAN ID list: no discerner entry is in the joiner table", joiner_table(r), [])

    a = net.device("a", STOCK_FTD)
    c.check("PAN ID list: a device with no entry of its own does not join", net.join_once(a), False)
    c.check("PAN ID list: that device was given no key of this network", holds_no_key(a))
    c.check("PAN ID list: no PAN is in use", pans_in_use(net), [])

    b = net.device("b", STOCK_FTD)
    c.check("PAN ID list: a device with an entry by EUI-64 is onboarded", net.onboard(b))
    c.check("PAN ID list: it is on pool PAN 0x1001 with that PAN's key", (b.get("panid"), b.get("networkkey")),
            (f"0x{pan_id(1):04x}", pan_key(1)))
    c.check("PAN ID list: it reaches the router", b.ping(r.addr("mleid"), count=2)[1], 2)
    c.check("PAN ID list: the first device still does not join", net.join_once(a), False)
    res = r.cmd("commissioner joiner remove *")
    c.check("PAN ID list: there is no wildcard entry to remove", (res.ok, res.out[-1:]), (False, ["Error 23: NotFound"]))
finally:
    net.stop()

# ---- Part 2 ---------------------------------------------------------------------------------------------------------
net = Net(run + "/part2", port_offset=73, num_pans=0)
try:
    r = net.start_router()
    c.check("no PAN ID list: `commissioner joiner add *` is accepted, as in stock Thread",
            r.cmd(f"commissioner joiner add * {PSKD}").ok)
    c.check("no PAN ID list: the wildcard entry is in the joiner table", joiner_table(r), ["*"])
    x = net.device("x", STOCK_FTD)
    c.check("no PAN ID list: a device joins through the wildcard entry", net.join_once(x))
    x.need("thread start")
    c.check("no PAN ID list: it attaches", x.wait_state(("child",), 60), "child")
    c.check("no PAN ID list: it is on the router's own PAN with the router's key", (x.get("panid"), x.get("networkkey")),
            (MAIN, MAIN_KEY))

    # A PAN ID list is committed on the running router. The wildcard entry was added before and is still there.
    for line in ("dataset init active", "dataset panids " + " ".join(f"0x{pan_id(i):04x}" for i in (1, 2, 3)),
                 "dataset pankeys " + " ".join(pan_key(i) for i in (1, 2, 3)), "dataset activetimestamp 10",
                 "dataset commit active"):
        r.need(line)
    time.sleep(3)
    c.check("list committed: the router has the three pool PANs", r.need("dataset panids"),
            [f"0x{pan_id(i):04x}" for i in (1, 2, 3)])
    c.check("list committed: the old wildcard entry is still in the joiner table", joiner_table(r), ["*"])
    y = net.device("y", STOCK_FTD)
    mark = r.mark()
    c.check("list committed: a device does not join through the old wildcard entry", net.join_once(y), False)
    c.check("list committed: the router logs that it starts no session for that entry", bool(r.grep(NOT_STARTED, mark)))
    c.check("list committed: that device was given no key of this network", holds_no_key(y))
    c.check("list committed: no pool PAN is in use", [p for p in pans_in_use(net) if p != MAIN], [])
    res = r.cmd(f"commissioner joiner add * {PSKD}")
    c.check("list committed: adding the wildcard entry again fails with NotCapable", (res.ok, res.out[-1:]),
            (False, ["Error 27: NotCapable"]))
    c.check("list committed: the old wildcard entry can be removed", r.cmd("commissioner joiner remove *").ok)
    c.check("list committed: the joiner table is empty", joiner_table(r), [])
    z = net.device("z", STOCK_FTD)
    c.check("list committed: a device with an entry by EUI-64 is onboarded", net.onboard(z))
    c.check("list committed: it is on a pool PAN with that PAN's key, not on the router's own",
            (z.get("panid"), z.get("networkkey")) in [(f"0x{pan_id(i):04x}", pan_key(i)) for i in (1, 2, 3)])
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
