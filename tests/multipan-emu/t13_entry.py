"""Stage 2, a child entry does not pass from one network to another, and a pool network cannot act as a router.

Part 1. An extended address is a number a device gives itself. v is a solo device with a link to w. x, on another
network, sets v's extended address with the standard `extaddr` command and attaches. x must get a child entry of its
own: nothing of v's entry (its RLOC16, its registered addresses) stays with it and v's link is not x's. v then attaches
again and gets its own entry back.

Part 2. p is a solo full Thread device on a pool PAN. With two standard commands it makes itself the leader of a
partition of its own with the highest weight and advertises it with the key of its PAN. A router takes that from any
holder of its key and tries to join the better partition; this router must ignore it.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t13"
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=70, num_pans=8)
c = Checks(run)
rc = 1
A = "fd00:9:0:0:0:0:0:5"


def row_of(ext):
    return net.child_table().get(ext)


def addrs_of(rloc16):
    return sorted(line.split(": ")[1] for line in net.router.need("childip") if line.startswith(rloc16 + ":"))


try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    devs = {}
    for name in ("v", "x", "w"):
        d = devs[name] = net.device(name, STOCK_MTD)
        d.need("childtimeout 20")  # the router drops a silent device after 20 s
        c.check(f"onboard {name}", net.onboard(d))
    v, x, w = (devs[n] for n in ("v", "x", "w"))
    pan = {n: d.get("panid") for n, d in devs.items()}
    c.note("pan of each device", pan)
    L = dict(devs, router=r)
    for node in L.values():
        node.udp_listen()
    ml = {n: d.addr("mleid") for n, d in L.items()}
    r16 = {n: d.get("rloc16") for n, d in devs.items()}
    ext = {n: d.get("extaddr") for n, d in devs.items()}
    r.need(f"panlink add {pan['v']} {pan['w']}")
    v.need(f"ipaddr add {A}")
    time.sleep(4)
    c.check("before: v's entry is on v's PAN and holds v's two addresses",
            (row_of(ext["v"])["pan"], addrs_of(r16["v"])), (int(pan["v"], 16), sorted([A, ml["v"]])))
    c.check("before: w reaches v (link v-w)", net.udp_reach(w, ml["v"], L, wait=2), ["v"])

    # ---- Part 1: x attaches on its own network with v's extended address -------------------------------------------
    v.need("thread stop")  # v goes silent; its entry stays valid for up to 20 s
    x.need("thread stop")
    x.need("ifconfig down")
    x.need(f"extaddr {ext['v']}")
    x.need("ifconfig up")
    mark = r.mark()
    x.need("thread start")
    c.check("x attaches on its own network with v's extended address", x.wait_state(("child",), 60), "child")
    row = row_of(ext["v"])
    xr16 = x.get("rloc16")
    c.check("the child entry with that extended address is on x's PAN", row and row["pan"], int(pan["x"], 16))
    c.check("the router removed v's entry when x asked to attach",
            bool(r.grep(rf"Parent Request on PAN {pan['x']} from {ext['v']}, a child on PAN {pan['v']}: old entry "
                        "removed", mark)))
    c.check("x has an RLOC16 of its own, not v's", xr16 not in (r16["v"], r16["x"]) and row["rloc16"] == "0x" + xr16)
    c.check("x's entry holds x's address only, none of v's", addrs_of(xr16), [x.addr("mleid")])
    c.check("nobody holds v's addresses now", [addrs_of(r16["v"]), net.udp_reach(w, ml["v"], L, wait=2)], [[], []])
    before = net.refused()
    c.check("v's link is not x's: w -> x and x -> w are not delivered",
            (net.udp_reach(w, x.addr("mleid"), L, wait=2), net.udp_reach(x, ml["w"], L, wait=2)), ([], []))
    c.check("both packets were refused for lack of a link", net.refused() - before, 2)
    c.check("x reaches the router", x.ping(ml["router"], count=2)[1], 2)

    # v comes back. It first asks its parent to take it back as it was (Child Update Request), in the name of an
    # entry that is on x's network now; then it attaches from scratch.
    mark = r.mark()
    x.need("thread stop")
    x.need("ifconfig down")
    v.need("thread start")
    c.check("v attaches again", v.wait_state(("child",), 90), "child")
    time.sleep(4)
    row = row_of(ext["v"])
    c.check("v has an entry of its own again, on v's PAN", row and row["pan"], int(pan["v"], 16))
    c.check("v's entry holds v's addresses again", addrs_of(v.get("rloc16")), sorted([A, ml["v"]]))
    c.check("w reaches v again", net.udp_reach(w, ml["v"], L, wait=2), ["v"])

    # x starts again and takes the entry once more; this time v keeps running and does not know. v's next keep-alive
    # (a Child Update Request, within 20 s) comes on v's PAN in the name of an entry that is on x's PAN now. It must
    # be dropped and change nothing in that entry.
    mark = r.mark()
    x.need("ifconfig up")
    x.need("thread start")
    c.check("x attaches again", x.wait_state(("child",), 60), "child")
    c.check("v's keep-alive, on v's PAN in the name of the entry on x's PAN, is dropped",
            bool(r.wait_for(rf"MLE message on PAN {pan['v']} in the name of {ext['v']} on PAN {pan['x']} dropped", 30,
                            since=mark)))
    c.check("x's entry is untouched: x still reaches the router", x.ping(ml["router"], count=2)[1], 2)
    x.need("thread stop")
    x.need("ifconfig down")
    deadline = time.time() + 120  # v gets no answer to its keep-alives, detaches and attaches once more
    while time.time() < deadline and v.ping(ml["router"], count=1, timeout=2)[1] != 1:
        time.sleep(2)
    c.check("v is attached on its own PAN and reaches the router",
            (v.get("state"), (row_of(ext["v"]) or {}).get("pan"), v.ping(ml["router"], count=2)[1]),
            ("child", int(pan["v"], 16), 2))

    # ---- Part 2: a device on a pool PAN makes itself leader ---------------------------------------------------------
    p = net.device("p", STOCK_FTD)
    c.check("onboard p as a full Thread device child", net.onboard(p, mode="rdn"))
    ppan = p.get("panid")
    b = net.device("b", STOCK_MTD)
    mark = r.mark()
    p.need("leaderweight 255")
    p.cmd("state leader")
    c.check("p is the leader of a partition of its own, on its PAN", p.wait_state(("leader",), 20), "leader")
    time.sleep(45)  # a leader advertises every few seconds at first
    c.check("the router drops p's advertisements (MLE command 4)",
            bool(r.grep(rf"MLE command 4 from pool PAN {ppan} dropped, not a message of a child", mark)))
    c.check("the router does not see another partition and never tries to attach to it",
            r.grep(r"Different partition|Attach attempt|AttachState", mark), [])
    c.check("the router is still the leader", r.get("state"), "leader")
    c.check("the other devices still reach the router",
            (v.ping(ml["router"], count=2)[1], w.ping(ml["router"], count=2)[1]), (2, 2))
    c.check("a new device is onboarded while p advertises", net.onboard(b, budget=90))
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
