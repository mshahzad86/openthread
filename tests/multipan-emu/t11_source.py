"""Stage 2, a device cannot send in the name of a device of another network.

The router knows who sent a frame from the key that secured it. It drops a packet whose IPv6 source address is not an
address of that sender, so no reply, from the router or from any other device, goes to the device whose address was
used. The test uses stock devices and standard commands only: a device adds the address of another device to its own
interface (`ipaddr add`) and pings from it (`ping -I`).

Devices, each a solo network on a pool PAN: v (minimal) and vf (full Thread device child) are the devices whose
addresses are used; x (minimal) and xf (full Thread device child) use them; z is linked to both x and v.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t11"
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=66, num_pans=8)
c = Checks(run)
rc = 1
DROP = r"dropped, source {} not its own"

try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    devs = {}
    for name, binary, mode in (("v", STOCK_MTD, "rn"), ("vf", STOCK_FTD, "rdn"), ("x", STOCK_MTD, "rn"),
                               ("xf", STOCK_FTD, "rdn"), ("z", STOCK_MTD, "rn")):
        d = devs[name] = net.device(name, binary)
        if mode == "rdn":
            d.need("routereligible disable")
        c.check(f"onboard {name} (mode {mode})", net.onboard(d, mode=mode))
    v, vf, x, xf, z = (devs[n] for n in ("v", "vf", "x", "xf", "z"))
    pan = {n: d.get("panid") for n, d in devs.items()}
    c.note("pan of each device", pan)
    L = dict(devs, router=r)
    for node in L.values():
        node.udp_listen()
    ml = {n: d.addr("mleid") for n, d in L.items()}
    rl = {n: d.addr("rloc") for n, d in L.items()}
    r.need(f"panlink add {pan['x']} {pan['z']}")
    r.need(f"panlink add {pan['v']} {pan['z']}")
    spare = f"{MLP}:aaaa:bbbb:cccc:dddd"  # an address that no device has
    other = "fd00:77::1"  # an address outside the mesh-local prefix that no device has

    # 1. Each device's own addresses work as before.
    for n in ("x", "xf", "v", "vf"):
        d = devs[n]
        c.check(f"{n} pings the router from its mesh-local address, its RLOC and its link-local address",
                [d.ping(ml["router"], count=2, src=s)[1] for s in (ml[n], rl[n])] +
                [d.ping(r.addr("linklocal"), count=2)[1]], [2, 2, 2])
    c.check("x reaches z and z reaches v (links x-z and v-z)",
            (x.ping(ml["z"], count=2, timeout=2)[1], z.ping(ml["v"], count=2, timeout=2)[1]), (2, 2))

    def forged(who, addr, target, what, victim):
        """`who` pings `target` from `addr`, an address of `victim`. Nothing may come back or reach the victim."""
        mark, vm, zm = r.mark(), victim.mark(), z.mark()
        got = who.ping(target, count=3, src=addr, timeout=1.5)[1]
        time.sleep(1)
        c.check(f"{what}: no reply comes back", got, 0)
        c.check(f"{what}: {victim.name} receives nothing", victim.got_icmp(vm), False)
        c.check(f"{what}: the router drops the packets and says so", bool(r.grep(DROP.format(addr), mark)))
        return zm

    # 2. A minimal device uses the addresses of a minimal device of another network.
    x.need(f"ipaddr add {ml['v']}")
    time.sleep(3)  # x tells its parent about the new address; the router does not take it (see t12)
    forged(x, ml["v"], ml["router"], "x pings the router from v's mesh-local address", v)
    zm = forged(x, ml["v"], ml["z"], "x pings z, which is linked to v, from v's mesh-local address", v)
    c.check("x pings z from v's mesh-local address: z receives nothing either", z.got_icmp(zm), False)
    x.need(f"ipaddr del {ml['v']}")
    x.need(f"ipaddr add {rl['v']}")
    forged(x, rl["v"], ml["router"], "x pings the router from v's RLOC", v)
    x.need(f"ipaddr del {rl['v']}")

    # 3. A full Thread device child, which registers no addresses, does the same.
    xf.need(f"ipaddr add {ml['v']}")
    forged(xf, ml["v"], ml["router"], "xf pings the router from v's mesh-local address", v)
    xf.need(f"ipaddr del {ml['v']}")
    # vf registered nothing either; the router knows its address because vf has used it (step 1).
    xf.need(f"ipaddr add {ml['vf']}")
    forged(xf, ml["vf"], ml["router"], "xf pings the router from vf's mesh-local address", vf)
    xf.need(f"ipaddr del {ml['vf']}")
    xf.need(f"ipaddr add {rl['vf']}")
    forged(xf, rl["vf"], ml["router"], "xf pings the router from vf's RLOC", vf)
    xf.need(f"ipaddr del {rl['vf']}")
    x.need(f"ipaddr add {ml['vf']}")
    time.sleep(3)
    forged(x, ml["vf"], ml["router"], "x pings the router from vf's mesh-local address", vf)
    x.need(f"ipaddr del {ml['vf']}")

    # 4. Addresses that nobody else holds can still be added and used.
    xf.need(f"ipaddr add {spare}")
    c.check("xf may use a second mesh-local address that nobody holds; the reply comes back to xf",
            xf.ping(ml["router"], count=3, src=spare)[1], 3)
    x.need(f"ipaddr add {other}")
    time.sleep(3)  # x registers it with its parent
    mark = r.mark()
    x.ping(ml["router"], count=2, src=other)
    # No reply comes back, in stock Thread either: the router has no route to an address outside every prefix.
    c.check("x may use an address it has registered: the router takes the packets and answers them",
            (len(r.grep("Sent Echo Reply", mark)), bool(r.grep(DROP.format(other.replace("::", ":0:0:0:0:0:")), mark))),
            (2, False))
    c.check("v and vf still reach the router from their own addresses",
            (v.ping(ml["router"], count=2, src=ml["v"])[1], vf.ping(ml["router"], count=2, src=ml["vf"])[1]), (2, 2))
    c.note("packets dropped for a wrong source address, last log line",
           (r.grep("not its own") or [""])[-1][-60:])

    # 5. The router's own address queries follow the links of the packet they are sent for.
    # x is minimal, so the router looks for the destination of x's packets. vf, a full Thread device child, hears
    # an address query only if it is sent to its network.
    hears = r"Received AddrQuery from 0x[0-9a-f]{4} for target " + spare.replace(":dddd", ":eeee")
    vm = vf.mark()
    x.udp_send(spare.replace(":dddd", ":eeee"), "q1")
    time.sleep(4)
    c.check("no link x-vf: the router's address query for a packet of x does not reach vf", bool(vf.grep(hears, vm)),
            False)
    r.need(f"panlink add {pan['x']} {pan['vf']}")
    time.sleep(16)  # the router retries a failed query only after a delay
    vm = vf.mark()
    x.udp_send(spare.replace(":dddd", ":eeee"), "q2")
    time.sleep(4)
    c.check("link x-vf: the router's address query for a packet of x reaches vf", bool(vf.grep(hears, vm)))
    vm = vf.mark()
    r.cmd(f"ping {spare.replace(':dddd', ':ffff')} 8 1 1 64 1")
    time.sleep(3)
    c.check("the router's address query for a packet of its own reaches every network",
            bool(vf.grep(r"Received AddrQuery from 0x[0-9a-f]{4} for target " + spare.replace(":dddd", ":ffff"), vm)))

    # 6. Not linked and not there look the same: no error comes back to a device on a pool PAN.
    r.need(f"panlink add main {pan['xf']}")  # an RLOC16 that is not in the child table counts as the main network
    router_id = int(r.get("rloc16"), 16) & 0xfc00
    absent = f"{MLP}:0:ff:fe00:{router_id | 0x1ff:x}"
    xm = xf.mark()
    got = xf.ping(absent, count=2, timeout=1.5)[1]
    time.sleep(1)
    c.check("xf pings an RLOC16 that does not exist: no reply and no error message comes back",
            (got, xf.got_icmp(xm)), (0, False))
    xm = xf.mark()
    got = xf.ping(rl["v"], count=2, timeout=1.5)[1]
    time.sleep(1)
    c.check("xf pings the RLOC16 of v, which is not linked: no reply and no error message comes back",
            (got, xf.got_icmp(xm)), (0, False))
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
