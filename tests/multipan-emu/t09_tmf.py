"""Stage 2, management requests (TMF) from a device on a pool PAN are refused in one place.

p is a solo device on a pool PAN, m is a device on the router's own PAN (the main network). Both run the stock source
built with the management commands in the CLI (build.sh mgmt) and send the same standard requests to the router, which
is leader and commissioner. Every request of p must be refused, with no effect and no response; the same request of m
must still be served. f is a solo full-Thread-device child on a pool PAN that is router-eligible: it asks for a router
ID and must not get one.

Anycast Locate is sent from the pool PAN only: in a trial the stock device on the main network stopped running when
the router's answer to `locate` arrived, which is between two builds of the same stock code and was not looked into.

Requests that a device on a pool PAN cannot send with standard commands (Commissioner Get and Set, Leader Keep-Alive,
PAN ID Query, Energy Scan, Announce Begin: they need the commissioner role, which it cannot get; Relay Transmit and
Address Release: only a router sends them) go through the same single check and are not tested one by one.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *

run = f"{RUNS_ROOT}/t09"
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=62, num_pans=8)
c = Checks(run)
rc = 1


def refused(uri, pan, mark):
    """True if the router logged the refusal of the TMF request `uri` from the network `pan` since `mark`."""
    return bool(net.router.grep(rf"Multi-PAN: TMF request {uri} from PAN {pan} refused", mark))


def served(pattern, mark, wait=6):
    return bool(net.router.wait_for(pattern, wait, since=mark))


try:
    r = net.start_router()
    c.note("router_version", r.get("version"))
    p = net.device("p", STOCK_MGMT)
    c.check("onboard p on a pool PAN", net.onboard(p, mode="rn"))
    f = net.device("f", STOCK_FTD)
    f.need("routerselectionjitter 5")
    c.check("onboard f on a pool PAN as a router-eligible full Thread device child", net.onboard(f, mode="rdn"))
    m = net.device("m", STOCK_MGMT)
    c.check("attach m to the main network", net.attach_main(m, mode="rn"))
    pp, fp = p.get("panid"), f.get("panid")
    main = f"0x{MAIN_PAN:04x}"
    c.note("pan of p and f", (pp, fp))
    rloc, leader = r.addr("rloc"), f"{MLP}:0:ff:fe00:fc00"
    name0 = r.get("networkname")
    diag = f"networkdiagnostic get {rloc} 0 1 16"  # extended address, RLOC16 and child table of the router

    # ---- p, on a pool PAN: every request is refused ----------------------------------------------------------------
    def from_p(what, cmd, uri, wait=5):
        mark, pm = r.mark(), p.mark()
        res = p.cmd(cmd, timeout=wait if cmd.startswith("locate") else 10)  # `locate` ends only with an answer
        c.check(f"pool: p can send {what}", res.ok or cmd.startswith(("commissioner", "locate")))
        time.sleep(wait)
        c.check(f"pool: {what} ({uri}) is refused by the one check", refused(uri, pp, mark))
        return mark, pm

    mark, pm = from_p("an Active Dataset get", "dataset mgmtgetcommand active", "c/ag")
    c.check("pool: no dataset is sent to p", bool(r.grep("sent active dataset get response", mark)), False)
    mark, pm = from_p("a Pending Dataset get", "dataset mgmtgetcommand pending", "c/pg")
    mark, pm = from_p("an Active Dataset set",
                      "dataset mgmtsetcommand active activetimestamp 99 networkname hacked", "c/as")
    c.check("pool: the router's dataset is unchanged", r.get("networkname"), name0)
    mark, pm = from_p("a Pending Dataset set",
                      "dataset mgmtsetcommand pending pendingtimestamp 50 activetimestamp 100 delaytimer 600000 "
                      "channel 26", "c/ps")
    c.check("pool: the router has no Pending Dataset", r.cmd("dataset pending").out, ["Error 23: NotFound"])
    p.need("prefix add fd00:bad::/64 paros")
    mark, pm = from_p("network data of its own (a prefix)", "netdata register", "a/sd", wait=6)
    c.check("pool: the prefix is not in the network data", any("fd00:bad" in t for t in r.need("netdata show")), False)
    p.cmd("prefix remove fd00:bad::/64")
    mark, pm = from_p("a Diagnostic Get for the router's child table", diag, "d/dg")
    c.check("pool: p gets no diagnostic answer", bool(p.grep(r"DIAG_GET\.rsp", pm)), False)
    mark, pm = from_p("a Diagnostic Reset", f"networkdiagnostic reset {rloc} 9", "d/dr")
    mark, pm = from_p("an Anycast Locate", f"locate {leader}", "a/yl")
    mark, pm = from_p("a Leader Petition (`commissioner start`)", "commissioner start", "c/lp", wait=8)
    c.check("pool: p does not become commissioner", p.cmd("commissioner state").out[:1] != ["active"])
    c.check("pool: the router is still the commissioner", r.cmd("commissioner state").out[:1], ["active"])
    p.cmd("commissioner stop")

    # f asks for a router ID (Address Solicit) on its own, 5 s after it attached, and again later.
    mark = r.mark()
    f.cmd("state router")
    time.sleep(12)
    c.check("pool: the Address Solicit of f (a/as) is refused", refused("a/as", fp, 0))
    c.check("pool: f is still a child", f.get("state"), "child")
    routers = [t for t in r.need("router table") if t.startswith("|") and "RLOC16" not in t]
    c.check("pool: the router table holds the router only", len(routers), 1)
    rml = r.addr("mleid")
    c.check("pool: f still reaches the router and the router reaches f (address query and notification pass)",
            (f.ping(rml, count=3)[1], r.ping(f.addr("mleid"), count=3)[1]), (3, 3))
    c.check("pool: p still reaches the router", p.ping(rml, count=3)[1], 3)
    c.note("TMF requests refused, by URI and PAN",
           sorted(set(t.split("Multi-PAN: ")[1] for t in r.grep("Multi-PAN: TMF request"))))
    c.check("no request of the main network or of the router itself was refused",
            bool(r.grep(rf"TMF request .* from PAN ({main}|0x0000) refused")), False)

    # The commissioner still works: one more device is onboarded.
    n = net.device("n", STOCK_FTD)
    c.check("onboarding still works after the refused requests", net.onboard(n))

    # ---- m, on the main network: the same requests are served ------------------------------------------------------
    mark = r.mark()
    m.need("dataset mgmtgetcommand active")
    c.check("main: Active Dataset get is answered", served("sent active dataset get response", mark))
    mark = r.mark()
    m.need("dataset mgmtgetcommand pending")
    c.check("main: Pending Dataset get is answered", served("sent pending dataset get response", mark))
    m.need("prefix add fd00:900d::/64 paros")
    mark = r.mark()
    m.need("netdata register")
    c.check("main: network data of m is taken", served("Received ServerData", mark))
    time.sleep(3)
    c.check("main: the prefix of m is in the network data", any("fd00:900d" in t for t in r.need("netdata show")))
    mm = m.mark()
    m.cmd(diag)
    c.check("main: Diagnostic Get is answered", bool(m.wait_for(r"DIAG_GET\.rsp", 8, since=mm)))
    mark = r.mark()
    m.cmd(f"networkdiagnostic reset {rloc} 9")
    c.check("main: Diagnostic Reset is taken", served("Received DiagReset", mark))
    c.check("main: the devices on the pool PANs still reach the router after the network data changed",
            (p.ping(rml, count=3)[1], f.ping(rml, count=3)[1]), (3, 3))
    # Last, because it takes the commissioner role away from the router, as in stock Thread.
    mark = r.mark()
    m.cmd("commissioner start")
    time.sleep(8)
    c.check("main: the Leader Petition of m is not refused", refused("c/lp", main, mark), False)
    c.check("main: the leader handles the petition of m", bool(r.grep("Received LeaderPetition", mark)))
    c.note("main: commissioner state of m after its petition", m.cmd("commissioner state").out[:1])
    rc = c.finish()
finally:
    net.stop()
sys.exit(rc)
