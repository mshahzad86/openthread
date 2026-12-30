"""Rehearsal of plan tests I4 (management requests of a pool device) and I5 (a device that claims to be another).

P  solo, pool PAN, `mode rn`: the attacker. Stock source built with standard switches on (commissioner, border router,
   service, network diagnostic client, anycast locator), so that its CLI has the management commands.
F  solo, pool PAN, `mode rdn`, router-eligible, the end-device build of the lab.
V  solo, pool PAN, `mode rn`: the device whose addresses P uses.   W  solo, linked with V.
M  on the main network (typed-in dataset), same build as P: the control, whose requests must be served.
"""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hw import *

run = f"{RUNS_ROOT}/h4"
shutil.rmtree(run, ignore_errors=True)
lab = Lab(run, port_offset=104)
c = Checks(run)
rc = 1
try:
    r = lab.start_router()
    c.note("router version", r.get("version"))
    p = lab.device("P", ADV)
    c.note("P version", p.get("version"))
    c.check("onboard P (mode rn)", lab.onboard(p))
    f = lab.device("F")
    f.need("routerselectionjitter 5")
    c.check("onboard F (mode rdn)", lab.onboard(f, mode="rdn"))
    v, w = lab.device("V"), lab.device("W")
    c.check("onboard V", lab.onboard(v))
    c.check("onboard W", lab.onboard(w))
    m = lab.device("M", ADV)
    c.check("M attaches to the main network", lab.hand_config(m, MAIN_PAN, dataset_value("networkkey")), "child")
    d = {"P": p, "F": f, "V": v, "W": w, "M": m}
    for x in d.values():
        x.cmd("log level 4")
    pan = {n: x.get("panid") for n, x in d.items()}
    ext = {n: x.get("extaddr") for n, x in d.items()}
    ml = {n: x.get("ipaddr mleid") for n, x in d.items()}
    c.note("panid of each device", pan)
    rml, rloc = r.get("ipaddr mleid"), r.get("ipaddr rloc")
    leader_aloc = rloc.rsplit(":", 1)[0] + ":fc00"
    L = dict(d, router=r)
    for x in L.values():
        udp_listen(x)
    c.check(f"panlink add {pan['V']} {pan['W']}", r.cmd(f"panlink add {pan['V']} {pan['W']}").ok)
    name0 = r.get("networkname")
    diag = f"networkdiagnostic get {rloc} 0 1 16"

    def refused(uri, pan_, mark):
        return bool(r.grep(rf"Multi-PAN: TMF request {uri} from PAN {pan_} refused", mark))

    # ---- I4: requests of P ----
    def from_p(what, cmd, uri, wait=5):
        mark = r.mark()
        res = p.cmd(cmd, timeout=wait if cmd.startswith("locate") else 10)
        c.check(f"P sends {what}: `{cmd[:60]}`", res.ok or cmd.startswith(("commissioner", "locate")))
        time.sleep(wait)
        c.check(f"   the router refuses it ({uri})", refused(uri, pan["P"], mark))
        return mark

    mark = from_p("an Active Dataset get", "dataset mgmtgetcommand active", "c/ag")
    c.check("   no dataset is sent to P", bool(r.grep("sent active dataset get response", mark)), False)
    from_p("a Pending Dataset get", "dataset mgmtgetcommand pending", "c/pg")
    from_p("an Active Dataset set", "dataset mgmtsetcommand active activetimestamp 99 networkname hacked", "c/as")
    c.check("   the router's network name is unchanged", r.get("networkname"), name0)
    from_p("a Pending Dataset set",
           "dataset mgmtsetcommand pending pendingtimestamp 50 activetimestamp 100 delaytimer 600000 channel 26", "c/ps")
    c.check("   the router has no Pending Dataset", r.cmd("dataset pending").out, ["Error 23: NotFound"])
    p.need("prefix add fd00:bad::/64 paros")
    from_p("network data of its own", "netdata register", "a/sd", wait=6)
    c.check("   the prefix is not in the router's network data", any("fd00:bad" in t for t in r.need("netdata show")), False)
    p.cmd("prefix remove fd00:bad::/64")
    pm = p.mark()
    from_p("a Diagnostic Get for the router's child table", diag, "d/dg")
    c.check("   P gets no diagnostic answer", bool(p.grep(r"DIAG_GET\.rsp", pm)), False)
    from_p("a Diagnostic Reset", f"networkdiagnostic reset {rloc} 9", "d/dr")
    from_p("an Anycast Locate", f"locate {leader_aloc}", "a/yl")
    mark = from_p("a Leader Petition", "commissioner start", "c/lp", wait=8)
    c.note("commissioner state of P 8 s after `commissioner start`", p.cmd("commissioner state").out[:1])
    c.check("   P is not the commissioner", p.cmd("commissioner state").out[:1] != ["active"])
    c.check("   the router is still the commissioner", r.cmd("commissioner state").out[:1], ["active"])
    c.note("router log lines of the petition", [t.split("]: ")[-1] for t in r.grep(r"c/lp|[Pp]etition", mark)][:4])
    p.cmd("commissioner stop")
    # F asks for a router ID by itself; `state router` asks at once.
    f.cmd("state router")
    time.sleep(12)
    c.check("the Address Solicit of F (a/as) is refused", refused("a/as", pan["F"], 0))
    c.check("F is still a child", f.get("state"), "child")
    c.check("the router table holds the router only",
            len([t for t in r.need("router table") if t.startswith("|") and "RLOC16" not in t]), 1)
    c.check("F and the router ping each other: 5 of 5", (ping(f, rml), ping(r, ml["F"])), (5, 5))
    c.check("no request of the main network or of the router itself was refused",
            bool(r.grep(rf"TMF request .* from PAN ({MAIN_PAN}|0x0000) refused")), False)
    c.note("refusals logged", sorted(set(t.split("Multi-PAN: ")[1] for t in r.grep("Multi-PAN: TMF request"))))
    # the same from M
    mark = r.mark()
    m.need("dataset mgmtgetcommand active")
    c.check("M: Active Dataset get is answered", bool(r.wait_for("sent active dataset get response", 6, since=mark)))
    m.need("prefix add fd00:900d::/64 paros")
    m.need("netdata register")
    time.sleep(4)
    c.check("M: its prefix is in the router's network data", any("fd00:900d" in t for t in r.need("netdata show")))
    mm = m.mark()
    m.cmd(diag)
    c.check("M: Diagnostic Get is answered", bool(m.wait_for(r"DIAG_GET\.rsp", 8, since=mm)))
    n = lab.device("N")
    c.check("one more device is onboarded after all this", lab.onboard(n))

    # ---- I5.1: P uses V's address ----
    c.check("W reaches V (link V-W)", udp_reach(w, ml["V"], L), ["V"])
    mark, vm = r.mark(), v.mark()
    p.need(f"ipaddr add {ml['V']}")
    time.sleep(4)
    c.check("the router does not take the registration of V's address by P",
            bool(r.grep(rf"may not register {ml['V']}, held on another network", mark)))
    c.check("P pings the router from V's address (`ping -I`): 0 of 5", ping(p, rml, src=ml["V"]), 0)
    time.sleep(1)
    c.check("the router says it dropped the packets", bool(r.grep(rf"dropped, source {ml['V']} not its own", mark)))
    c.note("router log", [t.split("]: ")[-1] for t in r.grep("may not register|not its own", mark)][:3])
    c.check("V received no ICMP message", bool(v.grep(r"Received IPv6 ICMP6 msg", vm)), False)
    c.check("W still reaches V", udp_reach(w, ml["V"], L), ["V"])
    p.need(f"ipaddr del {ml['V']}")
    c.check("P pings the router from its own address: 5 of 5", ping(p, rml), 5)

    # ---- I5.2: P takes V's extended address ----
    mark = r.mark()
    for line in ("thread stop", "ifconfig down", f"extaddr {ext['V']}", "ifconfig up", "thread start"):
        p.need(line)
    c.check("P attaches on its own PAN with V's extended address", p.wait_state(("child",), 60), "child")
    row = lab.child_table().get(ext["V"])
    c.check("the child entry with that extended address is on P's PAN", row and row["pan"], pan["P"])
    c.check("the router logs that it removed the old entry",
            bool(r.grep(rf"Parent Request on PAN {pan['P']} from {ext['V']}, a child on PAN {pan['V']}", mark)))
    before = lab.refused()
    pml = p.get("ipaddr mleid")
    c.check("V's link did not pass to P: W -> P and P -> W are not delivered",
            (udp_reach(w, pml, L), udp_reach(p, ml["W"], L)), ([], []))
    c.check("both were counted as refused", lab.refused() - before, 2)
    c.check("P pings the router: 5 of 5", ping(p, rml), 5)
    p.need("thread stop")
    p.need("ifconfig down")
    v.need("thread stop")
    v.need("thread start")
    c.check("V attaches again", v.wait_state(("child",), 90), "child")
    time.sleep(4)
    row = lab.child_table().get(ext["V"])
    c.check("V's entry is on V's PAN again", row and row["pan"], pan["V"])
    c.check("W reaches V again", udp_reach(w, ml["V"], L), ["V"])

    # ---- I5.3: F makes itself leader ----
    pid0 = r.get("partitionid")
    mark = r.mark()
    f.need("leaderweight 255")
    f.cmd("state leader")
    time.sleep(45)
    c.note("state of F", f.get("state"))
    c.check("the router is still leader of the same partition", (r.get("state"), r.get("partitionid")), ("leader", pid0))
    c.check("the router never tried to attach elsewhere", bool(r.grep(r"Attach attempt|AttachState", mark)), False)
    c.note("router log", [t.split("]: ")[-1] for t in r.grep("from pool PAN", mark)][:2])
    x = lab.device("X")
    c.check("the router still onboards a device", lab.onboard(x))
    c.check("V and W still ping the router: 5 of 5", (ping(v, rml), ping(w, rml)), (5, 5))
    rc = c.finish()
finally:
    lab.stop()
sys.exit(rc)
