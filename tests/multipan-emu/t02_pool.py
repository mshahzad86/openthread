"""What happens when the PAN pool runs out (hand-over item E)."""
import os, shutil, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from otsim import *
run = f"{RUNS_ROOT}/t02"
shutil.rmtree(run, ignore_errors=True)
net = Net(run, port_offset=30, num_pans=2)
try:
    r = net.start_router()
    for name in ("a", "b", "c"):
        d = net.device(name)
        ok = net.onboard(d)
        print(name, "onboard", ok, "panid", d.get("panid"), "key", d.get("networkkey"), flush=True)
    print(r.grep("ResolveJoinerPanId"))
    print({k: hex(v["pan"]) if v["pan"] else v["pan"] for k, v in net.child_table().items()})
finally:
    net.stop()
