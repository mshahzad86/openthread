"""Driver for the rehearsals of the hardware test plan (h*.py): emulated devices in the configuration of the lab.

  router       OpenThread posix host (`ot-cli`) of this tree, built with the cmake options of Onkar's
               tools/build_multipan_fix.sh, on the simulated radio co-processor of this tree (Multi-PAN on)
  end devices  stock OpenThread 53e832214 posix host (`ot-cli`, OT_JOINER) on a stock simulated radio co-processor
  mgmt         the same stock source with five standard switches on (commissioner, border router, service, network
               diagnostic client, anycast locator), for the device that sends management requests
`build.sh lab` builds them. The commands are sent in the form of Onkar's scripts (lib/commissioner.py, lib/onboard.py,
lib/perf.py, xA3_revoke, xB1_isolation): the dataset line by line (otsim.dataset_lines(63) is his dataset.txt, line for
line), `commissioner group add` before `commissioner joiner add`, `mode rn`, `ifconfig up`, `joiner start`,
`thread start`, `ping <addr> <size> <count> <interval>`, `udp bind :: 5683`, `tcp benchmark run`.
"""
import os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import otsim  # noqa: E402
from otsim import Node, Checks, BUILD_ROOT, RUNS_ROOT  # noqa: E402,F401

ROUTER = os.environ.get("MULTIPAN_LAB_ROUTER", f"{BUILD_ROOT}/lab/router")
DEV = os.environ.get("MULTIPAN_LAB_DEVICE", f"{BUILD_ROOT}/lab/device")          # the end-device build of the lab
ADV = os.environ.get("MULTIPAN_LAB_DEVICE_MGMT", f"{BUILD_ROOT}/lab/device-mgmt")  # with the management commands
PSKD = "J01NME"
UDP_PORT = 5683
TCP_PORT = 30000
MAIN_PAN = "0x1d2c"
POOL_PANS = 63


def dataset_lines(pans=None):
    """The dataset as lib/commissioner.py sends it. `pans`: only the first n pool PANs (default: all 63)."""
    return otsim.dataset_lines(POOL_PANS if pans is None else pans)


def dataset_value(field):
    for line in dataset_lines():
        w = line.split()
        if w[:2] == ["dataset", field] and len(w) > 2:
            return w[2:] if field in ("panids", "pankeys") else w[2]
    return None


class Lab:
    def __init__(self, run_dir, port_offset, pans=None, router_bin=None):
        self.run_dir, self.port_offset, self.pans = run_dir, port_offset, pans
        os.makedirs(run_dir, exist_ok=True)
        self.router = Node("router", 1, router_bin or ROUTER, run_dir, port_offset)
        self.nodes, self._next = {}, 2

    # -- router: lib/commissioner.py start() ----------------------------------------------------------------
    def _bring_up(self, log_level=4):
        r = self.router
        r.need("version", 40)
        for line in dataset_lines(self.pans):
            r.need(line)
        r.need("ifconfig up")
        r.need("thread start")
        if r.wait_state(("leader",), 60) != "leader":
            raise RuntimeError("router did not become leader")
        r.cmd(f"log level {log_level}")
        r.need("commissioner start")
        deadline = time.time() + 20
        while time.time() < deadline:
            if "active" in r.cmd("commissioner state", 5).out:
                return r
            time.sleep(0.5)
        raise RuntimeError("commissioner not active")

    def start_router(self, log_level=4):
        self.router.start()
        return self._bring_up(log_level)

    def restart_router(self, log_level=4):
        """lib/runner.py restart_commissioner(): stop the process, wait 2 s, start it again with the same settings
        directory and send the same dataset again."""
        self.router.stop()
        time.sleep(2)
        self.router.start()
        return self._bring_up(log_level)

    # -- end devices -------------------------------------------------------------------------------------
    def device(self, name, binary=DEV):
        n = Node(name, self._next, binary, self.run_dir, self.port_offset)
        self._next += 1
        self.nodes[name] = n
        n.start()
        n.need("version", 40)
        n.eui64 = n.get("eui64")
        return n

    def onboard(self, node, gid=None, mode="rn", budget=120):
        """lib/perf.py onboard() + lib/onboard.py join_member() + attach(). Returns True on `child`."""
        r = self.router
        if gid is not None:
            for _ in range(40):
                res = r.cmd(f"commissioner group add {node.eui64} {gid}")
                if res.ok:
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError(f"group add: {res.out}")
        node.cmd(f"mode {mode}")
        node.cmd("ifconfig up")
        for _ in range(40):  # the joiner table holds 4 entries; an entry is freed about 20 s after its joiner is done
            res = r.cmd(f"commissioner joiner add {node.eui64} {PSKD}")
            if res.ok or not any("NoBufs" in t for t in res.out):
                break
            time.sleep(1)
        if not res.ok:
            node.join_error = res.out
            return False
        deadline = time.time() + budget
        joined = False
        while time.time() < deadline and not joined:
            mark = node.mark()
            if not node.cmd(f"joiner start {PSKD}").ok:
                time.sleep(1)
                continue
            got = node.wait_for(r"Join (success|failed)", 40, since=mark)
            joined = bool(got and "success" in got)
        if not joined:
            r.cmd(f"commissioner joiner remove {node.eui64}")
            return False
        node.need("thread start")
        return node.wait_state(("child",), 60) == "child"

    def hand_config(self, node, pan, key, mode="rn", watch=30):
        """xB1_isolation/scenario.py hand_config(): no commissioning, the dataset is typed in."""
        for c in ("dataset init new", f"dataset channel {dataset_value('channel')}",
                  f"dataset extpanid {dataset_value('extpanid')}",
                  f"dataset meshlocalprefix {dataset_value('meshlocalprefix')}",
                  f"dataset networkname {dataset_value('networkname')}", f"dataset pskc {dataset_value('pskc')}",
                  f"dataset panid {pan}", f"dataset networkkey {key}", "dataset commit active", f"mode {mode}",
                  "ifconfig up", "thread start"):
            node.need(c)
        return node.wait_state(("child", "router", "leader"), watch)

    def remove_pan(self, pan):
        """xA3_revoke/scenario.py remove_pan(): rewrite the PAN lists of the running router without `pan`."""
        r = self.router
        ids, keys = r.need("dataset panids"), None
        all_ids, all_keys = dataset_value("panids"), dataset_value("pankeys")
        key_of = dict(zip(all_ids, all_keys))
        keep = [p for p in ids if p != pan]
        ts = next((int(m.group(1)) for t in r.need("dataset active") for m in [re.match(r"Active Timestamp:\s*(\d+)", t)]
                   if m), 1)
        for c in ("dataset init active", "dataset panids " + " ".join(keep),
                  "dataset pankeys " + " ".join(key_of[p] for p in keep), f"dataset activetimestamp {ts + 1}",
                  "dataset commit active"):
            r.need(c, 15)

    def child_table(self):
        rows = {}
        for line in self.router.cmd("child table").out:
            if not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if not cells or cells[0] == "ID" or set(cells[0]) <= set("-+:"):
                continue
            rows[cells[-1]] = {"rloc16": cells[1], "pan": cells[-2]}
        return rows

    def links(self):
        return sorted(self.router.need("panlink"))

    def refused(self):
        return int(self.router.get("panlink refused"))

    def stop(self):
        for n in list(self.nodes.values()) + [self.router]:
            n.stop()


# -- traffic, in the form of lib/onboard.py and lib/perf.py ------------------------------------------------------
def ping(node, addr, size=64, count=5, interval=1, src=None):
    """`ping <addr> <size> <count> <interval>`; returns packets received (None if no summary line)."""
    opt = f"-I {src} " if src else ""
    res = node.cmd(f"ping {opt}{addr} {size} {count} {interval}", timeout=count * interval + 15)
    for t in res.out:
        m = re.search(r"(\d+) packets transmitted, (\d+) packets received", t)
        if m:
            return int(m.group(2))
    return None


def udp_listen(node):
    return node.cmd("udp open").ok and node.cmd(f"udp bind :: {UDP_PORT}").ok


def got(node, payload, since=0):
    return bool(node.grep(rf"\d+ bytes from [0-9a-f:]+ \d+ {re.escape(payload)}$", since))


_tok = [0]


def udp_reach(src, addr, listeners, wait=2.0):
    """One `udp send <addr> 5683 <payload>` from src; names of the listeners that printed the payload."""
    _tok[0] += 1
    payload = f"T{_tok[0]:05d}"
    marks = {n: node.mark() for n, node in listeners.items()}
    src.cmd(f"udp send {addr} {UDP_PORT} {payload}")
    time.sleep(wait)
    return sorted(n for n, node in listeners.items() if got(node, payload, marks[n]))


def udp_matrix(pairs, addr, listeners, wait=3.0):
    """One datagram per (src, dst) pair, each with its own payload. Returns {(src, dst): [who printed it]}."""
    res, by_src = {}, {}
    for s, d in pairs:
        by_src.setdefault(s, []).append(d)
    for s, dsts in by_src.items():
        marks = {n: node.mark() for n, node in listeners.items()}
        toks = {}
        for d in dsts:
            _tok[0] += 1
            toks[d] = f"T{_tok[0]:05d}"
            listeners[s].cmd(f"udp send {addr[d]} {UDP_PORT} {toks[d]}")
            time.sleep(0.2)
        time.sleep(wait)
        for d in dsts:
            res[(s, d)] = sorted(n for n, node in listeners.items() if got(node, toks[d], marks[n]))
    return res


def tcp(src, dst, dst_addr, size=40960, wait=180):
    """lib/perf.py tcp_benchmark(), one run. Returns the goodput in kb/s, or the error text."""
    for n in (src, dst):
        n.cmd("tcp abort")
        n.cmd("tcp deinit")
        n.cmd("tcp init")
    dst.cmd(f"tcp listen :: {TCP_PORT}")
    mark = src.mark()
    r = src.cmd(f"tcp connect {dst_addr} {TCP_PORT}", 15)
    up = src.wait_for(r"TCP: Connection established", 20, since=mark) if r.ok else None
    if up is None:
        for n in (src, dst):
            n.cmd("tcp abort")
            n.cmd("tcp deinit")
        return "connect failed"
    mark = src.mark()
    r = src.cmd(f"tcp benchmark run {size}", 10)
    got_line = src.wait_for(r"TCP Goodput: |TCP Benchmark Failed", wait, since=mark) if r.ok else None
    text = got_line if isinstance(got_line, str) else (got_line[1] if got_line else "")
    m = re.search(r"TCP Goodput: ([\d.]+) kb/s", text or "")
    src.cmd("tcp sendend")
    time.sleep(1)
    for n in (src, dst):
        n.cmd("tcp abort")
        n.cmd("tcp deinit")
    return float(m.group(1)) if m else (text or "no result")
