"""Small driver for OpenThread simulation nodes (one ot-cli process per emulated device).

Each node is a separate process with its own settings directory. Nodes talk over the simulated 802.15.4 radio
(UDP on localhost). The router runs the Multi-PAN build; end devices run a stock OpenThread build.
"""
import os
import re
import subprocess
import threading
import time

# Set by build.sh's defaults; override with the environment variables.
BUILD_ROOT = os.environ.get("MULTIPAN_EMU_BUILD", os.path.expanduser("~/multipan-emu-build"))
ROUTER_BIN = os.environ.get("MULTIPAN_ROUTER_BIN", f"{BUILD_ROOT}/router/examples/apps/cli/ot-cli-ftd")
STOCK_FTD = os.environ.get("MULTIPAN_STOCK_FTD_BIN", f"{BUILD_ROOT}/stock/examples/apps/cli/ot-cli-ftd")
STOCK_MTD = os.environ.get("MULTIPAN_STOCK_MTD_BIN", f"{BUILD_ROOT}/stock/examples/apps/cli/ot-cli-mtd")
# The stock source again, built with the standard switches that add the management commands to the CLI (build.sh).
STOCK_MGMT = os.environ.get("MULTIPAN_STOCK_MGMT_BIN", f"{BUILD_ROOT}/stock-mgmt/examples/apps/cli/ot-cli-ftd")
RUNS_ROOT = os.environ.get("MULTIPAN_EMU_RUNS", f"{BUILD_ROOT}/runs")

_LOG = re.compile(r"^(> )?\d\d:\d\d:\d\d\.\d\d\d \[[A-Z-]\]|^(> )?\[[A-Z]\] ")


class Result:
    def __init__(self, ok, out, raw):
        self.ok, self.out, self.raw = ok, out, raw

    def __repr__(self):
        return f"<{'ok' if self.ok else 'ERR'} {self.out}>"


class Node:
    def __init__(self, name, node_id, binary, run_dir, port_offset=0, env=None):
        self.name, self.node_id, self.binary = name, node_id, binary
        self.dir = os.path.join(run_dir, name)
        os.makedirs(self.dir, exist_ok=True)
        self.port_offset = port_offset
        self.extra_env = env or {}
        self.lines = []  # (time, text) of everything the node printed
        self.proc = None
        self._cv = threading.Condition()
        self.logf = None

    # -- process ---------------------------------------------------------------------------------------------
    def start(self):
        env = dict(os.environ, PORT_OFFSET=str(self.port_offset), **self.extra_env)
        self.logf = open(os.path.join(self.dir, "cli.log"), "a")
        self.proc = subprocess.Popen([self.binary, str(self.node_id)], cwd=self.dir, env=env, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
        threading.Thread(target=self._reader, daemon=True).start()
        return self

    def _reader(self):
        buf = b""
        proc = self.proc
        while True:
            chunk = proc.stdout.read(4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode(errors="replace").rstrip("\r")
                while text.startswith("> "):
                    text = text[2:]
                with self._cv:
                    self.lines.append((time.time(), text))
                    self._cv.notify_all()
                self.logf.write(f"{time.time():.3f} {text}\n")
                self.logf.flush()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def restart(self):
        """Stop the process and start it again with the same settings directory (like a router restart)."""
        self.stop()
        time.sleep(0.5)
        return self.start()

    # -- CLI -------------------------------------------------------------------------------------------------
    def mark(self):
        with self._cv:
            return len(self.lines)

    def send(self, line):
        self.proc.stdin.write((line + "\n").encode())
        self.proc.stdin.flush()

    def cmd(self, line, timeout=10):
        """Send one CLI command; wait for `Done` or `Error`. Returns Result(ok, output lines without logs)."""
        start = self.mark()
        self.send(line)
        deadline = time.time() + timeout
        idx = start
        out = []
        with self._cv:
            while True:
                while idx < len(self.lines):
                    text = self.lines[idx][1]
                    idx += 1
                    if text == line or _LOG.match(text) or text == "":
                        continue
                    if text == "Done":
                        return Result(True, out, self.lines[start:idx])
                    if text.startswith("Error "):
                        out.append(text)
                        return Result(False, out, self.lines[start:idx])
                    out.append(text)
                left = deadline - time.time()
                if left <= 0:
                    return Result(False, out + ["<timeout>"], self.lines[start:idx])
                self._cv.wait(left)

    def need(self, line, timeout=10):
        r = self.cmd(line, timeout)
        if not r.ok:
            raise RuntimeError(f"{self.name}: '{line[:70]}' failed: {r.out}")
        return r.out

    def wait_for(self, pattern, timeout, since=0):
        """Wait for a printed line matching the regex. Returns the line or None."""
        rx = re.compile(pattern)
        deadline = time.time() + timeout
        idx = since
        with self._cv:
            while True:
                while idx < len(self.lines):
                    text = self.lines[idx][1]
                    idx += 1
                    if rx.search(text):
                        return text
                left = deadline - time.time()
                if left <= 0:
                    return None
                self._cv.wait(left)

    def grep(self, pattern, since=0):
        rx = re.compile(pattern)
        with self._cv:
            return [t for _, t in self.lines[since:] if rx.search(t)]

    def wait_state(self, states, timeout=60):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            r = self.cmd("state", 5)
            last = r.out[0] if r.out else None
            if last in states:
                return last
            time.sleep(0.3)
        return last

    # -- helpers ---------------------------------------------------------------------------------------------
    def get(self, line):
        out = self.need(line)
        return out[0] if out else None

    def addr(self, kind="mleid"):
        return self.get(f"ipaddr {kind}")

    def ping(self, addr, count=3, size=16, interval=0.5, timeout=1.0, src=None):
        """Returns (sent, received). `src` sets the IPv6 source address (`ping -I`)."""
        opt = f"-I {src} " if src else ""
        r = self.cmd(f"ping {opt}{addr} {size} {count} {interval} 64 {timeout}",
                     timeout=count * (interval + timeout) + 10)
        for text in r.out:
            m = re.search(r"(\d+) packets transmitted, (\d+) packets received", text)
            if m:
                return int(m.group(1)), int(m.group(2))
        return count, 0


    def ping_who(self, addr, count=2, size=16, interval=1.0, timeout=2.0):
        """Ping (usually a multicast address) and return the set of source addresses that replied."""
        r = self.cmd(f"ping {addr} {size} {count} {interval} 64 {timeout}", timeout=count * (interval + timeout) + 10)
        who = set()
        for text in r.out:
            m = re.match(r"\d+ bytes from ([0-9a-f:]+): icmp_seq", text)
            if m:
                who.add(m.group(1))
        return who


    # -- one-way UDP (tells which direction of a pair is open, which a ping cannot) ---------------------------
    def udp_listen(self, port=5000):
        self.cmd("udp open")
        self.need(f"udp bind :: {port}")

    def udp_send(self, addr, token, port=5000):
        return self.cmd(f"udp send {addr} {port} {token}").ok

    def got_icmp(self, since=0):
        """True if this node's log shows a received ICMPv6 message (echo request, echo reply or error)."""
        return bool(self.grep(r"Received IPv6 ICMP6 msg", since))

    def got(self, token, since=0):
        """True if this node printed a received UDP datagram whose payload is `token`."""
        return bool(self.grep(rf"\d+ bytes from [0-9a-f:]+ \d+ {re.escape(token)}$", since))


MAIN_KEY = "08778493b42883d13fdde9dfb8c9f798"
MAIN_PAN = 0x1D2C
MLP = "fdcc:b414:f782:b61a"
PSKD = "J01NME"


def pan_id(i):
    return 0x1000 + i


def pan_key(i):
    return f"{0x1000 + i:04x}" * 8


def dataset_lines(num_pans, channel=25):
    """The dataset Onkar's scripts use (00_setup/scripts/experiments-15-dec/dataset.txt), with `num_pans` pool PANs."""
    return [
        "dataset init new",
        "dataset channelmask 0x7fff800",
        f"dataset channel {channel}",
        f"dataset panid 0x{MAIN_PAN:04x}",
        "dataset extpanid 83d5daaaff70a205",
        f"dataset networkkey {MAIN_KEY}",
        f"dataset meshlocalprefix {MLP}::",
        "dataset networkname multipan",
    ] + ([
        "dataset panids " + " ".join(f"0x{pan_id(i):04x}" for i in range(1, num_pans + 1)),
        "dataset pankeys " + " ".join(pan_key(i) for i in range(1, num_pans + 1)),
    ] if num_pans else []) + [  # num_pans = 0: no PAN ID list, Multi-PAN is not in use
        "dataset pskc c23a76e98f1a6483639b1ac1271e2e27",
        "dataset securitypolicy 672 onrc",
        "dataset commit active",
    ]


class Net:
    """One emulated testbed: a Multi-PAN router (leader + commissioner) and end devices."""

    def __init__(self, run_dir, port_offset, num_pans=8, router_bin=ROUTER_BIN):
        # MULTIPAN_PORT_SHIFT moves every test to other ports, so that a second run can go on at the same time.
        port_offset += int(os.environ.get("MULTIPAN_PORT_SHIFT", "0"))
        self.run_dir, self.port_offset = run_dir, port_offset
        os.makedirs(run_dir, exist_ok=True)
        self.num_pans = num_pans
        self.router = Node("router", 1, router_bin, run_dir, port_offset)
        self.nodes = {}
        self._next_id = 2

    def start_router(self, pre_cmds=(), log_level=4):
        r = self.router.start()
        r.need("version")
        for line in dataset_lines(self.num_pans):
            r.need(line)
        for line in pre_cmds:
            r.need(line)
        r.cmd(f"log level {log_level}")
        r.need("ifconfig up")
        r.need("thread start")
        if r.wait_state(("leader",), 30) != "leader":
            raise RuntimeError("router did not become leader")
        r.need("commissioner start")
        deadline = time.time() + 20
        while time.time() < deadline:
            if r.cmd("commissioner state").out[:1] == ["active"]:
                return r
            time.sleep(0.3)
        raise RuntimeError("commissioner not active")

    def device(self, name, binary=STOCK_FTD, env=None):
        n = Node(name, self._next_id, binary, self.run_dir, self.port_offset, env)
        self._next_id += 1
        self.nodes[name] = n
        n.start()
        n.need("version")
        n.cmd("log level 4")
        n.eui64 = n.get("eui64")
        return n

    def joiner_add(self, node, group=None):
        """One `commissioner group add` (if a group is given) and one `commissioner joiner add`, with no retry.

        Returns the Result of the last command sent.
        """
        if group is not None:
            res = self.router.cmd(f"commissioner group add {node.eui64} {group}")
            if not res.ok:
                return res
        return self.router.cmd(f"commissioner joiner add {node.eui64} {PSKD}")

    def join_once(self, node, mode="rn", wait=40):
        """One `joiner start` on a device that has no joiner entry or no PAN to get. Returns True if it joined."""
        node.need(f"mode {mode}")
        node.need("ifconfig up")
        mark = node.mark()
        if not node.cmd(f"joiner start {PSKD}").ok:
            return False
        got = node.wait_for(r"Join (success|failed)", wait, since=mark)
        return bool(got and "success" in got)

    def wait_child_gone(self, node, budget=60):
        """Wait until the router's child table no longer lists the device. Returns True if it is gone."""
        ext = node.get("extaddr")
        deadline = time.time() + budget
        while time.time() < deadline:
            if ext not in self.child_table():
                return True
            time.sleep(1)
        return False

    def onboard(self, node, group=None, mode="rn", budget=120):
        """Commission one device as Onkar's scripts do. Returns True if it reached `child`."""
        r = self.router
        # As in Onkar's scripts: the group is registered first, then the joiner entry is added.
        if group is not None:
            for _ in range(40):
                res = r.cmd(f"commissioner group add {node.eui64} {group}")
                if res.ok:
                    break
                time.sleep(0.5)
            else:
                raise RuntimeError(f"group add failed: {res.out}")
        # The joiner table holds 4 entries (posix host value); an entry is freed about 20 s after its joiner is done.
        for _ in range(60):
            res = r.cmd(f"commissioner joiner add {node.eui64} {PSKD}")
            if res.ok:
                break
            if not any("NoBufs" in t for t in res.out):
                raise RuntimeError(f"joiner add failed: {res.out}")
            time.sleep(1)
        else:
            raise RuntimeError("joiner add: NoBufs for 60 s")
        node.need(f"mode {mode}")
        node.need("ifconfig up")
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
            return False
        node.need("thread start")
        return node.wait_state(("child",), 60) == "child"

    def attach_main(self, node, mode="rn", budget=60):
        """Attach a device to the router's own PAN (the main network) with a pre-configured dataset, no joining."""
        for line in ("dataset clear", "dataset channel 25", f"dataset panid 0x{MAIN_PAN:04x}",
                     "dataset extpanid 83d5daaaff70a205", f"dataset networkkey {MAIN_KEY}",
                     f"dataset meshlocalprefix {MLP}::", "dataset networkname multipan", "dataset commit active",
                     f"mode {mode}", "ifconfig up", "thread start"):
            node.need(line)
        # A router-eligible device with a short jitter can be a router already when its state is read.
        return node.wait_state(("child", "router"), budget) in ("child", "router")

    def links(self):
        """The router's links as a set of frozensets of network names ('main' or '0x1001')."""
        return {frozenset(line.split()) for line in self.router.need("panlink")}

    def refused(self):
        return int(self.router.get("panlink refused"))

    def udp_reach(self, src, addr, listeners, wait=1.5, port=5000):
        """Send one UDP datagram from `src` to `addr`; return the names of the `listeners` that received it."""
        self._token = getattr(self, "_token", 0) + 1
        token = f"tok{self._token:05d}"
        marks = {name: node.mark() for name, node in listeners.items()}
        src.udp_send(addr, token, port)
        time.sleep(wait)
        return sorted(name for name, node in listeners.items() if node.got(token, marks[name]))

    def udp_matrix(self, pairs, addr, listeners, wait=3.0, port=5000):
        """Send one datagram for each (src name, dst name) pair; return {(src, dst): [listeners that received it]}.

        Every datagram has its own payload, so a datagram that reaches the wrong device is seen too.
        """
        result = {}
        by_src = {}
        for src, dst in pairs:
            by_src.setdefault(src, []).append(dst)
        for src, dsts in by_src.items():
            marks = {name: node.mark() for name, node in listeners.items()}
            tokens = {}
            for dst in dsts:
                self._token = getattr(self, "_token", 0) + 1
                tokens[dst] = f"tok{self._token:05d}"
                listeners[src].udp_send(addr[dst], tokens[dst], port)
                time.sleep(0.15)
            time.sleep(wait)
            for dst in dsts:
                result[(src, dst)] = sorted(n for n, node in listeners.items() if node.got(tokens[dst], marks[n]))
        return result

    def child_table(self):
        """Rows of the router's `child table`: {ext address: {'rloc16', 'pan'}}."""
        rows = {}
        for line in self.router.cmd("child table").out:
            if not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if not cells or cells[0] == "ID" or set(cells[0]) <= set("-+:"):
                continue
            pan = int(cells[-2], 16) if re.fullmatch(r"0x[0-9a-f]+", cells[-2]) else None
            rows[cells[-1]] = {"id": cells[0], "rloc16": cells[1], "pan": pan}
        return rows

    def stop(self):
        for n in list(self.nodes.values()) + [self.router]:
            n.stop()


class Checks:
    """Collects the checks of one test: prints PASS or FAIL for each and writes them to result.json."""

    def __init__(self, run_dir):
        self.run_dir, self.rows = run_dir, []

    def check(self, name, got, want=True):
        ok = got == want
        self.rows.append({"check": name, "pass": ok, "got": repr(got), "want": repr(want)})
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"\n      got  {got!r}\n      want {want!r}"), flush=True)
        return ok

    def note(self, name, value):
        """A value that is recorded but is not a pass/fail check."""
        self.rows.append({"note": name, "value": repr(value)})
        print(f"NOTE  {name}: {value!r}", flush=True)

    def finish(self):
        import json
        checks = [r for r in self.rows if "check" in r]
        failed = [r for r in checks if not r["pass"]]
        os.makedirs(self.run_dir, exist_ok=True)
        json.dump({"passed": len(checks) - len(failed), "failed": len(failed), "rows": self.rows},
                  open(os.path.join(self.run_dir, "result.json"), "w"), indent=1)
        print(f"RESULT {len(checks) - len(failed)} of {len(checks)} checks passed", flush=True)
        return 1 if failed else 0
