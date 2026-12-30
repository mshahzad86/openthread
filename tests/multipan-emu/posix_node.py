#!/usr/bin/env python3
"""One OpenThread posix host (`ot-cli`) on a simulated radio co-processor (`ot-rcp`), as one emulated device.

Usage: posix_node.py <ot-cli> <ot-rcp> <node_id>, in the node's folder. build.sh writes launchers that call it, so
that otsim.Node can start such a device like any other (`<launcher> <node_id>`). Settings go to ./settings. The host prints CLI output on stdout and, with -v,
its log on stderr with an "ot-cli[pid]: " prefix. This wrapper writes both to its stdout as whole lines, without the
prefix, so that a log line never lands inside a CLI line.
"""
import os, re, signal, subprocess, sys, threading, time

host, rcp, node_id = sys.argv[1], sys.argv[2], sys.argv[3]
url = f"spinel+hdlc+forkpty://{rcp}?forkpty-arg={node_id}"
p = subprocess.Popen([host, "-v", "--data-path", os.path.join(os.getcwd(), "settings"), url], stdin=sys.stdin,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
lock = threading.Lock()
prefix = re.compile(rb"^[^ ]*ot-cli\[\d+\]: ")


def pump(stream, strip):
    buf = b""
    while True:
        chunk = stream.read(4096)
        if not chunk:
            break
        if not strip:
            time.sleep(0.03)  # CLI output waits a moment, so that a log line written just before it comes first
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if strip:
                line = prefix.sub(b"", line)
            with lock:
                sys.stdout.buffer.write(line + b"\n")
                sys.stdout.buffer.flush()


def stop(*_):
    p.terminate()


signal.signal(signal.SIGTERM, stop)
ts = [threading.Thread(target=pump, args=(p.stdout, False)), threading.Thread(target=pump, args=(p.stderr, True))]
for t in ts:
    t.start()
p.wait()
for t in ts:
    t.join(2)
