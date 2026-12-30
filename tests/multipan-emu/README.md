# Multi-PAN tests with emulated devices

Each emulated device is one `ot-cli` process of the OpenThread simulation platform. The router runs this tree with Multi-PAN on. The end devices run unmodified OpenThread 53e832214, so they hold no Multi-PAN code. `t09_tmf.py` uses a second build of the same unmodified source with four standard build switches on (`OT_BORDER_ROUTER`, `OT_SERVICE`, `OT_NETDIAG_CLIENT`, `OT_ANYCAST_LOCATOR`), because the default build has no CLI command for some management requests. The devices talk over the simulated IEEE 802.15.4 radio (UDP on localhost), which has Multi-PAN support modelled on the nRF528xx radio firmware (`examples/platforms/simulation/radio.c`).

    tests/multipan-emu/build.sh          # 10 to 25 min on 2 cores; binaries go to ~/multipan-emu-build
    tests/multipan-emu/run_all.sh        # every test below, about 25 min; prints one line per test

| Test | What it checks |
| --- | --- |
| `t01_baseline.py` | The behaviour recorded at `feature/ot-multipan-v10` @ 79402c7. Prints values, no pass/fail. |
| `t03_unicast.py` | Default deny between networks in both directions; a link opens exactly that pair; removing it closes the pair; traffic inside a group; device to router; sleepy and main-network devices; fragmented packets; the `panlink` command, its errors, the refused counter and the log line. |
| `t04_multicast.py` | A multicast from a device reaches its own network and the linked networks only, for rx-on and for sleepy devices; a multicast of the router reaches all networks. |
| `t05_lifecycle.py` | Links survive a router restart; they vanish when their PAN is revoked, when their group is deleted and when the PAN is handed to a new device; the other links follow their PANs when the PAN ID list changes. |
| `t06_mesh.py` | The same rules for frames with a mesh header (full-Thread-device children) and with a second router on the main network. |
| `t07_regression.py` | Runs `t01_baseline.py` twice and compares with the recorded baseline: with all networks linked nothing differs; with no links only traffic between networks differs. |
| `t08_pool.py` | The router's own PAN is never handed out: with the pool empty a solo device and a new group are refused; a PAN that is free again is handed out next. Without a PAN ID list a joiner gets the router's own PAN, as in stock Thread. |
| `t09_tmf.py` | Management requests (TMF) of a device on a pool PAN are refused in one place: dataset get and set, network data, diagnostics, anycast locate, the petition to become commissioner and the request for a router ID. The same requests of a device on the main network are served. |
| `t10_addrquery.py` | The router answers an address query for a child only when the asker's network is the child's network or is linked to it, for askers on pool PANs and on the main network. |
| `t11_source.py` | A device cannot send in the name of a device of another network: it adds that device's address (`ipaddr add`) and pings from it (`ping -I`); the router drops the packets and nothing reaches the other device, from the router or from a device linked to both. The router's own address queries follow the links of the packet they are sent for. No error comes back for an RLOC16 that does not exist. |
| `t12_takeover.py` | A device cannot take over an address that the router or a device of another network holds; the first holder keeps it until it gives it up. Inside one network the last registration wins, as in stock Thread. |
| `t13_entry.py` | A device that attaches on its own network with the extended address of a child of another network (`extaddr`) gets a child entry of its own: no RLOC16, address or link of the other device passes to it, and the other device gets its entry back when it attaches again. A full Thread device on a pool PAN that makes itself leader (`leaderweight 255`, `state leader`) is ignored by the router. |
| `t14_wildcard.py` | A joiner entry that names no EUI-64 (the wildcard `*` or a discerner) is refused while a PAN ID list exists, and one added before the list existed is no longer used. Without a PAN ID list it works as in stock Thread. |

`t03` and later print `PASS` or `FAIL` for each check, end with `RESULT n of m checks passed`, write `result.json` in their run folder and exit with 1 if a check failed.

- `otsim.py`: the driver. It sends the same CLI commands as the hardware scripts (dataset with `panids` and `pankeys`, `commissioner group add` before `commissioner joiner add`, `joiner start`, `thread start`).
- Each test keeps every device's transcript under `~/multipan-emu-build/runs/<test>/`.
- UDP datagrams sent one way (`Net.udp_reach`, `Net.udp_matrix`) tell which direction of a pair is open. A ping needs both directions.
- Give each test its own `port_offset`, so tests can run at the same time.

What this does not test: the nRF radio firmware, radio timing and range, and many devices sharing a real channel.

## Rehearsals of the hardware test plan

The tests above use simulation-platform builds. In the lab the router and the end devices are OpenThread posix hosts (`ot-cli`), each on a radio co-processor. `build.sh lab` builds that configuration for emulation: the router host of this tree with the cmake options of the lab's build script, the stock end-device host (and a second one with the management commands), each on a simulated radio co-processor (`ot-rcp`). `posix_node.py` starts one host on its co-processor and puts the host's log, which comes on a second stream, into the same transcript as its CLI output. Every `t*.py` test also runs against the router in that configuration: `MULTIPAN_ROUTER_BIN=~/multipan-emu-build/lab/router tests/multipan-emu/run_all.sh`.

`hw.py` drives these devices with the command sequences of the lab's scripts (the 63-PAN dataset sent line by line, the onboarding steps, the restart that sends the dataset again, the revocation, `ping <address> <size> <count> <interval>`, UDP on port 5683, `tcp benchmark run`). The `h*.py` files run each test of the hardware plan in that form before it is run on hardware:

    tests/multipan-emu/build.sh lab      # after router and stock; about 2 min
    tests/multipan-emu/run_lab.sh        # every rehearsal below, about 12 min

| Rehearsal | What it runs |
| --- | --- |
| `h1_links.py` | Default deny over all ordered pairs of six devices (two solo, a group of two, a sleepy device, a device on the main network with a typed-in dataset); links named by PAN ID, `group` and `main`; TCP across a link; multicast to `ff03::1` and to the all-Thread-nodes address in every link state; fragmented packets. |
| `h3_lifecycle.py` | Links over a router restart done as in the lab, over the revocation of a PAN, and for a device that is onboarded again. With a 3-PAN dataset: the fourth device, wildcard and discerner joiner entries. |
| `h4_mgmt.py` | Nine management requests of a pool device and the request for a router ID are refused, the same requests from the main network are served. A device that uses another device's address (`ipaddr add`, `ping -I`), takes its extended address (`extaddr`), or makes itself leader. |
| `h5_mesh.py` | Mesh-header frames: two solo devices in mode `rdn` on pool PANs ping each other with 64 and 600 bytes across a link, and are closed without it. |
| `h8_perf.py` | The performance scenarios that send between networks, in small: pairs, bulbs in unicast mode, flows, with and without the links they need; several devices pinging the router at once. |
| `h9_pending.py` | A pending channel change with a link in place and a sleepy device: what each child holds before, after the change and after the switch. |
| `h10_positions.py` | Links between PANs at positions 1, 32, 33 and 63 of the PAN ID list, over a restart. |

