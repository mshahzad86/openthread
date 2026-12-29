# Multi-PAN tests with emulated devices

Each emulated device is one `ot-cli` process of the OpenThread simulation platform. The router runs this tree with
Multi-PAN on. The end devices run unmodified OpenThread 53e832214, so they hold no Multi-PAN code. The devices talk
over the simulated IEEE 802.15.4 radio (UDP on localhost), which has Multi-PAN support modelled on the nRF528xx radio
firmware (`examples/platforms/simulation/radio.c`).

    tests/multipan-emu/build.sh          # about 25 min on 2 cores; binaries go to ~/multipan-emu-build
    python3 tests/multipan-emu/t01_baseline.py
    python3 tests/multipan-emu/t02_pool.py

- `otsim.py`: the driver. It sends the same CLI commands as the hardware scripts (dataset with `panids` and
  `pankeys`, `commissioner group add` before `commissioner joiner add`, `joiner start`, `thread start`).
- Each test prints one line per check and keeps every device's transcript under `~/multipan-emu-build/runs/<test>/`.
- Give each test its own `port_offset`, so tests can run at the same time.

What this does not test: the nRF radio firmware, radio timing and range, and many devices sharing a real channel.
