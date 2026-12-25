# CandyWake Windows

**Lightweight · Batch Wake-on-LAN · Run only when needed**

[简体中文](README.md) | [English](README_EN.md)

CandyWake Windows is a native Win32 C++ Wake-on-LAN utility for local networks and multi-device management. No cloud account, driver or resident keep-alive service.

[Download 0.10.17](https://github.com/forMoneyUp/CandyWake-Windows/releases/tag/v0.10.17) · [Official website](https://aibit.ltd/en/projects/candywake/windows/) · [Android edition](https://github.com/forMoneyUp/CandyWake) · [Issues](https://github.com/forMoneyUp/CandyWake-Windows/issues)

![Device management](docs/images/candywake-windows-devices.png)
![Batch wake settings](docs/images/candywake-windows-batch.png)

Screenshots contain fictional sample devices.

## Features

- IPv4 UDP broadcast/unicast magic packets, configurable port, single and batch wake, bounded adaptive performance.
- Device groups, tags, names, search, sortable and resizable columns, persistent selections and batch editing.
- User-initiated local IPv4 ARP scanning, cached ARP fallback and auxiliary IPv6 neighbor-cache discovery.
- On-demand online probing, scheduled wake via Windows Task Scheduler (once, daily, weekly), optional completion notifications.
- Batch pauses for power-load management, bounded local logs and UDP magic-packet listening on a configurable port.
- Validated JSON import/export, atomic saves, backup recovery and a same-directory single-instance safeguard.
- Simplified Chinese, Traditional Chinese and English; light, dark and automatic themes.

## Download and build

Extract the release ZIP to a writable directory and launch the x64 EXE on 64-bit Windows or x86 EXE on 32-bit Windows. No separate C++ runtime is required. Enable WOL in the target's firmware/network settings. Test one device before bulk or scheduled wake.

**The 0.10.17 executables are unsigned.** Windows may show an unknown-publisher warning. Verify SHA-256 against the release manifest or build from source; keep system security protections enabled.

Build using Visual Studio MSVC v143 (14.44), Windows SDK 10.0.26100.0, CMake and Ninja. Adjust the VS path in `build.cmd` to your installation, then run `build.cmd` (both architectures) or specify x64/x86. Candidate binaries are in `out/staging`.

Target compatibility: Windows 7 SP1 to Windows 11. The 0.10.17 candidate passed 60 core and 3 native UI smoke cases per architecture on Windows 11, plus 2,000 exact loopback packets. Full physical Win7 and all touch/DPI combinations were not revalidated for this release. [Release audit](docs/RELEASE-AUDIT.md).

A successful UDP send does not prove boot or physical network delivery. IPv6 discovery is auxiliary cache-based, not exhaustive IPv6 scanning or IPv6 WOL. SSH execution is not supported in this release. Scheduled wake depends on Windows and network availability. Use only on authorized networks and devices.

## Privacy and license

Device configuration, plans and logs are local. See [privacy](PRIVACY.md), [interchange format](docs/interchange-v1.md), and [third-party notices](THIRD-PARTY-NOTICES.txt).

Copyright 2026 AiBit. [Apache License 2.0](LICENSE). nlohmann/json is MIT-licensed.
