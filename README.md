# overt

**Repository:** [https://github.com/knoblab/overt](https://github.com/knoblab/overt)  
**Support:** [Buy me a coffee](https://buymeacoffee.com/knoblab)

`overt` is a lightweight Windows anti-censorship tool that bypasses SNI/DPI network inspection at the packet level and optionally protects DNS queries via DoH (DNS-over-HTTPS).

---

## Features (`overt 1.0.0`)

### Packet-Level WinDivert Engine
* **WinDivert 2.2.2 Kernel Driver**: Uses a precision kernel payload filter (`TCP:443` ClientHello `0x16 0x03 ... 0x01` + ML-KEM768 Segment-2 continuation, `TCP:80` HTTP `GET`/`POST`/`HEAD`, and optional `UDP:443` QUIC) with MTU-safe TCP segmentation (`MAX_TCP_SEG_PAYLOAD = 1200`) so bulk HTTPS traffic stays in the kernel at native line speed without modifying system WinINet proxy settings (`ProxyEnable`).
* **Presets**:
  * **Standard**: Clean in-order `MultiSplit` (header + SNI midpoint cuts with non-blocking async delay) + HTTP `Host:` split + QUIC drop.
  * **Restricted**: Valid-decoy `FakeDisorder` + `MultiSplit` (bad TCP checksum decoy ClientHello + reverse-order split) + HTTP `Host:` split + QUIC drop.
  * **Custom**: Configurable `Fake+Dis`, `Disorder`, `SNI`, `Header`, or `Fake` strategies, split delay, fake packet TTL (`Auto`/badsum or `1..16`), and QUIC blocking.
* **Global DNS Selector (`Off`, `Auto`, `Google`, `Cloudflare`)**:
  * `Off` uses standard OS DNS without intercepting `UDP:53`.
  * `Auto`, `Google`, and `Cloudflare` intercept outbound `UDP:53` queries for public domains and forward them over persistent Keep-Alive RFC 8484 DoH with a DNS-TTL-aware in-memory cache, while passing local/intranet domains through to OS DNS.
  * `Auto` runs a parallel multi-endpoint latency benchmark across DoH endpoints and picks the fastest reachable resolver.
* **Domain Rules**: Exclude trusted domains from bypass (`Exclude Listed`) or target only specific domains (`Only Listed`) with automatic subdomain matching.

### UI & Installer
* **Minimalist Popup (`384 × 274`)**: Light and Dark themes with bundled `IBM Plex Sans KR` fonts, animated `CO` toggle, sliding segmented controls, and HiDPI/4K UI Scale (`Auto`, `100%`, `125%`, `150%`) with automatic active-monitor scaling.
* **On-Demand WebView2**: Closing or unfocusing the popup destroys the WebView2 process while keeping the WinDivert engine and system tray icon active at minimal memory usage.
* **Installer (`overt-setup.exe`)**: Borderless HiDPI GDI+ setup wizard supporting Fresh Install, Maintenance (Update / Uninstall), SCM `WinDivert` driver registration, Start Menu & optional Desktop shortcuts, `App Paths` registration, and elevated Task Scheduler logon startup.

---

## Build from Source (Windows)

**Prerequisites:** Rust toolchain, Node.js / npm, and Windows 10/11 (x64).

```powershell
# 1. Build frontend assets (ui/dist)
cd ui
npm ci
npm run build
cd ..

# 2. Run unit tests
cargo test --bin overt

# 3. Build main app first (overt-setup embeds target/release/overt.exe)
cargo build --release --bin overt

# 4. Build standalone installer
cargo build --release --bin overt-setup
```

### CLI Options
```powershell
# Headless mode (no tray or WebView2)
.\overt.exe --headless

# Emergency WinINet proxy cleanup
.\overt.exe --restore
```

---

## License

* Distributed under the [GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)](LICENSE), with a Section 7 Additional Permission for linking/distributing Microsoft's `WebView2Loader.dll`. (`Copyright (C) 2026 Knoblab`)
* Third-party notices including `WinDivert 2.2.2`, `IBM Plex Sans KR`, and `WebView2Loader.dll` are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
