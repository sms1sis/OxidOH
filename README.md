# OxidOH

A Rust implementation of an Oblivious DNS over HTTPS (ODoH) proxy for Android, featuring unique hexagonal branding and robust connectivity.

## Features

- **Rust-Powered Proxy:** High-performance ODoH backend (`tokio`, `reqwest`, `odoh-rs`) with sharded DNS caching and in-flight query deduplication.
- **Mix-and-Match Target × Relay Selector:** Independently choose any ODoH target resolver and any relay proxy (or Direct / Custom) from the dashboard.
- **Strict TLS Verification:** Full certificate verification via `rustls` and `rustls-platform-verifier` for both target config fetches and relays.
- **Robust Config Fetching:** Implements RFC 9230 with multi-path fallbacks, automatic retries (5 attempts), and dynamic User-Agent (`oxidoh/0.6.0`).
- **Dynamic Service Switching:** Gated restarts with `isProxyReady()` / `hasProxyFailed()` JNI readiness checks and automatic heartbeat pause/resume.
- **Smart Bootstrapping:** Resolves via configurable DNS servers (`1.1.1.1,8.8.8.8` default, 3 s timeout) with Cloudflare/Google fallback and last-resort hardcoded IPs.
- **Activity Logging & Telemetry:** Real-time query intercept log, cache hit rate, latency tracking, and user toggles for logging and telemetry.
- **Hexagonal Branding:** Custom hexagonal launcher and notification icons.

## Screenshots (Dark theme)

<br/>
<p align="center">
  <img src="screenshots/ss1.png" width="150" />
  <img src="screenshots/ss2.png" width="150" />
  <img src="screenshots/ss3.png" width="150" />
  <img src="screenshots/ss4.png" width="150" />
  <img src="screenshots/ss5.png" width="150" />
</p>
<br/>

## Building for Android

### Prerequisites

1.  **Rust & Cargo:** Install via `rustup`.
2.  **Android Targets:** Add `aarch64-linux-android` target.
3.  **Android NDK:** Set `ANDROID_NDK_HOME` environment variable.
4.  **cargo-ndk:** `cargo install cargo-ndk`.

### Build Steps

1.  **Build Native Library:**
    ```bash
    ./build_android.sh
    ```
2.  **Assemble APK:**
    ```bash
    cd android && ./gradlew assembleDebug
    ```

## Usage

Pick any **Target Resolver** and any **Relay Proxy** independently on the dashboard (default: **Cloudflare** + **Fastly**):

### Verified ODoH Targets (`// TARGET_RESOLVER`)
| Target | Endpoint | Region |
| :--- | :--- | :--- |
| **Cloudflare** | `https://odoh.cloudflare-dns.com/dns-query` | Global (Anycast) |
| **Crypto.sx** | `https://odoh.crypto.sx/dns-query` | Global |
| **Tiarap.org** | `https://doh.tiarap.org/odoh` | Global / Asia |
| **Tiarap JP** | `https://doh.tiar.app/odoh` | Japan |
| **dnscry.pt Dhaka** | `https://dac01.dnscry.pt/dns-query` | Dhaka, BD |
| **dnscry.pt Mumbai** | `https://bom02.dnscry.pt/dns-query` | Mumbai, IN |
| **dnscry.pt Singapore** | `https://sin03.dnscry.pt/dns-query` | Singapore |
| **dnscry.pt Hong Kong** | `https://hkg01.dnscry.pt/dns-query` | Hong Kong |
| **dnscry.pt Frankfurt** | `https://fra01.dnscry.pt/dns-query` | Frankfurt, DE |
| **dnscry.pt Amsterdam** | `https://ams01.dnscry.pt/dns-query` | Amsterdam, NL |
| **dnscry.pt London** | `https://lon01.dnscry.pt/dns-query` | London, UK |
| **dnscry.pt Zurich** | `https://zrh01.dnscry.pt/dns-query` | Zurich, CH |
| **dnscry.pt New York** | `https://nyc01.dnscry.pt/dns-query` | New York, US |
| **Custom Target** | User-defined | — |

### Verified ODoH Relays (`// RELAY_PROXY`)
| Relay | Endpoint | Mode |
| :--- | :--- | :--- |
| **None (Direct)** | *(direct to target)* | `DIRECT` (resolver sees your IP) |
| **Fastly** | `https://odoh-relay.edgecompute.app/proxy` | `OBLIVIOUS` (Default) |
| **Numa** | `https://odoh-relay.numa.rs/relay` | `OBLIVIOUS` |
| **sh2o** | `https://odoh-relay.sh2o.link/proxy` | `OBLIVIOUS` |
| **Custom Relay** | User-defined | `OBLIVIOUS` |

The app automatically fetches and refreshes ODoH configurations (including on-demand refresh on HTTP `401`), enforces `tcp_client_limit` with a semaphore, caches positive and negative (RFC 2308) responses in a 16-shard cache, deduplicates concurrent in-flight lookups, and maintains an HTTPS heartbeat.

*(All listed targets and relays were verified compatible with `odoh-rs` using RFC 9230 X25519 / HKDF-SHA256 / AES-128-GCM. Legacy Equinix/SURF relays and Snowstorm were removed due to NXDOMAIN / unsupported KEM.)*

### The 6 Requirements for "Real" ODoH
This app is designed to fulfill all requirements for true Oblivious DNS-over-HTTPS in Relayed (`OBLIVIOUS`) mode:
1. **No direct contact** between your device and the DNS resolver.
2. **Proxy-First routing** where queries are sent to a relay.
3. **Zero-Knowledge Proxy:** The relay cannot see which websites you are visiting.
4. **Resolver Anonymity:** The DNS resolver cannot see your original IP address.
5. **Double Encryption:** DNS payloads are encrypted for the resolver and wrapped in TLS for the proxy.
6. **Explicit ODoH Support:** Full implementation of RFC 9230 (not just standard DoH).

## Technical Details

- **Backend:** Built with `tokio`, `reqwest`, `hickory-resolver`, `rustls` (`aws-lc-rs`), `rustls-platform-verifier`, and `odoh-rs`.
- **Networking:** Uses `std::net` non-blocking sockets for Android SELinux compatibility, single-stream `android_logger` diagnostics (`adb logcat --pid=$(adb shell pidof -s io.github.sms1sis.oxidoh) -s OxidOH`), and JNI lifecycle flags (`isProxyReady` / `hasProxyFailed`).
- **Frontend:** Modern Jetpack Compose Material 3 UI with dual Target × Relay selectors, real-time latency, intercept logs, and telemetry.

## Contributing

Contributions are welcome! Please open an issue or pull request.
