# OxidOH

A Rust implementation of an Oblivious DNS over HTTPS (ODoH) proxy for Android, featuring unique hexagonal branding and robust connectivity.

## Features

- **Rust-Powered Proxy:** High-performance ODoH backend for enhanced privacy.
- **Robust Config Fetching:** Implements RFC 9230 with multi-path fallbacks, automatic retries (5 attempts), and rotated User-Agents (oxidoh/0.3.0).
- **Verified Service Providers:** Curated list of high-reliability ODoH targets and relays (Cloudflare, Crypto.sx, dnscry.pt, Tiarap).
- **Dynamic Service Switching:** Optimized background service for seamless switching between providers.
- **Hexagonal Branding:** Custom hexagonal launcher and notification icons for a modern look.
- **Smart Bootstrapping:** Hardcoded fallbacks for unreliable providers to ensure constant connectivity.
- **Activity Logging:** Real-time feedback in the app's activity tab, including detailed error reporting.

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

Select from verified high-reliability profiles:
- **Cloudflare via Fastly:** Global relaying via Fastly's edge compute (Default).
- **Cloudflare via Numa:** Relayed through Numa (`odoh-relay.numa.rs/relay`).
- **Cloudflare via sh2o:** Relayed through sh2o (`odoh-relay.sh2o.link/proxy`).
- **Crypto.sx via Fastly:** Community-maintained privacy target with Fastly relaying.
- **dnscry.pt (Dhaka / Mumbai / Singapore / Frankfurt):** Regional ODoH targets paired with Fastly or Numa relays.
- **Cloudflare Direct:** Direct connection to Cloudflare (Fastest, no relay).
- **Tiarap.org / Tiarap JP / dnscry.pt Dhaka Direct:** Independent high-privacy targets for direct connection.

The app automatically handles ODoH configuration fetching, performs on-demand refreshes if keys expire (401 errors), and maintains a heartbeat to ensure the proxy is always active.

## ODoH Profiles & Privacy

The application offers several connection profiles. Selecting a **Relayed** profile is required for "True ODoH" privacy (hiding your IP from the resolver).

| Profile | Type | Privacy Level | Use Case |
| :--- | :--- | :--- | :--- |
| **Cloudflare via Fastly** | **Relayed** | **Maximum (Oblivious)** | Hides your IP from Cloudflare using Fastly's global edge network. |
| **Cloudflare via Numa** | **Relayed** | **Maximum (Oblivious)** | Hides your IP from Cloudflare using Numa's ODoH relay (`odoh-relay.numa.rs/relay`). |
| **Cloudflare via sh2o** | **Relayed** | **Maximum (Oblivious)** | Hides your IP from Cloudflare using sh2o's ODoH relay (`odoh-relay.sh2o.link/proxy`). |
| **Crypto.sx via Fastly** | **Relayed** | **Maximum (Oblivious)** | Hides your IP from Crypto.sx using Fastly's global edge network. |
| **dnscry.pt Dhaka via Fastly** | **Relayed** | **Maximum (Oblivious)** | Regional Dhaka resolver (`dac01.dnscry.pt`) relayed through Fastly. |
| **dnscry.pt Mumbai via Fastly** | **Relayed** | **Maximum (Oblivious)** | Regional Mumbai resolver (`bom02.dnscry.pt`) relayed through Fastly. |
| **dnscry.pt Singapore via Fastly** | **Relayed** | **Maximum (Oblivious)** | Regional Singapore resolver (`sin03.dnscry.pt`) relayed through Fastly. |
| **dnscry.pt Frankfurt via Numa** | **Relayed** | **Maximum (Oblivious)** | Regional Frankfurt resolver (`fra01.dnscry.pt`) relayed through Numa. |
| **Cloudflare Direct** | Direct | High (Encryption) | Direct connection to Cloudflare (Resolver sees your IP). |
| **Tiarap.org Direct** | Direct | High (Encryption) | Direct connection to Tiarap (`doh.tiarap.org/odoh`). |
| **Tiarap JP Direct** | Direct | High (Encryption) | Direct connection to Tiarap's Japan-based privacy resolver. |
| **dnscry.pt Dhaka Direct** | Direct | High (Encryption) | Direct connection to dnscry.pt's Dhaka node (`dac01.dnscry.pt`). |
| **Custom ODoH** | Direct/Relay | High (Encryption) | Manually configure a custom ODoH target and optional relay. |

### The 6 Requirements for "Real" ODoH
This app is designed to fulfill all requirements for true Oblivious DNS-over-HTTPS in Relayed mode:
1. **No direct contact** between your device and the DNS resolver.
2. **Proxy-First routing** where queries are sent to a relay.
3. **Zero-Knowledge Proxy:** The relay cannot see which websites you are visiting.
4. **Resolver Anonymity:** The DNS resolver cannot see your original IP address.
5. **Double Encryption:** DNS payloads are encrypted for the resolver and wrapped in TLS for the proxy.
6. **Explicit ODoH Support:** Full implementation of RFC 9230 (not just standard DoH).

## Technical Details

- **Backend:** Built with `tokio`, `reqwest`, and `odoh-rs`.
- **Networking:** Uses `SO_REUSEADDR/PORT` for stable restarts and custom JNI logging for real-time diagnostics.
- **Frontend:** Modern Jetpack Compose UI with real-time latency and query logging.

## Contributing

Contributions are welcome! Please open an issue or pull request.
