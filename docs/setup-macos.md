# Image Signing Setup — macOS

These notes describe the host setup used on Apple Silicon macOS for the controlled image-signing experiment with an authorized, rooted Pixel 10 Pro. They document the research environment rather than a supported Google workflow.

## 1. Host dependencies

Install OpenJDK 17 and CMake using Homebrew. Install Android SDK command-line tools and platform-tools from the [Android developer tools page](https://developer.android.com/tools), and configure the SDK for API 36, Build Tools 36.0.0, and NDK 29.0.14206865. Use a Python 3 virtual environment for Python dependencies.

The experiment used Protocol Buffers compiler (`protoc`) 3.19.6. On Apple Silicon, the Intel build may require Rosetta. Refer to the [Protocol Buffers releases](https://github.com/protocolbuffers/protobuf/releases) for the compiler.

## 2. Platform-specific notes

- Set `JAVA_HOME`, `ANDROID_HOME`, and `ANDROID_NDK_ROOT` for your local installation.
- Make the SDK command-line tools and platform-tools available on `PATH`.
- Persist environment variables in the configuration file appropriate to your shell (`~/.zshrc` or `~/.bash_profile`).
- The research environment required an explicit compiler location for CMake and a Python package-discovery workaround for the editable Keystork installation.
- The C2PA Python dependency is `c2pa-python`, imported as `c2pa`, not the unrelated package named `c2pa`.

## 3. Research workflow

The team used David Buchanan's Keystork framework to study hardware-backed certificate enrollment and image signing. The experiment involved examining challenge responses, attestation chains, certificate signing requests, issued certificates, and signed media. For general framework documentation, see [Keystork](https://github.com/DavidBuchanan314/keystork).

For safe local C2PA signing and validation using your own credentials, see the [C2PA Python library](https://github.com/contentauth/c2pa-python).

## 4. Traffic analysis and research artifacts

Charles Proxy was used to examine HTTPS traffic from the host-side experimental client. Generate and export your own Charles root CA certificate, and configure trust only in an isolated, authorized test environment. See [Charles SSL Proxying documentation](https://www.charlesproxy.com/documentation/proxying/ssl-proxying/).

Do not publish private keys, device-specific attestation credentials, device identifiers, authentication tokens, or unredacted network captures. Remove experimental CA trust when testing is complete.
