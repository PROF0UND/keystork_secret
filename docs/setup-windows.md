# Image Signing Setup — Windows (Ubuntu/Linux Environment)

These notes describe the Linux-based host setup used on Windows for the controlled image-signing experiment with an authorized, rooted Pixel 10 Pro. 
Commands below are for Ubuntu/Linux, not native PowerShell.

## 1. Host dependencies

Install the development dependencies in the Linux environment:

```bash
sudo apt update
sudo apt install openjdk-17-jdk unzip cmake python3-pip python3-venv
```

Install Android SDK command-line tools and platform-tools from the [Android developer tools page](https://developer.android.com/tools). The experiment used Android API 36, Build Tools 36.0.0, and NDK 29.0.14206865.

## 2. Platform-specific notes

- Set `ANDROID_HOME` and `ANDROID_NDK_ROOT` for your local SDK installation.
- Add the SDK command-line tools and platform-tools to `PATH`.
- Persist environment variables in `~/.bashrc` or `~/.zshrc`, as appropriate.
- Use a Python virtual environment to avoid Ubuntu's externally managed Python restrictions (PEP 668).
- The C2PA Python dependency is `c2pa-python`, imported as `c2pa`, not the unrelated package named `c2pa`.
- USB device access depends on the Windows-hosted Linux environment. Verify that the authorized test device is accessible before conducting experiments.

## 3. Research workflow

The team used David Buchanan's Keystork framework to study hardware-backed certificate enrollment and image signing. The experiment involved examining challenge responses, attestation chains, certificate signing requests, issued certificates, and signed media. For general framework documentation, see [Keystork](https://github.com/DavidBuchanan314/keystork).

For safe local C2PA signing and validation using your own credentials, see the [C2PA Python library](https://github.com/contentauth/c2pa-python).

## 4. Traffic analysis and research artifacts

Charles Proxy was used to examine HTTPS traffic from the host-side experimental client. Generate and export your own Charles root CA certificate, and configure trust only in an isolated, authorized test environment. See [Charles SSL Proxying documentation](https://www.charlesproxy.com/documentation/proxying/ssl-proxying/).

Do not publish private keys, device-specific attestation credentials, device identifiers, authentication tokens, or unredacted network captures. Remove experimental CA trust when testing is complete.
