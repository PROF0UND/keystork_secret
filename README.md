# Analysis of C2PA Certificate Revocation on Google Pixel Devices

**UMBC \| INSuRE+E Cybersecurity Research \| Fall 2026**

## Research Team

University of Maryland, Baltimore County (UMBC)

-   Shrikant Bhatnagar
-   Krishna M. Chaulagain
-   Lorena Sarasua-Fernandez
-   Ilya Shchelokov

**Problem Mentor:** Edward Zieglar (NSA)\
**Supervising Faculty:** Alan T. Sherman (UMBC), Sean Moulton (UMBC)

## Tools and Technologies

-   Google Pixel 10 Pro and Android StrongBox
-   Android Debug Bridge (ADB)
-   Keystork
-   Python and OpenSSL
-   Charles Proxy and tcpdump
-   Cryptographic Protocol Shapes Analyzer (CPSA version 4.4.8)

## Project Overview

This research investigates the security, privacy, and certificate revocation properties of Google's implementation of the Coalition for Content Provenance and Authenticity (C2PA) on Pixel devices.

We examine the relationship between Android hardware attestation, Remote Key Provisioning (RKP), and C2PA certificate acquisition to determine whether compromised devices can be prevented from obtaining new signing certificates while preserving public-facing privacy.

## Research Deliverables

- [Research Paper (PDF)](reports/final-paper.pdf) — Detailed research methodology, formal analysis, findings, and discussion.
- [Research Presentation (PDF)](reports/final-presentation.pdf) — Overview of our research and experimental results.
- [Research Poster (PDF)](reports/final-poster.pdf) — Concise visual summary of our research objectives, methodology, and key findings.

## Motivation

<p align="center">
<img src="assets/diagrams/Real_or_AI.png" width="600">
</p>
<p align="center">
  <em>Figure: Real photo, or AI-generated?</em>
</p>

C2PA provides cryptographically verifiable information about the origin and history of digital content. However, previous research demonstrated that a compromised Google Pixel can use legitimate hardware-backed signing credentials to sign arbitrary images outside the intended camera workflow.

Revoking individual signing certificates may be insufficient if a compromised device can continually acquire new credentials. At the same time, device-level revocation raises questions about anonymity and unlinkability.

<p align="center">
  <img src="assets/diagrams/Two_Scenarios_of_Revocation.png" width="600"
       alt="Two Scenarios of Revocation">
</p>

<p align="center">
  <em>Figure: Two Scenarios of Revocation:</em>
  <br>
  <em>Scenario 1: Device-level revocation.</em>
  <br>
  <em>Scenario 2: Revoking individual signing certificates.</em>
</p>


## Research Objectives

-   Reconstruct Google's C2PA certificate acquisition protocol.
-   Examine the relationship between hardware attestation, RKP, and C2PA certificate issuance.
-   Investigate Google's privacy-by-design claims and potential device-level linkability.
-   Evaluate the feasibility of targeted device-level revocation.
-   Formally analyze the certificate acquisition protocol using CPSA.

## Background

### C2PA

The Coalition for Content Provenance and Authenticity (C2PA)
develops a technical standard for cryptographically verifiable
digital content provenance.

<p align="center">
  <img src="assets/diagrams/C2PA_Workflow.png" width="500"
       alt="C2PA content provenance workflow">
</p>

<p align="center">
  <em>Figure: Overview of the C2PA content signing and
  verification workflow.</em>
</p>

### OCSP

C2PA uses the Online Certificate Status Protocol (OCSP) and OCSP stapling to implement revocation. C2PA does not use Certificate Revocation Lists (CRLs). [C2PA Docs](https://spec.c2pa.org/specifications/specifications/2.0/specs/C2PA_Specification.html)

The Online Certificate Status Protocol (OCSP) is an Internet protocol (defined in RFC 2560 and updated in RFC 6960) that lets clients check whether an X.509 digital certificate, like an HTTPS/TLS certificate, has been revoked before its expiration date.

<p align="center">
  <img src="assets/diagrams/Online_Certificate_Status_Protocol_OCSP.png" width="800"
       alt="Online Certificate Status Protocol (OCSP) workflow">
</p>

<p align="center">
  <em>Figure: Overview of the Online Certificate Status Protocol (OCSP) workflow.</em>
</p>

## Experimental Analysis

<p align="center">
  <img src="assets/diagrams/Certificate_Chains.png" width="500"
       alt="Certificate Chain used in C2PA Image Signing">
</p>

<p align="center">
  <em>Figure: Certificate Chain used in C2PA Image Signing.</em>
</p>

### Certificate Acquisition Protocol

The certificate acquisition process involves a challenge
request, hardware-backed key attestation, and submission
of a Certificate Signing Request (CSR) to Google's
certificate registration service.

<table>
  <tr>
    <th>Challenge Request</th>
    <th>Certificate Enrollment</th>
  </tr>
  <tr>
    <td>
      <img src="assets/diagrams/signing_flow_1.png" width="450">
    </td>
    <td>
      <img src="assets/diagrams/signing_flow_2.png" width="450">
    </td>
  </tr>
</table>

### Experimental Image Signing Results

We successfully reproduced the C2PA image signing proof
of concept using a rooted Google Pixel 10 Pro and the
Keystork framework.

Our experiments demonstrated that arbitrary images could
be signed using a hardware-backed signing key and a
Google-issued C2PA signing certificate, outside the
intended camera capture workflow.

These experiments provided the foundation for our subsequent
analysis of certificate acquisition, hardware attestation,
certificate revocation, and device-level privacy.

Content Credentials can be verified through several verifiers, including [contentauthenticity.org](https://verify.contentauthenticity.org/).

The following is one of the images signed during our experiments: 
<table>
  <tr>
    <td>
      <img src="assets/signed_images/enc_dr_enis.png" width="350">
    </td>
    <td>
      <img src="assets/signed_images/dr_enis_verified.png" height="450">
    </td>
  </tr>
</table>

## Methodology

-   **Protocol reconstruction:** Examined the `getChallenge` and `enrollAndroid` API exchanges, including challenge nonces, certificate signing requests, and attestation chains.
-   **Experimental reproduction:** Reproduced arbitrary image signing using Google-issued C2PA certificates on a rooted Pixel 10 Pro.
-   **Certificate analysis:** Inspected certificate chains, public keys, serial numbers, validity periods, attestation extensions, and revocation information.
-   **RKP analysis:** Investigated attestation credential storage, consumption, and replenishment.
-   **Network analysis:** Examined certificate acquisition traffic using Charles Proxy and packet capture tools.
-   **Formal analysis:** Developed symbolic protocol models using the Cryptographic Protocol Shapes Analyzer (CPSA).

## Key Findings

<p align="center">
<img src="assets/diagrams/Potential_Network_Vulnerability.png" width="500"
       alt="Potential Man in the Middle Vulnerability diagram">
</p>
<p align="center">
  <em>Figure: Potential Network-Level Privacy Risks.</em>
</p>

-   Hardware-backed private key protection does not prevent unauthorized use of signing functionality on a compromised device.
-   C2PA certificate enrollment incorporates hardware attestation evidence alongside a certificate signing request.
-   The C2PA signing certificates examined in our experiments had validity periods of approximately 30 days.
-   RKP authenticates devices using hardware-rooted identities derived from a Unique Device Secret (UDS). Credentials provisioned through RKP can subsequently appear in application key attestation chains.
-   This relationship provides a potential basis for Google to associate C2PA signing certificates with individual physical devices, even when persistent device identifiers are not publicly exposed.
-   Targeted restrictions on future RKP provisioning and revocation of existing attestation credentials could complement C2PA signing certificate revocation.
-   Controlled HTTPS interception of the proof-of-concept client exposed enrollment messages.


### Certificate Source Remote Key Provisioning
<p align="left">
   <img src="assets/diagrams/Certificate_Source_Remote_Key_Provisioning.png" width="700"
       alt="Certificate Source Remote Key Provisioning">
</p>

### RKP is Not Anonymous to Google
<p align="left">
   <img src="assets/diagrams/RKP_is_Not_Anonymous_to_Google_1.png" width="700"
       alt="RKP is Not Anonymous to Google 1">
</p>
<p align="left">
   <img src="assets/diagrams/RKP_is_Not_Anonymous_to_Google_2.png" width="700"
       alt="RKP is Not Anonymous to Google 2">
</p>


## Privacy and Revocation

Our central research inference is that public-facing unlinkability and issuer-side device identification are not necessarily mutually exclusive.


| Revocation Level | Target | Intended Effect |
| --- | --- | --- |
| Device | Hardware-rooted device identity | Restrict future RKP provisioning |
| Attestation | Attestation certificate  | Prevent acceptance of revoked attestation credentials |
|  C2PA signing | C2PA signing certificate | Affect trust in previously issued signing credentials |


The effectiveness of device-level revocation depends on Google's provisioning and enrollment policies.

## Future Work

-   Investigate native clients' resistance to TLS interception.
-   Compare attestation chains across physical devices and enrollment sessions.
-   Characterize attestation credential reuse and rotation.
-   Investigate cross-service correlation between RKP and C2PA.
-   Evaluate the enforcement of device-level and attestation-level revocation.
-   Extend CPSA models to additional adversarial scenarios.


## Formal Protocol Analysis (CPSA)

We used the Cryptographic Protocol Shapes Analyzer (CPSA) version 4.4.8 to
formally model and analyze the C2PA certificate acquisition protocol on Google Pixel devices.

The model represents interactions between the Pixel device,
StrongBox, and Google's certificate registration authority.

Our analysis examines possible protocol executions,
authentication properties, and ordering constraints under
the Dolev–Yao adversarial model.

### CPSA Files

The `cpsa/` directory contains the formal protocol model
and its generated analysis results.

| File | Description |
|-----------|-------------|
| [pixel-c2pa.scm](cpsa/pixel-c2pa.scm) | CPSA source file containing the protocol model, roles, assumptions, and initial skeletons. |
| [pixel-c2pa.xhtml](cpsa/pixel-c2pa.xhtml) | Generated visualization of the CPSA analysis results. |
| [pixel-c2pa_shapes.xhtml](cpsa/pixel-c2pa_shapes.xhtml) | Generated visualization focusing on the resulting protocol shapes. |


### Viewing the Results

No CPSA installation is required to view the existing results. 
Simply download either XHTML file and open it in a web browser.

The diagrams illustrate protocol participants, message
exchanges, causal relationships, and possible protocol
executions identified by CPSA.


### Intended vs. Discovered Protocol Execution

The following diagrams compare the intended C2PA certificate
acquisition and signing protocol with a shape discovered by
CPSA when explicit ordering constraints are omitted.

Findings in our Models:
- Potential Message Relay or Interception
- Possible Man-in-the-Middle (MITM) Attack
- Potential Camera Image Forgery Through 
- Unauthorized Signing


<table>
  <tr>
    <th>Intended Protocol Execution</th>
    <th>CPSA-Discovered Shape</th>
  </tr>
  <tr>
    <td valign="top">
      <img src="assets/diagrams/cpsa_intended.png" width="350"
           alt="Intended protocol execution">
    </td>
    <td valign="top">
      <img src="assets/diagrams/cpsa_discovered.png" width="350"
           alt="CPSA-discovered protocol shape">
    </td>
  </tr>
  <tr style="font-style: italic;">
    <td>
      Expected sequence of interactions between the Pixel,
      Google's registration authority, and StrongBox.
    </td>
    <td>
      A possible protocol shape identified by CPSA without
      explicit ordering constraints.
    </td>
  </tr>
</table>

The discovered shape highlights several differences from
the intended protocol execution:

- The challenge nonce can reach StrongBox without an explicit
  forwarding event from the Pixel.
- Google's enrollment operation depends on the signed CSR,
  without establishing the intended Pixel transmission event.
- The signed manifest can reach the Pixel without establishing
  the intended signing request as a causal prerequisite.

These results illustrate the importance of explicitly modeling
authentication and ordering constraints. They do not, by
themselves, demonstrate exploitable vulnerabilities in the
deployed protocol.

The annotated diagrams are provided in the `assets/diagrams` directory.
The original CPSA model and generated visualizations are
available in the `cpsa/` directory.


### Reproducing the Analysis

Install CPSA by following the instructions provided in the
[official CPSA repository](https://github.com/mitre/cpsa).

Navigate to the directory containing the protocol model:

```bash
cd cpsa
```

Run the protocol analysis:

```bash
cpsa -o results.txt model.scm
```

Generate the XHTML visualization:

```bash
cpsagraph -o results.xhtml results.txt
```

Extract the resulting shapes:

```bash
cpsashapes -o shapes.txt results.txt
```

Generate the shapes visualization:

```bash
cpsagraph -o shapes.xhtml shapes.txt
```

Replace `model.scm` with the actual source filename.

Open the generated XHTML files in a web browser to examine
the results.

### Scope and Limitations

The CPSA results describe possible protocol executions
under the assumptions specified in the formal model.
They do not, by themselves, establish the existence of
exploitable vulnerabilities in the deployed implementation.


## Charles Proxy Configuration

<p align="center">
<img src="assets/diagrams/charles_proxy.png" width="500"
       alt="Charles Proxy diagram">
</p>
<p align="center">
   <a href="https://medium.com/@dilsreccse/analytics-testing-tealium-ga-for-mobile-apps-using-charles-3b0670958ea8">image source</a>
</p>

Charles Proxy was used to inspect HTTPS traffic during the C2PA certificate enrollment protocol.

To reproduce these experiments:

1. Install Charles Proxy.
2. Enable SSL Proxying for the relevant endpoints.
3. Generate and export your own Charles Proxy root CA certificate
   (`Help > SSL Proxying > Save Charles Root Certificate`).
4. Configure your experimental environment to trust the exported
   certificate and route HTTPS requests through Charles Proxy.

The Charles Proxy root CA certificate used during our experiments
is not included in this repository. Researchers should generate
their own certificate for their local experimental environment.

For additional configuration instructions, see the
[Charles Proxy SSL Proxying documentation](https://www.charlesproxy.com/documentation/proxying/ssl-proxying/).


## Reproducing the Image Signing Experiment

<p align="center">
<img src="assets/diagrams/keystork.png" width="300"
       alt="keystork logo">
</p>
<p align="center">
  <a href="https://github.com/DavidBuchanan314/keystork">image source</a>
</p>

As part of our experimental analysis, we reproduced David Buchanan's
C2PA image signing proof of concept using a rooted Google Pixel 10 Pro
and the Keystork framework.

The experiment was successfully reproduced using both macOS
(Apple Silicon) and a Windows-hosted Linux environment.

Reproducing this experiment assumes a rooted Google Pixel phone.

### Prerequisites

- Rooted Google Pixel device
- USB debugging enabled
- Android Debug Bridge (ADB)
- OpenJDK 17
- Android SDK (API level 36)
- Android NDK (29.0.14206865)
- Android Build Tools (36.0.0)
- CMake
- Python 3 and pip
- Python virtual environment
- Keystork
- c2pa-python

### Platform-Specific Setup

The image signing experiment was reproduced on both macOS (Apple Silicon) and a Windows-hosted Linux environment.
The installation and build procedures differ depending on the host operating system.

| Platform | Environment | Setup Guide |
|----------|-------------|-------------|
| macOS | Native macOS (Apple Silicon) | [macOS Setup Guide](docs/setup-macos.md) |
| Windows | Ubuntu/Linux environment | [Windows Setup Guide](docs/setup-windows.md) |

The macOS setup required additional configuration for the Protocol
Buffers compiler (`protoc` 3.19.6) and Python package discovery.

The Windows/Linux setup required a Python virtual environment
to accommodate Ubuntu's externally managed Python environment.

### Python Dependencies

The Python package used for C2PA operations is `c2pa-python`,
which is imported in Python as `c2pa`.

Do not install the unrelated package named `c2pa` from PyPI.

### Experimental Workflow

The image signing experiment consists of the following stages:

1. Configure the host development environment.
2. Build the Keystork server for Android.
3. Connect the rooted Pixel device to the host.
4. Establish communication between the host and the device.
5. Execute the image signing proof of concept.
6. Examine the resulting C2PA signing certificate and signed image.

### Certificate and Traffic Analysis

During the experiment, we examined the certificate enrollment process, including:

- Challenge requests and responses
- Hardware-backed key attestation
- Certificate Signing Requests (CSRs)
- Attestation certificate chains
- Issued C2PA signing certificates
- Timestamp requests
- Resulting signed images

Charles Proxy was used to inspect HTTPS requests generated by
the Python proof of concept in a controlled experimental environment.

### Sensitive Research Artifacts

Device-specific attestation certificates, private keys,
authentication tokens, and other sensitive experimental
artifacts are not intended for public distribution.

Researchers reproducing these experiments should generate
their own credentials and use devices they own or are
authorized to test.

### Attribution

This experiment builds upon David Buchanan's original research
and Keystork framework.

- [Keystork](https://github.com/DavidBuchanan314/keystork)

Our research extends this work through certificate inspection,
protocol analysis, formal modeling, and investigation of
certificate revocation and privacy properties.


## References and Resources

-   [C2PA Technical Specifications](https://spec.c2pa.org/)
-   [Android Hardware-Backed Key Attestation](https://developer.android.com/privacy-and-security/security-key-attestation)
-   [Android Attestation Certificate Status List](https://android.googleapis.com/attestation/status)
-   [Guardsquare: Android Remote Key Provisioning Attacks](https://www.guardsquare.com/blog/android-remote-key-provisioning-attacks)
-   [Charles Proxy Documentation](https://www.charlesproxy.com/documentation/)
-   [Keystork --- David Buchanan](https://github.com/DavidBuchanan314/keystork)