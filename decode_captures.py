#!/usr/bin/env python3
"""
Decode the protobuf / X.509 / RFC3161 bodies captured by Charles in
Proxy_captures/signed_session.har into a human-readable report.

Usage: python3 decode_captures.py [path/to/session.har]
"""
import base64
import json
import sys
import textwrap

from asn1crypto import core, csr as asn1_csr, tsp as asn1_tsp
from cryptography import x509

import google_ra_pb2 as pb

HAR_PATH = sys.argv[1] if len(sys.argv) > 1 else "Proxy_captures/signed_session.har"
OUT_PATH = "Proxy_captures/decoded_report.txt"

KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

SECURITY_LEVEL = {0: "Software", 1: "TrustedEnvironment", 2: "StrongBox"}
VERIFIED_BOOT_STATE = {0: "Verified", 1: "SelfSigned", 2: "Unverified", 3: "Failed"}
ORIGIN = {0: "Generated", 1: "Derived", 2: "Imported", 3: "Unknown"}

# ---------------------------------------------------------------------------
# Android Key Attestation extension (OID 1.3.6.1.4.1.11129.2.1.17) ASN.1
# schema, per https://source.android.com/docs/security/features/keystore/attestation
# ---------------------------------------------------------------------------

class IntegerSet(core.SetOf):
    _child_spec = core.Integer


class SecurityLevelEnum(core.Enumerated):
    _map = SECURITY_LEVEL


class VerifiedBootStateEnum(core.Enumerated):
    _map = VERIFIED_BOOT_STATE


class RootOfTrust(core.Sequence):
    _fields = [
        ("verified_boot_key", core.OctetString),
        ("device_locked", core.Boolean),
        ("verified_boot_state", VerifiedBootStateEnum),
        ("verified_boot_hash", core.OctetString),
    ]


class AuthorizationList(core.Sequence):
    _fields = [
        ("purpose", IntegerSet, {"explicit": 1, "optional": True}),
        ("algorithm", core.Integer, {"explicit": 2, "optional": True}),
        ("key_size", core.Integer, {"explicit": 3, "optional": True}),
        ("digest", IntegerSet, {"explicit": 5, "optional": True}),
        ("padding", IntegerSet, {"explicit": 6, "optional": True}),
        ("ec_curve", core.Integer, {"explicit": 10, "optional": True}),
        ("rsa_public_exponent", core.Integer, {"explicit": 200, "optional": True}),
        ("mgf_digest", IntegerSet, {"explicit": 203, "optional": True}),
        ("rollback_resistance", core.Null, {"explicit": 303, "optional": True}),
        ("early_boot_only", core.Null, {"explicit": 305, "optional": True}),
        ("active_date_time", core.Integer, {"explicit": 400, "optional": True}),
        ("origination_expire_date_time", core.Integer, {"explicit": 401, "optional": True}),
        ("usage_expire_date_time", core.Integer, {"explicit": 402, "optional": True}),
        ("usage_count_limit", core.Integer, {"explicit": 405, "optional": True}),
        ("no_auth_required", core.Null, {"explicit": 503, "optional": True}),
        ("user_auth_type", core.Integer, {"explicit": 504, "optional": True}),
        ("auth_timeout", core.Integer, {"explicit": 505, "optional": True}),
        ("allow_while_on_body", core.Null, {"explicit": 506, "optional": True}),
        ("trusted_user_presence_required", core.Null, {"explicit": 507, "optional": True}),
        ("trusted_confirmation_required", core.Null, {"explicit": 508, "optional": True}),
        ("unlocked_device_required", core.Null, {"explicit": 509, "optional": True}),
        ("creation_date_time", core.Integer, {"explicit": 701, "optional": True}),
        ("origin", core.Integer, {"explicit": 702, "optional": True}),
        ("root_of_trust", RootOfTrust, {"explicit": 704, "optional": True}),
        ("os_version", core.Integer, {"explicit": 705, "optional": True}),
        ("os_patch_level", core.Integer, {"explicit": 706, "optional": True}),
        ("attestation_application_id", core.OctetString, {"explicit": 709, "optional": True}),
        ("attestation_id_brand", core.OctetString, {"explicit": 710, "optional": True}),
        ("attestation_id_device", core.OctetString, {"explicit": 711, "optional": True}),
        ("attestation_id_product", core.OctetString, {"explicit": 712, "optional": True}),
        ("attestation_id_serial", core.OctetString, {"explicit": 713, "optional": True}),
        ("attestation_id_imei", core.OctetString, {"explicit": 714, "optional": True}),
        ("attestation_id_meid", core.OctetString, {"explicit": 715, "optional": True}),
        ("attestation_id_manufacturer", core.OctetString, {"explicit": 716, "optional": True}),
        ("attestation_id_model", core.OctetString, {"explicit": 717, "optional": True}),
        ("vendor_patch_level", core.Integer, {"explicit": 718, "optional": True}),
        ("boot_patch_level", core.Integer, {"explicit": 719, "optional": True}),
        ("device_unique_attestation", core.Null, {"explicit": 720, "optional": True}),
        ("attestation_id_second_imei", core.OctetString, {"explicit": 723, "optional": True}),
        ("module_hash", core.OctetString, {"explicit": 724, "optional": True}),
    ]


class KeyDescription(core.Sequence):
    _fields = [
        ("attestation_version", core.Integer),
        ("attestation_security_level", SecurityLevelEnum),
        ("keymint_version", core.Integer),
        ("keymint_security_level", SecurityLevelEnum),
        ("attestation_challenge", core.OctetString),
        ("unique_id", core.OctetString),
        ("software_enforced", AuthorizationList),
        ("hardware_enforced", AuthorizationList),
    ]


def ascii_or_hex(b):
    if b is None:
        return None
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.hex()


def fmt_auth_list(al, indent="      "):
    lines = []
    for field_name, _, _ in AuthorizationList._fields:
        val = al[field_name]
        if val.native is None:
            continue
        if field_name == "root_of_trust":
            rot = val
            lines.append(f"{indent}root_of_trust:")
            lines.append(f"{indent}  verified_boot_key = {rot['verified_boot_key'].native.hex()}")
            lines.append(f"{indent}  device_locked     = {rot['device_locked'].native}")
            lines.append(f"{indent}  verified_boot_state = {rot['verified_boot_state'].native}")
            lines.append(f"{indent}  verified_boot_hash  = {rot['verified_boot_hash'].native.hex()}")
        elif field_name.startswith("attestation_id_") or field_name == "attestation_application_id":
            lines.append(f"{indent}{field_name:<28} = {ascii_or_hex(val.native)!r}")
        else:
            lines.append(f"{indent}{field_name:<28} = {val.native}")
    return "\n".join(lines) if lines else f"{indent}(empty)"


def decode_attestation_extension(cert_der, out):
    cert = x509.load_der_x509_certificate(cert_der)
    out.append(f"    subject: {cert.subject.rfc4514_string()}")
    out.append(f"    issuer:  {cert.issuer.rfc4514_string()}")
    out.append(f"    serial:  {cert.serial_number:x}")
    out.append(f"    validity: {cert.not_valid_before_utc} -> {cert.not_valid_after_utc}")
    try:
        ext = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(KEY_ATTESTATION_OID))
    except x509.ExtensionNotFound:
        out.append("    (no Android Key Attestation extension on this cert)")
        return
    kd = KeyDescription.load(ext.value.value)
    out.append(f"    attestation_version:        {kd['attestation_version'].native}")
    out.append(f"    attestation_security_level: {kd['attestation_security_level'].native}")
    out.append(f"    keymint_version:            {kd['keymint_version'].native}")
    out.append(f"    keymint_security_level:     {kd['keymint_security_level'].native}")
    out.append(f"    attestation_challenge:      {kd['attestation_challenge'].native}")
    out.append(f"    unique_id:                  {kd['unique_id'].native}")
    out.append("    software_enforced:")
    out.append(fmt_auth_list(kd["software_enforced"]))
    out.append("    hardware_enforced:")
    out.append(fmt_auth_list(kd["hardware_enforced"]))


def b64body(obj):
    data = obj.get("text", "")
    enc = obj.get("encoding")
    raw = base64.b64decode(data) if enc == "base64" else data.encode()
    return raw


def decode_tsp(raw, kind, out):
    try:
        if kind == "request":
            req = asn1_tsp.TimeStampReq.load(raw)
            mi = req["message_imprint"]
            out.append(f"    hash_algorithm: {mi['hash_algorithm']['algorithm'].native}")
            out.append(f"    hashed_message: {mi['hashed_message'].native.hex()}")
            out.append(f"    nonce:          {req['nonce'].native}")
            out.append(f"    cert_req:       {req['cert_req'].native}")
        else:
            resp = asn1_tsp.TimeStampResp.load(raw)
            status = resp["status"]
            out.append(f"    status: {status['status'].native}")
            tst = resp["time_stamp_token"]
            if tst.native is not None:
                tst_info = tst["content"]["encap_content_info"]["content"].parsed
                out.append(f"    gen_time: {tst_info['gen_time'].native}")
                out.append(f"    tsa:      {tst_info['tsa'].native if tst_info['tsa'].native else '(not present)'}")
                out.append(f"    serial_number: {tst_info['serial_number'].native}")
    except Exception as e:
        out.append(f"    (failed to parse RFC3161 {kind}: {e})")


def main():
    har = json.load(open(HAR_PATH))
    entries = har["log"]["entries"]
    out = []

    def head(title):
        out.append("")
        out.append("=" * 100)
        out.append(title)
        out.append("=" * 100)

    for e in entries:
        url = e["request"]["url"]
        if "generate_204" in url or "gen_204" in url:
            continue  # OS connectivity-check noise, not part of the signing flow

        method = e["request"]["method"]
        status = e["response"]["status"]
        head(f"{method} {url}  -> HTTP {status}")

        req_raw = b64body(e["request"].get("postData", {})) if "postData" in e["request"] else b""
        resp_raw = b64body(e["response"]["content"]) if e["response"]["content"].get("text") else b""

        if url.endswith("/getChallenge"):
            out.append("[request]  GetChallengeRequest:")
            out.append("  " + str(pb.GetChallengeRequest.FromString(req_raw)).replace("\n", "\n  "))
            out.append("[response] GetChallengeResponse:")
            resp = pb.GetChallengeResponse.FromString(resp_raw)
            out.append("  " + str(resp).replace("\n", "\n  "))

        elif url.endswith("/enrollAndroid"):
            req = pb.EnrollAndroidRequest.FromString(req_raw)
            out.append(f"[request] EnrollAndroidRequest ({len(req.enrollments)} enrollment(s)):")
            for i, enr in enumerate(req.enrollments):
                out.append(f"  enrollment[{i}]:")
                cri = asn1_csr.CertificationRequestInfo.load(
                    asn1_csr.CertificationRequest.load(
                        # the csr field IS the full CertificationRequest in this script
                        enr.csr
                    )["certification_request_info"].dump()
                )
                out.append(f"    CSR subject: {cri['subject'].native}")
                out.append(f"    attestation_chain ({len(enr.attestation_chain)} cert(s)):")
                for j, der in enumerate(enr.attestation_chain):
                    out.append(f"    --- cert[{j}] ---")
                    decode_attestation_extension(der, out)
            resp = pb.EnrollAndroidResponse.FromString(resp_raw)
            out.append(f"[response] EnrollAndroidResponse ({len(resp.issued)} issued batch(es)):")
            for i, issued in enumerate(resp.issued):
                out.append(f"  issued[{i}]: {len(issued.leaf)} leaf cert(s), {len(issued.ca_chain)} CA cert(s)")
                for j, der in enumerate(issued.leaf):
                    cert = x509.load_der_x509_certificate(der)
                    out.append(f"    leaf[{j}] subject: {cert.subject.rfc4514_string()}")
                    out.append(f"    leaf[{j}] issuer:  {cert.issuer.rfc4514_string()}")
                    out.append(f"    leaf[{j}] validity: {cert.not_valid_before_utc} -> {cert.not_valid_after_utc}")
                for j, der in enumerate(issued.ca_chain):
                    cert = x509.load_der_x509_certificate(der)
                    out.append(f"    ca_chain[{j}] subject: {cert.subject.rfc4514_string()}")
                    out.append(f"    ca_chain[{j}] issuer:  {cert.issuer.rfc4514_string()}")

        elif url.endswith("/getTimestamp"):
            req = pb.GetTimestampRequest.FromString(req_raw)
            out.append("[request] GetTimestampRequest -> RFC3161 TimeStampReq:")
            decode_tsp(req.timestamp_request, "request", out)
            resp = pb.GetTimestampResponse.FromString(resp_raw)
            out.append("[response] GetTimestampResponse -> RFC3161 TimeStampResp:")
            decode_tsp(resp.timestamp_response, "response", out)

        elif "127.0.0.1" in url:
            out.append("[request] (local TimestampProxy relay) RFC3161 TimeStampReq:")
            decode_tsp(req_raw, "request", out)
            out.append("[response] RFC3161 TimeStampResp:")
            decode_tsp(resp_raw, "response", out)

        else:
            out.append(f"(unrecognized endpoint, {len(req_raw)}B req / {len(resp_raw)}B resp, not decoded)")

    report = "\n".join(out)
    print(report)
    with open(OUT_PATH, "w") as f:
        f.write(report + "\n")
    print(f"\n[+] wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
