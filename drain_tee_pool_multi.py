#!/usr/bin/env python3
"""
keystore2 assigns ONE RKP batch key per calling UID and reuses it for that
UID's subsequent attestations, so to actually drain rkpdapp's local TEE
("default") pool we need distinct UIDs, not repeated calls from one app.
"""
import os
import uuid

import keystork

PACKAGES = [
    "com.google.android.gm",
    "com.google.android.apps.photos",
    "com.google.android.calendar",
    "com.google.android.apps.messaging",
    "com.google.android.apps.maps",
    "com.google.android.youtube",
    "com.google.android.videos",
    "com.google.android.deskclock",
    "com.android.chrome",
]

device = keystork.Device()
with device.connect() as conn:
    for package in PACKAGES:
        try:
            uid = keystork.resolve_uid(conn, package)
            with conn.open_keystore_session(uid) as session:
                alias = str(uuid.uuid4())
                metadata = session.generate_key_pair(
                    alias,
                    purposes=(keystork.KeyPurpose.SIGN,),
                    ec_curve=keystork.EcCurve.P_256,
                    attestation_challenge=os.urandom(32),
                    security_level=keystork.SecurityLevel.TRUSTED_ENVIRONMENT,
                )
                print(f"[+] {package} (uid={uid}): generated {alias}, {len(metadata.certificates)} certs")
        except Exception as e:
            print(f"[!] {package}: {e}")

print("[+] done")
