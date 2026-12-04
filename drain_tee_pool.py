#!/usr/bin/env python3
"""
Burn through the remaining unused StrongBox attestation keys in rkpdapp's
local RKP pool, by generating N attested StrongBox key pairs via keystork.
Each call consumes exactly one locally-cached batch certificate -- no
network traffic -- until the pool runs dry, at which point rkpdapp's
PeriodicProvisioner job should need to fetch a fresh batch from
remoteprovisioning.googleapis.com the next time it runs.
"""
import os
import sys
import uuid

import keystork

PACKAGE = "com.google.android.GoogleCamera"
COUNT = int(sys.argv[1]) if len(sys.argv) > 1 else 10

device = keystork.Device()
with device.connect() as conn:
    uid = keystork.resolve_uid(conn, PACKAGE)
    with conn.open_keystore_session(uid) as session:
        for i in range(COUNT):
            alias = str(uuid.uuid4())
            metadata = session.generate_key_pair(
                alias,
                purposes=(keystork.KeyPurpose.SIGN,),
                ec_curve=keystork.EcCurve.P_256,
                attestation_challenge=os.urandom(32),
                security_level=keystork.SecurityLevel.TRUSTED_ENVIRONMENT,
            )
            print(f"[{i + 1}/{COUNT}] generated {alias}, {len(metadata.certificates)} certs in chain")

print("[+] done")
