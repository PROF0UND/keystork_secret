#!/usr/bin/env python3
import os, sys, time, uuid
import keystork

packages = [l.strip() for l in open(sys.argv[1]) if l.strip()]
device = keystork.Device()
ok = 0
slow_at = None
with device.connect() as conn:
    for i, package in enumerate(packages, 1):
        t0 = time.monotonic()
        try:
            uid = keystork.resolve_uid(conn, package)
            with conn.open_keystore_session(uid) as session:
                session.generate_key_pair(
                    str(uuid.uuid4()),
                    purposes=(keystork.KeyPurpose.SIGN,),
                    ec_curve=keystork.EcCurve.P_256,
                    attestation_challenge=os.urandom(32),
                    security_level=keystork.SecurityLevel.TRUSTED_ENVIRONMENT,
                )
            dt = time.monotonic() - t0
            ok += 1
            slow = dt > 1.5
            print(f"[{i}] {package} uid={uid} {dt:.2f}s{'  <<< SLOW (live RKP fetch)' if slow else ''}", flush=True)
            if slow and slow_at is None:
                slow_at = i
            if slow_at is not None and i >= slow_at + 2:
                break
        except Exception as e:
            print(f"[{i}] {package}: {time.monotonic()-t0:.2f}s: {str(e).splitlines()[0]}", flush=True)
print(f"done ok={ok} slow_at={slow_at}")
