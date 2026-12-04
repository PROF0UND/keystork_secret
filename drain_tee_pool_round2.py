#!/usr/bin/env python3
import os
import time
import uuid

import keystork

CANDIDATES = [
    "com.android.bluetoothmidiservice", "com.google.android.ext.services",
    "com.google.android.apps.walletnfcrel", "com.android.proxyhandler",
    "com.android.pacprocessor", "com.sand.airsos",
    "com.google.android.networkstack.tethering", "com.android.phone",
    "com.google.android.rilextension", "com.google.android.storagemanager",
    "com.google.android.cellbroadcastreceiver", "com.google.android.apps.cbrsnetworkmonitor",
    "com.google.android.apps.pixel.aurelius", "com.google.android.apps.pixel.subzero",
    "com.google.android.apps.aiwallpapers", "com.google.android.photopicker",
    "com.google.android.apps.diagnosticstool", "com.google.android.as",
    "com.google.android.pixel.setupwizard", "com.google.android.apps.dreamliner",
    "com.google.android.apps.magicportrait", "com.google.android.apps.recorder",
    "com.android.safetyregulatoryinfo", "com.google.euiccpixel",
    "com.google.android.tts", "com.google.android.apps.magazines",
    "com.android.htmlviewer", "com.android.traceur", "com.android.inputdevices",
    "com.google.android.tag", "com.android.telephony.imsmedia",
    "com.google.android.health.connect.backuprestore", "com.google.android.nfc",
    "com.google.android.iwlan", "com.android.backupconfirm",
    "com.google.android.apps.tips", "com.google.android.apps.wallpaper",
    "com.google.android.apps.youtube.music",
]

device = keystork.Device()
successes = 0
with device.connect() as conn:
    for package in CANDIDATES:
        t0 = time.monotonic()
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
            dt = time.monotonic() - t0
            successes += 1
            flag = "  <<<< SLOW (likely the live RKP fetch)" if dt > 0.5 else ""
            print(f"[+] {package} (uid={uid}): ok in {dt:.2f}s{flag}")
        except Exception as e:
            dt = time.monotonic() - t0
            msg = str(e).splitlines()[0]
            print(f"[!] {package}: {dt:.2f}s: {msg}")

print(f"[+] done, {successes} successful generations")
