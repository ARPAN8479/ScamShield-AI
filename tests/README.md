# Test scope

Run `./gradlew :app:assembleDebug :app:testDebugUnitTest` with JDK 17 and Android SDK 35 installed. The first run resolves Gradle dependencies and Robolectric's Android framework jars. Run `python3 tests/verify_apk.py` to check the built debug package. Production code does not depend on Robolectric or any code under tests.

**EngineTest** exercises model parity, English, Hindi and Hinglish messages, legitimate banking messages, web addresses, public suffix rules, offline indicators, mixed signals, permission combinations, duplicate suppression, file stability, permission-state logic, traversal, archive expansion and file limits.

**AndroidTest** uses Robolectric API 34 for Activity creation, recreation of lifecycle states, outgoing file warning opt-in, package parsing, database and counter updates, disabled WorkManager execution, restart scheduling, no-folder scans, quarantine storage and export, cancellation and refusal of unauthorized deletion. The boot broadcast is invoked in a simulated process. No actual phone was restarted.

**IntegrationTest** checks the absence of a notification listener and unnecessary permissions, then simulates shared text routed through the launcher and a SAF document provider exposing the harmless warning fixture. It exercises a scheduled scan's discovery and report path, then rechecks unchanged metadata. The simulated provider cannot establish how a specific phone or WhatsApp release grants access.

**DigestSource** is a Robolectric-only adapter for an Android 14 libcore constructor unavailable in OpenJDK. It reads the requested ranges of the real fixture file on the host JVM and passes the bytes to the Android framework digest consumer. It does not return a predetermined validation result. The release code delegates signer parsing entirely to PackageManager. Separate apksigner verification results are recorded for the app and both fixtures. The archive test also checks that the two reports resolve to Low and High respectively. Robolectric’s simulated SigningInfo can leave its own signer field empty, so this run exercises Android’s legacy certificate array where needed.

**Fixtures** contain no DEX or native code. Their application is disabled and marked test-only. One declares two sensitive permissions and the other declares none. They are for scanning only. Rebuild with `tests/fixtures.sh` using SDK Build Tools 35.0.0. The disposable key changes each run. Never install a fixture.

For installation, live delivery, file events, quarantine and Android confirmation checks on a physical device, follow [the device checklist](../docs/INSTALL.md).

The opt-in quarantine test injects the digest of clean.apk into a temporary, memory-only test index. It checks that the default leaves the vault empty, explicit opt-in retains a private copy and the original file survives. The shipped index contains only the published ESET indicators.

### Check the public release

After downloading the APK, run the command from the repository root with JDK 17, Python 3 and Android Build Tools 35.0.0 available.

```sh
python3 tests/verify_apk.py /path/to/ScamShield-AI-Files-v0.1.1.apk --release
```

The verifier compares embedded data with the checked-in assets, checks ZIP integrity and manifest restrictions, and invokes apksigner and zipalign. Compare the file and certificate digests with the values in the [download guide](../docs/INSTALL.md#verify-the-download). Only use the published checksum for the official artifact. A build from a different machine can have a different digest.
