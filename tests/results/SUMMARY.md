# ScamShield AI Files v0.1.1 verification

All 33 JUnit and Robolectric tests passed with zero failures, errors or skips. The Android tests used API 34 in a simulated environment. The release APK was inspected separately.

The test run used Gradle 8.11.1 with previously downloaded dependencies. We ran `:app:assembleRelease` and `:app:testDebugUnitTest` offline with the release lint task excluded. This report covers automated tests and package verification. Android Lint and a physical-device audit remain outstanding.

The [signed APK verification](apk-verification.txt) covers signature validity, ZIP alignment, manifest, SDK levels, absence of debugging and sensitive permissions, and byte-for-byte comparisons of packaged model and data assets.

**APK SHA-256** `3cafd52891534c3f901c7e32ea1e5ee4a32acd4ad9fb14039c46f528d4793cce`

[Gradle output](gradle-build.txt) · [Fixture checks](fixtures.txt) · [Test scope](../README.md)

| Suite | Passed case | Seconds |
|---|---|---:|
| AndroidTest | databaseAndCounters | 13.201 |
| AndroidTest | offlineManifest | 0.145 |
| AndroidTest | lifecycle | 7.203 |
| AndroidTest | privateQuarantine | 0.077 |
| AndroidTest | onboarding | 0.32 |
| AndroidTest | builtInParser | 0.326 |
| AndroidTest | fileWarningsRequireOptIn | 0.306 |
| AndroidTest | disabledWorker | 0.094 |
| AndroidTest | denyRemovalWithoutConfirmation | 0.057 |
| AndroidTest | bootSchedulesOnlyWhenEnabled | 0.498 |
| AndroidTest | privateCopyRequiresOptInAndKnownHash | 0.193 |
| AndroidTest | fullScanWithoutFolders | 0.223 |
| EngineTest | malformed | 0.08 |
| EngineTest | suffixes | 0.001 |
| EngineTest | english | 0.012 |
| EngineTest | safeFixture | 0.005 |
| EngineTest | traversalBomb | 0.027 |
| EngineTest | riskFixture | 0.005 |
| EngineTest | noMessageTextStored | 0.003 |
| EngineTest | brandsAndRedirects | 0.004 |
| EngineTest | combined | 0.001 |
| EngineTest | pythonParity | 0.013 |
| EngineTest | hindi | 0.001 |
| EngineTest | mixed | 0.001 |
| EngineTest | listLookup | 0.0 |
| EngineTest | candidateStability | 0.015 |
| EngineTest | permissionRevocation | 0.001 |
| EngineTest | goodLinks | 0.004 |
| EngineTest | corruptAndOversize | 0.003 |
| EngineTest | safeBank | 0.003 |
| IntegrationTest | authorizedFolderDiscoveryAndRecheck | 2.66 |
| IntegrationTest | noNotificationReaderOrBroadAppAccess | 0.086 |
| IntegrationTest | sharedTextProducesReport | 0.84 |

The test suite uses inert files and simulated providers. It does not measure live malware detection, real-device installation, Play Protect eligibility, manufacturer battery policies or reboot reliability.
