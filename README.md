<p align="center">
  <img src="docs/images/shield.svg" width="84" height="84" alt="">
</p>
<h1 align="center">ScamShield AI Files</h1>
<p align="center"><strong>Check a suspicious message, link or Android installer before you act.</strong></p>
<p align="center">Android 9+ · Works offline · No account · Experimental v0.1.1</p>
<p align="center">
  <a href="https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/ScamShield-AI-Files-v0.1.1.apk"><strong>Download the signed APK</strong></a> ·
  <a href="docs/INSTALL.md">Installation guide</a> ·
  <a href="https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/ScamShield-AI-Demo.mp4">Video demo</a> ·
  <a href="https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/SHA256SUMS.txt">Checksums</a>
</p>

> [!IMPORTANT]
> This is an experimental Android app distributed outside Google Play. Keep Play Protect on. If Android or Play Protect blocks the install, stop. You can explore the [screenshots](docs/TOUR.md) and [captioned demo](https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/ScamShield-AI-Demo.mp4) without installing anything.

## Why we built it

“Your bank account will be suspended today. Install the attached KYC application immediately.”

A message like this puts three decisions in front of you at once. Is the request credible? Does the link belong to the bank? What would the attached Android app ask to do on your phone?

A familiar name can appear in a misleading address. A convincing message can carry a dangerous attachment. Even a genuine app can request sensitive permissions. **Each question needs its own evidence.** ScamShield brings the three checks together and explains what it could inspect, what raised concern and what to verify independently.

<p align="center">
  <img src="docs/images/dashboard.png" width="29%" alt="Dashboard with APK, Link and Message checks">
  <img src="docs/images/message-report.png" width="29%" alt="Message report explaining urgency and a request to install software">
  <img src="docs/images/file-report.png" width="29%" alt="Test APK report identifying requests for SMS and overlay access">
</p>

*Android test screens with invented examples and inert files. [See the walkthrough](docs/TOUR.md) or [download English subtitles](https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/ScamShield-AI-Demo.srt).*

## How it fits alongside phone security

[Google Play Protect](https://support.google.com/googleplay/answer/2812853) checks apps at installation and periodically scans your device. Browsers can warn about dangerous pages. Some messaging apps also detect scams and spam. Coverage varies by product, device and region.

ScamShield focuses on the moment **before you open a link or decide to install an attachment**. Its distinguishing feature is the combination of user-selected checks, on-device analysis and separate explanations for the message, address and file.

| Question | A protection you may already have | What ScamShield adds |
| --- | --- | --- |
| Why does this message feel wrong? | A messaging app may flag a sender or conversation. | Paste or share text from a compatible app. See signals such as a deadline, a request for payment or an installation demand. The model includes examples in English, Hindi and Hinglish. |
| Where does this link point? | A browser can warn about a known dangerous page. | Inspect the address without loading it. See the registrable domain and signs of brand impersonation. The final destination behind a redirect remains unknown. |
| What is in this APK? | Android and Play Protect check apps and enforce installation and permission rules. | Select a saved installer to inspect its manifest, requested permissions, signer information and hash before running it. Read why a combination deserves scrutiny. |
| What can I monitor? | Built-in scanners may check installed apps automatically. | Choose specific folders for occasional APK checks. The Files edition has no notification reader, direct SMS access or all-files permission. |

Keep your existing protections enabled. Offline operation keeps the checks local, but bundled threat lists age, and the app cannot observe runtime behavior or obtain a live reputation verdict.

## Get started

1. **Download** [ScamShield-AI-Files-v0.1.1.apk](https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/ScamShield-AI-Files-v0.1.1.apk) on Android 9 or newer. Check the filename and [verify the download](docs/INSTALL.md#verify-the-download). The source archives are for developers.
2. **Install** only if you trust the source and Android permits it. Use the system installer. Stop on a protective block. The project has no Google Play listing or Play Protect approval.
3. **Open** ScamShield AI Files → **Choose protection settings** → **Go to dashboard**. Manual checks work without folder access or notification permission.
4. **Try the built-in example** under **Message → Try a sample message → Analyze message**. Read **Evidence** and **What we checked**. The example flags time pressure and a demand to install software.

### Check something you received

| Item | How to check | What to do next |
| --- | --- | --- |
| Message | Remove private data and codes. Choose **Message**, paste the text, then tap **Analyze message**. You can also use **Share → ScamShield AI Files** in compatible apps. | Look for pressure, money requests and impersonation. A reference to an attachment does not inspect the attachment. |
| Link | Choose **Link**, paste one address, then tap **Check link**. Try `https://sbi-kyc.example.test/login` without opening it. | Under **Technical details**, the example domain is `example.test`. The letters at the start do not establish who owns the site. |
| APK file | Choose **APK → Choose an APK**. Select a local Android installer up to **128 MiB**. The scanner reads it without launching it. | Review the requested capabilities and source. Keep unexpected files closed. A permission request alone does not prove abuse. |

For a banking request, contact the bank using its official app or a number you already trust. Never use the contact details in a suspicious message to verify that same message.

### Understand a report

| Result | Meaning and next step |
| --- | --- |
| **Low risk** · 0–34 | The checks found few warning signs. Verify the source anyway. |
| **Suspicious** · 35–69 | Pause and investigate the evidence before acting. |
| **High risk** · 70–99 | Avoid the requested action and verify independently. |
| **Known threat** | The full APK SHA-256 matched a bundled malware indicator. Do not install it. |
| **Unknown / incomplete** | The app could not complete the check. Treat the item as unverified. |

**81/100 does not mean an 81% chance of fraud.** The score combines warning signs. The last two labels take precedence over numeric scores. Both missed threats and false alarms are possible.

### Folder scans, audits and history

- **Scheduled scans** — Open **Manage access**, choose **Allow security alerts**, then **Add monitored folder**. Pick a local subfolder and enable **Automatic folder scans**. Android schedules checks about every 30 minutes and can delay them. Use **APK** for an immediate check.
- **Scan options** — Quick checks the top level of selected folders and device settings. Custom checks one chosen folder tree. Full includes selected subfolders, visible installed apps and device settings. Android limits what the scanner can access.
- **Installed apps** — Select **Audit installed apps** to review declared permissions. Android settings control actual permissions and removal.
- **History** — Scroll to **All history** and use **Show flagged only** to filter results.
- **Quarantine** — **Isolate a private copy** keeps a separate file inside the app. **The original remains in place.** Review the original in Files or the chat where it arrived. Removing a copy from Quarantine does not delete the original.

See the [phone guide](docs/INSTALL.md) for revoking access, deleting data and troubleshooting.

## What stays on the phone

The app requests no Internet permission and has no sign-in, ads or analytics. It does not read incoming chats or SMS. Security alert permission lets it post its own warnings. A cloud storage provider you select can still use that provider’s network connection.

History stores up to 1,000 reports. These can include filenames, document references, hashes, findings and domains from direct link checks. The app excludes message bodies, OTPs and full link paths from history. Use **Privacy & data → Clear history and counters** to erase reports. Manage private copies separately under **Quarantine**.

## What the AI does

A small logistic regression classifier runs in Kotlin. It uses word and character patterns learned from the UCI SMS Spam Collection and synthetic examples. Rules also check for tactics such as urgency, credential requests and impersonation. The link and APK checks use separate local rules, metadata and bundled indicators.

The classifier scored **95.76% F1** on 1,020 held-out UCI SMS messages. That result measures spam classification on an older English dataset. It cannot establish performance on live scams or malware. The additional multilingual evaluation has only 48 synthetic messages. The bundled malware list contains just 16 exact file hashes.

[Model card and limitations](docs/MODEL.md) · [Indicator sources and licenses](docs/SOURCES.md) · [Security and privacy design](docs/SECURITY.md)

## Build and test

Use **JDK 17**, **Android SDK Platform 35**, **Build Tools 35.0.0** and the checked-in Gradle wrapper. Configure `ANDROID_SDK_ROOT` or an untracked `local.properties`. The first build downloads dependencies. The APK verifier expects the SDK environment variable and Linux tools.

```sh
./gradlew :app:assembleDebug :app:testDebugUnitTest
python3 tests/verify_apk.py
```

On Windows, use `gradlew.bat`. For an unsigned release build, run `./gradlew :app:assembleRelease`. A local build uses your own signing identity. No signing secrets are included. The test APKs under `tests/` contain no executable code and are only for scanning. Never install them.

| Area | Where to look |
| --- | --- |
| Android UI, sharing, permissions | [MainActivity.kt](app/src/main/java/in/scamshield/ai/MainActivity.kt), [Views.kt](app/src/main/java/in/scamshield/ai/Views.kt), [Actions.kt](app/src/main/java/in/scamshield/ai/Actions.kt) |
| Message and URL analysis | [Engine.kt](app/src/main/java/in/scamshield/ai/Engine.kt), [Model.kt](app/src/main/java/in/scamshield/ai/Model.kt), [training and evaluation](ml/) |
| APK inspection and visible app checks | [Archives.kt](app/src/main/java/in/scamshield/ai/Archives.kt), [Packages.kt](app/src/main/java/in/scamshield/ai/Packages.kt) |
| Folder scans, reports and quarantine | [Monitor.kt](app/src/main/java/in/scamshield/ai/Monitor.kt), [Storage.kt](app/src/main/java/in/scamshield/ai/Storage.kt), [Local.kt](app/src/main/java/in/scamshield/ai/Local.kt) |

The [automated tests](tests/results/SUMMARY.md) use JUnit and Robolectric. Physical-device installation, Play Protect decisions, vendor background scheduling and a security audit remain outstanding. See [test scope](tests/README.md) and [development status](DEVELOPMENT_STATUS.md).

For a reproducible bug report, include the app version, Android version, steps and an invented example. Keep passwords, OTPs, private conversations, device identifiers and suspicious binaries out of public issues.
