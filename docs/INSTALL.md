# Install and use ScamShield AI Files

[Download v0.1.1 for Android](https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/ScamShield-AI-Files-v0.1.1.apk) · [All release files](https://github.com/ARPAN8479/ScamShield-AI/releases/tag/v0.1.1) · [Screenshots](TOUR.md) · [Project guide](../README.md)

## Before you install

You need Android 9 (API 28) or newer. This experimental release has a project signature. It is distributed outside Google Play and has not been verified on a physical phone. For a first evaluation, use a test device and invented examples.

1. Check that the repository is **ARPAN8479/ScamShield-AI**. Select the **APK** asset. The source ZIP, demo and test fixtures serve different purposes.
2. In **Files → Downloads**, find **ScamShield-AI-Files-v0.1.1.apk**. A file appearing here means the download succeeded. Android still needs to decide whether to install it.
3. [Check the SHA-256](#verify-the-download) when possible. Open the file only if you trust this project. Use Android’s system installer and review its prompts. If you allow installation from a particular source, restore that setting afterwards.
4. **Leave Google Play Protect enabled.** If Play Protect or a device policy blocks the installation, stop. Repeated downloads will not resolve a security block. [View the demo](TOUR.md) instead. A project maintainer can [request a review from Google](https://support.google.com/googleplay/android-developer/contact/protectappeals).

The package ID is `in.scamshield.ai`. A previous development build or locally built copy can have a different signing certificate. Android cannot install one over the other. Avoid removing a working installation without first considering the loss of its stored reports, settings and private copies. Use a separate test device if unsure.

## Verify the download

[SHA256SUMS.txt](https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/SHA256SUMS.txt) lists the digests of the release files. Compare all 64 hexadecimal characters. If they differ, do not open the file.

| Platform | Command in the download folder |
| --- | --- |
| Linux | `sha256sum ScamShield-AI-Files-v0.1.1.apk` |
| macOS | `shasum -a 256 ScamShield-AI-Files-v0.1.1.apk` |
| Windows PowerShell | `Get-FileHash .\ScamShield-AI-Files-v0.1.1.apk -Algorithm SHA256` |

The APK SHA-256 is `3cafd52891534c3f901c7e32ea1e5ee4a32acd4ad9fb14039c46f528d4793cce`.

The signing certificate SHA-256 is `951c89d2562c4a795410ab0329ec2a71a106f041789dfa6233da3eea0c89a1c2`. With the Android SDK, use `apksigner verify --verbose --print-certs ScamShield-AI-Files-v0.1.1.apk` to inspect it. Matching a digest confirms a file matches the reference you obtained. It does not certify safety.

## Your first minute

1. Open **ScamShield AI Files** and tap **Choose protection settings**.
2. For a manual check, leave automatic scans off and scroll to **Go to dashboard**. No folder grants or alert permission are required. The **Disabled** label describes folder scans.
3. Choose **Message → Try a sample message → Analyze message**. Find the time pressure and installation request under **Evidence**. **What we checked** explains what remains unverified.
4. Tap the dashboard icon. Choose **Link** and paste `https://sbi-kyc.example.test/login`. Tap **Check link**. The reserved test domain is `example.test`. The scanner never opens the page.
5. To check a file you already have, go to **APK → Choose an APK**. Pick the actual local installer up to 128 MiB. Avoid opening the attachment from the chat. You never need to install a file to scan it.
6. Return to the dashboard and scroll to **All history**. Turn on **Show flagged only** to focus on warnings.

## Share from another app

Select a message or a link, then tap **Share → ScamShield AI Files** if your app offers that option. Sharing an attachment requires a readable file grant from the sending app. A filename, screenshot or chat reference provides no access to the APK contents. If sharing fails, use the dashboard and select an existing local file.

The interface is in English. The message model includes examples in English, Hindi and Hinglish. Remove real one-time codes, passwords, bank details and identifying information before sharing text.

## Set up optional folder scans

1. Open **Manage access** from the dashboard.
2. Tap **Allow security alerts** to let ScamShield post its own warnings. It cannot read other apps’ notifications.
3. Tap **Add monitored folder**. Choose a local subfolder you control in the Android document picker. Use a dedicated subfolder if Android prevents selecting an entire storage location.
4. Confirm the selected folder appears on the page. Enable **Automatic folder scans** and return to the dashboard.
5. The app requests an initial job and further checks about every 30 minutes. Low battery, force-stop and device restrictions can delay them. For an immediate result, use **APK**. **Limited** means alerts or folder access are missing.

To stop, turn off **Automatic folder scans**. Use **Remove folder access** for each folder you no longer want the app to access. A one-time **Scan options → Custom folder scan** is also available.

## Respond to a warning

Leave the attachment closed. If a message claims to come from a bank, use the bank’s official app or a phone number you know independently. Never give a caller a one-time code, UPI PIN or password.

**Isolate a private copy** puts a copy in app-private storage. The original stays in its source location. Use **Open quarantine** to review copies. Deleting a private copy does not delete a chat attachment or download. Where the file provider permits it, **Delete original file** asks for confirmation. Double-check the target before confirming. Other copies can remain in a chat or cloud backup.

If you installed a suspicious app or transferred money, use another trusted device to contact your bank promptly. In India, financial cyber fraud can be reported through **1930** or [cybercrime.gov.in](https://cybercrime.gov.in/).

## Troubleshooting

| What you see | What to check |
| --- | --- |
| No download button on GitHub | Open the [release page](https://github.com/ARPAN8479/ScamShield-AI/releases/tag/v0.1.1), expand **Assets** and select the filename ending in `.apk`. |
| “App blocked to protect your device” | Stop and keep Play Protect on. Note the exact warning, Android version and app version for review. |
| “App not installed” | Check Android version, storage, package conflicts, signing identity and work-device restrictions. |
| “Unknown / incomplete” | Check file size, type and access. A renamed archive or split bundle may be unsupported. Treat the item as unverified. |
| No automatic warning | Check folder access, **Security warnings**, battery level and History. Android may defer scheduled jobs. Unchanged files can be skipped on later passes. |
| History has returned after clearing | Stop automatic scans, then choose **Privacy & data → Clear history and counters**. Delete private copies separately under **Quarantine**. |

## Physical-device checklist

Before relying on a build, test installation with Play Protect on, sharing from the messaging apps you use, revoking folder grants, alert delivery, reboot scheduling and recovery of harmless copies. Test deletion only on an expendable copy. The [automated results](../tests/results/SUMMARY.md) cover simulated Android behavior.
