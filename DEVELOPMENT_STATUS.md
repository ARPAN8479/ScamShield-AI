# Files edition status

**Version 0.1.1** is a preview for Android 9 and newer. The public APK is built from the release variant. It has a project signing certificate and no debuggable flag. The package name is `in.scamshield.ai`. A build signed by a different key cannot update it in place.

## Available now

- On-device screening for messages and links that you choose to share or paste.
- Static inspection of saved Android application packages, a visible-app permission audit and checks of selected device settings.
- Optional periodic inspection of APKs in folders you select through the Android document picker.
- Local report history, user-controlled alerts and private copies of selected files.

## Limits

- The app cannot read other apps’ notifications, follow conversations, intercept installation or inspect private app storage.
- Android controls package visibility, storage access and background execution. Scans can run late or miss files.
- The message model estimates spam-like language. The offline lists are snapshots. The APK analyzer samples a limited portion of a file and never runs it.
- The app has no VPN or live reputation service. It cannot tell what a website would load or observe how an installed app behaves.

## Validation

[Automated checks](tests/results/SUMMARY.md) cover the scanner, the packaged assets, Android test flows and inert files. [Device checks](docs/INSTALL.md#physical-device-checklist) are still required for installation, file grants, scheduling, restart behavior, alert delivery and recovery. There is no independent security audit or Play Protect approval.

Future work includes independently labeled, time-separated evaluation of recent Indian scam messages, real-device tests from multiple manufacturers, false-positive analysis and a reviewed process for refreshing threat indicators.

[Installation](docs/INSTALL.md) · [Model card](docs/MODEL.md) · [Security design](docs/SECURITY.md)
