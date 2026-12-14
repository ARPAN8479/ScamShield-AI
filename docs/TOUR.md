# A suspicious bank update, step by step

[Download the 2-minute 15-second demo](https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/ScamShield-AI-Demo.mp4) · [English subtitles](https://github.com/ARPAN8479/ScamShield-AI/releases/download/v0.1.1/ScamShield-AI-Demo.srt) · [Phone setup](INSTALL.md)

The walkthrough uses the Android app’s UI rendered in an API 34 test environment, invented text, a reserved link, simulated file access and synthetic English narration. The sample APKs contain no executable code. Scores describe these examples only.

## 1. Start with the message

Choose **Message** and try the built-in sample. A threatened bank suspension and a request to install software both contribute to the warning. The example scored **81/100**. The file itself remains unverified.

<p>
<img src="images/dashboard.png" width="30%" alt="Dashboard with three manual checks">
<img src="images/message.png" width="30%" alt="Fictional request to install a KYC app immediately">
<img src="images/message-report.png" width="30%" alt="Report for the sample message explaining time pressure and impersonation">
</p>

## 2. Read the actual domain

Select **Link**. A familiar brand name can appear before the real domain. The fictional link scored **77/100**. Under **Technical details** the report identifies `example.test`, a reserved test domain.

<p>
<img src="images/example-link.png" width="32%" alt="Address field containing the fictional login link">
<img src="images/link-report.png" width="32%" alt="Possible impersonation and the registrable domain in Technical details">
</p>

## 3. Inspect the file separately

Choose **APK**. The two inert test files in this project have different permission requests. The first scored **0/100**. The second scored **76/100** because it requests SMS access and the ability to draw over other apps. A warning invites investigation. It cannot prove malicious behavior.

**Isolate a private copy** keeps a separate copy. The original stays in the folder or chat where it arrived.

<p>
<img src="images/apk-check.png" width="30%" alt="APK picker for static inspection">
<img src="images/file-report.png" width="30%" alt="Warning report for the two-permission test file">
<img src="images/quarantine.png" width="30%" alt="Private copy in Quarantine with separate controls">
</p>

## 4. Revisit the evidence

Use **Manage access** to choose folders, enable alerts and request periodic scans. In **All history**, turn on **Show flagged only** to review earlier warnings.

<p>
<img src="images/folder-scans.png" width="32%" alt="Optional scheduled scans enabled for a test folder">
<img src="images/flagged.png" width="32%" alt="Flagged reports for the test installer, link and message">
</p>

[Back to the project](../README.md)
