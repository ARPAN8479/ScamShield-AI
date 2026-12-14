"""Run after assembleDebug. Compares packaged assets, manifest metadata and signature."""
import hashlib, pathlib, os, subprocess, sys, zipfile
root=pathlib.Path(__file__).resolve().parents[1]
apk=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else root/'app/build/outputs/apk/debug/app-debug.apk'
bt=pathlib.Path(os.environ.get('ANDROID_SDK_ROOT') or os.environ['ANDROID_HOME'])/'build-tools/35.0.0'
release='--release' in sys.argv[2:]
with zipfile.ZipFile(apk) as z:
    assert z.testzip() is None
    assert 'classes.dex' in z.namelist()
    for p in sorted((root/'app/src/main/assets').glob('*')):
        assert z.read('assets/'+p.name)==p.read_bytes(),p.name
        print('Matched packaged asset',p.name,p.stat().st_size)
def call(tool,*args):
    return subprocess.check_output([str(bt/tool),*args],text=True)
badging=call('aapt','dump','badging',str(apk))
for expected in ["name='in.scamshield.ai'","versionName='0.1.1-files'","sdkVersion:'28'","targetSdkVersion:'35'","launchable-activity: name='in.scamshield.ai.MainActivity'"]:
    assert expected in badging,expected
print(badging.splitlines()[0])
permissions=call('aapt','dump','permissions',str(apk))
assert "android.permission.INTERNET" not in permissions
assert "android.permission.MANAGE_EXTERNAL_STORAGE" not in permissions
print(permissions)
manifest=call('aapt','dump','xmltree',str(apk),'AndroidManifest.xml')
for item in ("BIND_NOTIFICATION_LISTENER_SERVICE","android.service.notification.NotificationListenerService",
             "BIND_ACCESSIBILITY_SERVICE","READ_SMS","RECEIVE_SMS","QUERY_ALL_PACKAGES","REQUEST_DELETE_PACKAGES",
             "READ_EXTERNAL_STORAGE","MANAGE_EXTERNAL_STORAGE","READ_CONTACTS","SYSTEM_ALERT_WINDOW","REQUEST_INSTALL_PACKAGES"):
    assert item not in manifest, item
if release:
    assert 'application-debuggable' not in badging
    assert 'android:debuggable' not in manifest or 'android:debuggable(0x0101000f)=(type 0x12)0x0' in manifest
    print('Verified non-debuggable manifest')
assert 'android.permission.POST_NOTIFICATIONS' in permissions
assert 'ScamShield AI Files' in badging
print("Verified Files edition. No notification reader, accessibility service, SMS access, broad storage access, broad package query or uninstall request.")
print(call('apksigner','verify','--verbose','--print-certs',str(apk)))
print(call('zipalign','-c','-P','16','4',str(apk)))
print("ZIP integrity, asset equality, manifest, signature and alignment checks passed")
print("SHA-256",hashlib.sha256(apk.read_bytes()).hexdigest())
