package `in`.scamshield.ai

import android.app.*
import android.content.*
import android.net.Uri
import android.os.*
import androidx.work.*
import androidx.work.testing.*
import java.io.*
import java.util.concurrent.TimeUnit
import org.junit.*
import org.junit.Assert.*
import org.junit.runner.RunWith
import org.robolectric.*
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLooper
import kotlinx.coroutines.runBlocking

@RunWith(RobolectricTestRunner::class)
@Config(sdk=[34], application=Shield::class, shadows=[DigestSource::class])
class AndroidTest {
    private val app get()= RuntimeEnvironment.getApplication() as Shield
    @After fun closeTestDatabase(){app.history.close()}
    @Test fun lifecycle(){
        app.prefs.edit().putBoolean("intro",true).commit()
        val ctrl=Robolectric.buildActivity(MainActivity::class.java).setup()
        assertTrue(ctrl.get().hasWindowFocus() || ctrl.get().window.decorView.isAttachedToWindow)
        ctrl.pause().stop().restart().start().resume().visible()
        ctrl.pause().stop().destroy()
    }
    @Test fun onboarding(){
        val ctrl=Robolectric.buildActivity(MainActivity::class.java).setup()
        assertFalse(app.enabled)
        ctrl.pause().stop().destroy()
    }
    @Test fun fileWarningsRequireOptIn(){
        val r=app.packages.file({File("../tests/warning.apk").inputStream()},"training.apk")
        assertTrue(r.warn)
        val manager=app.getSystemService(NotificationManager::class.java)
        Shadows.shadowOf(manager).setNotificationsEnabled(true)
        Alerts.send(app,r)
        assertEquals(0,manager.activeNotifications.size)
        app.prefs.edit().putBoolean("enabled",true).commit()
        Alerts.send(app,r)
        assertEquals(1,manager.activeNotifications.size)
    }
    @Test fun databaseAndCounters(){
        val db=app.history
        db.clear()
        val r=db.save(app.engine.message("Install KYC.apk now at https://sbi-kyc.test"))
        val stats=db.snapshot().stats
        assertEquals(1L,stats.messages)
        assertEquals(1L,stats.links)
        assertEquals(1L,stats.threats)
        assertEquals(r,db.get(r.id))
        db.mark("doc","1"); assertTrue(db.seen("doc","1"));assertFalse(db.seen("doc","2"))
        db.clear()
        assertNull(db.get(r.id));assertEquals(Stats(),db.snapshot().stats)
    }
    @Test fun privateQuarantine(){
        val v=Vault(app)
        val data="not executable"
        val hash=data.fingerprint()
        assertFalse(v.store({"changed".byteInputStream()},hash))
        assertTrue(v.store({data.byteInputStream()},hash))
        val out=ByteArrayOutputStream()
        assertTrue(v.restore(hash,out))
        assertEquals(data,out.toString())
        assertFalse(v.remove(hash,false))
        assertTrue(v.remove(hash,true))
        assertTrue(v.entries().isEmpty())
    }
    @Test fun denyRemovalWithoutConfirmation(){
        val r=unknown(Kind.APK,"test","missing","a".repeat(64)).copy(ref="content://invalid/doc")
        assertEquals("Nothing removed.",app.removeOriginal(r,false))
        assertTrue(app.removeOriginal(r,true).contains("No document"))
    }
    @Test fun builtInParser(){
        val invalid=app.packages.file({"bad".byteInputStream()},"file.apk")
        assertEquals(Level.UNKNOWN,invalid.level)
        for (name in listOf("clean","warning")){
            val file=File("../tests/$name.apk")
            val r=app.packages.file({file.inputStream()},file.name)
            assertEquals(64,r.hash.length)
            assertTrue(r.toString(),r.details.contains("org.example.scamshield."))
            assertEquals(r.toString(),name=="warning",r.warn)
            assertEquals(r.toString(),if(name=="warning") Level.HIGH else Level.LOW,r.level)
        }
    }
    @Test fun privateCopyRequiresOptInAndKnownHash(){
        // Inject the digest of our harmless clean fixture into an in-memory test index only.
        val file=File("../tests/clean.apk")
        val hash=digest(file.readBytes()).hex()
        val index=Intelligence("test".byteInputStream(),byteArrayOf(),setOf(hash))
        val packages=Packages(app,index,app.engine)
        val vault=Vault(app)
        val first=packages.file({file.inputStream()},"training.apk",auto=true)
        assertEquals(Level.KNOWN,first.level)
        assertTrue(vault.entries().isEmpty())
        app.prefs.edit().putBoolean("autoCopy",true).commit()
        val stored=packages.file({file.inputStream()},"training.apk",auto=true)
        assertEquals(hash,vault.entries().single().nameWithoutExtension)
        assertTrue(stored.coverage.contains("Original still present"))
        assertTrue(file.exists())
        assertTrue(vault.remove(hash,true))
    }
    @Test fun bootSchedulesOnlyWhenEnabled(){
        WorkManagerTestInitHelper.initializeTestWorkManager(app)
        val wm=WorkManager.getInstance(app)
        val i=Intent(Intent.ACTION_BOOT_COMPLETED)
        Restart().onReceive(app,i)
        assertTrue(wm.getWorkInfosForUniqueWork("scheduled-scan").get(5,TimeUnit.SECONDS).isEmpty())
        app.prefs.edit().putBoolean("enabled",true).commit()
        Restart().onReceive(app,i)
        Restart().onReceive(app,i)
        assertEquals(1,wm.getWorkInfosForUniqueWork("scheduled-scan").get(5,TimeUnit.SECONDS).size)
        Monitor.toggle(app,false)
        assertFalse(app.enabled)
    }
    @Test fun disabledWorker()=runBlocking {
        val worker=TestListenableWorkerBuilder<Reconcile>(app).build()
        assertEquals(ListenableWorker.Result.success(),worker.doWork())
        assertTrue(app.history.snapshot().reports.isEmpty())
    }
    @Test fun fullScanWithoutFolders()=runBlocking {
        assertTrue(app.folders().isEmpty())
        val summary=deviceScan(app,Mode.FULL){}
        assertTrue(summary!!.details.contains("No folder grants"))
        assertTrue(app.history.snapshot().stats.last>0)
    }
    @Test fun offlineManifest(){
        assertEquals(android.content.pm.PackageManager.PERMISSION_DENIED,app.checkSelfPermission("android.permission.INTERNET"))
        assertFalse(app.enabled)
    }
}
