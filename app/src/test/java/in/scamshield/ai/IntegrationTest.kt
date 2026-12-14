package `in`.scamshield.ai

import android.app.*
import android.content.*
import android.database.MatrixCursor
import android.net.Uri
import android.os.*
import android.provider.DocumentsContract
import androidx.work.testing.*
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.*
import org.junit.Assert.*
import org.junit.runner.RunWith
import org.robolectric.*
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowContentResolver
import org.robolectric.shadows.ShadowLooper

@RunWith(RobolectricTestRunner::class)
@Config(sdk=[34], application=Shield::class, shadows=[DigestSource::class])
class IntegrationTest {
    private val app get()=RuntimeEnvironment.getApplication() as Shield
    @After fun closeTestDatabase(){app.history.close()}
    private fun await(done:()->Boolean) {
        val stop=System.nanoTime()+20_000_000_000L
        while(!done() && System.nanoTime()<stop) {
            ShadowLooper.idleMainLooper()
            Thread.sleep(50)
        }
        assertTrue(done())
    }
    @Test fun noNotificationReaderOrBroadAppAccess(){
        val info=app.packageManager.getPackageInfo(app.packageName,
            android.content.pm.PackageManager.GET_SERVICES or android.content.pm.PackageManager.GET_PERMISSIONS)
        assertFalse(info.services.orEmpty().any{it.permission=="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"})
        val requests=info.requestedPermissions.orEmpty().toSet()
        assertTrue("android.permission.POST_NOTIFICATIONS" in requests)
        for(banned in listOf("QUERY_ALL_PACKAGES","REQUEST_DELETE_PACKAGES","READ_EXTERNAL_STORAGE",
                "READ_SMS","RECEIVE_SMS","INTERNET","MANAGE_EXTERNAL_STORAGE")) {
            assertFalse("android.permission.$banned" in requests)
        }
    }
    @Test fun sharedTextProducesReport(){
        app.prefs.edit().putBoolean("intro",true).commit()
        val intent=Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT,"Urgent! Bank blocked. Install KYC.apk")
        val c=Robolectric.buildActivity(MainActivity::class.java,intent).setup()
        await{!c.get().vm.busy}
        assertEquals(Page.REPORT,c.get().vm.page)
        assertTrue(c.get().vm.current!!.warn)
        c.pause().stop().destroy()
    }
    @Test fun authorizedFolderDiscoveryAndRecheck()=runBlocking {
        val tree=DocumentsContract.buildTreeDocumentUri("mock.documents","root")
        val file=DocumentsContract.buildDocumentUriUsingTree(tree,"file")
        val bytes=File("../tests/warning.apk").readBytes()
        val provider=object:ContentProvider(){
            override fun onCreate()=true
            override fun getType(uri:Uri)="application/vnd.android.package-archive"
            override fun insert(uri:Uri,values:ContentValues?)=null
            override fun delete(uri:Uri,selection:String?,selectionArgs:Array<out String>?)=0
            override fun update(uri:Uri,values:ContentValues?,selection:String?,selectionArgs:Array<out String>?)=0
            override fun query(uri:Uri,projection:Array<out String>?,selection:String?,selectionArgs:Array<out String>?,sortOrder:String?):MatrixCursor {
                if(uri.lastPathSegment=="children")return MatrixCursor(arrayOf("document_id","_display_name","mime_type")).apply{
                    addRow(arrayOf("file","training.apk",getType(uri)))
                }
                return MatrixCursor(arrayOf("_display_name","_size","last_modified")).apply{addRow(arrayOf<Any>("training.apk",bytes.size,5L))}
            }
        }
        ShadowContentResolver.registerProviderInternal("mock.documents",provider)
        Shadows.shadowOf(app.contentResolver).registerInputStreamSupplier(file){bytes.inputStream()}
        assertTrue(app.rememberFolder(tree))
        assertTrue(tree in app.folders())
        app.prefs.edit().putBoolean("enabled",true).commit()
        deviceScan(app,Mode.AUTO){}
        val first=app.history.snapshot()
        assertEquals(1L,first.stats.files)
        assertTrue(first.reports.first().warn)
        deviceScan(app,Mode.AUTO){}
        assertEquals(1L,app.history.snapshot().stats.files)
        app.forgetFolder(tree)
        assertFalse(tree in app.folders())
    }
}
