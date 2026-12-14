package `in`.scamshield.ai

import android.Manifest
import android.app.Application
import android.app.NotificationManager
import android.content.*
import android.net.Uri
import android.os.*
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.runtime.*
import androidx.lifecycle.*
import kotlinx.coroutines.*
import java.io.File

enum class Page(val title:String) {
    INTRO("Welcome"), HOME("ScamShield AI Files"), SETTINGS("Folder protection"), SCAN("Device scan"),
    FILE("APK scanner"), URL("URL scanner"), TEXT("AI message scanner"), AUDIT("App audit"),
    REPORT("Threat report"), VAULT("Quarantine"), HISTORY("History"), PRIVACY("Privacy"),
    ABOUT("About"), SAFETY("Safety tips")
}
data class Confirm(val title:String,val text:String,val accept:()->Unit)
class Session(application:Application):AndroidViewModel(application) {
    val app=application as Shield
    var page by mutableStateOf(if(app.prefs.getBoolean("intro",false)) Page.HOME else Page.INTRO)
    var previous=Page.HOME
    var current by mutableStateOf<Report?>(null)
    var progress by mutableStateOf<Progress?>(null)
    var busy by mutableStateOf(false)
    var update by mutableIntStateOf(0)
    var feedback by mutableStateOf("")
    var confirmation by mutableStateOf<Confirm?>(null)
    var restoreHash=""
    var custom=false
    var awaitingShare:Intent?=null
    private var task:Job?=null
    fun go(target:Page){
        if(target==Page.REPORT && page!=Page.REPORT) previous=page
        page=target
    }
    fun show(r:Report){current=r;go(Page.REPORT)}
    fun back(){
        if(page==Page.REPORT) go(previous)
        else go(Page.HOME)
    }
    fun start(action:suspend ()->Unit){
        if(busy){feedback="Wait for the current scan to finish."; return}
        busy=true
        task=viewModelScope.launch {
            try {action()}
            catch(e:CancellationException){throw e}
            catch(_:Exception){feedback="Could not complete this action. Check access and try again."}
            finally {busy=false;progress=null;update++}
        }
    }
    fun cancel(){task?.cancel()}
    fun file(uri:Uri,fromPicker:Boolean){
        go(Page.FILE)
        start {
            val result=withContext(Dispatchers.IO){app.history.save(app.inspect(uri,fromPicker))}
            show(result)
        }
    }
    fun analyze(text:String,isLink:Boolean) {
        start {
            val result=withContext(Dispatchers.IO){
                app.history.save(if(isLink) app.engine.link(text) else app.engine.message(text))
            }
            show(result)
        }
    }
    fun scan(mode:Mode,folder:Uri?=null){
        if(mode!=Mode.APPS) go(Page.SCAN)
        start {
            progress=Progress(mode,"Preparing checks",0,0)
            val result=deviceScan(app,mode,folder){p->progress=p}
            if(result!=null) show(result)
        }
    }
    fun operation(action:()->String)=start {feedback=withContext(Dispatchers.IO){action()}}
    fun erase(){
        confirmation=Confirm("Clear local history?","Remove reports, scan counters and the file-check cache. Private quarantine copies will stay."){
            operation{
                app.history.clear()
                app.getSystemService(NotificationManager::class.java).cancelAll()
                current=null
                "History cleared."
            }
        }
    }
}

class MainActivity:ComponentActivity(){
    val vm by lazy{ViewModelProvider(this)[Session::class.java]}
    private val alerts=registerForActivityResult(RequestPermission()){vm.update++}
    private val pick=registerForActivityResult(OpenDocument()){uri->
        if(uri!=null) vm.file(uri,true)
    }
    private val folder=registerForActivityResult(OpenDocumentTree()){uri->
        if(uri!=null){
            if(vm.custom) vm.scan(Mode.CUSTOM,uri)
            else {
                val saved=rememberFolder(uri)
                if(saved){Monitor.kick(this)}
                vm.feedback=if(saved)"Folder access saved." else "Provider did not grant lasting access."
                vm.update++
            }
        }
    }
    private val output=registerForActivityResult(CreateDocument("application/octet-stream")){uri->
        val hash=vm.restoreHash
        if(uri!=null && hash.isNotBlank()) vm.operation{
            val stream=requireNotNull(contentResolver.openOutputStream(uri,"wt"))
            if(Vault(this).restore(hash,stream)) "Copy exported as inert data. Private copy retained."
            else "Could not verify export."
        }
    }
    override fun onCreate(savedInstanceState:Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContent { ScamShieldApp(this,vm) }
        if(savedInstanceState==null) incoming(intent)
    }
    override fun onResume(){
        super.onResume()
        vm.update++
    }
    override fun onNewIntent(intent:Intent){
        super.onNewIntent(intent)
        setIntent(intent)
        incoming(intent)
    }
    fun finishIntro(){
        prefs.edit().putBoolean("intro",true).apply()
        vm.go(Page.SETTINGS)
        vm.awaitingShare?.let{vm.awaitingShare=null;incoming(it)}
    }
    private fun incoming(i:Intent){
        if(i.action==Intent.ACTION_MAIN) return
        if(vm.page==Page.INTRO){vm.awaitingShare=i;return}
        runCatching {
            when(i.action){
                "shield.safety" -> vm.go(Page.SAFETY)
                "shield.report" -> vm.start {
                    val r=withContext(Dispatchers.IO){shield.history.get(i.getLongExtra("report",0))}
                    if(r!=null) vm.show(r) else vm.feedback="This report is no longer in history."
                }
                Intent.ACTION_SEND, Intent.ACTION_VIEW -> {
                    val uri=if(i.action==Intent.ACTION_VIEW)i.data else i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
                        ?: i.clipData?.takeIf{it.itemCount>0}?.getItemAt(0)?.uri
                    val text=i.getCharSequenceExtra(Intent.EXTRA_TEXT)?.take(16384)?.toString()?.trim().orEmpty()
                    if(uri?.scheme=="content") vm.file(uri,false)
                    else if(text.isNotBlank()){
                        val link=findLinks(text).singleOrNull()==text
                        vm.go(if(link)Page.URL else Page.TEXT)
                        vm.analyze(text,link)
                    } else vm.feedback="Share readable text or an accessible APK."
                }
            }
        }.onFailure{vm.feedback="Unable to read this shared item."}
    }
    fun pickFile(){runCatching{pick.launch(arrayOf("*/*"))}.onFailure{vm.feedback="File picker unavailable."}}
    fun pickFolder(custom:Boolean){
        vm.custom=custom
        runCatching{folder.launch(null)}.onFailure{vm.feedback="Folder picker unavailable."}
    }
    fun export(f:File){vm.restoreHash=f.nameWithoutExtension;output.launch("isolated-${f.name.take(12)}.bin")}
    fun open(i:Intent){runCatching{startActivity(i)}.onFailure{vm.feedback="This phone does not provide that action."}}
    fun requestAlerts(){
        if(Build.VERSION.SDK_INT>=33 && !getSystemService(NotificationManager::class.java).areNotificationsEnabled())
            alerts.launch(Manifest.permission.POST_NOTIFICATIONS)
        else open(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE,packageName))
    }
}
