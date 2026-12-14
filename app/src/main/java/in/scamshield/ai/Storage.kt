package `in`.scamshield.ai

import android.app.KeyguardManager
import android.content.*
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document as Doc
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.provider.Settings
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.*

enum class Mode(val title:String){
    QUICK("Quick scan"), FULL("Full device scan"), CUSTOM("Custom folder scan"), APPS("App audit"), AUTO("Automatic scan")
}
fun Context.folders()=contentResolver.persistedUriPermissions.filter{it.isReadPermission && DocumentsContract.isTreeUri(it.uri)}.map{it.uri}
fun folderName(uri:Uri)=runCatching{cleanName(DocumentsContract.getTreeDocumentId(uri).substringAfterLast('/'))}.getOrDefault("Selected folder")
fun Context.rememberFolder(uri:Uri):Boolean {
    val r=contentResolver
    val read=Intent.FLAG_GRANT_READ_URI_PERMISSION
    val write=Intent.FLAG_GRANT_WRITE_URI_PERMISSION
    return runCatching {r.takePersistableUriPermission(uri,read or write)}.recoverCatching{
        r.takePersistableUriPermission(uri,read)
    }.isSuccess
}
fun Context.forgetFolder(uri:Uri){
    val p=contentResolver.persistedUriPermissions.firstOrNull{it.uri==uri}?:return
    contentResolver.releasePersistableUriPermission(uri,Intent.FLAG_GRANT_READ_URI_PERMISSION or
        (if(p.isWritePermission) Intent.FLAG_GRANT_WRITE_URI_PERMISSION else 0))
}
fun apkName(s:String,mime:String?=null):Boolean {
    val name=s.trim().lowercase()
    return mime=="application/vnd.android.package-archive" ||
        name.endsWith(".apk") || name.endsWith(".xapk") || name.endsWith(".apks") ||
        name.endsWith(".apkm") || Regex("""\.apk\.(pdf|jpg|png|docx?|txt)$""").containsMatchIn(name)
}
data class Meta(val name:String,val size:Long,val modified:Long){
    val stamp get()="$size:$modified"
}
fun stable(first:Meta?,last:Meta?)=first!=null && first==last && first.size!=0L &&
    (first.modified<=0 || first.modified<=System.currentTimeMillis()-2000)

private data class Candidate(val uri:Uri){
    fun open(ctx:Context):InputStream=ctx.openFile(uri)
    fun meta(ctx:Context):Meta? {
        return runCatching {
            ctx.contentResolver.query(uri,null,null,null,null)?.use { c ->
                if(!c.moveToFirst()) return@use null
                fun long(key:String)=c.getColumnIndex(key).let{if(it<0 || c.isNull(it)) -1L else c.getLong(it)}
                val name=c.getColumnIndex(OpenableColumns.DISPLAY_NAME).let{if(it>=0)c.getString(it) else null}
                val time=long(Doc.COLUMN_LAST_MODIFIED).takeIf{it>0}?: (long(MediaStore.MediaColumns.DATE_MODIFIED)*1000)
                Meta(cleanName(name?:"Application file"),long(OpenableColumns.SIZE),time)
            }
        }.getOrNull()
    }
}
private class Discovery(val ctx:Context) {
    val found=linkedSetOf<Candidate>()
    val coverage=mutableListOf<String>()
    val gaps=linkedSetOf<String>()
    private var visited=0
    private fun capped():Boolean {
        if(++visited<=20000 && found.size<500) return false
        gaps+="Reached limit of 20,000 entries or 500 packages. Scan a smaller folder."
        return true
    }
    fun tree(root:Uri,quick:Boolean) {
        val label=folderName(root)
        val dirs=ArrayDeque<String>()
        val seen=hashSetOf<String>()
        dirs.add(DocumentsContract.getTreeDocumentId(root))
        coverage+="Folder · $label"+if(quick)" (top level)" else ""
        while(dirs.isNotEmpty()){
            val id=dirs.removeFirst()
            if(!seen.add(id)) continue
            if(seen.size>500){gaps+="$label · 500-directory limit";break}
            try {
                val children=DocumentsContract.buildChildDocumentsUriUsingTree(root,id)
                requireNotNull(ctx.contentResolver.query(children,arrayOf(Doc.COLUMN_DOCUMENT_ID,Doc.COLUMN_DISPLAY_NAME,
                    Doc.COLUMN_MIME_TYPE),null,null,null)).use{c->
                    while(c.moveToNext()){
                        if(capped()) return
                        val child=c.getString(0)?:continue
                        val name=c.getString(1)?:""
                        val mime=c.getString(2)
                        if(mime==Doc.MIME_TYPE_DIR) { if(!quick) dirs.add(child) }
                        else if(apkName(name,mime)) found+=Candidate(DocumentsContract.buildDocumentUriUsingTree(root,child))
                    }
                    if(c.extras.getBoolean(DocumentsContract.EXTRA_LOADING)) gaps+="$label · provider still loading"
                }
            } catch(_:Exception){gaps+="$label · access denied or directory unavailable"}
        }
    }
}
fun Shield.inspect(uri:Uri,authorized:Boolean=false):Report {
    val c=Candidate(uri)
    val meta=c.meta(this)
    if((meta?.size?:0L)>MAX_FILE) return unknown(Kind.APK,meta!!.name,"Above the 128 MiB inspection limit")
    return packages.file({openFile(uri)},meta?.name?:"Shared application",if(authorized) uri.toString() else "")
}
private suspend fun process(app:Shield,files:Collection<Candidate>,auto:Boolean,record:(Report)->Unit) {
    val first=files.map{it to it.meta(app)}.filter{(f,m)->
        !auto || m==null || !app.history.seen(f.uri.toString().fingerprint(),m.stamp)
    }
    if(first.isNotEmpty()) delay(2400)
    for((c,before) in first) {
        currentCoroutineContext().ensureActive()
        if(auto && !app.enabled) return
        val key=c.uri.toString().fingerprint()
        val last=c.meta(app)
        val title=before?.name?:"Application file"
        if(!stable(before,last)){
            if(!auto) record(unknown(Kind.APK,title,"File is changing, empty or unavailable. Retry after download."))
            continue
        }
        val ref=c.uri.toString()
        val r=if(last!!.size>MAX_FILE) unknown(Kind.APK,title,"Above the 128 MiB inspection limit")
              else app.packages.file({c.open(app)},title,ref,auto)
        if(c.meta(app)!=last){
            if(!auto) record(unknown(Kind.APK,title,"File changed during scan. Discarded result."))
            continue
        }
        if(auto && !app.enabled) return
        val previous=app.history.previous(r.hash)
        val already=previous!=null && previous.level==r.level && previous.ref==r.ref &&
            System.currentTimeMillis()-previous.time in 0..86400000L
        if(!auto || !already) {
            val result=if(previous!=null) r.copy(coverage=r.coverage+" Same SHA-256 previously checked (${previous.level.title.lowercase()}).") else r
            record(result)
        }
        if(!r.incomplete || last.size>MAX_FILE) app.history.mark(key,last.stamp)
    }
}
private fun deviceReport(ctx:Context):Report {
    val issues=mutableListOf<String>()
    if(!ctx.getSystemService(KeyguardManager::class.java).isDeviceSecure) issues+="Set a secure screen lock"
    if(Settings.Global.getInt(ctx.contentResolver,Settings.Global.ADB_ENABLED,0)==1) issues+="USB debugging enabled. Turn it off when unused."
    if(ctx.enabled && ctx.folders().isEmpty()) issues+="No folder selected for automatic checks"
    if(ctx.enabled && !Alerts.allowed(ctx)) issues+="Warning notifications unavailable"
    return Report(Kind.DEVICE,"Device settings",if(issues.isEmpty()) 0 else 35,issues,
        "Screen lock, debugging and alert access. Security patch: ${Build.VERSION.SECURITY_PATCH}",
        "Review system security and install available Android updates.")
}
data class Progress(val mode:Mode,val stage:String,val count:Int,val findings:Int)
private val scanLock=Mutex()
suspend fun deviceScan(app:Shield,mode:Mode,folder:Uri?=null,update:(Progress)->Unit):Report? =
    withContext(Dispatchers.IO) { scanLock.withLock {
        val auto=mode==Mode.AUTO
        var count=0
        var flagged=0
        var high=0
        var unknown=0
        val alerts=mutableListOf<String>()
        val discovery=Discovery(app)
        fun point(s:String)=update(Progress(mode,s,count,flagged))
        fun record(r:Report){
            val saved=app.history.save(r)
            count++
            if(r.incomplete) unknown++
            if(r.warn){
                flagged++
                if(r.score>=70) high++
                if(alerts.size<40) alerts+="${r.level.title} · ${r.title} (#${saved.id})"
                if(auto) Alerts.send(app,saved)
            }
            point(r.title)
        }
        if(auto && !app.enabled) return@withLock null
        if(mode!=Mode.APPS){
            point("Checking folder access")
            if(mode==Mode.CUSTOM) discovery.tree(requireNotNull(folder),false)
            else {
                app.folders().forEach { discovery.tree(it,mode==Mode.QUICK) }
                if(app.folders().isEmpty()) discovery.gaps+="No folder grants"
            }
            point("Waiting for stable files")
            process(app,discovery.found,auto,::record)
        }
        if(auto) return@withLock null
        if(mode==Mode.FULL || mode==Mode.QUICK) {
            discovery.coverage+="Device security settings"
            record(deviceReport(app))
        }
        if(mode==Mode.FULL || mode==Mode.APPS){
            point("Reading visible applications")
            val visible=runCatching{app.packageManager.getInstalledPackages(0)}.getOrElse{
                discovery.gaps+="Package list unavailable"; emptyList()
            }
            discovery.coverage+="Apps exposed by Android, excluding ScamShield AI"
            for(entry in visible) {
                currentCoroutineContext().ensureActive()
                if(entry.packageName==app.packageName) continue
                val result=runCatching {app.packages.installed(app.packageManager.getPackageInfo(entry.packageName,pkgFlags))}
                    .getOrElse { unknown(Kind.APP,cleanName(entry.packageName),"Package no longer visible") }
                record(result)
            }
        }
        val detail=buildString {
            appendLine("Checked")
            appendLine(discovery.coverage.joinToString("\n"))
            appendLine("\nAccess limits")
            appendLine(discovery.gaps.joinToString("\n"))
            appendLine("Private app directories excluded.")
            if(alerts.isNotEmpty()) append("\nFindings (first 40)\n"+alerts.joinToString("\n"))
        }
        app.history.save(Report(Kind.SCAN,mode.title,when{high>0->75;flagged>0->40;else->0},
            listOf("$count items checked · $flagged flagged","$high high or known · $unknown incomplete"),
            "Results cover accessible items only. Scan level reflects the most serious findings.",
            "Review flagged entries in History. Expand folder access if needed.",
            incomplete=flagged==0 && (unknown>0 || count==0 || discovery.gaps.any{it.contains("limit")||it.contains("denied")}),
            details=detail),true)
    } }
