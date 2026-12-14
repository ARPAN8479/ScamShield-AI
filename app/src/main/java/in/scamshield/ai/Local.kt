package `in`.scamshield.ai

import android.app.Application
import android.content.*
import android.database.sqlite.*
import android.net.Uri
import android.provider.DocumentsContract
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.*

val Context.prefs get()=getSharedPreferences("preferences",Context.MODE_PRIVATE)
val Context.shield get()=applicationContext as Shield
val Context.enabled get()=prefs.getBoolean("enabled",false)
class Shield:Application() {
    val scope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
    val history by lazy { Ledger(this) }
    val intel by lazy {
        Intelligence(assets.open("suffix.dat"), assets.open("domains.bin").use{it.readBytes()},
            assets.open("sha256.txt").bufferedReader().use{it.readLines().toSet()})
    }
    val engine by lazy { ScamShieldIntelligenceEngine(intel,ScamModel(assets.open("model.ssm"))) }
    val packages by lazy { Packages(this,intel,engine) }
    override fun onCreate() {
        super.onCreate()
        Alerts.channel(this)
        if(enabled) Monitor.schedule(this)
        scope.launch {
            cacheDir.listFiles()?.filter{it.name.startsWith("inspection-") && it.lastModified()<System.currentTimeMillis()-3600000}?.forEach{it.delete()}
        }
    }
}
data class Stats(val files:Long=0,val apps:Long=0,val messages:Long=0,val links:Long=0,val threats:Long=0,val last:Long=0)
data class Snapshot(val stats:Stats=Stats(),val reports:List<Report> = emptyList(),val vault:List<File> = emptyList())
private fun Report.json()=JSONObject().apply {
    put("kind",kind.name);put("name",title);put("score",score);put("reasons",JSONArray(reasons))
    put("coverage",coverage);put("advice",advice);put("incomplete",incomplete);put("known",known)
    put("details",details);put("hash",hash);put("ref",ref);put("links",links);put("attachment",attachment);put("time",time)
}.toString()
private fun decode(id:Long,s:String):Report=with(JSONObject(s)) {
    val a=getJSONArray("reasons")
    Report(Kind.valueOf(getString("kind")),getString("name"),getInt("score"),List(a.length()){a.getString(it)},
        getString("coverage"),getString("advice"),getBoolean("incomplete"),getBoolean("known"),getString("details"),
        getString("hash"),getString("ref"),getInt("links"),getBoolean("attachment"),getLong("time"),id)
}

class Ledger(private val ctx:Context):SQLiteOpenHelper(ctx,"scans.db",null,1) {
    val changes=MutableStateFlow(0L)
    override fun onCreate(db:SQLiteDatabase) {
        db.execSQL("CREATE TABLE reports(id INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT, hash TEXT)")
        db.execSQL("CREATE TABLE seen(key TEXT PRIMARY KEY, stamp TEXT, checked INTEGER)")
        db.execSQL("CREATE TABLE stats(files INTEGER, apps INTEGER, messages INTEGER, links INTEGER, threats INTEGER, last INTEGER)")
        db.execSQL("INSERT INTO stats VALUES(0,0,0,0,0,0)")
    }
    override fun onUpgrade(db:SQLiteDatabase,oldVersion:Int,newVersion:Int)=Unit
    @Synchronized fun save(item:Report,completed:Boolean=false):Report {
        val db=writableDatabase
        db.beginTransaction()
        try {
            val id=db.insertOrThrow("reports",null,ContentValues().apply{put("doc",item.json());put("hash",item.hash)})
            fun b(flag:Boolean)=if(flag) 1 else 0
            db.execSQL("""UPDATE stats SET files=files+?, apps=apps+?, messages=messages+?,
                links=links+?, threats=threats+?, last=CASE WHEN ?=1 THEN ? ELSE last END""",
                arrayOf<Any>(b(item.kind==Kind.APK),b(item.kind==Kind.APP),b(item.kind==Kind.MESSAGE),
                    b(item.kind==Kind.LINK)+item.links,b(item.warn && item.kind!=Kind.SCAN),b(completed),item.time))
            db.execSQL("DELETE FROM reports WHERE id<=?",arrayOf(id-1000))
            db.setTransactionSuccessful()
            return item.copy(id=id)
        } finally {db.endTransaction(); changes.value++}
    }
    fun get(id:Long)=readableDatabase.rawQuery("SELECT doc FROM reports WHERE id=?",arrayOf(id.toString())).use{
        if(it.moveToFirst()) decode(id,it.getString(0)) else null
    }
    fun previous(hash:String):Report? {
        if(hash.isBlank()) return null
        return readableDatabase.rawQuery("SELECT id,doc FROM reports WHERE hash=? ORDER BY id DESC LIMIT 1",arrayOf(hash)).use{
            if(it.moveToFirst()) decode(it.getLong(0),it.getString(1)) else null
        }
    }
    fun snapshot(limit:Int=60):Snapshot {
        val stats=readableDatabase.rawQuery("SELECT * FROM stats",null).use{
            it.moveToFirst()
            Stats(it.getLong(0),it.getLong(1),it.getLong(2),it.getLong(3),it.getLong(4),it.getLong(5))
        }
        val rows=mutableListOf<Report>()
        readableDatabase.rawQuery("SELECT id,doc FROM reports ORDER BY id DESC LIMIT ?",arrayOf(limit.toString())).use{
            while(it.moveToNext()) rows+=decode(it.getLong(0),it.getString(1))
        }
        return Snapshot(stats,rows,Vault(ctx).entries())
    }
    fun seen(key:String,stamp:String):Boolean =
        readableDatabase.rawQuery("SELECT checked FROM seen WHERE key=? AND stamp=?",arrayOf(key,stamp)).use {
            it.moveToFirst() && System.currentTimeMillis()-it.getLong(0) in 0..86400000L
        }
    fun mark(key:String,stamp:String){
        writableDatabase.execSQL("INSERT OR REPLACE INTO seen VALUES(?,?,?)",arrayOf<Any>(key,stamp,System.currentTimeMillis()))
        writableDatabase.execSQL("DELETE FROM seen WHERE checked<?",arrayOf(System.currentTimeMillis()-86400000L))
    }
    @Synchronized fun clear(){
        writableDatabase.apply {
            delete("reports",null,null);delete("seen",null,null)
            execSQL("UPDATE stats SET files=0,apps=0,messages=0,links=0,threats=0,last=0")
        }
        changes.value++
    }
}

class Vault(ctx:Context) {
    private val dir=File(ctx.noBackupFilesDir,"isolation").apply{mkdirs()}
    private fun target(hash:String):File {
        require(hash.matches(Regex("[0-9a-f]{64}")))
        return File(dir,"$hash.bin")
    }
    fun entries()=dir.listFiles()?.filter{it.extension=="bin"}?.sortedByDescending{it.lastModified()}.orEmpty()
    fun store(source:()->InputStream,hash:String):Boolean {
        val dest=target(hash)
        if(dest.exists()) return dest.inputStream().use{copyBounded(it)}==hash
        val temp=File.createTempFile("vault-",".part",dir)
        try {
            val actual=source().use{stream->temp.outputStream().use{copyBounded(stream,it)}}
            return actual==hash && temp.renameTo(dest)
        } finally {temp.delete()}
    }
    fun restore(hash:String,output:OutputStream):Boolean=output.use{out->
        val f=target(hash)
        if(f.inputStream().use{copyBounded(it)}!=hash) false
        else f.inputStream().use{copyBounded(it,out)}==hash
    }
    fun remove(hash:String,confirmed:Boolean)=confirmed && target(hash).delete() && !target(hash).exists()
}

fun Context.openFile(uri:Uri):InputStream {
    require(uri.scheme=="content" && uri.authority!=null)
    return requireNotNull(contentResolver.openInputStream(uri))
}
fun Context.canDelete(uri:Uri):Boolean = runCatching {
    if(!DocumentsContract.isDocumentUri(this,uri)) return false
    contentResolver.query(uri,arrayOf(DocumentsContract.Document.COLUMN_FLAGS),null,null,null)?.use{
        it.moveToFirst() && it.getInt(0) and DocumentsContract.Document.FLAG_SUPPORTS_DELETE !=0
    }==true && checkUriPermission(uri,android.os.Process.myPid(),android.os.Process.myUid(),
        Intent.FLAG_GRANT_WRITE_URI_PERMISSION)==android.content.pm.PackageManager.PERMISSION_GRANTED
}.getOrDefault(false)

fun Context.removeOriginal(r:Report,confirmed:Boolean):String {
    if(!confirmed || r.kind!=Kind.APK || r.hash.isBlank() || r.ref.isBlank()) return "Nothing removed."
    val uri=Uri.parse(r.ref)
    if(!canDelete(uri)) return "No document deletion access. Remove the original in Files or its source app."
    return try {
        if(openFile(uri).use{copyBounded(it)}!=r.hash) return "File changed. Scan it again before deleting."
        if(!DocumentsContract.deleteDocument(contentResolver,uri)) return "Provider declined deletion."
        val gone=try {
            contentResolver.query(uri,arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID),null,null,null)?.use{!it.moveToFirst()}==true
        } catch(_:FileNotFoundException){true}
        if(gone) "Original document removal verified." else "Provider accepted deletion. Verify removal in Files."
    } catch(_:Exception) { "Could not verify removal. Check the original in Files." }
}
