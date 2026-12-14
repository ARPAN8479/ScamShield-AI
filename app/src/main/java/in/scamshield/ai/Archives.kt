package `in`.scamshield.ai

import java.io.*
import java.util.zip.ZipFile
import java.security.MessageDigest

const val MAX_FILE=128L*1024*1024
fun copyBounded(input:InputStream, output:OutputStream?=null, limit:Long=MAX_FILE):String {
    val md=MessageDigest.getInstance("SHA-256")
    val block=ByteArray(65536)
    var bytes=0L
    while(true) {
        val n=input.read(block)
        if(n==-1) break
        require(n>0)
        bytes+=n
        require(bytes<=limit)
        output?.write(block,0,n)
        md.update(block,0,n)
    }
    require(bytes>0)
    return md.digest().hex()
}

data class Archive(val libraries:Int,val sampled:Int,val links:Set<String>,val markers:Set<String>)
object ArchiveGuard {
    private fun u16(a:ByteArray,i:Int)=(a[i].toInt() and 255) or ((a[i+1].toInt() and 255) shl 8)
    private fun u32(a:ByteArray,i:Int)=u16(a,i).toLong()+(u16(a,i+2).toLong() shl 16)
    // Reject ZIP64, multi-disk and excessive directories before letting ZipFile allocate.
    private fun checkEnd(f:File):Int = RandomAccessFile(f,"r").use { r ->
        require(r.length() in 22..MAX_FILE && r.readInt()==0x504b0304)
        val b=ByteArray(minOf(65557L,r.length()).toInt())
        r.seek(r.length()-b.size)
        r.readFully(b)
        val i=(b.size-22 downTo 0).first {u32(b,it)==0x06054b50L && it+22+u16(b,it+20)==b.size}
        val count=u16(b,i+10)
        require(u32(b,i+4)==0L && u16(b,i+8)==count && count in 1..20000)
        val directory=u32(b,i+12)
        require(directory in 46..(5L shl 20) && directory+u32(b,i+16)==r.length()-b.size+i)
        count
    }
    fun inspect(f:File):Archive {
        val count=checkEnd(f)
        ZipFile(f).use { z ->
            require(z.size()==count)
            val seen=HashSet<String>()
            val links=linkedSetOf<String>()
            val markers=mutableSetOf<String>()
            var libs=0
            var total=0L
            var sampled=0
            val web=Regex("""https?://[A-Za-z0-9._:/?%&=-]{4,260}""",RegexOption.IGNORE_CASE)
            val patterns=listOf("getAccountsByType","getTextMessagesFromIntent","sendTextMessage","DexClassLoader",
                "getRootInActiveWindow","getMediaProjection","api.telegram.org/bot","onNotificationPosted")
            for(e in z.entries()) {
                val name=e.name
                require(name.length<=512 && !name.startsWith('/') && '\\' !in name && '\u0000' !in name &&
                    ".." !in name.split('/') && seen.add(name))
                require(e.size in 0..MAX_FILE && e.compressedSize in 0..MAX_FILE)
                total+=e.size
                require(total<=512L*1024*1024 && (e.size<1024*1024 || e.size<=e.compressedSize*200))
                if(name=="AndroidManifest.xml") require(e.size in 8..2097152)
                if(name=="resources.arsc") require(e.size<=32L*1024*1024)
                if(name.startsWith("lib/") && name.endsWith(".so")) libs++
                if(sampled<4194304 && !e.isDirectory &&
                    (name.endsWith(".dex") || name.endsWith(".so") || name.startsWith("assets/"))) {
                    val buf=ByteArray(65536)
                    z.getInputStream(e).use { input ->
                        var carry=""
                        var remaining=minOf(2097152,4194304-sampled)
                        while(remaining>0) {
                            val n=input.read(buf,0,minOf(remaining,buf.size))
                            if(n<=0) break
                            sampled+=n
                            remaining-=n
                            val s=carry+String(buf,0,n,Charsets.ISO_8859_1)
                            if(links.size<40) web.findAll(s).take(40-links.size).forEach{links+=it.value}
                            for(p in patterns) if(p in s) markers+=p
                            carry=s.takeLast(272)
                        }
                    }
                }
            }
            require("AndroidManifest.xml" in seen)
            return Archive(libs,sampled,links,markers)
        }
    }
}

data class Capabilities(val permissions:Set<String>,val accessibility:Boolean,val listener:Boolean,val admin:Boolean)
fun permissionRisk(c:Capabilities, title:String, embedded:Boolean=false, control:Boolean=false):Pair<Int,List<String>> {
    fun asks(name:String)="android.permission.$name" in c.permissions
    val sms=listOf("READ_SMS","RECEIVE_SMS","SEND_SMS").any(::asks)
    val overlay=asks("SYSTEM_ALERT_WINDOW")
    val contacts=asks("READ_CONTACTS")
    val install=asks("REQUEST_INSTALL_PACKAGES")
    val sensitive=sms || c.listener
    val takeover=overlay || c.accessibility || c.admin
    val lure=Regex("(?i)kyc|aadhaar|sbi|hdfc|icici|banking|pm.?kisan|रिफंड|बैंक").containsMatchIn(title)
    val r=mutableListOf<String>()
    if(sms) r+="Requests SMS access"
    if(c.accessibility) r+="Declares an accessibility service"
    if(c.listener) r+="Declares notification access"
    if(c.admin) r+="Declares a device administrator"
    if(overlay) r+="Can request display over other apps"
    if(contacts) r+="Requests contact access"
    if(install) r+="Can request package installation"
    var score=when {
        sensitive && takeover -> 76
        c.accessibility && (overlay || c.admin || install) -> 72
        sms && contacts -> 45
        (sensitive || takeover) && (contacts || install) -> 39
        sensitive || takeover -> 22
        contacts || install -> 9
        else -> 0
    }
    if(score>=35) r+="Combined capabilities could expose codes, personal data or on-screen activity"
    if(lure && (takeover || sensitive)) {score+=25; r+="Financial or government theme with sensitive capabilities"}
    if(embedded) {score=maxOf(72,score); r+="Suspicious embedded web address"}
    if(control && (sensitive || takeover)) {score+=13; r+="Additional control or messaging API strings"}
    return score.coerceAtMost(99) to r
}
