package `in`.scamshield.ai

import java.io.InputStream
import java.net.IDN
import java.net.URI
import java.security.MessageDigest
import kotlin.math.roundToInt

fun ByteArray.hex() = joinToString("") { (it.toInt() and 255).toString(16).padStart(2,'0') }
fun digest(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
fun String.fingerprint() = digest(toByteArray()).hex()

enum class Level(val title: String) {
    LOW("Low risk"), REVIEW("Suspicious"), HIGH("High risk"),
    KNOWN("Known threat"), UNKNOWN("Unknown / incomplete")
}
enum class Kind(val title: String) {
    MESSAGE("Message"), LINK("Link"), APK("APK file"), APP("Installed app"), DEVICE("Device"), SCAN("Scan")
}
data class Report(
    val kind: Kind, val title: String, val score: Int,
    val reasons: List<String>, val coverage: String, val advice: String,
    val incomplete: Boolean=false, val known: Boolean=false,
    val details: String="", val hash: String="", val ref: String="",
    val links: Int=0, val attachment: Boolean=false,
    val time: Long=System.currentTimeMillis(), val id: Long=0
) {
    val level get() = when {
        known -> Level.KNOWN
        incomplete -> Level.UNKNOWN
        score >= 70 -> Level.HIGH
        score >= 35 -> Level.REVIEW
        else -> Level.LOW
    }
    val warn get() = score>=35 || known
}
fun unknown(kind: Kind, title: String, why: String, hash: String="") =
    Report(kind,title,0,listOf(why),"Analysis could not be completed.",
        "Keep the item closed. Check access, wait for downloads to finish and try again.",true,hash=hash)

class Intelligence(suffixSource: InputStream, private val domains: ByteArray, val hashes: Set<String>) {
    private val suffixes = suffixSource.bufferedReader().useLines { lines ->
        lines.filter { it.isNotBlank() && !it.startsWith("//") }.map { line ->
            val name = line.removePrefix("!").removePrefix("*.")
            line.dropLast(name.length)+runCatching { IDN.toASCII(name).lowercase() }.getOrDefault(name)
        }.toHashSet()
    }
    fun registrable(host:String):String {
        val parts=host.split('.')
        var suffix=1
        for (i in parts.indices) {
            val rest=parts.drop(i).joinToString(".")
            if ("!$rest" in suffixes) { suffix=parts.size-i-1; break }
            if (rest in suffixes) { suffix=maxOf(suffix,parts.size-i); break }
            if (i>0 && "*.$rest" in suffixes) { suffix=parts.size-i+1; break }
        }
        return parts.takeLast(suffix+1).joinToString(".")
    }
    // Sorted 128-bit SHA-256 prefixes. No URLs or hostnames are sent to a server.
    fun listed(host:String):Boolean {
        val key=digest(host.toByteArray())
        var l=0
        var h=domains.size/16-1
        while(l<=h){
            val mid=(l+h)/2
            var order=0
            for(i in 0..15) {
                order=(key[i].toInt() and 255)-(domains[mid*16+i].toInt() and 255)
                if(order!=0) break
            }
            when { order==0 -> return true; order<0 -> h=mid-1; else -> l=mid+1 }
        }
        return false
    }
}

private val brands = mapOf(
    "sbi" to setOf("sbi.co.in","onlinesbi.sbi","sbi.bank.in","sbi.in","onlinesbi.com","bank.sbi","sbi"),
    "hdfcbank" to setOf("hdfcbank.com","hdfc.bank.in"),
    "icicibank" to setOf("icicibank.com","icici.bank.in"),
    "axisbank" to setOf("axisbank.com","axis.bank.in"),
    "paytm" to setOf("paytm.com","paytm.in"), "phonepe" to setOf("phonepe.com"),
    "indiaPost".lowercase() to setOf("indiapost.gov.in","indiapostpos.gov.in"),
    "aadhaar" to setOf("uidai.gov.in"), "uidai" to setOf("uidai.gov.in"),
    "incometax" to setOf("incometax.gov.in"), "npci" to setOf("npci.org.in"),
    "fedex" to setOf("fedex.com"), "amazon" to setOf("amazon.in","amazon.com"),
    "naukri" to setOf("naukri.com"), "whatsapp" to setOf("whatsapp.com","whatsapp.net")
)
private val shorteners=setOf("bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rb.gy","shorturl.at","rebrand.ly","goo.gl","lnkd.in")
private fun near(a:String,b:String):Boolean {
    if(b.length<5 || kotlin.math.abs(a.length-b.length)>1) return false
    if(a.length==b.length) return a.indices.count{ a[it]!=b[it] }==1
    val (x,y)=if(a.length>b.length) a to b else b to a
    return x.indices.any { x.removeRange(it,it+1)==y }
}
val urls=Regex("""(?i)(?:https?://|www\.)[^\s<>"']+|(?<![\w@.-])(?:[a-z0-9-]{1,63}\.){1,8}(?:com|in|net|org|bank|sbi|xyz|top|click|site|info|online|cc|ly|me|co|app|io|ru|zip|test)(?:/[^\s<>"']*)?(?![\w.-])""")
val apkMention=Regex("""(?i)(?:\bapk\b|\.apk\b|(?:install|download).{0,25}(?:attached|kyc|bank).{0,20}(?:app|application))""")
fun findLinks(s:String) = urls.findAll(s.take(16384)).map { it.value.trimEnd('.',',',')',']','!','।') }.distinct().take(12).toList()

class ScamShieldIntelligenceEngine(private val intel: Intelligence, private val model: ScamModel) {
    fun link(raw:String):Report {
        fun invalid()=unknown(Kind.LINK,"Link check","Invalid, ambiguous or unsupported HTTP(S) address")
        val s=raw.trim()
        if(s.isEmpty() || s.length>4096 || s.any {it.isWhitespace() || it.isISOControl() || it=='\\'}) return invalid()
        val u=runCatching { URI(if("://" in s) s else "https://$s") }.getOrNull() ?: return invalid()
        if(u.scheme?.lowercase() !in listOf("http","https")) return invalid()
        val authority=u.rawAuthority ?: return invalid()
        val server=authority.substringAfterLast('@')
        val ipv6=server.startsWith("[") && u.host?.startsWith("[")==true
        val name=if(ipv6) u.host else server.substringBefore(':').removeSuffix(".")
        if(!ipv6 && ':' in server && server.substringAfter(':').toIntOrNull() !in 1..65535) return invalid()
        val host=if(ipv6) name else runCatching { IDN.toASCII(name,IDN.USE_STD3_ASCII_RULES).lowercase() }.getOrNull() ?: return invalid()
        val ip=ipv6 || Regex("""(?:0x[a-f0-9]+|\d+)(?:\.(?:0x[a-f0-9]+|\d+)){0,3}""").matches(host)
        if(host.isBlank() || host.length>253 || (!ip && '.' !in host) || host.contains("..")) return invalid()
        val root=if(ip) host else intel.registrable(host)
        val reasons=mutableListOf<String>()
        var score=0
        fun add(points:Int,why:String){score+=points; reasons+=why}
        val listed=intel.listed(host)
        if(listed) add(90,"Exact host appears in the offline phishing snapshot")
        if('@' in authority) add(60,"User information before @ can hide the destination")
        if(ip) add(40,"Numeric network address instead of a named site")
        if(host in shorteners || root in shorteners) add(35,"Short link hides the final destination")
        if("xn--" in host || name.any{it.code>127}) add(35,"Internationalized host may contain lookalike letters")
        val labels=host.split('.','-')
        val brand=brands.entries.firstOrNull { (brand,official) ->
            official.none{host==it || host.endsWith(".$it")} &&
                (labels.any { it==brand || near(it,brand) || (brand.length>=5 && it.contains(brand)) } ||
                (brand=="sbi" && labels.any{it.startsWith("sbikyc") || it.startsWith("sbionline")}) ||
                (brand in listOf("icicibank","hdfcbank") && brand.dropLast(4) in labels))
        }
        if(brand!=null) add(55,"Possible ${brand.key.uppercase()} impersonation outside known official domains")
        else if(Regex("""(?:^|\.)(?:gov\.in|nic\.in)\.""").containsMatchIn(host)) add(55,"Misleading government subdomain")
        val path=(u.path.orEmpty()+" "+u.query.orEmpty()).lowercase()
        val lure=Regex("kyc|verify|login|payment|refund|reward|claim|upi|courier|job|recruit|parcel|password|otp|account|suspend|banking")
        val bait=lure.containsMatchIn(host) || lure.containsMatchIn(path)
        if(bait && (score>0 || root.endsWith(".top") || root.endsWith(".xyz") || root.endsWith(".click") || lure.containsMatchIn(root)))
            add(22,"Account, payment or delivery lure in an unusual address")
        if(s.count{it=='%'}>=3 || path.contains("https://") || path.contains("http://")) add(20,"Encoded address or nested redirect")
        if(host.count{it=='.'}>=5) add(15,"Deeply nested subdomains")
        if(u.scheme.equals("http",true)) add(12,"Unencrypted HTTP")
        if(path.substringBefore(' ').endsWith(".apk")) add(45,"Direct application download")
        return Report(Kind.LINK,"Link check",score.coerceAtMost(99),reasons,
            "Local address structure, public suffixes and offline host list. No page opened or redirect followed.",
            if(score>=35) "Avoid this link. Open the official app or type its verified address." else "Verify the destination independently before entering any information.",
            details="Registrable domain or address: $root")
    }

    fun message(input:String, source:String="Message check", fileHint:Boolean=false):Report {
        val raw=input.take(16384)
        val apk=fileHint || apkMention.containsMatchIn(raw)
        val text=normalize(raw)
        val found=findLinks(raw)
        if(text.isBlank() && !apk && found.isEmpty()) return unknown(Kind.MESSAGE,source,"No readable message")
        val p=model.predict(raw)
        val reasons=mutableListOf<String>()
        fun has(expr:String)=Regex(expr).containsMatchIn(text)
        val caution=has("never (ask|share|disclose)|do not (share|tell)|don t share|मत बत|न करें|mat (bat|share)|share mat|कभी न")
        val secret=has("""\b(?:otp|pin|cvv|passcode|password)\b|ओटीपी|पिन|verification code""")
        val ask=has("""\b(?:send|share|give|tell|enter|batao|bataye|bhej\w*|daal)\b|बताएं|बताओ|साझा|भेज|दर्ज कर""")
        val bank=has("""\b(?:sbi|bank|kyc|kycupdate|hdfc|icici|aadhaar|aadhar|pan|account|khata)\b|केवाईसी|बैंक|खात|आधार""")
        val urgent=has("urgent|immediat|expire|suspend|block|freeze|today|within|abhi|jaldi|band ho|turant|तुरंत|बंद|अभी|आज|कटेगी")
        val act=has("install|click|download|verify|update|activate|link|pay now|karo|kro|लिंक|डाउनलोड|इंस्टॉल|भुगतान")
        val frauds=listOf(
            ("digital arrest|arrest warrant|डिजिटल अरेस्ट|गिरफ्तार|police|पुलिस|cyber crime|cbi") to "Police or arrest pressure",
            ("guaranteed (return|profit)|double (your )?money|paisa double|पैसे डबल|crypto|trading") to "Investment promises",
            ("work from home|part time|online job|naukri|नौकरी|घर बैठे") to "Recruitment offer",
            ("lottery|prize|won a|kbc|लॉटरी|इनाम|inaam") to "Prize or lottery offer",
            ("electricity|bijli|बिजली") to "Electricity cutoff warning",
            ("parcel|courier|india post|customs|पार्सल") to "Delivery or customs request",
            ("government|subsidy|सरकारी|योजना") to "Government benefit claim",
            ("loan|लोन") to "Loan offer"
        )
        val pay=has("pay |deposit|tax|fee|transfer|send money|paise|paisa|shulk|पैसे|फीस|शुल्क|जुर्माना|भुगतान")
        var rule=0
        fun flag(n:Int,why:String){ rule=maxOf(rule,n);reasons+=why }
        if(!caution && secret && ask) flag(85,"Request for a security code or PIN")
        if(!caution && has("refund|receive|cashback|रिफंड|पाने") && has("upi pin|scan|qr|पिन")) flag(84,"QR or PIN requested to receive money")
        if(bank && !caution && (urgent || act || apk) && (act || apk || found.isNotEmpty() || has("suspend|freeze|band ho|बंद|block"))) {
            flag(if(urgent && (apk||act||found.isNotEmpty())) 78 else 42,"Possible banking or KYC impersonation")
        }
        if(urgent && (act || pay || apk || rule>0)) flag(32,"Time pressure or threatened interruption")
        if(!caution && (pay || urgent || act || found.isNotEmpty() || has("arrest|अरेस्ट|double|guaranteed"))) {
            frauds.firstOrNull{has(it.first)}?.let{ flag(if(pay || has("arrest|अरेस्ट|double|guaranteed")) 72 else 40,it.second) }
        }
        if(apk) flag(if(urgent||bank||act) 81 else 48,"Application attachment or install request")
        val ml=when { caution -> 0; p>=.85 -> 62; p>=.5 -> 40; else -> (p*45).roundToInt() }
        if(ml>=35) reasons+="On-device classifier found patterns similar to spam"
        val links=found.map(::link)
        val worst=links.maxByOrNull{it.score}
        if(worst!=null) reasons+=worst.reasons
        if(links.any{it.incomplete}) reasons+="At least one link could not be parsed"
        // ML and rules frequently describe the same evidence. Only independent link evidence can add a bonus.
        val msg=maxOf(ml,rule)
        val score=(maxOf(msg,worst?.score?:0)+if(msg>=35 && worst?.warn==true) 12 else 0).coerceAtMost(99)
        return Report(Kind.MESSAGE,source,score,reasons.distinct(),
            (if(apk) "Message metadata only. APK unverified until a separate file report is available. " else "")+
                "Local classifier and rules on up to 4,096 characters. ${found.size} link(s) checked offline.",
            if(score>=35) "Do not install, pay, reply or share codes. Verify with the organization independently. Delete the message in the original app." else "Check the sender first. Never disclose one-time codes or a UPI PIN.",
            incomplete=links.any{it.incomplete} && score<35, links=found.size,attachment=apk)
    }
}
