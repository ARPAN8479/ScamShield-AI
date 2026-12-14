package `in`.scamshield.ai

import android.content.Context
import android.content.pm.*
import android.net.Uri
import java.io.File
import java.io.InputStream

@Suppress("DEPRECATION")
val pkgFlags=PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES or
    PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.MATCH_DISABLED_COMPONENTS
fun cleanName(s:String):String = s.take(120).replace(Regex("[\\p{Cc}\\p{Cf}]")," ").trim()
class Packages(private val ctx: Context, private val intel:Intelligence, private val engine:ScamShieldIntelligenceEngine) {
    private val pm get()=ctx.packageManager
    @Synchronized fun file(input:()->InputStream, name:String, ref:String="", auto:Boolean=false):Report {
        val title=cleanName(name).ifBlank{"Application file"}
        val tmp=File.createTempFile("inspection-",".apk",ctx.cacheDir)
        var hash=""
        try {
            hash=input().use { stream -> tmp.outputStream().use{copyBounded(stream,it)} }
            if(hash in intel.hashes) {
                val isolated=auto && ctx.prefs.getBoolean("autoCopy",false) &&
                    runCatching{Vault(ctx).store({tmp.inputStream()},hash)}.getOrDefault(false)
                return Report(Kind.APK,title,100,listOf("Exact SHA-256 match with an ESET malware indicator"),
                    "Whole-file hash matched. Further archive processing skipped."+
                    if(isolated) " Private scan copy isolated. Original still present." else "",
                    "Do not install. Delete the original through the source app or a verified document action.",
                    known=true,hash=hash,ref=ref,details="Size: ${tmp.length()} bytes")
            }
            val a=ArchiveGuard.inspect(tmp)
            val info=pm.getPackageArchiveInfo(tmp.path,pkgFlags) ?: error("Cannot parse")
            info.applicationInfo?.apply {sourceDir=tmp.path; publicSourceDir=tmp.path}
            return analyze(info,a,tmp.length(),title,hash,ref)
        } catch(_:Exception) {
            return unknown(Kind.APK,title,
                "Unreadable, invalid, incomplete or over inspection limits (128 MiB maximum).",hash).copy(ref=ref)
        } finally { tmp.delete() }
    }
    fun installed(info:PackageInfo):Report = try {
        analyze(info,null,0,"","","")
    } catch(_:Exception) { unknown(Kind.APP,cleanName(info.packageName),"Metadata unavailable") }

    private fun analyze(p:PackageInfo,a:Archive?,size:Long,fileName:String,hash:String,ref:String):Report {
        val app=requireNotNull(p.applicationInfo)
        val name=cleanName(runCatching{app.loadLabel(pm).toString()}.getOrDefault(p.packageName))
        val permissions=p.requestedPermissions.orEmpty().toSet()
        val services=p.services.orEmpty().map{it.permission}
        val caps=Capabilities(permissions,"android.permission.BIND_ACCESSIBILITY_SERVICE" in services,
            "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" in services,
            p.receivers.orEmpty().any{it.permission=="android.permission.BIND_DEVICE_ADMIN"})
        val current=p.signingInfo?.apkContentsSigners.orEmpty()
        // Some archive parsers only expose the legacy certificate array. With key
        // rotation that array can identify the oldest signer, so label it separately.
        @Suppress("DEPRECATION")
        val certificates=if(current.isNotEmpty()) current else p.signatures.orEmpty()
        val signers=certificates.map{digest(it.toByteArray()).hex()}
        val suspicious=a?.links?.map(engine::link)?.any{it.score>=55}==true
        val control=a?.markers.orEmpty().any{it in setOf("api.telegram.org/bot","sendTextMessage","getRootInActiveWindow","getMediaProjection")}
        val (score,flags)=permissionRisk(caps,"$name ${p.packageName}",suspicious,control)
        val installed=a==null
        val missing=signers.isEmpty() && !installed
        val details=buildString {
            appendLine("$name · ${cleanName(p.packageName)}")
            appendLine("Version ${cleanName(p.versionName.orEmpty())} (${p.longVersionCode})")
            appendLine("SDK minimum ${app.minSdkVersion} · target ${app.targetSdkVersion}")
            if(a!=null) {
                appendLine("$size bytes · ${a.libraries} native libraries")
                appendLine("Sampled ${a.sampled} bytes · ${a.links.size} web strings")
                if(a.markers.isNotEmpty()) appendLine("API strings: ${a.markers.joinToString()}")
            }
            appendLine(if(current.isEmpty() && signers.isNotEmpty()) "Legacy signer SHA-256 (may predate key rotation)" else "Signer SHA-256")
            appendLine(signers.take(4).joinToString("\n").ifBlank{"Unavailable"})
            appendLine("Requested permissions (${permissions.size})")
            append(permissions.sorted().take(100).joinToString("\n"){cleanName(it)})
        }
        return Report(if(installed) Kind.APP else Kind.APK,if(installed) name else fileName,score,
            flags+if(missing) listOf("Signer information unavailable") else emptyList(),
            (if(installed) "Visible installed package metadata only." else "Manifest, certificates, SHA-256, archive structure and a bounded code sample.")+
                " Requested capabilities may be legitimate and may not be granted.",
            if(installed) "Review its permissions and developer. Uninstall only if you do not trust it."
            else "Verify the developer and source. Prefer installation through the official store.",
            incomplete=missing,details=details,hash=hash,ref=if(installed)p.packageName else ref)
    }
}
