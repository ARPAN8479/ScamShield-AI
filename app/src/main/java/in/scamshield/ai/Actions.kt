package `in`.scamshield.ai

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.*
import kotlinx.coroutines.*

@Composable fun SettingsPage(a:MainActivity,v:Session,state:Protection,revision:Int){
    val on=remember(revision){a.enabled}
    val alerts=remember(revision){Alerts.allowed(a)}
    val roots=remember(revision){a.folders()}
    BoxCard {
        Eyebrow("Monitoring  ·  ${state.label}",if(state==Protection.ON)Green else Amber)
        Toggle("Automatic folder scans",on){Monitor.toggle(a,it);v.update++}
        Note("Checks APKs in folders you select about every 30 minutes. Android may delay checks. This edition cannot read incoming notifications.")
    }
    BoxCard {
        Eyebrow("01  /  Security warnings")
        Header(if(alerts)"Alerts allowed" else "Alerts unavailable")
        Note("Allow notifications so ScamShield can warn you while another app is open.")
        Secondary(if(alerts)"Manage alerts" else "Allow security alerts"){a.requestAlerts()}
    }
    BoxCard {
        Eyebrow("02  /  Messages and links")
        Header("Share to check")
        Note("Use Share in the original app and select ScamShield AI Files, or paste a message here. Incoming chats are never monitored.")
        Secondary("Check a message"){v.go(Page.TEXT)}
    }
    BoxCard {
        Eyebrow("03  /  File protection")
        Header("${roots.size} authorized folders")
        Note("Choose local subfolders holding downloads or messaging documents. Only accessible application packages are scanned. A provider may allow deletion after confirmation.")
        roots.forEach {uri->
            Note(folderName(uri),White)
            Secondary("Remove folder access",Amber){
                runCatching{a.forgetFolder(uri)}.onFailure{v.feedback="Could not release this folder."}
                v.update++
            }
        }
        Secondary("Add monitored folder"){a.pickFolder(false)}
        Toggle("Keep known-threat scan copies",a.prefs.getBoolean("autoCopy",false)){
            a.prefs.edit().putBoolean("autoCopy",it).apply();v.update++
        }
        Note("With this option, automatic scans isolate the app’s private copy only on an exact malware hash match. Your original is left in place.")
    }
    val restricted=!a.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(a.packageName)
    BoxCard {
        Header(if(restricted)"Battery optimization applies" else "Battery optimization exempt")
        Note("If warnings are delayed, check app battery and manufacturer auto-start settings. Force-stop suspends checks until you launch the app again.")
        Secondary("Open app settings"){a.open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:${a.packageName}")))}
    }
    NavRow(Icons.Default.Lock,"Privacy & history"){v.go(Page.PRIVACY)}
    Action("Go to dashboard"){v.go(Page.HOME)}
}

@Composable fun ResultPage(a:MainActivity,v:Session,r:Report){
    val color=r.level.color()
    val uri=remember(r){r.ref.takeIf{r.kind==Kind.APK && it.startsWith("content:")}?.let(Uri::parse)}
    val deletion by produceState(false,uri,v.update){
        value=withContext(Dispatchers.IO){uri!=null && a.canDelete(uri)}
    }
    BoxCard {
        Eyebrow("${r.kind.title}   /   #${r.id}")
        Header(r.title)
        Text(r.level.title,color=color,fontSize=27.sp,fontWeight=FontWeight.Bold)
        if(!r.incomplete){
            LinearProgressIndicator(progress={r.score/100f},modifier=Modifier.fillMaxWidth().height(6.dp),color=color,trackColor=Edge)
            Note("${r.score} / 100  ·  Heuristic score, not a probability")
        }
        Note(time(r.time))
        Note(r.advice,White)
    }
    BoxCard {
        Header("Evidence")
        if(r.reasons.isEmpty()) Note("No elevated signals found in the checks performed.")
        r.reasons.forEach{Note("•  $it",White)}
        HorizontalDivider(color=Edge)
        Header("What we checked")
        Note(r.coverage)
        Note("A low score does not guarantee safety.",Amber)
    }
    if(r.kind==Kind.SCAN) Action("Review scan history"){v.go(Page.HISTORY)}
    if(r.attachment) Action("Choose an APK to verify"){a.pickFile()}
    if(r.kind==Kind.APK){
        if(uri!=null && r.hash.isNotBlank()){
            Action("Isolate a private copy",!v.busy){
                v.operation{
                    if(Vault(a).store({a.openFile(uri)},r.hash))"Private copy isolated. Original remains in place."
                    else "Hash mismatch. Scan the file again."
                }
            }
            if(deletion)Secondary("Delete original file",Red){
                v.confirmation=Confirm("Delete the original?","Remove ${r.title} from the selected provider? This may be irreversible. Existing private copies will stay."){
                    v.operation{a.removeOriginal(r,true)}
                }
            } else Note("No verified delete access. Remove the original in Files or the app that received it.")
            Secondary("Open quarantine"){v.go(Page.VAULT)}
        } else {
            Note("For file actions, choose a readable local document in Files. Shared or expired access may not allow removal.")
            Secondary("Choose local document"){a.pickFile()}
        }
    }
    if(r.kind==Kind.APP && r.ref.isNotEmpty()){
        Secondary("Open Android app settings"){a.open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:${r.ref}")))}
    }
    if(r.details.isNotEmpty() || r.hash.isNotEmpty()) BoxCard {
        Header("Technical details")
        SelectionContainer {Column {
            if(r.hash.isNotEmpty()) Note("SHA-256\n${r.hash}\n")
            if(r.details.isNotEmpty()) Note(r.details)
        }}
    }
    Secondary("Safety instructions"){v.go(Page.SAFETY)}
}
