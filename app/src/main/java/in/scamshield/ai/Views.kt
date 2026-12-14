package `in`.scamshield.ai

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.collectLatest

@Composable fun ScamShieldApp(a:MainActivity,v:Session){
    val page=v.page
    val revision=v.update
    var snap by remember{mutableStateOf(Snapshot())}
    var flagsOnly by remember{mutableStateOf(false)}
    var heartbeat by remember{mutableIntStateOf(0)}
    val snack=remember{SnackbarHostState()}
    val ready=remember(revision,page,heartbeat){
        a.liveStatus()
    }
    LaunchedEffect(page){
        if(page==Page.HOME || page==Page.SETTINGS) while(isActive){delay(15000);heartbeat++}
    }
    LaunchedEffect(page,revision){
        a.shield.history.changes.collectLatest {
            delay(90)
            snap=withContext(Dispatchers.IO){a.shield.history.snapshot(if(page==Page.HISTORY || page==Page.AUDIT)1000 else 8)}
        }
    }
    LaunchedEffect(v.feedback){
        if(v.feedback.isNotEmpty()){
            snack.showSnackbar(v.feedback)
            v.feedback=""
        }
    }
    BackHandler(page!=Page.HOME && page!=Page.INTRO){v.back()}
    MaterialTheme(colorScheme=Scheme){
        Scaffold(containerColor=Navy,snackbarHost={SnackbarHost(snack)},
            topBar={
                if(page!=Page.INTRO) Row(Modifier.fillMaxWidth().statusBarsPadding().padding(horizontal=12.dp,vertical=6.dp),
                    verticalAlignment=Alignment.CenterVertically) {
                    if(page!=Page.HOME)IconButton({v.back()}){Icon(Icons.AutoMirrored.Filled.ArrowBack,"Back",tint=Cyan)}
                    else Spacer(Modifier.width(8.dp))
                    Text(page.title,modifier=Modifier.weight(1f),color=White,fontSize=21.sp,fontWeight=FontWeight.Bold)
                    if(page==Page.HOME)IconButton({v.go(Page.SETTINGS)}){Icon(Icons.Default.Settings,"Protection settings",tint=Muted)}
                    else IconButton({v.go(Page.HOME)}){Icon(Icons.Default.Home,"Dashboard",tint=Muted)}
                }
            }){insets->
            Column(Modifier.fillMaxSize().padding(insets).imePadding(),horizontalAlignment=Alignment.CenterHorizontally){
                if(v.busy) {
                    LinearProgressIndicator(modifier=Modifier.fillMaxWidth(),color=Cyan)
                    val p=v.progress
                    if(p!=null){
                        Row(Modifier.padding(horizontal=18.dp,vertical=10.dp),verticalAlignment=Alignment.CenterVertically){
                            Column(Modifier.weight(1f)){
                                Eyebrow(p.mode.title)
                                Note("${p.count} checked · ${p.findings} flagged")
                                Note(p.stage.take(64))
                            }
                            TextButton({v.cancel()}){Text("Stop")}
                        }
                    }
                }
                key(page,v.current?.id){
                    LazyColumn(modifier=Modifier.widthIn(max=660.dp).fillMaxHeight().fillMaxWidth(),
                        contentPadding=PaddingValues(18.dp,12.dp,18.dp,42.dp),verticalArrangement=Arrangement.spacedBy(12.dp)){
                        item {
                            Column(Modifier.fillMaxWidth(),verticalArrangement=Arrangement.spacedBy(12.dp)){
                                when(page){
                                    Page.INTRO->Intro(a)
                                    Page.HOME->{
                                        val subtitle=when(ready){
                                            Protection.ON->"Scans are scheduled for your selected folders. Share messages and links to check them."
                                            Protection.OFF->"Automatic folder scans are off. Messages are checked only when shared or pasted."
                                            Protection.LIMITED->"Select a folder and allow security alerts to get warnings."
                                        }
                                        Dashboard(a,v,snap,ready,subtitle)
                                    }
                                    Page.SETTINGS->SettingsPage(a,v,ready,revision+heartbeat)
                                    Page.SCAN->{
                                        Note("Checks run on this phone. Keep the app open during a manual scan. Full scans can take several minutes.")
                                        BoxCard {
                                            Header("Full device scan")
                                            Note("APKs in selected folders, visible installed apps and device security settings. Private app storage stays out of reach.")
                                            Action("Start full scan",!v.busy){v.scan(Mode.FULL)}
                                        }
                                        NavRow(Icons.Default.Search,"Quick scan","Selected folder top levels and device settings"){v.scan(Mode.QUICK)}
                                        NavRow(Icons.Default.AddCircle,"Custom folder scan","Choose a folder for a single recursive scan"){a.pickFolder(true)}
                                        NavRow(Icons.Default.List,"Installed application audit"){v.go(Page.AUDIT)}
                                        NavRow(Icons.Default.Settings,"Manage monitored folders"){v.go(Page.SETTINGS)}
                                    }
                                    Page.FILE->{
                                        BoxCard {
                                            Eyebrow("Static inspection")
                                            Header("Check before installing")
                                            Note("Select an APK up to 128 MiB. ScamShield inspects the archive without running the app.")
                                            Action("Choose an APK",!v.busy){a.pickFile()}
                                        }
                                        Note("In WhatsApp or Files, you can also share an accessible attachment with ScamShield AI. A chat reference alone cannot verify a file.")
                                    }
                                    Page.TEXT,Page.URL->Manual(v,page==Page.URL)
                                    Page.REPORT->v.current?.let {ResultPage(a,v,it)}
                                    Page.PRIVACY->{
                                        BoxCard {
                                            Eyebrow("On this phone")
                                            Header("Your data stays local")
                                            Note("No internet permission, accounts, ads or analytics. We do not save message bodies, senders, authentication codes or full link paths in history.")
                                            Note("Up to 1,000 reports include findings, file names, document references, domains from direct link checks and application metadata. Counters are cumulative until cleared.")
                                            Note("Private copies are kept separately. Disable monitoring before clearing if you want history to stay empty.")
                                            Secondary("Clear history and counters",Red){v.erase()}
                                        }
                                        NavRow(Icons.Default.Settings,"Manage protection access"){v.go(Page.SETTINGS)}
                                        NavRow(Icons.Default.Lock,"Manage isolated copies"){v.go(Page.VAULT)}
                                    }
                                    Page.ABOUT->{
                                        Eyebrow("ScamShield AI Files  ·  0.1.1")
                                        Header("Your Intelligent Shield Against Digital Threats.")
                                        Note("An offline, experimental Android security assistant. No VPN, live reputation or traffic interception. Scores are heuristic. A low score cannot establish safety.")
                                        Header("Detection sources")
                                        Note("Local logistic regression trained on UCI SMS Spam Collection (Almeida & Hidalgo, CC BY 4.0) plus synthetic Indian examples. Scores are combined with rules.")
                                        Note("Public Suffix List (Mozilla, MPL 2.0), Phishing.Database (MIT) and ESET GravityRAT and VajraSpy hash indicators. Snapshots can grow stale. Update the app for refreshed data.")
                                        NavRow(Icons.Default.Info,"Safety tips"){v.go(Page.SAFETY)}
                                        NavRow(Icons.Default.Lock,"Privacy settings"){v.go(Page.PRIVACY)}
                                    }
                                    Page.SAFETY->{
                                        Header("Pause before you act")
                                        Note("Do not install unexpected APKs, pay fees to receive money, or share an OTP or UPI PIN. Verify the request using a number you already trust.")
                                        Header("If you received an attachment")
                                        Note("In the original chat, select the suspicious message and choose Delete. Check Downloads or Files for separate copies. Deleting a scan copy does not affect the chat.")
                                        Header("If you already paid or installed an app")
                                        Note("Use another trusted device to call your bank. In India, report financial cyber fraud promptly at 1930 or cybercrime.gov.in. Review accessibility and device admin access before uninstalling unfamiliar apps.")
                                        Action("Choose an APK to check"){a.pickFile()}
                                    }
                                    Page.VAULT->{
                                        Note("Private, non-executable copies on this phone. Originals remain in their source locations unless separately removed.")
                                        if(snap.vault.isEmpty()) Header("No isolated copies")
                                    }
                                    Page.AUDIT,Page.HISTORY->{
                                        if(page==Page.AUDIT){
                                            Note("Reviews only apps Android exposes, including launcher apps, and their requested permissions. Legitimate tools may need sensitive access.")
                                            Action("Audit installed apps",!v.busy){v.scan(Mode.APPS)}
                                        }else Note("Most recent 1,000 checks. Numbers indicate heuristic risk out of 100.")
                                        Toggle("Show flagged only",flagsOnly){flagsOnly=it}
                                    }
                                }
                            }
                        }
                        if(page==Page.HISTORY || page==Page.AUDIT){
                            val results=snap.reports.filter{ (page==Page.HISTORY || it.kind==Kind.APP) && (!flagsOnly || it.warn) }
                            if(results.isEmpty()) item{Note("No matching checks in history.")}
                            items(results,key={it.id}){r->ListEntry(r){v.show(r)}}
                        }
                        if(page==Page.VAULT)items(snap.vault,key={it.name}){f->
                            BoxCard{
                                Eyebrow("Isolated copy")
                                Note(f.nameWithoutExtension,White)
                                Note("${f.length()} bytes · ${time(f.lastModified())}")
                                Secondary("Export a .bin copy"){
                                    v.confirmation=Confirm("Export this copy?","The copy will leave private storage. Keep the .bin extension and do not install it."){a.export(f)}
                                }
                                Secondary("Delete private copy",Red){
                                    v.confirmation=Confirm("Delete isolated copy?","This removes only the copy kept by ScamShield."){
                                        v.operation{if(Vault(a).remove(f.nameWithoutExtension,true))"Private copy removed." else "Removal failed."}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        v.confirmation?.let { request->
            AlertDialog(onDismissRequest={v.confirmation=null},title={Text(request.title)},text={Text(request.text)},
                confirmButton={TextButton({v.confirmation=null;request.accept()}){Text("Confirm",color=Red)}},
                dismissButton={TextButton({v.confirmation=null}){Text("Cancel")}})
        }
    }
}
@Composable fun Toggle(label:String,value:Boolean,set:(Boolean)->Unit){
    Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(12.dp)){
        Text(label,Modifier.weight(1f),fontWeight=FontWeight.SemiBold,color=White)
        Switch(value,onCheckedChange=set)
    }
}

@Composable fun Manual(v:Session,link:Boolean){
    var text by remember{mutableStateOf("")}
    val cap=if(link)4096 else 16384
    Note(if(link)"Paste a single web address. Analysis is local and never opens the link."
        else "Paste a message in English, Hindi or Hinglish. Remove any real OTPs, PINs or passwords first.")
    OutlinedTextField(text,{text=it.take(cap+1)},modifier=Modifier.fillMaxWidth(),minLines=if(link)3 else 7,maxLines=12,
        label={Text(if(link)"Web address" else "Message")},isError=text.length>cap,
        placeholder={Text(if(link)"https://example.org" else "Paste the message here")})
    if(text.length>cap) Note("Shorten the input to $cap characters.",Amber)
    Action(if(link)"Check link" else "Analyze message",text.isNotBlank() && !v.busy && text.length<=cap){
        v.analyze(text,link); text=""
    }
    if(!link) Secondary("Try a sample message"){
        text="Your bank account will be suspended today. Install the attached KYC application immediately."
    }
    Note("The result is a screening aid. No scanner can establish that a message or link is safe.")
}
