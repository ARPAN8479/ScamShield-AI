package `in`.scamshield.ai

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.*
import java.text.DateFormat
import java.util.Date

val Navy=Color(0xFF07111F)
val CardBlue=Color(0xFF101E31)
val Edge=Color(0xFF21354B)
val Cyan=Color(0xFF56E9FC)
val Green=Color(0xFF5DE1AF)
val Amber=Color(0xFFFFB568)
val Red=Color(0xFFFF838D)
val White=Color(0xFFF1F6FF)
val Muted=Color(0xFFACC0D4)
val Scheme=darkColorScheme(primary=Cyan,onPrimary=Navy,surface=CardBlue,background=Navy,
    onSurface=White,onBackground=White,secondary=Green,outline=Edge,error=Red,surfaceVariant=Edge)
fun Level.color()=when(this){Level.LOW->Green;Level.HIGH,Level.KNOWN->Red;Level.REVIEW->Amber;else->Muted}
fun time(t:Long)=if(t==0L)"No completed scan" else DateFormat.getDateTimeInstance(DateFormat.MEDIUM,DateFormat.SHORT).format(Date(t))
@Composable fun BoxCard(color:Color=CardBlue,content:@Composable ColumnScope.()->Unit){
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(22.dp)).background(color)
        .border(1.dp,Edge,RoundedCornerShape(22.dp)).padding(18.dp),
        verticalArrangement=Arrangement.spacedBy(10.dp),content=content)
}
@Composable fun Header(s:String){
    Text(s,style=MaterialTheme.typography.titleMedium,fontWeight=FontWeight.SemiBold,color=White,
        modifier=Modifier.padding(top=6.dp))
}
@Composable fun Note(s:String,color:Color=Muted)=Text(s,color=color,fontSize=14.sp,lineHeight=21.sp)
@Composable fun Eyebrow(s:String,color:Color=Cyan)=Text(s.uppercase(),color=color,fontSize=11.sp,
    letterSpacing=1.5.sp,fontWeight=FontWeight.Bold)
@Composable fun Action(s:String,enabled:Boolean=true,run:()->Unit){
    Button(run,enabled=enabled,modifier=Modifier.fillMaxWidth().heightIn(min=53.dp),shape=RoundedCornerShape(15.dp)){
        Text(s,fontWeight=FontWeight.Bold,fontSize=16.sp)
    }
}
@Composable fun Secondary(s:String,tint:Color=Cyan,run:()->Unit){
    OutlinedButton(run,modifier=Modifier.fillMaxWidth().heightIn(min=48.dp),shape=RoundedCornerShape(15.dp),
        border=BorderStroke(1.dp,tint.copy(alpha=.35f))){Text(s,color=tint,fontWeight=FontWeight.SemiBold)}
}
@Composable fun NavRow(icon:ImageVector,s:String,sub:String="",onClick:()->Unit){
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(17.dp)).background(CardBlue).clickable(onClick=onClick)
        .padding(15.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(14.dp)){
        Icon(icon,null,tint=Cyan,modifier=Modifier.size(24.dp))
        Column(Modifier.weight(1f)){
            Text(s,fontWeight=FontWeight.SemiBold,color=White)
            if(sub.isNotBlank()) Note(sub)
        }
        Text("›",color=Muted,fontSize=24.sp)
    }
}
@Composable fun ListEntry(r:Report,click:()->Unit){
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(15.dp)).background(CardBlue)
        .clickable(onClick=click).padding(14.dp),horizontalArrangement=Arrangement.spacedBy(12.dp),
        verticalAlignment=Alignment.CenterVertically){
        val tint=r.level.color()
        Box(Modifier.size(43.dp).background(tint.copy(alpha=.1f),CircleShape),contentAlignment=Alignment.Center){
            Text(if(r.incomplete)"?" else r.score.toString(),color=tint,fontWeight=FontWeight.Bold)
        }
        Column(Modifier.weight(1f)){
            Text(r.title,fontWeight=FontWeight.SemiBold,color=White,maxLines=1,overflow=TextOverflow.Ellipsis)
            Note("${r.kind.title} · ${time(r.time)}")
        }
        Text("›",color=Muted,fontSize=24.sp)
    }
}
@Composable fun Stat(label:String,value:Long,modifier:Modifier,tint:Color=White){
    Column(modifier){
        Text(value.toString(),fontWeight=FontWeight.Bold,color=tint,fontSize=23.sp)
        Text(label,fontSize=12.sp,color=Muted)
    }
}
@Composable fun Intro(a:MainActivity){
    Spacer(Modifier.height(14.dp))
    Image(painterResource(R.drawable.shield),null,Modifier.size(94.dp))
    Eyebrow("ScamShield AI Files   /   0.1.1")
    Text("Your intelligent shield against digital threats.",fontSize=31.sp,lineHeight=37.sp,fontWeight=FontWeight.Bold,color=White)
    Note("Check messages, links and Android apps on this phone. No account or internet connection needed.")
    BoxCard {
        Header("Know before you tap")
        Note("Select folders to check for suspicious APKs automatically. Android schedules these checks about every 30 minutes and may delay them.")
        Header("You control access")
        Note("This edition cannot read notifications. To check a WhatsApp message or link, share it with ScamShield AI Files or paste it here. Alerts only warn you about file findings.")
        Note("Warnings can be wrong. A low score cannot guarantee safety.",Amber)
    }
    Action("Choose protection settings"){a.finishIntro()}
}
@Composable fun Dashboard(a:MainActivity,v:Session,s:Snapshot,state:Protection,subtitle:String) {
    val tint by animateColorAsState(when(state){Protection.ON->Green;Protection.OFF->Muted;else->Amber},label="Status")
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(26.dp))
        .background(Brush.linearGradient(listOf(Color(0xFF103044),CardBlue)))
        .border(1.dp,Cyan.copy(.18f),RoundedCornerShape(26.dp)).padding(20.dp),
        verticalArrangement=Arrangement.spacedBy(15.dp)){
        Row(verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(16.dp)){
            Image(painterResource(R.drawable.shield),null,Modifier.size(74.dp))
            Column{
                Eyebrow("Folder scans",Muted)
                Text(state.label,color=tint,fontSize=26.sp,fontWeight=FontWeight.Bold)
            }
        }
        Note(subtitle,White)
        Action("Full device scan",!v.busy){v.scan(Mode.FULL)}
        Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.SpaceBetween){
            TextButton({v.go(Page.SCAN)}){Text("Scan options")}
            TextButton({v.go(Page.SETTINGS)}){Text("Manage access")}
        }
    }
    Header("Check an item")
    Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(9.dp)){
        listOf(Triple(Page.FILE,Icons.Default.AddCircle,"APK"),Triple(Page.URL,Icons.Default.Search,"Link"),
            Triple(Page.TEXT,Icons.Default.Email,"Message")).forEach{(target,icon,name)->
            Column(Modifier.weight(1f).clip(RoundedCornerShape(18.dp)).background(CardBlue).clickable{v.go(target)}
                .padding(vertical=17.dp),horizontalAlignment=Alignment.CenterHorizontally,verticalArrangement=Arrangement.spacedBy(9.dp)){
                Icon(icon,null,tint=Cyan)
                Text(name,color=White,fontSize=14.sp,fontWeight=FontWeight.SemiBold)
            }
        }
    }
    Header("On this device")
    BoxCard {
        val t=s.stats
        Row{ Stat("Files",t.files,Modifier.weight(1f));Stat("Apps",t.apps,Modifier.weight(1f));Stat("Messages",t.messages,Modifier.weight(1f)) }
        Row{ Stat("Links",t.links,Modifier.weight(1f));Stat("Flagged",t.threats,Modifier.weight(1f),if(t.threats>0)Amber else White)
            Stat("Isolated copies",s.vault.size.toLong(),Modifier.weight(1f)) }
        HorizontalDivider(color=Edge)
        Note("Last scan · ${time(t.last)}")
    }
    NavRow(Icons.Default.List,"Installed apps","Review requested permissions"){v.go(Page.AUDIT)}
    NavRow(Icons.Default.Lock,"Quarantine","Manage isolated copies"){v.go(Page.VAULT)}
    Header("Recent activity")
    if(s.reports.isEmpty()) Note("Your first scan will appear here.")
    s.reports.take(4).forEach{r->ListEntry(r){v.show(r)}}
    Secondary("All history"){v.go(Page.HISTORY)}
    NavRow(Icons.Default.Settings,"Privacy & data"){v.go(Page.PRIVACY)}
    NavRow(Icons.Default.Info,"About ScamShield AI"){v.go(Page.ABOUT)}
}
