package `in`.scamshield.ai

import android.app.*
import android.content.*
import androidx.work.*
import kotlinx.coroutines.CancellationException
import java.util.concurrent.TimeUnit

enum class Protection(val label:String) {
    OFF("Disabled"), LIMITED("Limited"), ON("Enabled")
}
fun protection(on:Boolean,alerts:Boolean,storage:Boolean)=when {
    !on -> Protection.OFF
    !alerts || !storage -> Protection.LIMITED
    else -> Protection.ON
}
fun Context.liveStatus()=protection(enabled, Alerts.allowed(this), folders().isNotEmpty())

object Alerts {
    const val ID="threats"
    fun channel(ctx:Context){
        ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(ID,"Security warnings",NotificationManager.IMPORTANCE_HIGH).apply{
                description="Suspicious application files found in selected folders"
                lockscreenVisibility=Notification.VISIBILITY_PRIVATE
            })
    }
    fun allowed(ctx:Context)=ctx.getSystemService(NotificationManager::class.java).let{
        it.areNotificationsEnabled() && (it.getNotificationChannel(ID)?.importance?:0)>0
    }
    fun send(ctx:Context,r:Report){
        if(!ctx.enabled || !allowed(ctx)) return
        val id=r.id.toInt()
        fun action(type:String):PendingIntent {
            val intent=Intent(ctx,MainActivity::class.java).setAction("shield.$type").putExtra("report",r.id)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            return PendingIntent.getActivity(ctx,id,intent,PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }
        val summary=(r.reasons.take(3).joinToString(". ")+". "+r.advice).take(460)
        val n=Notification.Builder(ctx,ID)
            .setSmallIcon(R.drawable.alert_icon).setContentTitle("${r.level.title} · ${r.kind.title}")
            .setContentText(summary).setStyle(Notification.BigTextStyle().bigText(summary))
            .setContentIntent(action("report")).setAutoCancel(true).setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE).setCategory(Notification.CATEGORY_STATUS)
            .addAction(Notification.Action.Builder(null,"View report",action("report")).build())
            .addAction(Notification.Action.Builder(null,"Safety tips",action("safety")).build())
        runCatching { ctx.getSystemService(NotificationManager::class.java).notify(id,n.build()) }
    }
}

object Monitor {
    fun toggle(ctx:Context,enable:Boolean) {
        ctx.prefs.edit().putBoolean("enabled",enable).apply()
        if(enable) {
            schedule(ctx); kick(ctx)
        } else {
            WorkManager.getInstance(ctx).cancelAllWorkByTag("protection")
            ctx.getSystemService(NotificationManager::class.java).cancelAll()
        }
    }
    fun schedule(ctx:Context) {
        if(!ctx.enabled) return
        val work=PeriodicWorkRequestBuilder<Reconcile>(30,TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiresBatteryNotLow(true).build())
            .addTag("protection").build()
        WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("scheduled-scan",ExistingPeriodicWorkPolicy.KEEP,work)
    }
    fun kick(ctx:Context) {
        if(!ctx.enabled) return
        val work=OneTimeWorkRequestBuilder<Reconcile>().setInitialDelay(5,TimeUnit.SECONDS)
            .addTag("protection").build()
        WorkManager.getInstance(ctx).enqueueUniqueWork("changed-files",ExistingWorkPolicy.KEEP,work)
    }
}
class Restart:BroadcastReceiver(){
    override fun onReceive(ctx:Context,i:Intent) {
        if(ctx.enabled && i.action in setOf(Intent.ACTION_BOOT_COMPLETED,Intent.ACTION_MY_PACKAGE_REPLACED)) {
            Monitor.schedule(ctx); Monitor.kick(ctx)
        }
    }
}
class Reconcile(ctx:Context,p:WorkerParameters):CoroutineWorker(ctx,p){
    override suspend fun doWork():Result {
        if(!applicationContext.enabled) return Result.success()
        return try {
            deviceScan(applicationContext.shield,Mode.AUTO){}
            Result.success()
        } catch(e:CancellationException){throw e}
        catch(_:Exception){ if(runAttemptCount<2) Result.retry() else Result.failure() }
    }
}
