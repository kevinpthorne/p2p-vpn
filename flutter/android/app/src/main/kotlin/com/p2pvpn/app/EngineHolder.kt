package com.p2pvpn.app

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.system.Os
import mobile.Engine
import mobile.Mobile
import mobile.PlatformTunCallback
import java.io.File
import java.io.IOException
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/** Process lifetime owner: no Activity, Flutter engine, or UI context is retained. */
internal object EngineHolder {
    val operations = Executors.newSingleThreadExecutor { task ->
        Thread(task, "p2pvpn-lifecycle")
    }
    private val cancellations = Executors.newSingleThreadExecutor { task ->
        Thread(task, "p2pvpn-stop")
    }
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var engine: Engine? = null
    @Volatile var service: P2pVpnService? = null
        private set
    private val requests = ConcurrentHashMap<String, (Boolean, Throwable?) -> Unit>()

    private val callback = object : PlatformTunCallback {
        override fun onConfigure(ipCIDR: String) = requireService().configure(ipCIDR)
        override fun onAddRoute(subnetCIDR: String) = requireService().addRoute(subnetCIDR)
        override fun onDeleteRoute(subnetCIDR: String) = requireService().deleteRoute(subnetCIDR)
        override fun protectSocket(fd: Long): Boolean {
            if (fd < 0 || fd > Int.MAX_VALUE) return false
            return service?.protectTransport(fd.toInt()) ?: false
        }
        override fun onStatusChanged(connected: Boolean, profileName: String, virtualIP: String) {
            service?.onEngineStatus(connected, profileName, virtualIP)
        }
    }

    private fun requireService(): P2pVpnService =
        service ?: throw IOException("VPN service is not active")

    // Only the lifecycle executor creates the engine. Native callbacks never take its lock.
    fun ensureStarted(context: Context): Engine {
        engine?.let { return it }
        val root = File(context.applicationContext.filesDir, "p2pvpn")
        if (!root.isDirectory && !root.mkdirs()) throw IOException("Cannot create private VPN directory")
        Os.chmod(root.absolutePath, 448) // 0700
        val created = Mobile.newEngine(root.absolutePath, callback)
            ?: throw IOException("Go engine initialization returned no engine")
        try {
            created.startAPIServer(4040)
        } catch (error: Exception) {
            runCatching { created.stopAPIServer() }
            throw error
        }
        engine = created
        return created
    }

    fun currentEngine(): Engine = engine ?: throw IOException("VPN engine is not started")

    fun registerService(value: P2pVpnService) {
        service = value
    }

    fun unregisterService(value: P2pVpnService) {
        if (service === value) service = null
    }

    fun retireService(value: P2pVpnService) {
        // Startup can own operations while dialing. Cancel on an independent
        // worker, then serialize final retirement after startup has unwound.
        cancellations.execute {
            if (service === value) runCatching { engine?.stopTunnel() }
            operations.execute {
                unregisterService(value)
                value.finishRetirement()
            }
        }
    }

    fun complete(id: String, success: Boolean, error: Throwable? = null) {
        requests.remove(id)?.let { completion -> main.post { completion(success, error) } }
    }

    fun isPending(id: String): Boolean = requests.containsKey(id)

    fun startVpn(context: Context, profileId: String, completion: (Boolean, Throwable?) -> Unit) {
        if (VpnService.prepare(context) != null) {
            completion(false, SecurityException("VPN permission has not been granted"))
            return
        }
        val id = UUID.randomUUID().toString()
        requests[id] = completion
        val intent = Intent(context.applicationContext, P2pVpnService::class.java)
            .setAction(P2pVpnService.ACTION_START)
            .putExtra(P2pVpnService.EXTRA_PROFILE, profileId)
            .putExtra(P2pVpnService.EXTRA_REQUEST, id)
        try {
            if (Build.VERSION.SDK_INT >= 26) context.applicationContext.startForegroundService(intent)
            else context.applicationContext.startService(intent)
        } catch (error: Exception) {
            complete(id, false, error)
        }
    }

    fun stopVpn(completion: (Boolean, Throwable?) -> Unit) {
        // A stop also cancels starts delivered by Android but not yet attached.
        requests.keys.toList().forEach {
            complete(it, false, IOException("VPN startup was cancelled"))
        }
        // Mark stopping immediately, before callbacks can initiate another FD handover.
        val active = service
        active?.markStopping()
        cancellations.execute {
            val target = service ?: active
            val outcome = runCatching {
                if (target != null) target.stopTunnel() else engine?.stopTunnel()
            }
            val finished = {
                main.post { completion(outcome.isSuccess, outcome.exceptionOrNull()) }
                Unit
            }
            if (target != null) target.whenRetired(finished) else finished()
        }
    }
}

/** Results survive Activity recreation; the OS delivers to the replacement Activity. */
internal object VpnPermissionRequest {
    const val REQUEST_CODE = 4041
    private val pending = mutableListOf<(Boolean) -> Unit>()

    fun prepare(activity: Activity, completion: (Boolean) -> Unit) {
        val intent = VpnService.prepare(activity)
        if (intent == null) {
            completion(true)
            return
        }
        pending.add(completion)
        if (pending.size == 1) {
            try {
                activity.startActivityForResult(intent, REQUEST_CODE)
            } catch (_: Exception) {
                finish(false)
            }
        }
    }

    fun finish(granted: Boolean) {
        val completions = pending.toList()
        pending.clear()
        completions.forEach { it(granted) }
    }
}

/** Notification denial does not revoke VPN consent or prevent foreground work. */
internal object NotificationPermissionRequest {
    const val REQUEST_CODE = 4042
    private val pending = mutableListOf<() -> Unit>()

    fun prepare(activity: Activity, completion: () -> Unit) {
        if (Build.VERSION.SDK_INT < 33 ||
            activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) {
            completion()
            return
        }
        pending.add(completion)
        if (pending.size == 1) {
            try {
                activity.requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_CODE)
            } catch (_: Exception) {
                finish()
            }
        }
    }

    fun finish() {
        val completions = pending.toList()
        pending.clear()
        completions.forEach { it() }
    }
}
