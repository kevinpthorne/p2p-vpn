package com.p2pvpn.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.Inet6Address
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class P2pVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.p2pvpn.app.START_VPN"
        const val EXTRA_PROFILE = "profile_id"
        const val EXTRA_REQUEST = "request_id"
        private const val CHANNEL = "p2p_vpn_status"
        private const val NOTIFICATION_ID = 4040
    }

    private data class Session(
        val generation: String,
        val profileId: String,
        val name: String,
        val address: IPv4Cidr,
        val routes: Set<String> = emptySet(),
        val attached: Boolean = false,
        val stopping: Boolean = false,
    )

    // The metadata lock is never held across Builder or Go calls. Rebuilds serialize
    // native settings only; the lifecycle executor exclusively owns start and stop.
    private val metadata = Any()
    private val rebuild = ReentrantLock()
    private var session: Session? = null
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var destroyed = false
    @Volatile private var stopping = false
    private var foreground = false // main-thread only
    private var retired = false // metadata
    private val retirementCallbacks = mutableListOf<() -> Unit>()
    private val dnsLock = Any()
    private var monitoringUnderlay = false
    private var underlay: Network? = null
    private var lastDNS: String? = null
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val underlayCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(dnsLock) { underlay = network }
            refreshUnderlayDNS()
        }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            synchronized(dnsLock) {
                if (underlay == network) refreshUnderlayDNS(network, properties)
            }
        }
        override fun onLost(network: Network) {
            synchronized(dnsLock) {
                if (underlay == network) {
                    underlay = null
                    if (!stopping && !destroyed) {
                        EngineHolder.currentEngine().setAndroidDNSServers("[]")
                        lastDNS = "[]"
                    }
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL, "VPN status", NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val request = intent?.getStringExtra(EXTRA_REQUEST).orEmpty()
        if (intent?.action != ACTION_START) {
            if (synchronized(metadata) { session == null }) stopSelf(startId)
            return START_NOT_STICKY
        }
        if (!EngineHolder.isPending(request)) {
            if (synchronized(metadata) { session == null }) stopSelf(startId)
            return START_NOT_STICKY
        }
        // Android 14's systemExempted eligibility is the granted VPN consent. Check
        // it before entering foreground; no tunnel or Go node exists on denial.
        if (prepare(this) != null) {
            EngineHolder.complete(request, false, SecurityException("VPN permission was revoked"))
            stopSelf(startId)
            return START_NOT_STICKY
        }
        try {
            showForeground("P2P VPN", "Connecting…")
        } catch (error: Exception) {
            EngineHolder.complete(request, false, error)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val profileId = intent.getStringExtra(EXTRA_PROFILE).orEmpty()
        EngineHolder.operations.execute {
            try {
                startTunnel(profileId, request)
                EngineHolder.complete(request, true)
            } catch (error: Exception) {
                // A duplicate/conflicting request must not tear down an existing VPN.
                if (synchronized(metadata) { session?.attached != true }) {
                    runCatching { stopTunnel(startId) }.exceptionOrNull()?.let(error::addSuppressed)
                }
                EngineHolder.complete(request, false, error)
            }
        }
        return START_NOT_STICKY
    }

    private fun startTunnel(profileId: String, request: String) {
        if (!EngineHolder.isPending(request)) throw IOException("VPN startup was cancelled")
        if (destroyed || stopping) throw IOException("VPN service is stopping")
        if (profileId.isBlank()) throw IOException("profile_id is required")
        synchronized(metadata) {
            session?.let {
                if (it.profileId == profileId && it.attached && !it.stopping) return
                throw IOException("Another VPN session is already active")
            }
        }
        EngineHolder.registerService(this)
        if (!EngineHolder.isPending(request)) throw IOException("VPN startup was cancelled")
        val engine = EngineHolder.ensureStarted(applicationContext)
        val profile = JSONObject(engine.profileJSON(profileId))
        if (profile.optString("mode", "endpoint") != "endpoint") {
            throw IOException("Android VPN requires an endpoint profile")
        }
        val address = IPv4Cidr.parse(profile.getString("tun_ip"))
        val name = profile.optString("name", "P2P VPN").ifBlank { "P2P VPN" }
        val next = Session(UUID.randomUUID().toString(), profileId, name, address)
        synchronized(metadata) {
            if (stopping || destroyed) throw IOException("VPN service is stopping")
            session = next
        }
        monitorUnderlay()
        val fd = rebuild.withLock { establish(next) }
        if (stopping || destroyed) {
            ParcelFileDescriptor.adoptFd(fd).close()
            throw IOException("VPN startup was cancelled")
        }
        // Ownership transfers on entry, including attach failure. Never close a
        // detached descriptor here after Go has adopted or rejected it.
        engine.attachAndroidTun(fd.toLong(), profileId)
        synchronized(metadata) {
            val current = session
            if (current?.generation != next.generation || current.stopping || stopping) {
                throw IOException("VPN startup was cancelled")
            }
            session = current.copy(attached = true)
        }
        onEngineStatus(true, name, address.address)
    }

    private fun establish(settings: Session): Int {
        if (stopping || destroyed) throw IOException("VPN service is stopping")
        val builder = Builder()
            .setSession(settings.name)
            .setMtu(1420)
            .setBlocking(false)
            .addAddress(settings.address.address, settings.address.prefix)
        // Mesh connectivity remains installed regardless of advertised-route policy.
        val routes = linkedSetOf(settings.address.networkCIDR)
        routes.addAll(settings.routes)
        routes.forEach { route ->
            val subnet = IPv4Cidr.parse(route)
            builder.addRoute(subnet.networkAddress, subnet.prefix)
        }
        val descriptor = builder.establish() ?: throw IOException("Android refused to establish the VPN interface")
        return descriptor.use { it.detachFd() }
    }

    private fun monitorUnderlay() = synchronized(dnsLock) {
        if (!monitoringUnderlay) {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            // Ask Android to select the best physical uplink, including on API
            // 24 where a VPN's underlying-network list is not public SDK API.
            // This does not bind/exempt the process; every Go socket is protected.
            connectivity.requestNetwork(request, underlayCallback)
            monitoringUnderlay = true
        }
        refreshUnderlayDNS()
    }

    private fun refreshUnderlayDNS(changed: Network? = null, properties: LinkProperties? = null) =
        synchronized(dnsLock) {
            if (stopping || destroyed) return@synchronized
            fun physical(network: Network): Boolean {
                val capabilities = connectivity.getNetworkCapabilities(network) ?: return false
                return capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            }
            val active = connectivity.activeNetwork
            val selected = underlay?.takeIf(::physical) ?: active?.takeIf(::physical) ?:
                connectivity.allNetworks.firstOrNull(::physical)
            underlay = selected
            val link = if (selected != null && selected == changed) properties
                else selected?.let(connectivity::getLinkProperties)
            val endpoints = link?.dnsServers.orEmpty().mapNotNull { address ->
                var host = address.hostAddress ?: return@mapNotNull null
                if (address is Inet6Address && address.scopeId > 0) {
                    host = "${host.substringBefore('%')}%${address.scopeId}"
                }
                if (host.contains(':')) "[$host]:53" else "$host:53"
            }
            val encoded = JSONArray(endpoints).toString()
            if (encoded != lastDNS) {
                EngineHolder.currentEngine().setAndroidDNSServers(encoded)
                lastDNS = encoded
            }
        }

    internal fun whenRetired(completion: () -> Unit) {
        val completeNow = synchronized(metadata) {
            if (retired) true else {
                retirementCallbacks.add(completion)
                false
            }
        }
        if (completeNow) completion()
    }

    internal fun finishRetirement() {
        val completions = synchronized(metadata) {
            retired = true
            retirementCallbacks.toList().also { retirementCallbacks.clear() }
        }
        completions.forEach { it() }
    }

    internal fun configure(ipCIDR: String) {
        val address = IPv4Cidr.parse(ipCIDR)
        changeSettings { old -> if (old.address == address) old else old.copy(address = address) }
    }

    internal fun addRoute(cidr: String) {
        val route = IPv4Cidr.parse(cidr).networkCIDR
        changeSettings { old ->
            if (route == old.address.networkCIDR || route in old.routes) old
            else old.copy(routes = old.routes + route)
        }
    }

    internal fun deleteRoute(cidr: String) {
        // Stop removes logical routes while closing the interface. Do not build a
        // fresh interface from cleanup callbacks or race shutdown with handover.
        if (stopping || destroyed) return
        val route = IPv4Cidr.parse(cidr).networkCIDR
        changeSettings { old ->
            if (route !in old.routes) old else old.copy(routes = old.routes - route)
        }
    }

    private fun changeSettings(transform: (Session) -> Session) = rebuild.withLock {
        val old = synchronized(metadata) {
            session?.takeUnless { it.stopping || stopping || destroyed }
                ?: throw IOException("No active VPN session")
        }
        val next = transform(old)
        if (next == old) return@withLock
        val fd = establish(next)
        // Establish the replacement before Go closes the previous generation.
        // ReplaceAndroidTun swaps the FD of the existing adapter/node, never
        // AttachAndroidTun or ConnectProfile; Go consumes the FD on all paths.
        EngineHolder.currentEngine().replaceAndroidTun(fd.toLong())
        synchronized(metadata) {
            if (session?.generation != old.generation || stopping || destroyed) {
                throw IOException("VPN stopped during interface replacement")
            }
            session = next
        }
    }

    internal fun protectTransport(fd: Int): Boolean =
        !stopping && !destroyed && protect(fd)

    internal fun markStopping() {
        stopping = true
        synchronized(metadata) { session = session?.copy(stopping = true) }
    }

    internal fun stopTunnel(startId: Int? = null) {
        markStopping()
        var failure: Exception? = null
        try {
            EngineHolder.currentEngine().stopTunnel()
        } catch (error: Exception) {
            failure = error
        } finally {
            rebuild.withLock { synchronized(metadata) { session = null } }
            main.post {
                if (foreground) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    foreground = false
                }
                if (startId == null) stopSelf() else stopSelf(startId)
            }
        }
        failure?.let { throw it }
    }

    internal fun onEngineStatus(connected: Boolean, profileName: String, virtualIP: String) {
        if (!connected) {
            if (!stopping && !destroyed) {
                markStopping()
                EngineHolder.operations.execute { runCatching { stopTunnel() } }
            }
            return
        }
        main.post {
            if (!destroyed && !stopping && foreground) {
                getSystemService(NotificationManager::class.java).notify(
                    NOTIFICATION_ID, notification(profileName, virtualIP)
                )
            }
        }
    }

    private fun notification(profileName: String, address: String): Notification {
        val launch = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        val pending = PendingIntent.getActivity(
            this, 0, launch, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL)
            else Notification.Builder(this)
        return builder.setSmallIcon(R.drawable.ic_vpn_status)
            .setContentTitle(profileName)
            .setContentText(address)
            .setContentIntent(pending)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    private fun showForeground(profileName: String, address: String) {
        val notice = notification(profileName, address)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notice, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIFICATION_ID, notice)
        }
        foreground = true
    }

    override fun onRevoke() {
        markStopping()
        EngineHolder.stopVpn { _, _ -> }
        // The base implementation stops the service; keep it alive until Go has
        // released the node and all descriptors, then stopTunnel stops self.
    }

    override fun onDestroy() {
        destroyed = true
        markStopping()
        synchronized(dnsLock) {
            if (monitoringUnderlay) {
                connectivity.unregisterNetworkCallback(underlayCallback)
                monitoringUnderlay = false
            }
        }
        EngineHolder.retireService(this)
        super.onDestroy()
    }
}

/** Numeric-only IPv4 parsing: never invoke DNS while constructing capture routes. */
private data class IPv4Cidr(val address: String, val prefix: Int, private val value: Long) {
    private val mask: Long get() = if (prefix == 0) 0 else (0xffffffffL shl (32 - prefix)) and 0xffffffffL
    val networkAddress: String get() {
        val network = value and mask
        return (3 downTo 0).joinToString(".") { ((network shr (it * 8)) and 255).toString() }
    }
    val networkCIDR: String get() = "$networkAddress/$prefix"

    companion object {
        fun parse(text: String): IPv4Cidr {
            val parts = text.split('/')
            if (parts.size != 2 || !parts[1].matches(Regex("[0-9]{1,2}"))) {
                throw IOException("Expected an IPv4 CIDR: $text")
            }
            val prefix = parts[1].toInt()
            val octets = parts[0].split('.')
            if (prefix !in 0..32 || octets.size != 4) throw IOException("Invalid IPv4 CIDR: $text")
            var value = 0L
            val normalized = octets.map { octet ->
                if (!octet.matches(Regex("0|[1-9][0-9]{0,2}"))) throw IOException("Invalid IPv4 address: $text")
                val number = octet.toInt()
                if (number > 255) throw IOException("Invalid IPv4 address: $text")
                value = (value shl 8) or number.toLong()
                number.toString()
            }.joinToString(".")
            return IPv4Cidr(normalized, prefix, value)
        }
    }
}
