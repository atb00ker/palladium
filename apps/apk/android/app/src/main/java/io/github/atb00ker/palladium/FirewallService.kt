package io.github.atb00ker.palladium

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import io.github.atb00ker.firewall.VpnState
import io.github.atb00ker.palladium.mobileengine.Engine
import org.json.JSONObject

internal class FirewallService : VpnService() {
    private val handler = Handler(Looper.getMainLooper())
    private val manager by lazy { getSystemService(ConnectivityManager::class.java) }
    @Volatile private var descriptor: ParcelFileDescriptor? = null
    private var watching = false
    private var watchingPackages = false
    private var active = false
    private var routedPackages: Set<String>? = null
    @Volatile var underlying: UnderlyingNetwork? = null
        private set

    private val changes = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { refreshUnderlying() }
        override fun onLost(network: Network) { refreshUnderlying() }
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) { refreshUnderlying() }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) { refreshUnderlying() }
    }

    private val packageChanges = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val app = intent.data?.schemeSpecificPart
            refreshPackageRouting(force = app != null && routedPackages?.contains(app) == true)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            FirewallRuntime.recordRequest(this, false)
            stop(VpnState.Off)
            return START_NOT_STICKY
        }
        if (!FirewallRuntime.wantsVpn(this) && !isAlwaysOn) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (descriptor != null) {
            refreshPackageRouting()
            return START_STICKY
        }
        if (prepare(this) != null) {
            revoke()
            return START_NOT_STICKY
        }
        FirewallRuntime.phase(VpnState.Starting)
        try {
            startForeground(NOTIFICATION, notification())
            val engine = FirewallRuntime.engine(this)
            underlying = manager.physicalNetwork()
            FirewallRuntime.service = this
            replaceTunnel(engine, desiredPackages(engine))
            manager.registerNetworkCallback(
                NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), changes,
            )
            watching = true
            watchPackages()
            active = true
            FirewallRuntime.recordVpn(this, true)
            publishActive()
            return START_STICKY
        } catch (_: Exception) {
            FirewallRuntime.error("The VPN could not start. Check Android VPN settings and try again.")
            stop(VpnState.Failed)
            return START_NOT_STICKY
        }
    }

    @Suppress("DEPRECATION")
    private fun watchPackages() {
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        // These broadcasts can only be sent by Android.
        registerReceiver(packageChanges, filter)
        watchingPackages = true
    }

    private fun desiredPackages(engine: Engine): Set<String>? {
        // The standalone service carries no private-network tunnel. Lockdown
        // still needs full routing because Android blocks all bypass traffic.
        if (engine.recordsAllowed() || isLockdownEnabled) return null
        val rules = JSONObject(engine.rules()).getJSONArray("apps")
        return buildSet {
            for (index in 0 until rules.length()) add(rules.getJSONObject(index).getString("app"))
        }
    }

    private fun replaceTunnel(engine: Engine, packages: Set<String>?, force: Boolean = false) {
        val builder = Builder().setSession("Palladium Firewall").setMtu(1280)
            .addAddress("198.18.0.1", 32).addAddress("fd85:bcad:9910::1", 128)
            .addRoute("0.0.0.0", 0).addRoute("::", 0).setConfigureIntent(openApp())
        val included = packages?.filterTo(mutableSetOf()) { app ->
            try {
                builder.addAllowedApplication(app)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
        }?.apply {
            // With no eligible app, keep only the service package on the
            // tunnel. An empty builder allowlist means all applications.
            if (isEmpty()) {
                builder.addAllowedApplication(packageName)
                add(packageName)
            }
        }
        if (!force && descriptor != null && included == routedPackages) return
        underlying?.let { builder.setUnderlyingNetworks(arrayOf(it.network)) }
        // Android retains its DNS and Private DNS configuration.
        val next = builder.establish() ?: error("Android declined the VPN interface.")
        try {
            if (descriptor != null) engine.stop()
            descriptor?.close()
            descriptor = next
            engine.start(next.fd, underlying?.routes.orEmpty())
            routedPackages = included
        } catch (error: Exception) {
            runCatching { next.close() }
            stop(VpnState.Failed)
            throw error
        }
    }

    fun ensureFullRouting() {
        if (routedPackages != null && descriptor != null) {
            replaceTunnel(FirewallRuntime.engine(this), null)
        }
    }

    fun refreshPackageRouting(force: Boolean = false) {
        if (descriptor == null) return
        try {
            val engine = FirewallRuntime.engine(this)
            replaceTunnel(engine, desiredPackages(engine), force)
        } catch (_: Exception) {
            FirewallRuntime.error("The VPN could not update its application routing.")
        }
        if (descriptor != null) publishActive()
    }

    private fun refreshUnderlying() {
        handler.post {
            if (descriptor == null) return@post
            val next = manager.physicalNetwork()
            if (next != underlying) {
                val previous = underlying
                underlying = next
                setUnderlyingNetworks(next?.let { arrayOf(it.network) })
                try {
                    val engine = FirewallRuntime.engine(this)
                    engine.setNetwork(next?.routes.orEmpty())
                    if (next?.network != previous?.network || next?.medium != previous?.medium) {
                        engine.recordNetwork(next?.medium.orEmpty())
                    }
                } catch (_: Exception) {
                    FirewallRuntime.error("The firewall could not update its underlying network.")
                    stop(VpnState.Failed)
                    return@post
                }
            }
            refreshPackageRouting()
        }
    }

    private fun publishActive() { FirewallRuntime.phase(VpnState.Active, isAlwaysOn, isLockdownEnabled) }

    override fun onRevoke() { handler.post { revoke() } }

    private fun revoke() {
        FirewallRuntime.recordRequest(this, false, revoked = true)
        stop(VpnState.Revoked)
    }

    fun tunnelClosed() {
        val closed = descriptor
        handler.post {
            if (closed == null || descriptor !== closed) return@post
            if (prepare(this) != null) revoke()
            else {
                FirewallRuntime.error("The VPN interface closed. Turn on the firewall to reconnect.")
                stop(VpnState.Failed)
            }
        }
    }

    private fun stop(phase: VpnState) {
        FirewallRuntime.phase(phase)
        release()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun release() {
        if (watching) {
            manager.unregisterNetworkCallback(changes)
            watching = false
        }
        if (watchingPackages) {
            unregisterReceiver(packageChanges)
            watchingPackages = false
        }
        if (FirewallRuntime.service === this) {
            FirewallRuntime.service = null
            runCatching { FirewallRuntime.engine(this).stop() }
        }
        descriptor?.let { runCatching { it.close() } }
        descriptor = null
        underlying = null
        routedPackages = null
        if (active) {
            active = false
            FirewallRuntime.recordVpn(this, false)
        }
    }

    override fun onDestroy() {
        if (FirewallRuntime.service === this) FirewallRuntime.phase(VpnState.Off)
        release()
        super.onDestroy()
    }

    private fun notification(): Notification {
        val notifications = getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannel(NotificationChannel(CHANNEL, "Firewall VPN", NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.palladium)
            .setContentTitle("Palladium Firewall").setContentText("Filtering application traffic on this device")
            .setContentIntent(openApp()).setOngoing(true).build()
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(this, 0,
        Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    companion object {
        private const val STOP = "io.github.atb00ker.palladium.STOP_VPN"
        private const val CHANNEL = "firewall-vpn"
        private const val NOTIFICATION = 1

        fun start(context: Context) { context.startForegroundService(Intent(context, FirewallService::class.java)) }
        fun stop(context: Context) { context.startService(Intent(context, FirewallService::class.java).setAction(STOP)) }
    }
}
