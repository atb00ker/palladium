package io.github.atb00ker.palladium

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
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

internal class FirewallService : VpnService() {
    private val handler = Handler(Looper.getMainLooper())
    private val manager by lazy { getSystemService(ConnectivityManager::class.java) }
    @Volatile private var descriptor: ParcelFileDescriptor? = null
    private var watching = false
    private var active = false
    @Volatile var underlying: UnderlyingNetwork? = null
        private set

    private val changes = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { refreshUnderlying() }
        override fun onLost(network: Network) { refreshUnderlying() }
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) { refreshUnderlying() }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) { refreshUnderlying() }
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
            publishActive()
            return START_STICKY
        }
        FirewallRuntime.phase(VpnState.Starting)
        try {
            startForeground(NOTIFICATION, notification())
            val engine = FirewallRuntime.engine(this)
            underlying = manager.physicalNetwork()
            // Keep one VPN for all apps. Changing Android's per-app routing while the
            // VPN is active can briefly send protected traffic outside the tunnel.
            val builder = Builder().setSession("Palladium Firewall").setMtu(1280)
                .addAddress("198.18.0.1", 32).addAddress("fd85:bcad:9910::1", 128)
                .addRoute("0.0.0.0", 0).addRoute("::", 0).setConfigureIntent(openApp())
            underlying?.let { builder.setUnderlyingNetworks(arrayOf(it.network)) }
            // Android retains its DNS and Private DNS configuration.
            val tunnel = builder.establish()
            if (tunnel == null) {
                revoke()
                return START_NOT_STICKY
            }
            descriptor = tunnel
            FirewallRuntime.service = this
            engine.start(tunnel.fd, underlying?.routes.orEmpty(), underlying?.interfaceName.orEmpty())
            manager.registerNetworkCallback(
                NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), changes,
            )
            watching = true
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
                    engine.setNetwork(next?.routes.orEmpty(), next?.interfaceName.orEmpty())
                    if (next?.network != previous?.network || next?.medium != previous?.medium) {
                        engine.recordNetwork(next?.medium.orEmpty())
                    }
                } catch (_: Exception) {
                    FirewallRuntime.error("The firewall could not update its underlying network.")
                    stop(VpnState.Failed)
                    return@post
                }
            }
            publishActive()
        }
    }

    fun publishActive() {
        if (active) FirewallRuntime.phase(VpnState.Active, isAlwaysOn, isLockdownEnabled)
    }

    override fun onRevoke() { handler.post { revoke() } }

    private fun revoke() {
        FirewallRuntime.recordRequest(this, false, revoked = true)
        FirewallRuntime.error(null)
        stop(VpnState.Revoked)
    }

    fun tunnelClosed() {
        val closed = descriptor
        handler.post {
            if (closed == null || descriptor !== closed) return@post
            // Android can close the TUN before onRevoke arrives. Calling
            // prepare here can reclaim the slot from the incoming VPN.
            FirewallRuntime.error("The VPN interface closed. Turn on the firewall to reconnect.")
            stop(VpnState.Failed)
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
        if (FirewallRuntime.service === this) {
            FirewallRuntime.service = null
            runCatching { FirewallRuntime.engine(this).stop() }
        }
        descriptor?.let { runCatching { it.close() } }
        descriptor = null
        underlying = null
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
