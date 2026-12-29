package io.github.atb00ker.palladium

import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import io.github.atb00ker.firewall.AccessMode
import io.github.atb00ker.firewall.AppRule
import io.github.atb00ker.firewall.ActivityData
import io.github.atb00ker.firewall.ActivityEntry
import io.github.atb00ker.firewall.ActivityKind
import io.github.atb00ker.firewall.ActivitySettings
import io.github.atb00ker.firewall.FirewallState
import io.github.atb00ker.firewall.InstalledApp
import io.github.atb00ker.firewall.PolicyChange
import io.github.atb00ker.firewall.PolicyExample
import io.github.atb00ker.firewall.PolicyReview
import io.github.atb00ker.firewall.VpnState
import io.github.atb00ker.palladium.mobileengine.Engine
import io.github.atb00ker.palladium.mobileengine.Mobileengine
import io.github.atb00ker.palladium.mobileengine.Platform
import java.io.File
import java.net.InetSocketAddress
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONArray
import org.json.JSONObject

internal object FirewallRuntime {
    val state = MutableStateFlow(FirewallState())
    @Volatile var service: FirewallService? = null
    @Volatile private var opened: Engine? = null
    private var activityRevision = -1L
    private var pendingPolicy: PendingPolicy? = null

    private data class PendingPolicy(val previous: String, val candidate: String)

    @Synchronized
    fun engine(context: Context): Engine {
        opened?.let { return it }
        val app = context.applicationContext
        val dir = File(app.noBackupFilesDir, "firewall")
        if (!dir.exists() && !dir.mkdirs()) error("The local firewall directory could not be created.")
        return Mobileengine.open(dir.absolutePath, AndroidPlatform(app)).also { engine ->
            if (prefs(app).getBoolean("active", false)) {
                runCatching { engine.recordVpn(false) }
                prefs(app).edit().remove("active").commit()
            }
            opened = engine
        }
    }

    fun prefs(context: Context) = context.getSharedPreferences("vpn-lifecycle", Context.MODE_PRIVATE)

    fun wantsVpn(context: Context): Boolean = prefs(context).getBoolean("wanted", false)

    fun recordRequest(context: Context, wanted: Boolean, revoked: Boolean = false) {
        prefs(context).edit().putBoolean("wanted", wanted).putBoolean("revoked", revoked).commit()
    }

    fun recordVpn(context: Context, active: Boolean) {
        prefs(context).edit().putBoolean("active", active).commit()
        runCatching { engine(context).recordVpn(active) }.onFailure {
            error("Activity could not save the VPN change.")
        }
    }

    fun restorePhase(context: Context) {
        if (service != null) return
        if (prefs(context).getBoolean("revoked", false)) phase(VpnState.Revoked)
        else if (wantsVpn(context) && android.net.VpnService.prepare(context) != null) {
            recordRequest(context, false, revoked = true)
            phase(VpnState.Revoked)
        }
    }

    fun phase(value: VpnState, alwaysOn: Boolean = false, lockdown: Boolean = false) {
        state.update { it.copy(vpn = value, alwaysOn = alwaysOn, lockdown = lockdown) }
    }

    fun error(message: String?) { state.update { it.copy(error = message) } }

    @Synchronized
    fun refresh(context: Context) {
        val engine = engine(context)
        val rules = objects(JSONObject(engine.rules()).getJSONArray("apps")).map { obj ->
            val network = obj.optJSONObject("networks")
            AppRule(
                obj.getString("app"),
                when (obj.getString("mode")) {
                    "block" -> AccessMode.Block
                    "limit" -> AccessMode.Limit
                    "except" -> AccessMode.Except
                    else -> AccessMode.Allow
                },
                obj.optJSONArray("sites")?.let { sites -> List(sites.length(), sites::getString) }.orEmpty(),
                network?.getBoolean("wifi") ?: true,
                network?.getBoolean("mobile") ?: true,
                obj.optBoolean("skip_exit"),
            )
        }
        if (activityRevision != engine.activityRevision()) {
            val snapshot = JSONObject(engine.activity("", ""))
            val settings = snapshot.getJSONObject("settings")
            val entries = objects(snapshot.getJSONArray("entries")).mapNotNull { obj ->
                val kind = when (obj.getString("kind")) {
                    "allowed" -> ActivityKind.Allowed
                    "blocked" -> ActivityKind.Blocked
                    "change" -> ActivityKind.Change
                    else -> return@mapNotNull null
                }
                ActivityEntry(kind, obj.getLong("count"), obj.getLong("last"), obj.optString("app"),
                    obj.optString("destination"), obj.optString("domain"), obj.optString("reason"),
                    obj.optString("network"), obj.optString("change"))
            }
            val data = ActivityData(entries, ActivitySettings(settings.getInt("retention_days"),
                settings.getBoolean("allowed")), snapshot.getBoolean("recovered"))
            state.update { it.copy(activity = data) }
            activityRevision = snapshot.getLong("revision")
        }
        val status = JSONObject(engine.status())
        val privateDnsConfigured = service?.underlying?.privateDnsConfigured
            ?: context.getSystemService(ConnectivityManager::class.java)
                .physicalNetwork()?.privateDnsConfigured ?: false
        state.update {
            it.copy(rules = rules, damaged = status.optBoolean("damaged"),
                privateDnsConfigured = privateDnsConfigured, destinationPolicyVersion = status.getInt("policy_version"))
        }
    }

    fun readApps(context: Context) {
        val manager = context.packageManager
        val packagesByUid = mutableMapOf<Int, Set<String>>()
        val apps = installedApplications(context).filter { it.packageName != context.packageName }.map { app ->
            val packages = packagesByUid.getOrPut(app.uid) {
                if (app.uid < 0) emptySet() else manager.getPackagesForUid(app.uid).orEmpty().toSet()
            }
            InstalledApp(
                app.packageName,
                app.loadLabel(manager).toString(),
                system = app.flags and ApplicationInfo.FLAG_SYSTEM != 0,
                attributable = app.packageName in packages,
                legacyExempt = app.hasLegacyExemptUid(),
            )
        }
        state.update { it.copy(apps = apps) }
    }

    fun replaceRule(context: Context, app: String, replacement: AppRule?) {
        val engine = engine(context)
        val current = JSONObject(engine.rules())
        val apps = JSONArray()
        objects(current.getJSONArray("apps")).filter { it.getString("app") != app }.forEach { apps.put(it) }
        if (replacement != null) apps.put(replacement.toJson())
        engine.setRules(current.put("apps", apps).toString())
        refresh(context)
    }

    fun reviewBackup(context: Context, backup: String) {
        val engine = engine(context)
        reviewPolicy(context, engine, engine.readBackup(backup), "Review imported rules", "Import rules")
    }

    fun reviewDestinationPolicy(context: Context) {
        val engine = engine(context)
        val candidate = JSONObject(engine.rules()).put("version", 2).toString()
        reviewPolicy(context, engine, candidate, "Review local access", "Apply to local traffic")
    }

    fun reviewLegacyPolicy(context: Context) {
        val engine = engine(context)
        reviewPolicy(context, engine, engine.legacyRules(), "Review previous rules", "Restore previous rules")
    }

    @Synchronized
    private fun reviewPolicy(context: Context, engine: Engine, candidate: String, title: String, confirmation: String) {
        val legacyExemptPackages = installedApplications(context).filter { it.hasLegacyExemptUid() }
            .map { it.packageName }
        val preview = JSONObject(engine.policyPreview(candidate, JSONArray(legacyExemptPackages).toString()))
        val changes = objects(preview.getJSONArray("changes")).map { change ->
            val examples = objects(change.getJSONArray("examples")).map { example ->
                PolicyExample(example.getString("label"), example.getJSONObject("before").getBoolean("allow"),
                    example.getJSONObject("after").getBoolean("allow"))
            }
            PolicyChange(change.getString("app"), examples, change.optString("rule_change"))
        }
        pendingPolicy = PendingPolicy(preview.getString("previous"), candidate)
        val review = PolicyReview(
            title, confirmation, preview.getInt("previous_version"), preview.getInt("version"),
            changes, preview.getInt("additional_changes"),
        )
        state.update { it.copy(policyReview = review) }
    }

    @Synchronized
    fun confirmPolicy(context: Context) {
        val pending = pendingPolicy ?: return
        engine(context).confirmRules(pending.previous, pending.candidate)
        cancelPolicyReview()
        refresh(context)
    }

    @Synchronized
    fun cancelPolicyReview() {
        pendingPolicy = null
        state.update { it.copy(policyReview = null, error = null) }
    }

    fun saveActivitySettings(context: Context, settings: ActivitySettings) {
        engine(context).setActivitySettings(settings.retentionDays, settings.allowed)
        refresh(context)
    }

    fun clearActivity(context: Context) {
        engine(context).clearActivity()
        refresh(context)
    }

    @Suppress("DEPRECATION")
    private fun installedApplications(context: Context): List<ApplicationInfo> =
        context.packageManager.getInstalledApplications(0)

    private fun ApplicationInfo.hasLegacyExemptUid(): Boolean = uid >= 0 && uid % 100_000 < 10_000

    private fun objects(array: JSONArray) = List(array.length(), array::getJSONObject)

    private fun AppRule.toJson(): JSONObject = JSONObject()
        .put("app", app)
        .put("mode", mode.name.lowercase(java.util.Locale.ROOT)).apply {
            if (sites.isNotEmpty()) put("sites", JSONArray(sites))
            if (!wifi || !mobile) put("networks", JSONObject().put("wifi", wifi).put("mobile", mobile))
            if (skipExit) put("skip_exit", true)
        }

    private class AndroidPlatform(private val context: Context) : Platform {
        private val manager = context.getSystemService(ConnectivityManager::class.java)

        override fun owner(protocol: Int, source: String, sourcePort: Int, destination: String, destinationPort: Int): Int =
            try {
                manager.getConnectionOwnerUid(protocol, InetSocketAddress(source, sourcePort),
                    InetSocketAddress(destination, destinationPort))
            } catch (_: RuntimeException) {
                -1
            }

        override fun packages(uid: Int): String = JSONArray(context.packageManager.getPackagesForUid(uid)?.toList().orEmpty()).toString()

        override fun network(): String = service?.underlying?.medium.orEmpty()

        override fun protect(fd: Int): Boolean {
            val vpn = service ?: return false
            val network = vpn.underlying?.network ?: return false
            return try {
                if (!vpn.protect(fd)) return false
                ParcelFileDescriptor.fromFd(fd).use { duplicate -> network.bindSocket(duplicate.fileDescriptor) }
                true
            } catch (_: Exception) {
                false
            }
        }

        override fun tunnelClosed() { service?.tunnelClosed() }
    }
}

internal data class UnderlyingNetwork(
    val network: Network,
    val medium: String,
    val routes: String,
    val interfaceName: String,
    val privateDnsConfigured: Boolean,
)

@Suppress("DEPRECATION")
internal fun ConnectivityManager.physicalNetwork(): UnderlyingNetwork? {
    fun caps(network: Network) = getNetworkCapabilities(network)?.takeIf {
        it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
    }
    val network = activeNetwork?.takeIf { caps(it) != null }
        ?: allNetworks.mapNotNull { network -> caps(network)?.let { network to it } }.sortedWith(
            compareByDescending<Pair<Network, NetworkCapabilities>> { it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) }
                .thenByDescending { it.second.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) },
        ).firstOrNull()?.first ?: return null
    val capabilities = caps(network) ?: return null
    val medium = when {
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile"
        else -> ""
    }
    val properties = getLinkProperties(network)
    val routes = properties?.linkAddresses.orEmpty().joinToString(" ") { address ->
        "${address.address.hostAddress?.substringBefore('%')}/${address.prefixLength}"
    }
    return UnderlyingNetwork(network, medium, routes, properties?.interfaceName.orEmpty(), properties?.privateDnsServerName != null)
}
