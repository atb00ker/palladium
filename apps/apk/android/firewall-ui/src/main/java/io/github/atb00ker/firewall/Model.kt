// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT
package io.github.atb00ker.firewall

import java.util.Locale

data class InstalledApp(val id: String, val name: String, val system: Boolean = false)

enum class AccessMode(val label: String) {
    Allow("Allow Everything"),
    Limit("Only These Sites"),
    Block("Block Everything"),
}

data class AppRule(
    val app: String,
    val mode: AccessMode = AccessMode.Allow,
    val sites: List<String> = emptyList(),
    val wifi: Boolean = true,
    val mobile: Boolean = true,
    val skipExit: Boolean = false,
)

data class BlockedAttempt(
    val app: String,
    val destination: String,
    val domain: String,
    val reason: String,
    val count: Long,
    val last: Long,
) {
    val target: String get() = domain.ifEmpty { destination }
    val explanation: String get() = when (reason) {
        "app" -> "App blocked"
        "network" -> "Network blocked"
        "sites" -> "Destination outside the rule"
        else -> "Blocked"
    }
}

enum class VpnState { Off, Starting, Active, Revoked, Failed }

data class FirewallState(
    val apps: List<InstalledApp> = emptyList(),
    val rules: List<AppRule> = emptyList(),
    val attempts: List<BlockedAttempt> = emptyList(),
    val vpn: VpnState = VpnState.Off,
    val alwaysOn: Boolean = false,
    val lockdown: Boolean = false,
    val error: String? = null,
    val damaged: Boolean = false,
    val supportsExit: Boolean = false,
) {
    fun rule(id: String): AppRule? = rules.find { it.app == id }
    fun name(id: String): String = apps.find { it.id == id }?.name ?: id

    /** Keeps apps with rules or attempts visible even after they were uninstalled. */
    fun listed(): List<InstalledApp> {
        val known = apps.map { it.id }.toSet()
        val ruleApps = rules.map { it.app }.toSet()
        val counts = attempts.groupingBy { it.app }.fold(0L) { total, entry -> total + entry.count }
        val others = (ruleApps + counts.keys).filter { it !in known && it.isNotEmpty() }
        return (apps + others.map { InstalledApp(it, it) }).sortedWith(
            compareByDescending<InstalledApp> { it.id in ruleApps }
                .thenByDescending { counts[it.id] ?: 0L }
                .thenBy { it.system }
                .thenBy { it.name.lowercase(Locale.ROOT) },
        )
    }
}

/** The host owns consent, persistence and system UI. The library only displays state and actions. */
interface FirewallActions {
    fun startVpn()
    fun stopVpn()
    fun openVpnSettings()
    fun saveRule(rule: AppRule): Boolean
    fun removeRule(app: String): Boolean
    fun exportRules()
    fun importRules()
}
