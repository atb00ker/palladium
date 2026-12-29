// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT
package io.github.atb00ker.firewall

import java.util.Locale

data class InstalledApp(
    val id: String,
    val name: String,
    val system: Boolean = false,
    val attributable: Boolean = true,
    val legacyExempt: Boolean = false,
)

enum class AccessMode(val label: String, val hasSites: Boolean = false) {
    Allow("Allow Everything"),
    Limit("Only These Sites", true),
    Except("Everything Except These Sites", true),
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
    val explanation: String get() = blockedReason(reason)
}

internal fun blockedReason(reason: String): String = when (reason) {
        "app" -> "App blocked"
        "network" -> "Network blocked"
        "sites" -> "Destination outside the rule"
        "except" -> "Destination excluded by the rule"
        "exit_unavailable" -> "Exit node cannot carry this site rule"
    "tailnet_unavailable" -> "The VPN host cannot carry this site rule"
        else -> "Blocked"
}

enum class VpnState { Off, Starting, Active, Revoked, Failed }

enum class ActivityKind(val label: String) {
    Allowed("Allowed"), Blocked("Blocked"), Change("Changes"),
}

data class ActivityEntry(
    val kind: ActivityKind,
    val count: Long,
    val last: Long,
    val app: String = "",
    val destination: String = "",
    val domain: String = "",
    val reason: String = "",
    val network: String = "",
    val change: String = "",
) {
    val target: String get() = domain.ifEmpty { destination }
}

data class ActivitySettings(val retentionDays: Int = 7, val allowed: Boolean = true)

data class ActivityData(
    val entries: List<ActivityEntry>,
    val settings: ActivitySettings,
    val recovered: Boolean,
)

data class PolicyExample(val label: String, val before: Boolean, val after: Boolean)

data class PolicyChange(val app: String, val examples: List<PolicyExample>, val ruleChange: String = "")

data class PolicyReview(
    val title: String,
    val confirmation: String,
    val previousVersion: Int,
    val version: Int,
    val changes: List<PolicyChange>,
    val additionalChanges: Int,
)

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
    val privateDnsConfigured: Boolean = false,
    val activity: ActivityData? = null,
    val destinationPolicyVersion: Int? = null,
    val policyReview: PolicyReview? = null,
) {
    fun rule(id: String): AppRule? = rules.find { it.app == id }
    fun name(id: String): String = apps.find { it.id == id }?.name ?: id

    fun history(): List<ActivityEntry> = activity?.entries ?: attempts.map {
        ActivityEntry(ActivityKind.Blocked, it.count, it.last, it.app, it.destination, it.domain, it.reason)
    }

    /** Keeps apps with rules or attempts visible even after they were uninstalled. */
    fun listed(): List<InstalledApp> {
        val known = apps.map { it.id }.toSet()
        val ruleApps = rules.map { it.app }.toSet()
        val counts = history().filter { it.kind == ActivityKind.Blocked }
            .groupingBy { it.app }.fold(0L) { total, entry -> total + entry.count }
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
    fun saveActivitySettings(settings: ActivitySettings): Boolean = false
    fun clearActivity(): Boolean = false
    fun reviewDestinationPolicy() {}
    fun reviewLegacyPolicy() {}
    fun confirmPolicy() {}
    fun cancelPolicyReview() {}
}
