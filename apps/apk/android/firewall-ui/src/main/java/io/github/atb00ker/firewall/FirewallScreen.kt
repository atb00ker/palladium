// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT
package io.github.atb00ker.firewall

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable
fun FirewallScreens(state: FirewallState, actions: FirewallActions, modifier: Modifier = Modifier) {
    var page by rememberSaveable { mutableStateOf("Firewall") }
    var editing by rememberSaveable { mutableStateOf<String?>(null) }
    BackHandler(enabled = editing != null || page != "Firewall") {
        if (editing != null) editing = null else page = "Firewall"
    }
    state.policyReview?.let { review -> PolicyReviewDialog(state, review, actions) }
    Column(modifier.fillMaxSize()) {
        if (editing == null) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp)) {
                listOf("Firewall", "Activity", "Search").forEach { label ->
                    TextButton(onClick = { page = label }, modifier = Modifier.weight(1f)) {
                        Text(label, color = if (page == label) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.onSurface)
                    }
                }
            }
            HorizontalDivider()
        }
        state.error?.let { error -> Warning(error) }
        if (state.privateDnsConfigured && state.rules.any { it.mode.hasSites }) {
            Text("Private DNS is active. Hidden site names use your address rules.",
                modifier = Modifier.padding(horizontal = 20.dp, vertical = 4.dp),
                style = MaterialTheme.typography.bodySmall)
        }
        val app = editing
        when {
            app != null -> AppRuleScreen(state, app, actions) { editing = null }
            page == "Activity" -> ActivityScreen(state, actions) { editing = it }
            page == "Search" -> SearchScreen(state) { editing = it }
            else -> FirewallScreen(state, actions, { editing = it }, { page = "Search" })
        }
    }
}

@Composable
private fun FirewallScreen(
    state: FirewallState,
    actions: FirewallActions,
    openRule: (String) -> Unit,
    search: () -> Unit,
) {
    var filter by rememberSaveable { mutableStateOf("All") }
    val listed = remember(state.apps, state.rules, state.attempts, state.activity) { state.listed() }
    val shown = listed.filter { app ->
        when (filter) {
            "Blocked" -> state.rule(app.id)?.mode == AccessMode.Block
            "Limited" -> state.rule(app.id)?.mode?.hasSites == true
            else -> true
        }
    }
    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("Firewall", style = MaterialTheme.typography.headlineMedium)
                Button(onClick = search) { Text("Add Rule") }
            }
        }
        item { ProtectionCard(state, actions) }
        state.destinationPolicyVersion?.let { version ->
            item { DestinationCoverage(version, state.supportsExit, actions) }
        }
        if (state.damaged) {
            item { Warning("Saved rules could not be read. Review the current rules before relying on them.") }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = actions::importRules) { Text("Import Rules") }
                TextButton(onClick = actions::exportRules) { Text("Export Rules") }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("All", "Blocked", "Limited").forEach { label ->
                    FilterChip(selected = filter == label, onClick = { filter = label }, label = { Text(label) })
                }
            }
        }
        if (shown.isEmpty()) item { Text("No apps match this filter.") }
        items(shown, key = { it.id }) { app ->
            AppRow(app, state.rule(app.id), onClick = { openRule(app.id) })
        }
    }
}

@Composable
private fun ProtectionCard(state: FirewallState, actions: FirewallActions) {
    Surface(color = MaterialTheme.colorScheme.surfaceContainer, shape = MaterialTheme.shapes.large) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                when (state.vpn) {
                    VpnState.Active -> "Protection active"
                    VpnState.Starting -> "Starting protection"
                    VpnState.Revoked -> "Another VPN took over or Android revoked access"
                    VpnState.Off, VpnState.Failed -> "Protection off"
                },
                style = MaterialTheme.typography.titleMedium,
            )
            if (state.vpn == VpnState.Active && state.lockdown) {
                Text("Always-on VPN and Block connections without VPN are enabled.")
            } else {
                Text("Turn on Always-on VPN and Block connections without VPN in Android settings to keep protection while the service is down.")
                if (state.alwaysOn) Text("Always-on VPN is enabled.")
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                when (state.vpn) {
                    VpnState.Active -> TextButton(onClick = actions::stopVpn) { Text("Turn Off") }
                    VpnState.Starting -> Unit
                    else -> Button(onClick = actions::startVpn) {
                        Text(if (state.vpn == VpnState.Revoked) "Take Back VPN" else "Turn On")
                    }
                }
                TextButton(onClick = actions::openVpnSettings) { Text("VPN Settings") }
            }
        }
    }
}

@Composable
private fun DestinationCoverage(version: Int, supportsExit: Boolean, actions: FirewallActions) {
    var showDetails by rememberSaveable { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text("Local network access", style = MaterialTheme.typography.titleMedium)
        Text(
            if (version == 2) "Captured local traffic follows your rules."
            else "Local traffic is usually allowed.",
            style = MaterialTheme.typography.bodyMedium,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            if (version == 2) {
                TextButton(onClick = actions::reviewLegacyPolicy, modifier = Modifier.weight(1f, fill = false)) {
                    Text("Review restore")
                }
            } else {
                TextButton(onClick = actions::reviewDestinationPolicy, modifier = Modifier.weight(1f, fill = false)) {
                    Text("Review local access")
                }
            }
            TextButton(onClick = { showDetails = true }, modifier = Modifier.weight(1f, fill = false)) {
                Text("Coverage details")
            }
        }
    }
    if (showDetails) {
        val peers = if (supportsExit) " and VPN peers" else ""
        AlertDialog(
            onDismissRequest = { showDetails = false },
            title = { Text("Destination coverage") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("With local rules on, Palladium checks public, private and link-local TCP and UDP traffic$peers routed into its VPN.")
                    Text("Android can keep loopback, system services and traffic from other profiles outside the VPN.")
                    Text("The Android resolver keeps its dedicated DNS access. App-owned DNS follows the app's rules.")
                }
            },
            confirmButton = { TextButton(onClick = { showDetails = false }) { Text("Done") } },
        )
    }
}

@Composable
private fun PolicyReviewDialog(state: FirewallState, review: PolicyReview, actions: FirewallActions) {
    AlertDialog(
        onDismissRequest = actions::cancelPolicyReview,
        title = { Text(review.title) },
        text = {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                item {
                    val scope = if (review.version == 2) "Captured public and local traffic"
                        else "Public internet rules"
                    val version = if (review.previousVersion == review.version) "Version ${review.version}"
                        else "Version ${review.previousVersion} → ${review.version}"
                    Text("$version · $scope", style = MaterialTheme.typography.titleSmall)
                    if (review.changes.any { it.examples.isNotEmpty() }) {
                        Text("Example changes on Wi-Fi and mobile data.", Modifier.padding(top = 8.dp))
                    }
                }
                if (review.changes.isEmpty()) {
                    item { Text("The sampled destinations have the same verdicts.") }
                }
                items(review.changes, key = { it.app }) { change ->
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(state.name(change.app), style = MaterialTheme.typography.titleSmall)
                        when (change.ruleChange) {
                            "added" -> Text("Rule added", style = MaterialTheme.typography.bodySmall)
                            "removed" -> Text("Rule removed", style = MaterialTheme.typography.bodySmall)
                            "edited" -> Text("Rule settings changed", style = MaterialTheme.typography.bodySmall)
                        }
                        change.examples.groupBy { it.before to it.after }.forEach { (verdicts, examples) ->
                            val before = if (verdicts.first) "Allowed" else "Blocked"
                            val after = if (verdicts.second) "Allowed" else "Blocked"
                            Text("$before → $after", style = MaterialTheme.typography.labelMedium)
                            Text(examples.joinToString(", ") { it.label }, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                if (review.additionalChanges > 0) {
                    item { Text("Other apps with changes (${review.additionalChanges})") }
                }
                state.error?.let { error -> item { Warning(error) } }
            }
        },
        confirmButton = {
            TextButton(onClick = actions::confirmPolicy) { Text(review.confirmation) }
        },
        dismissButton = {
            TextButton(onClick = actions::cancelPolicyReview) { Text("Cancel") }
        },
    )
}

@Composable
internal fun AppRow(app: InstalledApp, rule: AppRule?, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 10.dp)) {
        Text(app.name, style = MaterialTheme.typography.titleMedium)
        Text(listOfNotNull(app.id.takeIf { it != app.name }, rule?.mode?.label).joinToString(" · "),
            style = MaterialTheme.typography.bodyMedium)
    }
    HorizontalDivider()
}

@Composable
private fun Warning(message: String) {
    Text(message, Modifier.fillMaxWidth().padding(14.dp), color = MaterialTheme.colorScheme.error)
}
