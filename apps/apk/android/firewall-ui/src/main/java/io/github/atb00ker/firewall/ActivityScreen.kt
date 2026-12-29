// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT
package io.github.atb00ker.firewall

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

@Composable
internal fun ActivityScreen(state: FirewallState, actions: FirewallActions, openRule: (String) -> Unit) {
    var kind by rememberSaveable { mutableStateOf<ActivityKind?>(null) }
    var todayOnly by rememberSaveable { mutableStateOf(false) }
    var settingsOpen by rememberSaveable { mutableStateOf(false) }
    var clearOpen by rememberSaveable { mutableStateOf(false) }
    val activity = state.activity
    val zone = ZoneId.systemDefault()
    val today = LocalDate.now(zone)
    val entries = state.history().filter { entry ->
        (kind == null || entry.kind == kind) &&
            (!todayOnly || Instant.ofEpochSecond(entry.last).atZone(zone).toLocalDate() == today)
    }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(20.dp)) {
        item {
            Text("Activity", style = MaterialTheme.typography.headlineMedium)
            if (activity != null) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { settingsOpen = true }) { Text("Activity Settings") }
                    TextButton(onClick = { clearOpen = true }) { Text("Clear Activity") }
                }
                if (activity.recovered) {
                    Text("Activity storage was recovered after damage.", color = MaterialTheme.colorScheme.error)
                }
            }
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(kind == null, { kind = null }, { Text("All") })
                val kinds = if (activity == null) listOf(ActivityKind.Blocked) else ActivityKind.entries
                kinds.forEach { entryKind ->
                    FilterChip(kind == entryKind, { kind = entryKind }, { Text(entryKind.label) })
                }
                FilterChip(todayOnly, { todayOnly = !todayOnly }, { Text("Today") })
            }
            if (entries.isEmpty()) Text("No matching Activity.")
        }
        items(entries) { entry -> ActivityRow(state, entry, openRule) }
        item { Text("Activity stays on this device.", Modifier.padding(top = 12.dp)) }
    }
    if (settingsOpen && activity != null) {
        ActivitySettingsDialog(activity.settings, state.error, { settingsOpen = false }) {
            if (actions.saveActivitySettings(it)) settingsOpen = false
        }
    }
    if (clearOpen) {
        AlertDialog(
            onDismissRequest = { clearOpen = false },
            title = { Text("Clear Activity?") },
            text = { Text(state.error ?: "Delete the saved Activity history from this device.") },
            confirmButton = {
                TextButton(onClick = { if (actions.clearActivity()) clearOpen = false }) { Text("Clear") }
            },
            dismissButton = { TextButton(onClick = { clearOpen = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun ActivitySettingsDialog(
    settings: ActivitySettings,
    error: String?,
    dismiss: () -> Unit,
    save: (ActivitySettings) -> Unit,
) {
    var days by rememberSaveable { mutableStateOf(settings.retentionDays.toString()) }
    var allowed by rememberSaveable { mutableStateOf(settings.allowed) }
    val retention = days.toIntOrNull()?.takeIf { it in 1..30 }
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text("Activity Settings") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(
                    Modifier.fillMaxWidth()
                        .semantics { testTagsAsResourceId = true }
                        .testTag("activity-record-allowed")
                        .toggleable(value = allowed, role = Role.Switch, onValueChange = { allowed = it }),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Record allowed connections", Modifier.weight(1f))
                    Switch(checked = allowed, onCheckedChange = null)
                }
                if (!allowed) Text("Blocked only. Firewall and network changes are still recorded.")
                OutlinedTextField(
                    value = days,
                    onValueChange = { days = it },
                    label = { Text("Keep Activity for (days)") },
                    supportingText = { Text("Choose 1 to 30 days.") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                )
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = retention != null, onClick = { retention?.let { save(ActivitySettings(it, allowed)) } }) {
                Text("Save")
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text("Cancel") } },
    )
}

internal fun ActivityEntry.description(): String = when (kind) {
    ActivityKind.Allowed -> "Connection allowed"
    ActivityKind.Blocked -> when (reason) {
        "app" -> "App blocked"
        "network" -> "Network blocked"
        "sites" -> "Destination outside the rule"
        else -> "Blocked"
    }
    ActivityKind.Change -> when (change) {
        "network" -> "Network changed"
        "vpn_up" -> "VPN connected"
        "vpn_down" -> "VPN disconnected"
        "rules" -> "Rules changed"
        "firewall_on" -> "Firewall turned on"
        "firewall_off" -> "Firewall turned off"
        else -> "Firewall changed"
    }
}

@Composable
internal fun ActivityRow(state: FirewallState, entry: ActivityEntry, openRule: (String) -> Unit) {
    val timestamp = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.SHORT)
        .withZone(ZoneId.systemDefault()).format(Instant.ofEpochSecond(entry.last))
    val network = when (entry.network) {
        "wifi" -> "Wi-Fi"
        "mobile" -> "Mobile data"
        else -> null
    }
    val row = Modifier.fillMaxWidth().then(
        if (entry.app.isEmpty()) Modifier else Modifier.clickable { openRule(entry.app) },
    )
    Column(row.padding(vertical = 12.dp)) {
        val title = if (entry.kind == ActivityKind.Change) entry.description() else entry.target
        Text(title, style = MaterialTheme.typography.titleMedium)
        val details = if (entry.kind == ActivityKind.Change) listOfNotNull(network)
            else listOfNotNull(state.name(entry.app), entry.description(), network,
                entry.destination.takeIf { it != entry.target })
        if (details.isNotEmpty()) Text(details.joinToString(" · "))
        Text("$timestamp · ${entry.count}", style = MaterialTheme.typography.bodySmall)
    }
    HorizontalDivider()
}
