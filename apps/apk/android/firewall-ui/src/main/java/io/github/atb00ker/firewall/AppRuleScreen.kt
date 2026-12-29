// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT
package io.github.atb00ker.firewall

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.unit.dp

@Composable
internal fun AppRuleScreen(state: FirewallState, app: String, actions: FirewallActions, back: () -> Unit) {
    val installed = state.apps.find { it.id == app }
    val canAttribute = installed?.attributable != false
    val rule = state.rule(app) ?: AppRule(app)
    var mode by rememberSaveable(app) { mutableStateOf(rule.mode) }
    var sites by rememberSaveable(app) { mutableStateOf(rule.sites.joinToString("\n")) }
    var wifi by rememberSaveable(app) { mutableStateOf(rule.wifi) }
    var mobile by rememberSaveable(app) { mutableStateOf(rule.mobile) }
    var skipExit by rememberSaveable(app) { mutableStateOf(rule.skipExit) }
    val destinations = sites.lineSequence().map(String::trim).filter(String::isNotEmpty).toList()
    Column(Modifier.fillMaxSize().navigationBarsPadding().padding(horizontal = 20.dp)) {
        Column(
            Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState()).padding(vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            TextButton(onClick = back) { Text("Back") }
            Text(state.name(app), style = MaterialTheme.typography.headlineMedium)
            if (state.name(app) != app) Text(app)
            val scope = when {
                !canAttribute -> "Android does not report a package identity for this app's UID. Per-app rules are unavailable."
                state.destinationPolicyVersion == 2 -> "Applies to public and private destinations reached through the VPN."
                state.destinationPolicyVersion == 1 && installed?.legacyExempt == true ->
                    "This app uses a system UID. Enable local traffic rules to apply its rule."
                state.destinationPolicyVersion == 1 -> "Version 1 applies this rule to public internet traffic."
                else -> null
            }
            scope?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
            AccessMode.entries.forEach { option ->
                Row(
                    Modifier.fillMaxWidth().selectable(mode == option, onClick = { mode = option }, role = Role.RadioButton)
                        .padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    RadioButton(selected = mode == option, onClick = null)
                    Text(option.label)
                }
            }
            if (mode.hasSites) {
                OutlinedTextField(
                    value = sites,
                    onValueChange = { sites = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(if (mode == AccessMode.Except) "Blocked Destinations" else "Allowed Destinations") },
                    supportingText = {
                        val explanation = if (state.destinationPolicyVersion == 2) {
                            "Enter one domain, IP address or CIDR range per line. Use an address or range for peers without a visible TLS name."
                        } else "Enter one domain, IP address or CIDR range per line."
                        Text(explanation)
                    },
                    minLines = 4,
                )
            }
            RuleSwitch("Wi-Fi", wifi) { wifi = it }
            RuleSwitch("Mobile Data", mobile) { mobile = it }
            if (state.supportsExit) RuleSwitch("Skip Exit Node", skipExit) { skipExit = it }
        }
        Row(Modifier.padding(bottom = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                enabled = canAttribute && (!mode.hasSites || destinations.isNotEmpty()),
                onClick = {
                    val sitesToSave = if (mode.hasSites) destinations else emptyList()
                    if (actions.saveRule(AppRule(app, mode, sitesToSave, wifi, mobile, skipExit))) back()
                },
            ) { Text("Save Rule") }
            if (state.rule(app) != null) {
                TextButton(
                    onClick = { if (actions.removeRule(app)) back() },
                    modifier = Modifier.semantics { testTagsAsResourceId = true }.testTag("app-rule-remove"),
                ) { Text("Remove Rule") }
            }
        }
    }
}

@Composable
private fun RuleSwitch(label: String, enabled: Boolean, change: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label)
        Switch(checked = enabled, onCheckedChange = change)
    }
}
