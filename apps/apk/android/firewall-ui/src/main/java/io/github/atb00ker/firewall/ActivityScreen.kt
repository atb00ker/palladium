// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT
package io.github.atb00ker.firewall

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
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

@Composable
internal fun ActivityScreen(state: FirewallState, openRule: (String) -> Unit) {
    var todayOnly by rememberSaveable { mutableStateOf(false) }
    val zone = ZoneId.systemDefault()
    val today = LocalDate.now(zone)
    val entries = if (todayOnly) state.attempts.filter { Instant.ofEpochSecond(it.last).atZone(zone).toLocalDate() == today }
        else state.attempts
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(20.dp)) {
        item {
            Text("Activity", style = MaterialTheme.typography.headlineMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(!todayOnly, { todayOnly = false }, { Text("Blocked") })
                FilterChip(todayOnly, { todayOnly = true }, { Text("Today") })
            }
            if (entries.isEmpty()) Text("No blocked attempts yet.")
        }
        items(entries) { attempt -> AttemptRow(state.name(attempt.app), attempt) { openRule(attempt.app) } }
        item { Text("Activity stays on this device.", Modifier.padding(top = 12.dp)) }
    }
}

@Composable
internal fun AttemptRow(name: String, attempt: BlockedAttempt, openRule: () -> Unit) {
    val timestamp = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.SHORT)
        .withZone(ZoneId.systemDefault()).format(Instant.ofEpochSecond(attempt.last))
    Column(Modifier.fillMaxWidth().clickable(onClick = openRule).padding(vertical = 12.dp)) {
        Text(attempt.target, style = MaterialTheme.typography.titleMedium)
        Text("$name · ${attempt.explanation}")
        Text("$timestamp · ${attempt.count} attempts", style = MaterialTheme.typography.bodySmall)
    }
    HorizontalDivider()
}
