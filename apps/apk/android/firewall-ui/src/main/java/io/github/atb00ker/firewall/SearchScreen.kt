// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT
package io.github.atb00ker.firewall

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable
internal fun SearchScreen(state: FirewallState, openRule: (String) -> Unit) {
    var input by rememberSaveable { mutableStateOf("") }
    val words = input.trim()
    val all = remember(state.apps, state.rules, state.attempts, state.activity) { state.listed() }
    val apps = all.filter { it.name.contains(words, true) || it.id.contains(words, true) }
    val matches = if (words.isEmpty()) emptyList() else state.history().filter {
        it.target.contains(words, true) || it.destination.contains(words, true) ||
            it.app.contains(words, true) || state.name(it.app).contains(words, true) ||
            it.description().contains(words, true)
    }
    Column(Modifier.fillMaxSize()) {
        OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth().padding(16.dp),
            label = { Text("Search apps and Activity") }, singleLine = true)
        LazyColumn(contentPadding = PaddingValues(horizontal = 20.dp)) {
            if (apps.isEmpty() && matches.isEmpty()) item { Text("No matching apps or Activity.") }
            items(apps, key = { it.id }) { app -> AppRow(app, state.rule(app.id)) { openRule(app.id) } }
            items(matches) { entry -> ActivityRow(state, entry, openRule) }
        }
    }
}
