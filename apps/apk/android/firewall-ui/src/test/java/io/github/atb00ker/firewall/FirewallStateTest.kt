// Copyright (c) ZTNET contributors
// SPDX-License-Identifier: MIT
package io.github.atb00ker.firewall

import org.junit.Assert.assertEquals
import org.junit.Test

class FirewallStateTest {
    @Test
    fun listedSortsRuledAndBlockedAppsBeforeAppsWithoutAttempts() {
        val ruled = InstalledApp("example.ruled", "Ruled")
        val recentlyBlocked = InstalledApp("example.blocked", "Blocked")
        val neverSeen = InstalledApp("example.unseen", "A never-seen app")
        val state = FirewallState(
            apps = listOf(neverSeen, recentlyBlocked, ruled),
            rules = listOf(AppRule(ruled.id, AccessMode.Block)),
            activity = ActivityData(
                entries = listOf(ActivityEntry(ActivityKind.Blocked, count = 3L, last = 1L, app = recentlyBlocked.id)),
                settings = ActivitySettings(),
                recovered = false,
            ),
        )

        assertEquals(listOf(ruled, recentlyBlocked, neverSeen), state.listed())
    }
}
