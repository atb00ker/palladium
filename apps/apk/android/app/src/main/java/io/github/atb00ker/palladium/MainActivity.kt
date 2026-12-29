package io.github.atb00ker.palladium

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import java.io.ByteArrayOutputStream
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import io.github.atb00ker.firewall.AppRule
import io.github.atb00ker.firewall.ActivitySettings
import io.github.atb00ker.firewall.FirewallActions
import io.github.atb00ker.firewall.FirewallScreens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity(), FirewallActions {
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) connect()
    }
    private val createBackup = registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        uri?.let { writeBackup(it) }
    }
    private val chooseBackup = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let { readBackup(it) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val state by FirewallRuntime.state.collectAsState()
            val colors = if (isSystemInDarkTheme()) darkColorScheme(primary = Color(0xFF85D5C9))
                else lightColorScheme(primary = Color(0xFF14574F))
            MaterialTheme(colorScheme = colors) {
                Surface(Modifier.fillMaxSize().safeDrawingPadding().imePadding()) {
                    FirewallScreens(state, this@MainActivity)
                }
            }
            LaunchedEffect(Unit) {
                withContext(Dispatchers.IO) { FirewallRuntime.readApps(this@MainActivity) }
                while (true) {
                    withContext(Dispatchers.IO) {
                        runCatching { FirewallRuntime.refresh(this@MainActivity) }.onFailure {
                            FirewallRuntime.error("The firewall data could not be loaded.")
                        }
                    }
                    delay(1500)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        FirewallRuntime.restorePhase(this)
        FirewallRuntime.service?.publishActive()
    }

    override fun startVpn() {
        FirewallRuntime.error(null)
        val approval = VpnService.prepare(this)
        if (approval == null) connect() else consent.launch(approval)
    }

    private fun connect() {
        guarded("The firewall could not request the VPN.") {
            FirewallRuntime.recordRequest(this, true)
            FirewallService.start(this)
        }
    }

    override fun stopVpn() {
        if (FirewallRuntime.state.value.alwaysOn) {
            openVpnSettings()
            return
        }
        guarded("The firewall could not be stopped.") { FirewallService.stop(this) }
    }

    override fun openVpnSettings() {
        guarded("Android VPN settings could not be opened.") { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
    }

    override fun saveRule(rule: AppRule): Boolean = guarded(null) { FirewallRuntime.replaceRule(this, rule.app, rule) }
    override fun removeRule(app: String): Boolean = guarded(null) { FirewallRuntime.replaceRule(this, app, null) }
    override fun saveActivitySettings(settings: ActivitySettings): Boolean =
        guarded("Activity settings could not be saved.") { FirewallRuntime.saveActivitySettings(this, settings) }
    override fun clearActivity(): Boolean =
        guarded("Activity could not be cleared.") { FirewallRuntime.clearActivity(this) }

    override fun reviewDestinationPolicy() {
        guarded(null) { FirewallRuntime.reviewDestinationPolicy(this) }
    }

    override fun reviewLegacyPolicy() {
        guarded(null) { FirewallRuntime.reviewLegacyPolicy(this) }
    }

    override fun confirmPolicy() {
        guarded(null) { FirewallRuntime.confirmPolicy(this) }
    }

    override fun cancelPolicyReview() { FirewallRuntime.cancelPolicyReview() }

    override fun exportRules() { createBackup.launch("palladium-firewall-rules.json") }
    override fun importRules() { chooseBackup.launch(arrayOf("application/json", "application/octet-stream", "text/plain")) }

    private fun writeBackup(uri: Uri) {
        guarded("The rules backup could not be written.") {
            val data = FirewallRuntime.engine(this).exportRules().toByteArray(Charsets.UTF_8)
            requireNotNull(contentResolver.openOutputStream(uri, "wt")).use { stream -> stream.write(data) }
        }
    }

    private fun readBackup(uri: Uri) {
        guarded(null) {
            val data = requireNotNull(contentResolver.openInputStream(uri)).use { stream ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    val size = stream.read(buffer)
                    if (size == -1) break
                    require(output.size() + size <= (1 shl 20)) { "The rules backup exceeds 1 MiB." }
                    output.write(buffer, 0, size)
                }
                output.toByteArray()
            }
            FirewallRuntime.reviewBackup(this, data.toString(Charsets.UTF_8))
        }
    }

    private inline fun guarded(fallback: String?, action: () -> Unit): Boolean = try {
        FirewallRuntime.error(null)
        action()
        true
    } catch (error: Exception) {
        FirewallRuntime.error(fallback ?: error.message ?: "The firewall could not save the requested change.")
        false
    }
}
