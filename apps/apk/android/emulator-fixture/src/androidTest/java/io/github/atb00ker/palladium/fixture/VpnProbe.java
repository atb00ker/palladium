package io.github.atb00ker.palladium.fixture;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.Intent;
import android.graphics.Rect;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.BySelector;
import androidx.test.uiautomator.Direction;
import androidx.test.uiautomator.StaleObjectException;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.Until;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngineResult;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TestWatcher;
import org.junit.runner.Description;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public final class VpnProbe {
    private static final String PACKAGE = "io.github.atb00ker.palladium";
    private static final String LAUNCH = "am start -W -n " + PACKAGE + "/.MainActivity";
    private static final String PERMITTED = "198.51.100.41";
    private static final String UNLISTED = "198.51.100.42";
    private static final String DIRECT = "198.51.100.43";
    private static final String PALLADIUM_VPN = "198.18.0.1";
    private static final String FIXTURE = "Palladium Emulator Fixture";
    private static final String FIXTURE_PACKAGE = PACKAGE + ".fixture";
    private static final String PEER_PACKAGE = FIXTURE_PACKAGE + ".peer";
    private static final String LAN = "10.0.2.2";
    private static final String UNLISTED_LAN = "10.0.2.222";
    private static final String LISTED_NAME = "allowed.example";
    private static final String UNLISTED_NAME = "blocked.example";
    private static final String EDIT_TEXT = "android.widget.EditText";
    private final UiDevice device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation());

    @Rule public final TestWatcher diagnose = new TestWatcher() {
        @Override protected void failed(Throwable failure, Description description) {
            String details;
            try (var window = new ByteArrayOutputStream()) {
                device.dumpWindowHierarchy(window);
                details = new String(window.toByteArray(), StandardCharsets.UTF_8);
                if (details.length() > 16_384) {
                    details = details.substring(0, 16_384) + " … (truncated)";
                }
            } catch (IOException | RuntimeException error) {
                details = "Could not dump the current window: " + error;
            }
            var status = new Bundle();
            status.putString("stream", "\nWindow at " + description.getMethodName() + " failure:\n" + details + "\n");
            InstrumentationRegistry.getInstrumentation().sendStatus(2, status);
        }
    };

    @Test public void filtersPrivateAndPublicDestinationsByRealAppUid() throws Exception {
        assertEquals(1, savedPolicyVersion());

        shell("svc wifi enable");
        shell("svc data enable");
        shell(LAUNCH);
        activate("Turn On");
        BySelector review = By.text("Review local access").pkg(PACKAGE);
        scrollTo(review);
        assertNotNull("Version 1 should leave LAN traffic accessible", find("Review local access"));
        assertTrue("Version 1 preserves private access for the peer UID", peerConnects(LAN));
        screenshot("legacy");
        click(review);
        assertNotNull("Review must show confirmation", find("Apply to local traffic"));
        screenshot("preview");
        click("Cancel");
        assertEquals("Cancel must preserve legacy rules", 1, savedPolicyVersion());
        click(review);
        click("Apply to local traffic");
        assertEquals(2, savedPolicyVersion());
        assertNotNull("Activated coverage should be visible", find("Review restore"));
        screenshot("active");
        assertOppositeCoverage();

        click("Add Rule");
        enterText(FIXTURE_PACKAGE);
        openFixtureRuleEditor();
        assertNotNull("The rule editor should describe the version 2 scope",
            find("Applies to public and private destinations reached through the VPN."));
        screenshot("editor");
        click("Back");
        click("Firewall");

        shell("svc wifi disable");
        try {
            awaitNetwork("mobile");
            assertFalse("The peer cannot use a permitted address over mobile data", peerConnects(UNLISTED));
            assertTrue("The other UID permits mobile data and the listed LAN", connects(LAN));

            shell("am force-stop " + PACKAGE);
            shell(LAUNCH);
            activate("Turn On");
            assertEquals("Version 2 should survive a VPN reconnect", 2, savedPolicyVersion());
            assertTrue("The first UID permits the same LAN after reconnecting", connects(LAN));
            assertFalse("The second UID remains restricted over mobile after reconnecting", peerConnects(UNLISTED));
            BySelector rollback = By.text("Review restore").pkg(PACKAGE);
            scrollTo(rollback);
            click(rollback);
            assertNotNull("The restore preview should be visible", find("Restore previous rules"));
            screenshot("rollback");
            click("Restore previous rules");
            assertEquals("Restore should apply the original policy", 1, savedPolicyVersion());
            assertTrue("Restored legacy policy preserves private access for the peer UID", peerConnects(LAN));
        } finally {
            shell("svc wifi enable");
        }
    }

    private void assertOppositeCoverage() throws Exception {
        assertTrue("The first UID permits the listed LAN peer", connects(LAN));
        assertFalse("The second UID excludes the same LAN peer", peerConnects(LAN));
        assertTrue("The first UID permits the listed public peer", connects(PERMITTED));
        assertFalse("The second UID excludes the same public peer", peerConnects(PERMITTED));
        assertFalse("A LAN flow with no visible name is denied by Only These Sites", connects(UNLISTED_LAN));
        assertTrue("A LAN flow with no visible name is permitted by Everything Except These Sites",
            peerConnects(UNLISTED_LAN));
        assertFalse("A public flow with no visible name is denied by Only These Sites", connects(UNLISTED));
        assertTrue("A public flow with no visible name is permitted by Everything Except These Sites",
            peerConnects(UNLISTED));
    }

    private boolean peerConnects(String address) throws IOException {
        String output = shellOutput("am broadcast -n " + PEER_PACKAGE + "/" + FIXTURE_PACKAGE
            + ".TrafficProbe --include-stopped-packages --es address " + address);
        boolean allowed = output.contains("result=" + TrafficProbe.ECHO_ALLOWED);
        assertTrue("The second fixture should return a network result (" + output + ")",
            allowed || output.contains("result=" + TrafficProbe.ECHO_BLOCKED));
        return allowed;
    }

    private void awaitNetwork(String medium) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 30_000;
        do {
            String activity = shellOutput("run-as " + PACKAGE
                + " cat no_backup/firewall/firewall-activity.json");
            if (!activity.trim().isEmpty()) {
                var entries = new JSONArray(activity);
                for (int i = 0; i < entries.length(); i++) {
                    var entry = entries.getJSONObject(i);
                    if ("network".equals(entry.optString("change")) && medium.equals(entry.optString("network"))) {
                        return;
                    }
                }
            }
            SystemClock.sleep(500);
        } while (SystemClock.elapsedRealtime() < deadline);
        throw new AssertionError("The firewall should record the switch to " + medium);
    }

    private static int savedPolicyVersion() throws Exception {
        String json = shellOutput("run-as " + PACKAGE + " cat no_backup/firewall/firewall.json");
        return new JSONObject(json).optInt("version", 1);
    }

    private void screenshot(String name) {
        device.waitForIdle();
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        assertTrue("The emulator should save the " + name + " screen",
            device.takeScreenshot(new File(context.getFilesDir(), "destination-" + name + ".png")));
    }

    @Test public void appliesFirstRuleInBlockedOnlyOnExistingVpn() throws Exception {
        assertTrue("The direct probe must echo before enabling protection", connects(DIRECT));
        shell(LAUNCH);
        click("Activity");
        click("Activity Settings");
        click(By.res("activity-record-allowed"));
        assertNotNull("Allowed capture can be turned off",
            find("Blocked only. Firewall and network changes are still recorded."));
        saveActivitySettings();
        click("Firewall");
        activate("Turn On");
        assertTrue("The app without a rule should reach the VPN-only echo server", connects(PERMITTED));

        click("Add Rule");
        enterText(FIXTURE_PACKAGE);
        openFixtureRuleEditor();
        assertFalse("The app must begin without a saved rule",
            device.hasObject(By.res("app-rule-remove").pkg(PACKAGE)));
        clickVisibleRuleControl(By.text("Block Everything").pkg(PACKAGE), "Block Everything");
        var context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        var manager = context.getSystemService(ConnectivityManager.class);
        try (var existing = new Socket()) {
            existing.connect(new InetSocketAddress(PERMITTED, 8765), 6_000);
            existing.setSoTimeout(6_000);
            assertTrue("The connection must carry traffic before saving the rule", echoes(existing));
            withoutDirectPath(manager, () -> {
                clickRuleSave();
                click("Firewall");
                assertTrue("Saving the first rule should return to Firewall", awaitFirewallScreen());
            });
            assertFalse("The new rule must stop the established connection", echoes(existing));
        }
        assertEquals("The first restriction must be saved", "block", savedFixtureMode());
        assertFalse("The new rule must also block new connections", connects(PERMITTED));
        click("Activity");
        click("Allowed");
        assertNotNull("Blocked Only must leave allowed traffic out of Activity", find("No matching Activity."));
        click("Blocked");
        assertFixtureBlockRecorded();
        click("Changes");
        assertNotNull("Blocked Only must still record rule changes", find("Rules changed"));
        click("Firewall");
        click("Turn Off");
        assertNotNull("The fixture VPN should stop at the end of the test", find("Protection off"));
    }

    private static boolean echoes(Socket socket) {
        try {
            socket.getOutputStream().write('p');
            return socket.getInputStream().read() == 'p';
        } catch (IOException denied) {
            return false;
        }
    }

    @Test public void filtersVisibleNamesAtOneAddress() throws Exception {
        shell(LAUNCH);
        activate("Turn On");
        probeSite(UNLISTED_NAME, false);
        probeSite(LISTED_NAME, true);

        click("Activity");
        click("Allowed");
        assertNotNull("Activity should show the allowed hostname", find(LISTED_NAME));
        click("Blocked");
        assertNotNull("Activity should show the blocked hostname", find(UNLISTED_NAME));
        awaitSiteActivity();
    }

    private static void probeSite(String name, boolean allowed) throws Exception {
        // Generate a normal visible ClientHello and send it without resolving the name.
        var tls = SSLContext.getDefault().createSSLEngine(name, 443);
        tls.setUseClientMode(true);
        var parameters = tls.getSSLParameters();
        parameters.setServerNames(Collections.singletonList(new SNIHostName(name)));
        tls.setSSLParameters(parameters);
        tls.beginHandshake();
        var packet = ByteBuffer.allocate(tls.getSession().getPacketBufferSize());
        assertEquals(SSLEngineResult.Status.OK, tls.wrap(ByteBuffer.allocate(0), packet).getStatus());
        assertTrue("The TLS engine should produce the ClientHello", packet.position() > 5);
        byte[] hello = new byte[packet.position()];
        packet.flip();
        packet.get(hello);

        try (var socket = new Socket()) {
            socket.connect(new InetSocketAddress(LAN, 443), 6_000);
            socket.setSoTimeout(6_000);
            socket.getOutputStream().write(hello);
            var input = new DataInputStream(socket.getInputStream());
            if (allowed) {
                byte[] reply = new byte[hello.length];
                input.readFully(reply);
                assertArrayEquals("The listed ClientHello should reach the echo server unchanged", hello, reply);
            } else {
                try {
                    assertEquals("The unlisted ClientHello should not get an upstream reply", -1, input.read());
                } catch (SocketException | SocketTimeoutException expected) {
                    // The Activity and upstream counter assertions also require a policy denial.
                }
            }
        }
    }

    private void awaitSiteActivity() throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 30_000;
        do {
            String activity = shellOutput("run-as " + PACKAGE
                + " cat no_backup/firewall/firewall-activity.json");
            if (!activity.trim().isEmpty()) {
                var entries = new JSONArray(activity);
                boolean allowed = false;
                boolean blocked = false;
                for (int i = 0; i < entries.length(); i++) {
                    var entry = entries.getJSONObject(i);
                    if (!FIXTURE_PACKAGE.equals(entry.optString("app")) || !LAN.equals(entry.optString("destination"))) {
                        continue;
                    }
                    allowed |= "allowed".equals(entry.optString("kind")) && LISTED_NAME.equals(entry.optString("domain"));
                    blocked |= "blocked".equals(entry.optString("kind")) && UNLISTED_NAME.equals(entry.optString("domain"))
                        && "sites".equals(entry.optString("reason"));
                }
                if (allowed && blocked) return;
            }
            SystemClock.sleep(500);
        } while (SystemClock.elapsedRealtime() < deadline);
        throw new AssertionError("Activity should record the real app and common address for both site decisions");
    }

    @Test public void filtersRestartsAndRecoversFromVpnTakeover() throws Exception {
        assertTrue("The direct probe must echo before enabling protection", connects(DIRECT));
        shell(LAUNCH);
        click("Add Rule");
        // Searching by package keeps the EditText value distinct from the row label.
        enterText(FIXTURE_PACKAGE);
        openFixtureRuleEditor();
        BySelector onlyTheseSites = By.text("Only These Sites").pkg(PACKAGE);
        scrollTo(onlyTheseSites);
        click(onlyTheseSites);
        enterText(PERMITTED);
        clickRuleSave();
        click("Firewall");
        activate("Turn On");
        assertTrue("The allowed destination should echo through Palladium", connects(PERMITTED));
        assertFalse("The unlisted destination should be blocked", connects(UNLISTED));
        click("Activity");
        click("Allowed");
        assertNotNull("Activity should identify the allowed destination", find(PERMITTED));
        click("Blocked");
        assertNotNull("Activity should identify the unlisted destination", find(UNLISTED));

        click("Firewall");
        openFixtureRuleEditor();
        assertEquals("The fixture app must start with its saved site rule", "limit", savedFixtureMode());
        clickVisibleRuleControl(By.text("Block Everything").pkg(PACKAGE), "Block Everything");
        clickRuleSave();
        assertTrue("Saving the rule should return to Palladium's Firewall screen", awaitFirewallScreen());
        assertEquals("The fixture app must have its saved block rule", "block", savedFixtureMode());
        assertFalse("The updated rule should block the previously allowed destination", connects(PERMITTED));
        click("Activity");
        click("Blocked");
        assertFixtureBlockRecorded();

        shell("am force-stop " + PACKAGE);
        shell(LAUNCH);
        activate("Turn On");
        assertFalse("The saved block rule should still apply after restarting", connects(PERMITTED));
        click("Activity");
        click("Blocked");
        assertNotNull("The restarted firewall should record the blocked destination", find(PERMITTED));
        click("Firewall");

        var instrumentation = InstrumentationRegistry.getInstrumentation();
        Context context = instrumentation.getTargetContext();
        context.startActivity(new Intent(context, TakeoverActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        acceptTakeoverConsent();
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        Network competing = awaitCompetingVpn(manager);
        assertNotNull("The competing VPN should establish a real interface", competing);

        shell(LAUNCH);
        assertNotNull("Palladium should explain the takeover",
            find("Another VPN took over or Android revoked access"));
        assertTrue("Opening Palladium should leave the competing VPN active until the user takes it back",
            hasAddress(manager, competing, FixtureVpn.ADDRESS));
        activate("Take Back VPN");
        assertFalse("The block rule should apply again after taking back the VPN", connects(PERMITTED));

        click("Activity");
        click("Activity Settings");
        click(By.res("activity-record-allowed"));
        assertNotNull("Allowed capture can be turned off", find("Blocked only. Firewall and network changes are still recorded."));
        Network tunnel = saveBlockedOnlyWithoutBypass(manager);
        click("Activity Settings");
        assertNotNull("Blocked only should remain selected after saving",
            find("Blocked only. Firewall and network changes are still recorded."));
        click("Cancel");
        click("Firewall");
        openFixtureRuleEditor();
        removeFixtureRule();
        assertTrue("After rule removal the app should reach the echo server through Palladium",
            connects(PERMITTED));
        assertFalse("The app without a rule should still have no direct path", connects(DIRECT));
        // Android 10 may report an underlying network as the default. Check the
        // original VPN directly, then confirm the app still reaches the VPN-only echo.
        assertTrue("Removing the last rule must retain the original VPN interface " + tunnel
                + " (reported default: " + manager.getActiveNetwork() + ")",
            hasAddress(manager, tunnel, PALLADIUM_VPN));
        assertTrue("The original VPN should still carry unbound traffic after the direct-path check",
            connects(PERMITTED));
        assertNotNull("Palladium should remain active", find("Protection active"));

        click("Activity");
        click("Clear Activity");
        click("Clear");
        assertNotNull("Clear should remove the activity history", find("No matching Activity."));
    }

    private void activate(String button) {
        click(button);
        BySelector consent = By.res("android:id/button1").pkg("com.android.vpndialogs");
        BySelector active = By.text("Protection active").pkg(PACKAGE);
        assertTrue("Android should request consent or show active protection",
            Boolean.TRUE.equals(device.wait(current -> current.hasObject(consent) || current.hasObject(active), 30_000)));
        UiObject2 accept = device.findObject(consent);
        if (accept != null) accept.click();
        assertNotNull("Palladium should report an active VPN", device.wait(Until.findObject(active), 30_000));
    }

    private Network saveBlockedOnlyWithoutBypass(ConnectivityManager manager) throws Exception {
        Network original = withoutDirectPath(manager, this::saveActivitySettings);
        assertFalse("Changing Activity capture must preserve the block rule", connects(PERMITTED));
        return original;
    }

    private void saveActivitySettings() {
        click("Save");
        assertTrue("Activity settings should finish saving",
            Boolean.TRUE.equals(device.wait(Until.gone(By.text("Save")), 15_000)));
    }

    private Network withoutDirectPath(ConnectivityManager manager, Runnable change) throws Exception {
        Network original = awaitPalladium(manager);
        assertNotNull("The fixture app should start on the Palladium VPN", original);
        var finished = new AtomicBoolean();
        var probing = new CountDownLatch(1);
        var executor = Executors.newSingleThreadExecutor();
        try {
            var bypassed = executor.submit(() -> {
                do {
                    boolean connected = connects(DIRECT, 250);
                    probing.countDown();
                    if (connected) return true;
                } while (!finished.get());
                return false;
            });
            assertTrue("The direct-path probe should start before saving", probing.await(5, TimeUnit.SECONDS));
            change.run();
            assertEquals("Saving must keep the same VPN active", original, awaitPalladium(manager));
            assertFalse("The fixture app must not reach the direct echo server", connects(DIRECT));
            finished.set(true);
            assertFalse("Saving must not give the fixture app a direct path",
                bypassed.get(5, TimeUnit.SECONDS));
            return original;
        } finally {
            finished.set(true);
            executor.shutdownNow();
        }
    }

    private Network awaitPalladium(ConnectivityManager manager) {
        long deadline = SystemClock.elapsedRealtime() + 15_000;
        do {
            Network current = manager.getActiveNetwork();
            if (hasAddress(manager, current, PALLADIUM_VPN)) {
                return current;
            }
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < deadline);
        return null;
    }

    @SuppressWarnings("deprecation") // The Android 10 fixture looks up the VPN even when it is not the default.
    private Network awaitCompetingVpn(ConnectivityManager manager) {
        long deadline = SystemClock.elapsedRealtime() + 30_000;
        do {
            for (Network network : manager.getAllNetworks()) {
                NetworkCapabilities capabilities = manager.getNetworkCapabilities(network);
                if (capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        && hasAddress(manager, network, FixtureVpn.ADDRESS)) {
                    return network;
                }
            }
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < deadline);
        return null;
    }

    private boolean hasAddress(ConnectivityManager manager, Network current, String expected) {
        LinkProperties properties = current == null ? null : manager.getLinkProperties(current);
        return properties != null && properties.getInterfaceName() != null
            && properties.getLinkAddresses().stream().map(LinkAddress::getAddress)
            .anyMatch(address -> expected.equals(address.getHostAddress()));
    }

    private void acceptTakeoverConsent() {
        String dialogs = "com.android.vpndialogs";
        BySelector prompt = By.res(dialogs, "warning").pkg(dialogs).textStartsWith(FIXTURE);
        BySelector approval = By.res("android:id/button1").pkg(dialogs).clickable(true).enabled(true);
        UiObject2 accept = device.wait(current -> current.hasObject(prompt) ? current.findObject(approval) : null,
            15_000);
        assertNotNull("Android should show the competing fixture VPN consent prompt", accept);
        accept.click();
    }

    private void clickRuleSave() {
        scrollTo(By.text("Save Rule"));
        click("Save Rule");
    }

    private void enterText(String value) {
        BySelector editor = By.clazz(EDIT_TEXT).pkg(PACKAGE);
        UiObject2 field = device.wait(Until.findObject(editor), 3_000);
        if (field == null) {
            scrollTo(editor);
            field = device.wait(Until.findObject(editor), 15_000);
        }
        assertNotNull("The app text field should be visible", field);
        field.setText(value);
        assertTrue("The app should accept the text",
            Boolean.TRUE.equals(device.wait(Until.hasObject(By.clazz(EDIT_TEXT).pkg(PACKAGE).textContains(value)), 15_000)));
        dismissKeyboard();
    }

    private void dismissKeyboard() {
        var keyboard = By.Window.type(AccessibilityWindowInfo.TYPE_INPUT_METHOD);
        if (device.hasWindow(keyboard)) {
            device.pressBack();
            assertTrue("The keyboard should close",
                Boolean.TRUE.equals(device.wait(current -> !current.hasWindow(keyboard), 5_000)));
        }
    }

    private void openFixtureRuleEditor() {
        // The instrumentation APK can share the fixture's label. AppRow displays
        // the package ID, optionally followed by the saved mode.
        Pattern appId = Pattern.compile("^" + Pattern.quote(FIXTURE_PACKAGE) + "(?: · .+)?$");
        BySelector row = By.text(appId).clazz("android.widget.TextView").pkg(PACKAGE);
        BySelector back = By.text("Back").pkg(PACKAGE);
        BySelector editorApp = By.text(FIXTURE_PACKAGE).pkg(PACKAGE);
        // Search puts apps above Activity. A layout update can leave those rows
        // above the visible area after filtering, so search toward the top.
        boolean fromSearch = device.hasObject(By.clazz(EDIT_TEXT).pkg(PACKAGE).text(FIXTURE_PACKAGE));
        Direction direction = fromSearch ? Direction.UP : Direction.DOWN;
        for (int attempt = 0; attempt < 3; attempt++) {
            scrollTo(row, direction);
            try {
                click(row);
            } catch (StaleObjectException changed) {
                // The asynchronous app list may have been laid out again. Find a fresh row.
            }
            if (Boolean.TRUE.equals(device.wait(current -> current.hasObject(back)
                    && current.hasObject(editorApp), 5_000))) {
                return;
            }
            if (device.hasObject(back)) break;
        }
        assertTrue("The rule editor must be open for " + FIXTURE_PACKAGE,
            device.hasObject(back) && device.hasObject(editorApp));
    }

    private void removeFixtureRule() throws IOException, JSONException {
        assertEquals("The fixture app must still have its saved block rule", "block", savedFixtureMode());
        dismissKeyboard();
        clickVisibleRuleControl(By.res("app-rule-remove").pkg(PACKAGE).clickable(true).enabled(true), "Remove Rule");
        assertTrue("Removing the rule should return to Palladium's Firewall screen", awaitFirewallScreen());
        assertNull("The saved rules must no longer contain the fixture app", savedFixtureMode());
    }

    private boolean awaitFirewallScreen() {
        return Boolean.TRUE.equals(device.wait(current -> PACKAGE.equals(current.getCurrentPackageName())
            && current.hasObject(By.text("Add Rule").pkg(PACKAGE))
            && !current.hasObject(By.text("Back").pkg(PACKAGE)), 15_000));
    }

    private void assertFixtureBlockRecorded() {
        BySelector appBlock = By.pkg(PACKAGE)
            .hasChild(By.text(PERMITTED))
            .hasChild(By.textStartsWith(FIXTURE + " · App blocked"));
        for (int retry = 0; retry < 2; retry++) {
            if (device.wait(Until.findObject(appBlock), 2_500) != null) return;
            // Palladium can deny a connection before Android reports its owner.
            // Probe with a fresh socket and fail if any attempt reaches the echo server.
            assertFalse("Each fresh connection should still be blocked", connects(PERMITTED));
        }
        assertNotNull("Activity should identify " + PERMITTED + " as blocked by the fixture app rule",
            device.wait(Until.findObject(appBlock), 15_000));
    }

    private void clickVisibleRuleControl(BySelector selector, String label) {
        int inset = Math.round(24 * InstrumentationRegistry.getInstrumentation()
            .getTargetContext().getResources().getDisplayMetrics().density);
        for (int attempt = 0; attempt < 5; attempt++) {
            try {
                UiObject2 button = device.wait(Until.findObject(selector), 1_000);
                if (button != null && !button.isClickable()) button = button.getParent();
                if (button != null && button.isClickable() && button.isEnabled()
                        && fullyVisible(button, inset)) {
                    // Use the button action so the system navigation bar cannot receive the tap.
                    if (button.getAccessibilityNodeInfo().performAction(AccessibilityNodeInfo.ACTION_CLICK)) return;
                }
                UiObject2 page = device.findObject(By.scrollable(true).pkg(PACKAGE));
                if (page == null) break;
                if (!page.getAccessibilityNodeInfo().performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)) {
                    page.setGestureMargin(inset);
                    page.scroll(Direction.DOWN, 0.5f);
                }
                device.waitForIdle(1_000);
            } catch (StaleObjectException changed) {
                // Reacquire the action after the editor moves.
            }
        }
        throw new AssertionError("The fully visible " + label + " control should accept its click");
    }

    private boolean fullyVisible(UiObject2 control, int inset) {
        var bounds = new Rect();
        control.getAccessibilityNodeInfo().getBoundsInScreen(bounds);
        return !bounds.isEmpty() && bounds.equals(control.getVisibleBounds())
            && bounds.centerY() >= inset && bounds.centerY() <= device.getDisplayHeight() - inset;
    }

    private static String savedFixtureMode() throws IOException, JSONException {
        // This instrumentation runs against a debuggable build in a disposable emulator.
        String json = shellOutput("run-as " + PACKAGE + " cat no_backup/firewall/firewall.json");
        var apps = new JSONObject(json).getJSONArray("apps");
        for (int i = 0; i < apps.length(); i++) {
            var rule = apps.getJSONObject(i);
            if (FIXTURE_PACKAGE.equals(rule.getString("app"))) return rule.getString("mode");
        }
        return null;
    }

    private void scrollTo(BySelector selector) {
        scrollTo(selector, Direction.DOWN);
    }

    private void scrollTo(BySelector selector, Direction direction) {
        for (int attempt = 0; attempt < 4 && !device.hasObject(selector); attempt++) {
            UiObject2 content = device.findObject(By.scrollable(true).pkg(PACKAGE));
            try {
                if (content != null) {
                    if (!content.scroll(direction, 0.65f)) break;
                } else {
                    int x = device.getDisplayWidth() / 2;
                    int h = device.getDisplayHeight();
                    int top = h / 3;
                    int bottom = h * 3 / 4;
                    if (direction == Direction.UP) device.swipe(x, top, x, bottom, 20);
                    else device.swipe(x, bottom, x, top, 20);
                }
            } catch (StaleObjectException changed) {
                // The next pass finds the current scroll container.
            }
        }
    }

    private UiObject2 find(String label) {
        return device.wait(Until.findObject(By.text(label)), 15_000);
    }

    private void click(String label) {
        click(By.text(label));
    }

    private void click(BySelector selector) {
        UiObject2 control = device.wait(Until.findObject(selector), 15_000);
        assertNotNull("Expected a visible control matching " + selector, control);
        control.click();
    }

    private static void shell(String command) throws IOException {
        shellOutput(command);
    }

    private static String shellOutput(String command) throws IOException {
        var automation = InstrumentationRegistry.getInstrumentation().getUiAutomation();
        try (InputStream output = new ParcelFileDescriptor.AutoCloseInputStream(automation.executeShellCommand(command))) {
            byte[] buffer = new byte[1024];
            var result = new ByteArrayOutputStream();
            for (int length; (length = output.read(buffer)) != -1;) {
                if (result.size() + length > 32_768) throw new IOException("Fixture shell response is too large");
                result.write(buffer, 0, length);
            }
            return new String(result.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static boolean connects(String destination) {
        return connects(destination, 6_000);
    }

    private static boolean connects(String destination, int timeout) {
        return TrafficProbe.connects(destination, timeout);
    }
}
