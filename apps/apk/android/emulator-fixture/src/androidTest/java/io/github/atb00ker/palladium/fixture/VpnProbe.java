package io.github.atb00ker.palladium.fixture;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.VpnService;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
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
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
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
        click("Block Everything");
        clickRuleSave();
        assertFalse("The updated rule should block the previously allowed destination", connects(PERMITTED));
        click("Activity");
        click("Blocked");
        assertNotNull("Activity should identify the destination blocked by the new rule", find(PERMITTED));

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
        acceptConsent();
        assertTrue("Android should grant the competing VPN consent", VpnService.prepare(context) == null);
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        long deadline = SystemClock.elapsedRealtime() + 15_000;
        while (!hasAddress(manager, "198.19.0.2") && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(200);
        }
        assertTrue("The competing VPN should establish a real interface", hasAddress(manager, "198.19.0.2"));

        shell(LAUNCH);
        assertNotNull("Palladium should explain the takeover",
            find("Another VPN took over or Android revoked access"));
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
        scrollTo(By.text("Remove Rule"));
        click("Remove Rule");
        assertTrue("Rule removal should finish",
            Boolean.TRUE.equals(device.wait(Until.gone(By.text("Remove Rule")), 15_000)));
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
        acceptConsent();
        assertNotNull("Palladium should report an active VPN", find("Protection active"));
    }

    private Network saveBlockedOnlyWithoutBypass(ConnectivityManager manager) throws Exception {
        Network original = awaitPalladium(manager);
        assertNotNull("The blocked app should start on the Palladium VPN", original);
        var finished = new AtomicBoolean();
        var probing = new CountDownLatch(1);
        var executor = Executors.newSingleThreadExecutor();
        try {
            var bypassed = executor.submit(() -> {
                probing.countDown();
                do {
                    if (connects(DIRECT, 250)) return true;
                } while (!finished.get());
                return false;
            });
            assertTrue("The direct-path probe should start before saving", probing.await(5, TimeUnit.SECONDS));
            click("Save");
            assertTrue("Activity settings should finish saving",
                Boolean.TRUE.equals(device.wait(Until.gone(By.text("Save")), 15_000)));
            assertEquals("Changing Activity capture must keep the same VPN active",
                original, awaitPalladium(manager));
            assertFalse("Changing Activity capture must preserve the block rule", connects(PERMITTED));
            assertFalse("The blocked app must not reach the direct echo server", connects(DIRECT));
            finished.set(true);
            assertFalse("Changing Activity capture must not give the blocked app a direct path",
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

    private boolean hasAddress(ConnectivityManager manager, String expected) {
        return hasAddress(manager, manager.getActiveNetwork(), expected);
    }

    private boolean hasAddress(ConnectivityManager manager, Network current, String expected) {
        LinkProperties properties = current == null ? null : manager.getLinkProperties(current);
        return properties != null && properties.getLinkAddresses().stream().map(LinkAddress::getAddress)
            .anyMatch(address -> expected.equals(address.getHostAddress()));
    }

    private void acceptConsent() {
        UiObject2 accept = device.wait(Until.findObject(By.res("android:id/button1")), 5_000);
        if (accept != null) accept.click();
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
        BySelector row = By.textStartsWith(FIXTURE).pkg(PACKAGE);
        BySelector back = By.text("Back").pkg(PACKAGE);
        BySelector editorApp = By.text(FIXTURE_PACKAGE).pkg(PACKAGE);
        for (int attempt = 0; attempt < 3; attempt++) {
            scrollTo(row);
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

    private void scrollTo(BySelector selector) {
        for (int attempt = 0; attempt < 4 && !device.hasObject(selector); attempt++) {
            UiObject2 content = device.findObject(By.scrollable(true).pkg(PACKAGE));
            try {
                if (content != null) {
                    if (!content.scroll(Direction.DOWN, 0.65f)) break;
                } else {
                    int x = device.getDisplayWidth() / 2;
                    int h = device.getDisplayHeight();
                    device.swipe(x, h * 3 / 4, x, h / 3, 20);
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
        var automation = InstrumentationRegistry.getInstrumentation().getUiAutomation();
        try (InputStream output = new ParcelFileDescriptor.AutoCloseInputStream(automation.executeShellCommand(command))) {
            byte[] buffer = new byte[1024];
            while (output.read(buffer) != -1) {
                // Wait for the command to exit before interacting with its result.
            }
        }
    }

    private static boolean connects(String destination) {
        return connects(destination, 6_000);
    }

    private static boolean connects(String destination, int timeout) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(destination, 8765), timeout);
            socket.setSoTimeout(timeout);
            socket.getOutputStream().write("ping".getBytes(StandardCharsets.US_ASCII));
            return socket.getInputStream().read() == 'p';
        } catch (IOException ignored) {
            return false;
        }
    }
}
