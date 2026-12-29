package io.github.atb00ker.palladium.fixture;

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
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.BySelector;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.Until;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public final class VpnProbe {
    private static final String PACKAGE = "io.github.atb00ker.palladium";
    private static final String LAUNCH = "am start -W -n " + PACKAGE + "/.MainActivity";
    private static final String PERMITTED = "198.51.100.41";
    private static final String UNLISTED = "198.51.100.42";
    private static final String FIXTURE = "Palladium Emulator Fixture";
    private final UiDevice device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation());

    @Test public void filtersRestartsAndRecoversFromVpnTakeover() throws IOException {
        shell(LAUNCH);
        click("Add Rule");
        UiObject2 search = device.wait(Until.findObject(By.clazz("android.widget.EditText")), 15_000);
        assertNotNull("The app search field should be visible", search);
        search.setText(FIXTURE);
        click(By.textStartsWith(FIXTURE));
        click("Only These Sites");
        UiObject2 destinations = device.wait(Until.findObject(By.clazz("android.widget.EditText")), 15_000);
        assertNotNull("The destinations field should be visible", destinations);
        destinations.click();
        destinations.setText(PERMITTED);
        device.pressBack();
        clickRuleSave();
        click("Firewall");
        activate("Turn On");
        assertTrue("The allowed destination should echo through Palladium", connects(PERMITTED));
        assertFalse("The unlisted destination should be blocked", connects(UNLISTED));
        click("Activity");
        assertNotNull("Activity should identify the unlisted destination", find(UNLISTED));

        click("Firewall");
        BySelector fixture = By.textStartsWith(FIXTURE);
        scrollTo(fixture);
        click(fixture);
        click("Block Everything");
        clickRuleSave();
        assertFalse("The updated rule should block the previously allowed destination", connects(PERMITTED));
        click("Activity");
        assertNotNull("Activity should identify the destination blocked by the new rule", find(PERMITTED));

        shell("am force-stop " + PACKAGE);
        shell(LAUNCH);
        activate("Turn On");
        assertFalse("The saved block rule should still apply after restarting", connects(PERMITTED));
        click("Activity");
        assertNotNull("The restarted firewall should record the blocked destination", find(PERMITTED));
        click("Firewall");

        var instrumentation = InstrumentationRegistry.getInstrumentation();
        Context context = instrumentation.getTargetContext();
        context.startActivity(new Intent(context, TakeoverActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        acceptConsent();
        assertTrue("Android should grant the competing VPN consent", VpnService.prepare(context) == null);
        ConnectivityManager manager = context.getSystemService(ConnectivityManager.class);
        long deadline = SystemClock.elapsedRealtime() + 15_000;
        while (!fixtureIsActive(manager) && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(200);
        }
        assertTrue("The competing VPN should establish a real interface", fixtureIsActive(manager));

        shell(LAUNCH);
        assertNotNull("Palladium should explain the takeover",
            find("Another VPN took over or Android revoked access"));
        activate("Take Back VPN");
        assertFalse("The block rule should apply again after taking back the VPN", connects(PERMITTED));
    }

    private void activate(String button) {
        click(button);
        acceptConsent();
        assertNotNull("Palladium should report an active VPN", find("Protection active"));
    }

    private boolean fixtureIsActive(ConnectivityManager manager) {
        Network current = manager.getActiveNetwork();
        LinkProperties properties = current == null ? null : manager.getLinkProperties(current);
        return properties != null && properties.getLinkAddresses().stream().map(LinkAddress::getAddress)
            .anyMatch(address -> "198.19.0.2".equals(address.getHostAddress()));
    }

    private void acceptConsent() {
        UiObject2 accept = device.wait(Until.findObject(By.res("android:id/button1")), 5_000);
        if (accept != null) accept.click();
    }

    private void clickRuleSave() {
        scrollTo(By.text("Save Rule"));
        click("Save Rule");
    }

    private void scrollTo(BySelector selector) {
        if (!device.hasObject(selector)) {
            int x = device.getDisplayWidth() / 2;
            int h = device.getDisplayHeight();
            device.swipe(x, h * 3 / 4, x, h / 3, 20);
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
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(destination, 8765), 6_000);
            socket.setSoTimeout(6_000);
            socket.getOutputStream().write("ping".getBytes(StandardCharsets.US_ASCII));
            return socket.getInputStream().read() == 'p';
        } catch (IOException ignored) {
            return false;
        }
    }
}
