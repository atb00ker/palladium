package io.github.atb00ker.palladium.fixture;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.IOException;

public final class FixtureVpn extends VpnService {
    private ParcelFileDescriptor descriptor;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String channel = "fixture-vpn";
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(channel, "VPN fixture", NotificationManager.IMPORTANCE_LOW));
        startForeground(1, new Notification.Builder(this, channel)
            .setSmallIcon(android.R.drawable.stat_sys_warning).setContentTitle("VPN fixture").build());
        descriptor = new Builder().setSession("Emulator VPN fixture")
            .addAddress("198.19.0.2", 32).addRoute("198.19.0.255", 32).establish();
        return START_NOT_STICKY;
    }

    @Override public void onDestroy() {
        if (descriptor != null) {
            try {
                descriptor.close();
            } catch (IOException ignored) {
                // The emulator is disposable and the descriptor may already be revoked.
            }
        }
        super.onDestroy();
    }
}
