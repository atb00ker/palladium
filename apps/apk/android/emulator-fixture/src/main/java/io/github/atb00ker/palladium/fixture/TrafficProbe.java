package io.github.atb00ker.palladium.fixture;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

public final class TrafficProbe extends BroadcastReceiver {
    static final int ECHO_ALLOWED = 20;
    static final int ECHO_BLOCKED = 21;
    private static final List<String> ADDRESSES = Arrays.asList("10.0.2.2", "10.0.2.222", "198.51.100.41", "198.51.100.42");

    @Override public void onReceive(Context context, Intent intent) {
        String address = intent.getStringExtra("address");
        if (address == null || !ADDRESSES.contains(address)) return;
        var result = goAsync();
        new Thread(() -> {
            try {
                result.setResultCode(connects(address, 4_000) ? ECHO_ALLOWED : ECHO_BLOCKED);
            } finally {
                result.finish();
            }
        }).start();
    }

    static boolean connects(String destination, int timeout) {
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
