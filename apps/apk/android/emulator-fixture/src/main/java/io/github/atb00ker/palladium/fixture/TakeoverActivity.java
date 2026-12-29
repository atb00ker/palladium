package io.github.atb00ker.palladium.fixture;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

public final class TakeoverActivity extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        Intent approval = VpnService.prepare(this);
        if (approval == null) startFixture();
        else startActivityForResult(approval, 1);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == 1 && result == RESULT_OK) startFixture();
    }

    private void startFixture() {
        startForegroundService(new Intent(this, FixtureVpn.class));
    }
}
