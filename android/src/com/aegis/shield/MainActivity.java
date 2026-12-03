package com.aegis.shield;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

public final class MainActivity extends Activity {
    private static final int PREPARE = 1;
    private TextView status;
    private TextView detail;
    private boolean busy;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPadding(48, 72, 48, 48);
        column.setBackgroundColor(Color.parseColor("#0C1110"));

        TextView title = label("Aegis", 28, true, "#E7F2EC");
        TextView prime = label("Shield " + Shield.LABEL, 16, false, "#8AA399");
        status = label("Not connected", 20, true, "#E7F2EC");
        detail = label(
            "This build can ask Android for the VPN slot. It does not install a default route, so other apps keep their own sockets. There is no exit server to encrypt them toward.",
            15,
            false,
            "#8AA399"
        );
        Button connect = button("Open VPN slot");
        Button test = button("Run ML-KEM-1024 self-test");
        connect.setOnClickListener(v -> prepare());
        test.setOnClickListener(v -> selfTest());

        column.addView(title);
        column.addView(prime);
        column.addView(gap());
        column.addView(status);
        column.addView(gap());
        column.addView(detail);
        column.addView(gap());
        column.addView(connect);
        column.addView(gap());
        column.addView(test);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(column);
        setContentView(scroll);
    }

    private void prepare() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 2);
        }
        Intent consent = VpnService.prepare(this);
        if (consent == null) {
            startService(new Intent(this, AegisVpnService.class));
            status.setText("VPN slot open");
            return;
        }
        startActivityForResult(consent, PREPARE);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != PREPARE) return;
        if (result != RESULT_OK) {
            status.setText("VPN consent declined");
            return;
        }
        startService(new Intent(this, AegisVpnService.class));
        status.setText("VPN slot open");
    }

    private void selfTest() {
        if (busy) return;
        busy = true;
        status.setText("Running");
        new Thread(() -> {
            String line;
            try {
                line = SessionSelfTest.run();
            } catch (Exception err) {
                line = err.getMessage() == null ? "Self-test failed." : err.getMessage();
            }
            String shown = line;
            runOnUiThread(() -> {
                busy = false;
                status.setText("Self-test finished");
                detail.setText(shown);
            });
        }).start();
    }

    private TextView label(String text, int sp, boolean strong, String color) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(sp);
        view.setTextColor(Color.parseColor(color));
        if (strong) view.setTypeface(Typeface.DEFAULT_BOLD);
        return view;
    }

    private Button button(String text) {
        Button view = new Button(this);
        view.setText(text);
        view.setAllCaps(false);
        view.setTextColor(Color.parseColor("#06281C"));
        view.setBackgroundColor(Color.parseColor("#3DDC97"));
        return view;
    }

    private View gap() {
        View view = new View(this);
        view.setLayoutParams(new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 28));
        view.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return view;
    }
}
