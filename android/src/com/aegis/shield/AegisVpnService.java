package com.aegis.shield;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

public final class AegisVpnService extends VpnService {
    static final String ACTION_STOP = "com.aegis.shield.STOP";
    private static final String CHANNEL = "aegis";
    private static final int NOTE = 7;

    private ParcelFileDescriptor tun;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopSelf();
            return START_NOT_STICKY;
        }
        startForeground(NOTE, note());
        if (tun == null) {
            Builder builder = new Builder();
            builder.setSession("Aegis");
            builder.setMtu(1280);
            builder.addAddress("10.73.0.2", 32);
            tun = builder.establish();
        }
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        stopSelf();
    }

    @Override
    public void onDestroy() {
        if (tun != null) {
            try {
                tun.close();
            } catch (Exception ignored) {
                // The interface is already gone.
            }
            tun = null;
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }

    private Notification note() {
        NotificationManager manager = getSystemService(NotificationManager.class);
        NotificationChannel channel = new NotificationChannel(CHANNEL, "Aegis", NotificationManager.IMPORTANCE_LOW);
        manager.createNotificationChannel(channel);
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pending = PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Aegis")
            .setContentText("VPN slot open. No default route, so other apps are not captured.")
            .setContentIntent(pending)
            .setOngoing(true)
            .build();
    }
}
