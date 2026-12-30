package io.github.besire.concord;

import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class SwitchTile extends TileService {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private volatile boolean switching;

    @Override public void onStartListening() {
        worker.execute(() -> refresh(false));
    }

    @Override public void onClick() {
        unlockAndRun(() -> {
            if (switching || worker.isShutdown()) return;
            switching = true;
            worker.execute(() -> {
                refresh(true);
                switching = false;
            });
        });
    }

    private static JSONObject run(String action) throws IOException, InterruptedException, JSONException {
        return new JSONObject(new String(Bridge.read(Bridge.root(Bridge.PREFIX + action)), UTF_8));
    }

    private void refresh(boolean toggle) {
        Tile tile = getQsTile();
        if (tile == null) return;
        try {
            JSONObject status = run("status");
            String message = "";
            if (toggle) {
                JSONObject next = run(status.getBoolean("running") ? "stop" : "start");
                Panel.tileChanged();
                message = next.optString("error");
                if (message.isEmpty()) status = next;
            }
            boolean running = status.getBoolean("running");
            tile.setState(running ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
            if (Build.VERSION.SDK_INT >= 29) {
                if (message.isEmpty()) {
                    JSONObject protection = status.optJSONObject("protection");
                    if (status.optBoolean("recovering")) message = "恢复中";
                    else if (protection != null && protection.optBoolean("blocked")) message = "阻断中";
                    else if (status.optBoolean("paused")) message = "已暂停接管";
                    else message = running ? "运行中" : "已停止";
                }
                tile.setSubtitle(message);
            }
        } catch (IOException | InterruptedException | JSONException e) {
            tile.setState(Tile.STATE_UNAVAILABLE);
            if (Build.VERSION.SDK_INT >= 29) tile.setSubtitle("请检查模块和 Root 权限");
        }
        tile.updateTile();
    }

    @Override public void onDestroy() {
        worker.shutdown();
        super.onDestroy();
    }
}
