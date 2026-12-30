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

    @Override public void onStartListening() {
        worker.execute(() -> refresh(false));
    }

    @Override public void onClick() {
        unlockAndRun(() -> worker.execute(() -> refresh(true)));
    }

    private static JSONObject run(String action) throws IOException, InterruptedException, JSONException {
        return new JSONObject(new String(Bridge.read(Bridge.root(Bridge.PREFIX + action)), UTF_8));
    }

    private void refresh(boolean toggle) {
        Tile tile = getQsTile();
        if (tile == null) return;
        try {
            boolean running = run("status").getBoolean("running");
            String message = "";
            if (toggle) {
                JSONObject next = run(running ? "stop" : "start");
                Panel.tileChanged();
                message = next.optString("error");
                if (message.isEmpty()) running = next.getBoolean("running");
            }
            tile.setState(running ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
            if (Build.VERSION.SDK_INT >= 29)
                tile.setSubtitle(message.isEmpty() ? (running ? "运行中" : "已停止") : message);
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
