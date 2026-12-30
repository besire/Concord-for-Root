package io.github.besire.concord;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.regex.Pattern;

final class Bridge {
    static final String DIR = "/data/adb/modules/concord_root/";
    static final String SCRIPT = DIR + "bridge.sh";
    static final String PREFIX = "sh " + SCRIPT + " ";
    static final String ID = "[0-9a-f]{32}";
    private static final Pattern ARGS = Pattern.compile(
        "status|backup|sample|start|stop|rollback|probe|inspect|wifi-list|wifi-current|apps|groups"
        + "|connections|restart|reload|flush-dns|pause|resume|restore|history|clear-history|checks|log-tail"
        + "|(?:add|sync|activate|remove|fetch|import|access|discard|choose|unfix|mode|delay"
        + "|group-delay|preferences|restore-settings|edit|rules|rule-file|override|disconnect|unwatch) " + ID
        + "|append " + ID + " [A-Za-z0-9+/]{2,32768}={0,2}");

    static boolean allowed(String command) {
        if (command == null || !command.startsWith(PREFIX)) return false;
        String args = command.substring(PREFIX.length());
        return ARGS.matcher(args).matches()
            && (!args.startsWith("append ") || args.substring(args.lastIndexOf(' ') + 1).length() % 4 == 0);
    }

    static Process root(String command) throws IOException {
        return new ProcessBuilder("su", "-c", command).start();
    }

    static byte[] read(Process process) throws IOException, InterruptedException {
        try (InputStream in = process.getInputStream()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            process.waitFor();
            return out.toByteArray();
        }
    }
}
