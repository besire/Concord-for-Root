package io.github.besire.concord;

public final class BridgeTest {
    public static void main(String[] args) {
        String id = "0123456789abcdef0123456789abcdef";
        String append = "append " + id + " ";
        for (String cmd : new String[]{"status", "start", "stop", "choose " + id, "unwatch " + id,
                "rule-file " + id, append + "QQ==", append + "+/8=", append + "A".repeat(32768)})
            assert Bridge.allowed(Bridge.PREFIX + cmd) : cmd;
        for (String cmd : new String[]{"uninstall", "watch " + id, "status\nid", "status;id",
                "status ", "start >file", "choose", "choose ../" + id, "choose " + id + "0",
                "unwatch " + id + " id", append + "$(id)", append + "ab", append + "AA=A",
                append + "A".repeat(32772)})
            assert !Bridge.allowed(Bridge.PREFIX + cmd) : cmd;
        assert !Bridge.allowed("sh /data/local/tmp/bridge.sh start");
        assert !Bridge.allowed("id");
    }
}
