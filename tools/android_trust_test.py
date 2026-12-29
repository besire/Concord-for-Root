"""Compare Android TLS trust sources in a disposable package installation."""

import json
from shutil import copyfile
from types import SimpleNamespace

from ctl_fixture import LOOPBACK
from isolate_fixture import in_chroot
from module_test import prepare, packaged_module
from subscription_cli_test import CERT_FAILED, TOKEN, endpoint


def check(d):
    _, send, _, _, home, _, env = prepare(d, packaged_module())
    with endpoint(SimpleNamespace(root=d)) as (server, base):
        system = "/system/etc/security/cacerts"
        user = "/data/misc/keychain/certs-added"

        # Only a verified connection can send the HTTP request. The local
        # endpoint refuses it so each case also tests the no-write path.
        def request(label, accepted, root=None, file=None, dirs=None):
            for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
                env.pop(name, None)
            if file is not None:
                env["SSL_CERT_FILE"] = file
            if dirs is not None:
                env["SSL_CERT_DIR"] = dirs
            if root:
                path = d / root.lstrip("/") / "cafecafe.0"
                path.parent.mkdir(parents=True, exist_ok=True)
                copyfile(d / "ca.pem", path)
            try:
                server.requests.clear()
                msg = send("fetch", base + "/denied?key=" + TOKEN, fail=True)
                assert not (home / "profiles.json").exists()
                assert not (home / "secret").exists()
                assert msg == {
                    "error": "订阅服务器返回 403" if accepted else CERT_FAILED
                }, label
                expected = [("/denied", "Clash.Meta")] if accepted else []
                assert server.requests == expected, label
            finally:
                if root:
                    path.unlink()

        request("empty", False)
        request("system", True, system)
        request("user", True, user)
        request("standalone APEX", False, "/apex/com.android.conscrypt/cacerts")
        request("regular CA directory", True, "/etc/ssl/certs")
        request("certificate file", True, file="/ca.pem")
        request("certificate directory list", True, "/trust", dirs="/empty:/trust")
        request("directory override", False, system, dirs="/empty")
        request("independent file override", True, system, file="/empty")
        request("independent directory override", True, file="/ca.pem", dirs="/empty")
        request("empty overrides", True, user, file="", dirs="")
        request("unrelated path", False, "/data/local/tmp")
        print("PASS 12 Android trust and rejection cases, errors and private state")

        # Test a successful import through the same bridge with the system CA.
        copyfile(d / "ca.pem", d / system.lstrip("/") / "cafecafe.0")
        server.requests.clear()
        send("access", json.dumps(LOOPBACK))
        state = send("fetch", base + "/profile?key=" + TOKEN)
        assert state["configured"] and state["profiles"][0]["remote"]
        assert state["profiles"][0]["quota"]["total"] == 567
        assert TOKEN not in json.dumps(state)
        assert server.requests == [("/profile", "Clash.Meta")]
        print("PASS Android trusted TLS import, quota and token redaction")


if __name__ == "__main__":
    in_chroot(check)
