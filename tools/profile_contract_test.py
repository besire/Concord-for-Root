"""Frozen alpha.4 file, revision, migration and live group contracts."""

from hashlib import sha256

from ctl_fixture import LOOPBACK, controller, core_pid, encode, file_snapshot, offline
from smoke import legacy_fixture, nodes

# Synthetic inputs only. Digests come from f21707d, with a deterministic
# installation secret. Comparing parsed YAML would miss a broken .next commit.
INLINE = """base: &local {type: socks5, port: 31001, server: 127.0.0.1}
proxies:
  - {<<: *local, name: "yes", udp: true}
  - {<<: *local, name: '02', port: 31002}
proxy-groups:
  - {name: "入口/一 & 二", proxies: [AI, Google, DIRECT], type: select}
  - {name: Google, type: select, proxies: ['02'], include-all: true, hidden: true}
  - {name: AI, type: select, proxies: ["yes", '02']}
rules:
  - DOMAIN,example.test,Google
  - MATCH,入口/一 & 二
"""
ENTRY = "入口/一 & 二"
HASH = "0b2aacd5151ef355a065cc52189100412930ddcc65dfa6c5cf22da3ce4f70bd2"
REVISION = "56ccae9616357cc32bf96b8e8e2371450a63104225c98f73924ce987900b8ba8"
CUSTOM = [
    {"type": "DST-PORT", "value": "00053", "target": ENTRY},
    {"type": "DOMAIN", "value": "LOCAL.test", "target": "AI", "disabled": True},
]
EDITED = "238fa3bf812e5db4915fe74e1cfc83fa69493368f364d5d0aa7642026424bc1e"
EFFECTIVE = "87f66183af66cfbfa2cddd915591e3e7985f3fc68105831026ddb541470464f3"
TUNED = "17b1caacc6e94867893acb6225d99b6f0809da09c5a543cfa8bfbd512292e0dd"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def seed(ctl):
    # Preserve the frozen byte contract for explicit legacy engine preferences.
    ctl("preferences", {"engine": {"sniff": False, "override": False}})
    ctl.write("secret", "a" * 64)
    status = ctl("import", INLINE)
    key = status["active"]
    item = {
        "ID": key,
        "Name": "本地配置",
        "Entry": ENTRY,
        "Default": ENTRY,
        "Nodes": 2,
        "Hash": HASH,
        "Updated": status["profiles"][0]["updated"],
        "Sample": False,
    }
    raw = encode({"Active": key, "Items": [item]}).replace(b"&", b"\\u0026")
    assert (ctl.home / "profiles.json").read_bytes() == raw
    version = ctl.home / f"profile-{HASH}.yaml"
    assert digest(version) == digest(ctl.home / "active.yaml") == HASH
    assert ctl("rules", None) == {
        "count": 2,
        "hits": 2,
        "id": key,
        "name": "本地配置",
        "custom": None,
        "revision": REVISION,
        "targets": ["DIRECT", "REJECT", ENTRY, "Google", "AI"],
        "rules": [
            {"index": 1, "line": "DOMAIN,example.test,Google"},
            {"index": 2, "line": "MATCH," + ENTRY},
        ],
    }
    return key


def transactions(ctl):
    key = seed(ctl)
    home = ctl.home
    active, index = home / "active.yaml", home / "profiles.json"
    original = index.read_bytes()
    edit = {"id": key, "revision": REVISION, "custom": CUSTOM}
    ctl("override", {**edit, "custom": None}, error="请确认本地规则")
    ctl("override", {**edit, "extra": 0}, error="请确认本地规则")
    assert ctl("override", edit)["rollback"]
    assert digest(active) == EFFECTIVE
    assert ctl("rules", {})["revision"] == EDITED
    assert ctl("rules", {})["custom"] == CUSTOM
    before = file_snapshot(active)
    ctl("override", edit, error="配置已变化，请重新打开分流规则")
    assert file_snapshot(active) == before
    edited = index.read_bytes()
    assert ctl.read("profiles.json")["Back"]["Hash"] == HASH
    assert "Rules" not in ctl.read("profiles.json")["Back"]
    assert b"\\u0026" in edited and b'"disabled":false' not in edited
    assert ctl("mode", "direct")["mode"] == "direct"
    tuned = ctl(
        "preferences", {"engine": {"level": "info", "sniff": True, "idle": 31}}
    )["settings"]
    assert digest(active) == TUNED and digest(home / f"profile-{HASH}.yaml") == HASH
    settings = home / "settings.json"
    saved = settings.read_bytes()
    candidate = active.read_bytes()
    for match in (False, True):
        # Both intents survive a crash. The settings must be recovered before
        # re-encoding the proposed profile with the user's mode and local rules.
        settings.unlink(missing_ok=True)
        index.write_bytes(original)
        ctl.write("settings.next", {"Digest": TUNED, "Next": tuned})
        ctl.write("profiles.next", edited)
        active.write_bytes(candidate if match else candidate + b"\n")
        result = ctl("status")
        assert (
            not (home / "settings.next").exists()
            and not (home / "profiles.next").exists()
        )
        assert index.read_bytes() == (edited if match else original)
        assert settings.exists() == match
        if match:
            assert settings.read_bytes() == saved and result["settings"] == tuned
        assert result["profiles"][0]["overrides"] == (2 if match else 0)
        assert ctl("status") == result

    # A valid settings intent does not authorize committing a byte-different index.
    ctl.write("profiles.next", original)
    ctl("status")
    assert index.read_bytes() == edited and not (home / "profiles.next").exists()
    for path, message in [
        ("settings.next", "待提交设置损坏"),
        ("profiles.next", "待提交配置索引损坏"),
    ]:
        ctl.write(path, b"{")
        ctl("status", error=message)
        assert (home / path).read_bytes() == b"{" and index.read_bytes() == edited
        (home / path).unlink()
    version = home / f"profile-{HASH}.yaml"
    content = version.read_bytes()
    ctl.write("profiles.next", edited)
    version.write_bytes(content + b"\n")
    ctl("status", error="配置副本损坏或丢失")
    assert (home / "profiles.next").exists() and active.read_bytes() == candidate
    version.write_bytes(content)
    assert ctl("status")["mode"] == "direct"
    assert not (home / "profiles.next").exists()
    assert ctl("rollback")["profiles"][0]["overrides"] == 0
    assert ctl("rules", {})["revision"] == REVISION
    assert ctl("rollback")["mode"] == "direct" and digest(active) == TUNED
    for name in (
        "secret",
        "profiles.json",
        "active.yaml",
        "settings.json",
        version.name,
    ):
        assert (home / name).stat().st_mode & 0o777 == 0o600
    print(
        "PASS immutable YAML, null/custom revisions, paired journals, corruption and rollback"
    )


def interrupted_rename(ctl):
    # Inject the directory only after validation has started. No production
    # test hook is needed, and validation still runs the pinned real binary.
    core = ctl.root / "concord"
    core.rename(ctl.root / "actual")
    core.write_text("""#!/bin/sh
set -eu
test "$1" = -t || exit 2
case "$4" in
  preview.yaml) ;;
  candidate.yaml) mkdir profiles.json ;;
  *) exit 2 ;;
esac
exec "${0%/*}/actual" "$@"
""")
    core.chmod(0o700)
    ctl("import", nodes, error="配置已应用，索引待恢复，请刷新状态")
    active = file_snapshot(ctl.home / "active.yaml")
    pending = (ctl.home / "profiles.next").read_bytes()
    key = ctl.read("profiles.next")["Active"]
    (ctl.home / "profiles.json").rmdir()
    assert ctl("status")["active"] == key
    assert (ctl.home / "profiles.json").read_bytes() == pending
    assert not (ctl.home / "profiles.next").exists()
    assert file_snapshot(ctl.home / "active.yaml") == active
    print(
        "PASS successful activation followed by failed index rename and exact recovery"
    )


def live_groups(ctl):
    seed(ctl)
    ctl("access", LOOPBACK)
    state = ctl("start")
    assert state["entry"] == ENTRY and state["outbound"] == "yes"
    original = core_pid(ctl.home)
    groups = ctl("groups")
    assert groups["order"] == [ENTRY, "Google", "AI", "GLOBAL"]
    assert groups["groups"]["Google"] == {
        "all": ["02", "yes"],
        "name": "Google",
        "now": "02",
        "type": "Selector",
        "hidden": True,
    }
    assert groups["groups"]["GLOBAL"]["all"] == [
        ENTRY,
        "Google",
        "AI",
        "yes",
        "02",
        "DIRECT",
    ]
    assert (
        ctl("choose", {"GROUP": ENTRY, "NAME": "Google", "extra": True})["outbound"]
        == "02"
    )
    ctl("choose", {"group": ENTRY, "name": "02"}, error="节点不在此组中")
    ctl("unfix", ENTRY, error="此策略组不支持恢复自动选择")
    assert ctl("reload")["outbound"] == "02" and core_pid(ctl.home) == original
    assert ctl("mode", "global")["entry"] == "GLOBAL"
    hidden = (
        nodes
        + "proxy-groups: [{name: Only, type: select, proxies: [A,B], hidden: true}]\n"
    )
    assert ctl("import", hidden)["hasVisibleGroups"]
    assert not ctl("mode", "rule")["hasVisibleGroups"]
    explicit = nodes + "proxy-groups: [{name: GLOBAL, type: select, proxies: [B,A]}]\n"
    assert ctl("import", explicit)["hasVisibleGroups"]
    assert ctl("groups")["order"] == ["GLOBAL"]
    collision = nodes.replace("name: A", "name: PROXY").replace(
        "name: B", "name: PROXY_"
    )
    ctl("import", collision)
    assert ctl("groups")["order"] == ["PROXY__", "GLOBAL"]
    ctl("import", nodes)
    assert ctl("groups")["order"] == ["PROXY", "GLOBAL"]
    assert core_pid(ctl.home) == original
    ctl("stop")
    print(
        "PASS real nested and escaped groups, hidden and explicit GLOBAL, default-name collisions"
    )


def almost_legacy(ctl):
    old = legacy_fixture(ctl.home)
    active = ctl.home / "active.yaml"
    (ctl.home / "enabled").unlink()
    # The old generated names alone are not authority to rewrite user policies.
    old["rules"][0], old["rules"][1] = old["rules"][1], old["rules"][0]
    raw = encode(old)
    active.write_bytes(raw)
    assert ctl("status")["access"] == LOOPBACK
    after = ctl("mode", "global")
    assert after["access"] == LOOPBACK and after["configured"]
    version = ctl.home / f"profile-{sha256(raw).hexdigest()}.yaml"
    assert version.read_bytes() == raw
    assert not (ctl.home / "legacy-original.yaml").exists()
    assert ctl("rules", {})["targets"] == ["DIRECT", "REJECT", "PROXY", "AI", "Google"]
    assert ctl("status") == after
    print(
        "PASS one reordered legacy rule preserves the original custom groups and loopback"
    )


def legacy_resume(ctl):
    legacy_fixture(ctl.home)
    old = (ctl.home / "active.yaml").read_bytes()
    ctl.write("legacy-original.yaml", old)
    saved = file_snapshot(ctl.home / "legacy-original.yaml")
    ctl.write("access.json", LOOPBACK)
    assert ctl("boot")["access"] == LOOPBACK
    assert ctl("groups")["order"] == ["PROXY", "GLOBAL"]
    key = ctl("status")["active"]
    before = core_pid(ctl.home)
    assert ctl("boot")["active"] == key and core_pid(ctl.home) == before
    assert file_snapshot(ctl.home / "legacy-original.yaml") == saved
    ctl("stop")
    print(
        "PASS interrupted legacy adoption resumes with a byte-identical, untouched backup"
    )


def library_limit(ctl):
    def profile(port):
        return nodes.replace("31001", str(port))

    ids = [ctl("import", profile(port))["active"] for port in range(32000, 32032)]
    assert len(set(ids)) == 32
    active = file_snapshot(ctl.home / "active.yaml")
    ctl("import", profile(32032), error="配置过多，请先移除不用的配置")
    ctl("remove", {"id": ids[-1]}, error="请先切换至其他配置")
    assert file_snapshot(ctl.home / "active.yaml") == active
    assert ctl("import", profile(32000))["active"] == ids[0]
    assert (
        ctl("edit", {"id": ids[-1], "name": " 保留 ", "extra": True})["profiles"][-1][
            "name"
        ]
        == "保留"
    )
    assert ctl("rollback")["active"] == ids[-1]
    assert not ctl("remove", {"id": ids[0]})["rollback"]
    ctl("rollback", error="无上一版配置")
    assert len(list(ctl.home.glob("profile-*.yaml"))) == 31
    print(
        "PASS 32 profiles, duplicate activation at capacity, rename/back-reference and pruning"
    )


def main():
    for case in (
        transactions,
        interrupted_rename,
        live_groups,
        almost_legacy,
        legacy_resume,
        library_limit,
    ):
        with controller() as ctl:
            case(ctl)


if __name__ == "__main__":
    offline(main)
