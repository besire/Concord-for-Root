#!/usr/bin/env bash
# Ubuntu amd64. Verify the preloaded packages against the local APT index.
# Extract into the fixture cache without calling the package manager to install.
set -euo pipefail
root=${CFR_BUILD:-$HOME/.cache/concord-root}/net
mkdir -p "$root"
cd "$root"
for pkg in iptables libip4tc2 libip6tc2 libxtables12 libnfnetlink0 libnetfilter-conntrack3 libmnl0 libnftnl11;do
 info=$(apt-cache show "$pkg")
 sha=$(awk '/^SHA256: /{print $2;exit}' <<<"$info")
 [[ $sha =~ ^[0-9a-f]{64}$ ]]
 echo "$sha  $pkg.deb" | sha256sum -c -
 dpkg-deb -x "$pkg.deb" .
done
mkdir -p bin
ln -sf ../usr/sbin/xtables-legacy-multi bin/iptables
ln -sf ../usr/sbin/xtables-legacy-multi bin/iptables-restore
ln -sf ../usr/sbin/xtables-legacy-multi bin/iptables-save
