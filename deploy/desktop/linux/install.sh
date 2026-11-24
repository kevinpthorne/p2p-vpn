#!/bin/sh
set -eu
umask 077

[ "$(/usr/bin/id -u)" -eq 0 ] || { echo 'Run this trusted packaged installer with sudo.' >&2; exit 1; }
[ "$#" -eq 0 ] || { echo 'This installer accepts no executable or path arguments.' >&2; exit 1; }
package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
daemon="$package_dir/p2p-vpn"
if [ ! -f "$daemon" ]; then daemon="$package_dir/../../../p2p-vpn"; fi
for source in "$daemon" "$package_dir/p2p-vpn-client.service" "$package_dir/p2p-vpn-client-control" "$package_dir/com.p2pvpn.pkexec.policy"; do
    [ -f "$source" ] && [ ! -L "$source" ] || { echo "Missing or symlinked package file: $source" >&2; exit 1; }
done
[ -x /usr/bin/systemctl ] && [ -x /usr/bin/pkexec ] || { echo 'Install systemd and Polkit (pkexec) before installing the client service.' >&2; exit 1; }
[ -c /dev/net/tun ] || { echo 'The kernel TUN device /dev/net/tun is required (load the tun module first).' >&2; exit 1; }
echo 'Install only a package obtained through a trusted distribution channel; this installer does not claim a publisher signature for local builds.' >&2

secure_dir() {
    [ ! -L "$1" ] || { echo "Refusing symlink directory: $1" >&2; exit 1; }
    if [ ! -d "$1" ]; then /usr/bin/install -d -o root -g root -m 0755 "$1"; fi
    [ "$(/usr/bin/stat -c %u "$1")" -eq 0 ] || { echo "Directory must be root-owned: $1" >&2; exit 1; }
    permissions=$(/usr/bin/stat -c %a "$1")
    [ "$((0$permissions & 0022))" -eq 0 ] || { echo "Directory must not be group/world writable: $1" >&2; exit 1; }
}
secure_dir /usr/local
secure_dir /usr/local/libexec
secure_dir /etc/systemd/system
secure_dir /usr/share/polkit-1/actions
[ ! -L /var/lib/p2p-vpn ] || { echo 'Refusing symlink data root.' >&2; exit 1; }
if [ -d /var/lib/p2p-vpn ]; then secure_dir /var/lib/p2p-vpn; fi
/usr/bin/install -d -o root -g root -m 0700 /var/lib/p2p-vpn
for target in /usr/local/libexec/p2p-vpn /usr/local/libexec/p2p-vpn-client-control /etc/systemd/system/p2p-vpn-client.service /usr/share/polkit-1/actions/com.p2pvpn.pkexec.policy; do
    [ ! -L "$target" ] || { echo "Refusing symlink destination: $target" >&2; exit 1; }
done
# Stop sends SIGTERM; the daemon's shared Server.Stop owns VPN teardown.
/usr/bin/systemctl stop p2p-vpn-client.service 2>/dev/null || {
    if /usr/bin/systemctl cat p2p-vpn-client.service >/dev/null 2>&1; then exit 1; fi
}
stage=$(/usr/bin/mktemp -d /usr/local/libexec/.p2p-vpn-install.XXXXXX)
trap 'rm -rf "$stage"' EXIT HUP INT TERM
/usr/bin/install -o root -g root -m 0755 "$daemon" "$stage/p2p-vpn"
/usr/bin/install -o root -g root -m 0755 "$package_dir/p2p-vpn-client-control" "$stage/p2p-vpn-client-control"
/bin/mv -f "$stage/p2p-vpn" /usr/local/libexec/p2p-vpn
/bin/mv -f "$stage/p2p-vpn-client-control" /usr/local/libexec/p2p-vpn-client-control
/usr/bin/install -o root -g root -m 0644 "$package_dir/p2p-vpn-client.service" /etc/systemd/system/p2p-vpn-client.service
/usr/bin/install -o root -g root -m 0644 "$package_dir/com.p2pvpn.pkexec.policy" /usr/share/polkit-1/actions/com.p2pvpn.pkexec.policy
/usr/bin/systemctl daemon-reload
/usr/bin/systemctl enable --now p2p-vpn-client.service
echo 'Installed and started p2p-vpn-client.service on http://127.0.0.1:4040/.'
