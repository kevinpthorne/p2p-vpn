#!/bin/sh
set -eu
umask 077

[ "$(/usr/bin/id -u)" -eq 0 ] || { echo 'Run this trusted packaged installer with sudo.' >&2; exit 1; }
[ "$#" -eq 0 ] || { echo 'This installer accepts no executable or path arguments.' >&2; exit 1; }
package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
daemon="$package_dir/p2p-vpn"
if [ ! -f "$daemon" ]; then
    daemon="$package_dir/../../../p2p-vpn"
fi
[ -f "$daemon" ] && [ ! -L "$daemon" ] || { echo 'The packaged p2p-vpn daemon is missing or is a symlink.' >&2; exit 1; }
plist="$package_dir/com.p2pvpn.daemon.plist"
[ -f "$plist" ] && [ ! -L "$plist" ] || { echo 'The packaged launchd plist is missing or is a symlink.' >&2; exit 1; }
# Ad-hoc Go builds are not Developer ID releases. Validate an existing signature,
# but never describe an unsigned package as authenticated.
if /usr/bin/codesign -dv "$daemon" >/dev/null 2>&1; then
    /usr/bin/codesign --verify --strict "$daemon"
fi
echo 'Install only a package obtained through a trusted distribution channel; local/ad-hoc builds are not publisher-authenticated.' >&2

secure_dir() {
    [ ! -L "$1" ] || { echo "Refusing symlink directory: $1" >&2; exit 1; }
    if [ ! -d "$1" ]; then /usr/bin/install -d -o root -g wheel -m 0755 "$1"; fi
    [ "$(/usr/bin/stat -f %u "$1")" -eq 0 ] || { echo "Directory must be root-owned: $1" >&2; exit 1; }
    permissions=$(/usr/bin/stat -f %Lp "$1")
    [ "$((0$permissions & 0022))" -eq 0 ] || { echo "Directory must not be group/world writable: $1" >&2; exit 1; }
}
secure_dir /usr/local
secure_dir /usr/local/bin
secure_dir /Library/LaunchDaemons
[ ! -L '/Library/Application Support/p2p-vpn' ] || { echo 'Refusing symlink data root.' >&2; exit 1; }
if [ -d '/Library/Application Support/p2p-vpn' ]; then
    secure_dir '/Library/Application Support/p2p-vpn'
fi
/usr/bin/install -d -o root -g wheel -m 0700 '/Library/Application Support/p2p-vpn'
for target in /usr/local/bin/p2p-vpn /Library/LaunchDaemons/com.p2pvpn.daemon.plist; do
    [ ! -L "$target" ] || { echo "Refusing symlink destination: $target" >&2; exit 1; }
done
if /bin/launchctl print system/com.p2pvpn.daemon >/dev/null 2>&1; then
    /bin/launchctl bootout system/com.p2pvpn.daemon
fi
# Copy through private temporary files so upgrades never write through a link.
staged_daemon=$(/usr/bin/mktemp /usr/local/bin/.p2p-vpn.XXXXXX)
staged_plist=$(/usr/bin/mktemp /Library/LaunchDaemons/.p2p-vpn.XXXXXX)
trap 'rm -f "$staged_daemon" "$staged_plist"' EXIT HUP INT TERM
/usr/bin/install -o root -g wheel -m 0755 "$daemon" "$staged_daemon"
/usr/bin/install -o root -g wheel -m 0644 "$plist" "$staged_plist"
/bin/mv -f "$staged_daemon" /usr/local/bin/p2p-vpn
/bin/mv -f "$staged_plist" /Library/LaunchDaemons/com.p2pvpn.daemon.plist
/bin/launchctl bootstrap system /Library/LaunchDaemons/com.p2pvpn.daemon.plist
/bin/launchctl kickstart system/com.p2pvpn.daemon
echo 'Installed and started com.p2pvpn.daemon on http://127.0.0.1:4040/.'
