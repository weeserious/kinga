#!/bin/sh
set -eu
cd "$(dirname "$0")"

apt-get install -y ipset
install -d -m 0755 -o 65532 -g 65532 /var/lib/kinga
install -d -m 0755 /etc/kinga
[ -f /etc/kinga/allow ] || install -m 0644 /dev/null /etc/kinga/allow
install -m 0755 kinga-blocklist /usr/local/sbin/kinga-blocklist
install -m 0644 kinga-blocklist.service kinga-blocklist.path kinga-blocklist.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now kinga-blocklist.path kinga-blocklist.timer
systemctl start kinga-blocklist.service
systemctl --no-pager status kinga-blocklist.service | tail -n 3
