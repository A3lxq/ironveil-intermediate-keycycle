#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: compiles the same
# keycycled.c this box's own Docker build compiles, no Docker anywhere
# -- a direct translation of docker/entrypoint.sh. Idempotent.
#
# Flags are STATIC (same convention as every other VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py
# verbatim (scp'd in by provision.sh), so there's exactly one place
# the HMAC formula lives, not two.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="Cycle-Seed-7!"  # fixed/narrative -- same value keycycled's ADMIN command leaks (matches the Docker build exactly)

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Ironveil Systems KeyCycle service..."

echo "== Compiling keycycled =="
sudo gcc -O2 -o /opt/keycycled /tmp/keycycled.c -lssl -lcrypto
sudo strip /opt/keycycled

echo "== Binary-patching flag 2 into the compiled keycycled =="
sudo python3 - "$(flag 2)" <<'PYEOF'
import sys
real_flag = sys.argv[1].encode()
assert len(real_flag) == 15, f"flag must be exactly 15 bytes, got {len(real_flag)}"
placeholder = b"HLC{XXXXXXXXXX}"
with open("/opt/keycycled", "rb") as f:
    data = f.read()
assert placeholder in data, "placeholder not found in binary -- build changed?"
data = data.replace(placeholder, real_flag)
with open("/opt/keycycled", "wb") as f:
    f.write(data)
PYEOF
sudo chmod 755 /opt/keycycled

echo "== svc_keycycle account (also the SSH foothold) =="
sudo id -u svc_keycycle >/dev/null 2>&1 || sudo useradd -m -s /bin/bash svc_keycycle
echo "svc_keycycle:${SVC_PASSWORD}" | sudo chpasswd

echo "== svc_keycycle's home: SSH foothold (flag 6) + privesc hint (flag 7) =="
HOME_DIR="/home/svc_keycycle"
flag 6 | sudo tee "$HOME_DIR/user.txt" >/dev/null

sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
To-do:
- Stop seeding anything from time(NULL). Ops keeps saying "it's just
  a bootstrap value, it's fine" -- it is not fine.
- IT gave me passwordless sudo on 'find' ages ago so I can clean up
  rotation logs without bugging ops for root. Never got around to
  asking for anything narrower.

Flag 7: $(flag 7)
EOF
sudo chown -R svc_keycycle:svc_keycycle "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== A root-only log, reachable via the 'find' GTFOBins trick (flag 8) =="
sudo mkdir -p /var/log
sudo tee /var/log/keycycle_ops.log >/dev/null <<EOF
[ops] admin bootstrap value is still just the first rand() call, same as day one
[ops] svc_keycycle password unchanged since provisioning

Flag 8: $(flag 8)
EOF
sudo chown root:root /var/log/keycycle_ops.log
sudo chmod 600 /var/log/keycycle_ops.log

echo "== sudoers: svc_keycycle may run 'find' as root, no password =="
echo "svc_keycycle ALL=(ALL) NOPASSWD: /usr/bin/find" | sudo tee /etc/sudoers.d/svc_keycycle >/dev/null
sudo chmod 440 /etc/sudoers.d/svc_keycycle

echo "== Post-escalation checkpoint (flag 9) + final root flag (flag 10) =="
sudo mkdir -p /root
sudo tee /root/audit_notes.txt >/dev/null <<EOF
KeyCycle was flagged for the proprietary-crypto review the moment
Wren's engagement started. VaultToken's ECB problem turned out to be
the second-worst thing in this stack, not the only one.

Flag 9: $(flag 9)
EOF
sudo chmod 600 /root/audit_notes.txt

flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== systemd unit for keycycled =="
sudo tee /etc/systemd/system/keycycled.service >/dev/null <<EOF
[Unit]
Description=Ironveil KeyCycle daemon
After=network.target

[Service]
Environment=CTF_SECRET=${RELEASE_SECRET}
ExecStart=/opt/keycycled
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable keycycled
sudo systemctl restart keycycled

echo "== Enabling SSH password auth for svc_keycycle only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-svc-keycycle-password-auth.conf >/dev/null <<'EOF'
Match User svc_keycycle
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-svc-keycycle-password-auth.conf
sudo sshd -t

# Same sshd socket-activation gotcha confirmed elsewhere on this
# platform: kill any stray listener before restarting, or roughly half
# of new connections can be served by a stale process running an old
# sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."
