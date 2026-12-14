#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Cycle-Seed-7!"  # fixed/narrative -- same value keycycled's ADMIN command leaks, discoverable only via the time-seeded PRNG prediction

echo "[*] Initializing Ironveil Systems KeyCycle service..."

# --- Binary-patch flag 2 into the compiled keycycled, now that --------
# --- CTF_SECRET is actually known (it wasn't at image-build time) -----
python3 - "$(flag 2)" <<'PYEOF'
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
chmod 755 /opt/keycycled

# --- Linux account (also the SSH foothold) ------------------------------
if ! id svc_keycycle &>/dev/null; then
    useradd -m -s /bin/bash svc_keycycle
fi
echo "svc_keycycle:${SVC_PASSWORD}" | chpasswd

mkdir -p /run/sshd

# --- svc_keycycle's home: SSH foothold (flag 6) + privesc hint (flag 7) -
HOME_DIR="/home/svc_keycycle"
echo "$(flag 6)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
To-do:
- Stop seeding anything from time(NULL). Ops keeps saying "it's just
  a bootstrap value, it's fine" -- it is not fine.
- IT gave me passwordless sudo on 'find' ages ago so I can clean up
  rotation logs without bugging ops for root. Never got around to
  asking for anything narrower.

Flag 7: $(flag 7)
EOF
chown -R svc_keycycle:svc_keycycle "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'find' GTFOBins trick before --
# --- going for a full root shell (flag 8) -------------------------------
mkdir -p /var/log
cat << EOF > /var/log/keycycle_ops.log
[ops] admin bootstrap value is still just the first rand() call, same as day one
[ops] svc_keycycle password unchanged since provisioning

Flag 8: $(flag 8)
EOF
chown root:root /var/log/keycycle_ops.log
chmod 600 /var/log/keycycle_ops.log

# --- sudoers: svc_keycycle may run 'find' as root, no password ---------
cat << 'EOF' > /etc/sudoers.d/svc_keycycle
svc_keycycle ALL=(ALL) NOPASSWD: /usr/bin/find
EOF
chmod 440 /etc/sudoers.d/svc_keycycle

# --- Post-escalation checkpoint (flag 9) + final root flag (flag 10) --
mkdir -p /root
cat << EOF > /root/audit_notes.txt
KeyCycle was flagged for the proprietary-crypto review the moment
Wren's engagement started. VaultToken's ECB problem turned out to be
the second-worst thing in this stack, not the only one.

Flag 9: $(flag 9)
EOF
chmod 600 /root/audit_notes.txt

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A

service ssh start
exec /opt/keycycled
