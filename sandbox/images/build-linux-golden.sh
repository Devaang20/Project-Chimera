#!/usr/bin/env bash
# CHIMERA Linux Golden Image Builder (Ubuntu 24.04 LTS)
# Creates a "lived-in" read-only qcow2 base image with chimera-linux-agent + auditd
# preinstalled, >2 CPUs, >20 GB virtual disk, realistic hostname/docs, and snapshot `clean`.
set -euo pipefail

IMAGE_DIR="${IMAGE_DIR:-/var/lib/chimera/images}"
BASE_CLOUD_IMG="${BASE_CLOUD_IMG:-ubuntu-24.04-server-cloudimg-amd64.img}"
GOLDEN_IMG="${IMAGE_DIR}/chimera-linux-golden.qcow2"
AGENT_BIN="${AGENT_BIN:-../rust/target/release/linux-agent}"

mkdir -p "${IMAGE_DIR}"

if [[ ! -f "${AGENT_BIN}" ]]; then
  echo "ERROR: Build linux-agent first: (cd sandbox/rust && cargo build --release -p linux-agent)" >&2
  exit 1
fi

if [[ ! -f "${IMAGE_DIR}/${BASE_CLOUD_IMG}" ]]; then
  echo "Downloading Ubuntu 24.04 cloud image..."
  curl -fsSL -o "${IMAGE_DIR}/${BASE_CLOUD_IMG}" \
    "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
fi

TMP_STAGE="$(mktemp -d)"
trap 'rm -rf "${TMP_STAGE}"' EXIT

cat <<'EOF' > "${TMP_STAGE}/onboarding_checklist.md"
# Team Onboarding
- VPN setup
- Email
EOF

cat <<'EOF' > "${TMP_STAGE}/.bash_history"
ls -la
cd Documents
cat Q4_Budget_2026.txt
ping -c 1 10.13.37.1
EOF

cat <<'EOF' > "${TMP_STAGE}/chimera.rules"
-a always,exit -F arch=b64 -S execve,connect,ptrace -k chimera
-a always,exit -F arch=b64 -S mprotect -F a2&4 -k chimera
-w /sys/devices/virtual/dmi/id/product_name -p r -k chimera_evasion
-w /sys/devices/virtual/dmi/id/sys_vendor -p r -k chimera_evasion
EOF

cat <<'EOF' > "${TMP_STAGE}/chimera-agent.service"
[Unit]
Description=CHIMERA Sandbox Agent
After=auditd.service

[Service]
ExecStart=/usr/local/bin/chimera-linux-agent --job-id idle --virtio-dev /dev/virtio-ports/org.chimera.agent.0
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
EOF

: > "${TMP_STAGE}/cloud-init.disabled"

cat <<'EOF' > "${TMP_STAGE}/01-chimera.yaml"
network:
  version: 2
  ethernets:
    all-en:
      match:
        name: "en*"
      dhcp4: true
EOF

mkdir -p "${TMP_STAGE}/debs"
(
  cd "${TMP_STAGE}/debs"
  apt-get download auditd libauparse0t64 libaudit1 libaudit-common 2>/dev/null || apt-get download auditd libauparse0t64
)

echo "Creating 20G golden qcow2 image..."
rm -f "${GOLDEN_IMG}"
cp "${IMAGE_DIR}/${BASE_CLOUD_IMG}" "${GOLDEN_IMG}"
qemu-img resize "${GOLDEN_IMG}" 20G

echo "Customizing image with virt-customize (realistic lived-in artifacts + agent + auditd)..."
virt-customize --no-network -a "${GOLDEN_IMG}" \
  --hostname "workstation-finance-04" \
  --copy-in "${TMP_STAGE}/debs:/tmp/" \
  --run-command "dpkg -i /tmp/debs/*.deb && rm -rf /tmp/debs && sed -i 's/^freq = .*/freq = 1/; s/^flush = .*/flush = NONE/' /etc/audit/auditd.conf" \
  --run-command "useradd -m -s /bin/bash analyst || true" \
  --mkdir /home/analyst/Documents \
  --mkdir /home/analyst/Downloads \
  --write "/home/analyst/Documents/Q4_Budget_2026.txt:Quarterly summary notes for finance review." \
  --copy-in "${TMP_STAGE}/onboarding_checklist.md:/home/analyst/Documents/" \
  --copy-in "${TMP_STAGE}/.bash_history:/home/analyst/" \
  --run-command "chown -R analyst:analyst /home/analyst" \
  --copy-in "${AGENT_BIN}:/usr/local/bin/" \
  --run-command "if [ -f /usr/local/bin/linux-agent ]; then mv /usr/local/bin/linux-agent /usr/local/bin/chimera-linux-agent; fi && chmod 0755 /usr/local/bin/chimera-linux-agent" \
  --mkdir /etc/audit/rules.d \
  --copy-in "${TMP_STAGE}/chimera.rules:/etc/audit/rules.d/" \
  --copy-in "${TMP_STAGE}/chimera-agent.service:/etc/systemd/system/" \
  --mkdir /etc/cloud \
  --copy-in "${TMP_STAGE}/cloud-init.disabled:/etc/cloud/" \
  --mkdir /etc/netplan \
  --copy-in "${TMP_STAGE}/01-chimera.yaml:/etc/netplan/" \
  --run-command "chmod 0600 /etc/netplan/01-chimera.yaml && rm -f /etc/netplan/50-cloud-init.yaml" \
  --run-command "systemctl enable auditd chimera-agent"

echo "Marking golden image read-only and creating internal snapshot 'clean'..."
qemu-img snapshot -c clean "${GOLDEN_IMG}"
chmod 0444 "${GOLDEN_IMG}"

echo "Done. Golden image ready at ${GOLDEN_IMG} (snapshot: clean)."
echo "Every analysis run MUST create an ephemeral overlay: qemu-img create -f qcow2 -b ${GOLDEN_IMG} -F qcow2 <overlay.qcow2>"
