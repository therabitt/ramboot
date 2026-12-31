#!/usr/bin/env bash
set -euo pipefail

# Safe QEMU/OVMF smoke harness for testing ramboot in a UEFI VM.
# Includes persistent primary disk and a dedicated secondary disk for ISOs.

IMAGE="${1:-}"
RAM_MB="${RAM_MB:-4096}"
DISK_SIZE="${DISK_SIZE:-40G}"
ISO_DISK_SIZE="${ISO_DISK_SIZE:-60G}"

VM_DIR="${HOME}/ramboot-vm"
mkdir -p "$VM_DIR"

DISK_PATH="${DISK_PATH:-${VM_DIR}/ramboot-vm-disk.qcow2}"
ISO_DISK_PATH="${ISO_DISK_PATH:-${VM_DIR}/iso-storage.qcow2}"
VARS_COPY="${VARS_COPY:-${VM_DIR}/ramboot-OVMF_VARS.fd}"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
  echo "missing required tool: qemu-system-x86_64" >&2
  echo "install on Arch: sudo pacman -S qemu-desktop edk2-ovmf" >&2
  exit 1
fi

OVMF_CODE=""
OVMF_VARS=""
for pair in \
  "/usr/share/edk2/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd" \
  "/usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd" \
  "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd"; do
  c="${pair%%:*}"
  v="${pair##*:}"
  if [[ -f "$c" && -f "$v" ]]; then
    OVMF_CODE="$c"
    OVMF_VARS="$v"
    break
  fi
done

if [[ -z "$OVMF_CODE" || -z "$OVMF_VARS" ]]; then
  echo "missing OVMF firmware images (install edk2-ovmf)" >&2
  exit 1
fi

# Buat disk utama jika belum ada
if [[ ! -f "$DISK_PATH" ]]; then
  echo "Creating primary disk (${DISK_SIZE}) at ${DISK_PATH}..."
  qemu-img create -f qcow2 "$DISK_PATH" "$DISK_SIZE"
fi

# Buat disk kedua khusus ISO jika belum ada
if [[ ! -f "$ISO_DISK_PATH" ]]; then
  echo "Creating secondary ISO storage disk (${ISO_DISK_SIZE}) at ${ISO_DISK_PATH}..."
  qemu-img create -f qcow2 "$ISO_DISK_PATH" "$ISO_DISK_SIZE"
fi

if [[ ! -f "$VARS_COPY" || "${RESET_VARS:-0}" == "1" ]]; then
  cp -f "$OVMF_VARS" "$VARS_COPY"
fi

EXTRA_ARGS=()
if [[ -n "$IMAGE" ]]; then
  if [[ ! -f "$IMAGE" ]]; then
    echo "ISO not found: $IMAGE" >&2
    exit 1
  fi
  EXTRA_ARGS+=(-cdrom "$IMAGE" -boot d)
fi

echo "Launching UEFI VM (RAM=${RAM_MB} MiB)"
echo "  Primary Disk : ${DISK_PATH}"
echo "  ISO Storage  : ${ISO_DISK_PATH}"

exec qemu-system-x86_64 \
  -enable-kvm \
  -cpu host \
  -m "$RAM_MB" \
  -smp 4 \
  -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
  -drive "if=pflash,format=raw,file=${VARS_COPY}" \
  -drive "file=${DISK_PATH},format=qcow2,if=virtio" \
  -drive "file=${ISO_DISK_PATH},format=qcow2,if=virtio" \
  -nic user,model=virtio-net-pci \
  "${EXTRA_ARGS[@]}"
