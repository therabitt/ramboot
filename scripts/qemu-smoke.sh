#!/usr/bin/env bash
set -euo pipefail

# Safe QEMU/OVMF smoke harness for testing ramboot in a disposable UEFI VM.
# Never modifies host partitions, ESP, or UEFI NVRAM.

IMAGE="${1:-}"
RAM_MB="${RAM_MB:-4096}"
DISK_PATH="${DISK_PATH:-/tmp/ramboot-vm-disk.qcow2}"
VARS_COPY="${VARS_COPY:-/tmp/ramboot-OVMF_VARS.fd}"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
  echo "missing required tool: qemu-system-x86_64" >&2
  echo "install on Arch: sudo pacman -S qemu-desktop edk2-ovmf" >&2
  exit 1
fi

OVMF_CODE=""
OVMF_VARS=""
for pair in \
  "/usr/share/edk2/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd" \
  "/usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd:/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd" \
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

if [[ ! -f "$DISK_PATH" ]]; then
  qemu-img create -f qcow2 "$DISK_PATH" 20G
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

echo "Launching disposable UEFI VM (RAM=${RAM_MB} MiB, disk=${DISK_PATH})"
exec qemu-system-x86_64 \
  -enable-kvm \
  -cpu host \
  -m "$RAM_MB" \
  -smp 4 \
  -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
  -drive "if=pflash,format=raw,file=${VARS_COPY}" \
  -drive "file=${DISK_PATH},format=qcow2,if=virtio" \
  -nic user,model=virtio-net-pci \
  "${EXTRA_ARGS[@]}"
