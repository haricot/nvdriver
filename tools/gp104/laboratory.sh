#!/usr/bin/env bash
# ASUS GX501VIK only. Run prepare as the repository owner. No reset or unbind.
set -Eeuo pipefail
export LC_ALL=C
umask 077
script=$(realpath -- "$0")
cd -- "$(dirname "$script")/../.."
mode=${1:-}
bdf=0000:01:00.0
pci=/sys/bus/pci/devices/$bdf
state=target/gp104-laboratory
fail() { printf 'STOP %s\n' "$*" >&2; exit 1; }

if [[ $mode == decode ]]; then
    (( EUID != 0 )) || fail "Decode a saved kernel.log on stdin without sudo"
    exec cargo run --quiet -p nv-rs-core --example gp104_protections
fi
if [[ $mode == prepare ]]; then
    (( EUID != 0 )) || fail "Run prepare unprivileged"
    head=$(git rev-parse --verify HEAD)
    git diff --quiet HEAD -- tools/gp104 || fail "Commit Laboratory tools before preparing"
    mkdir -p "$state"
    exec 8>"$state/prepare.lock"
    flock -n 8 || fail "Concurrent preparation"
    build=$(mktemp -d "$state/build-XXXXXX")
    # Compile a pristine snapshot, never pick up stale objects, patches or
    # untracked sources. The previous receipt is invalid until completion.
    : > "$state/receipt"
    git clone --quiet --no-hardlinks --no-checkout . "$build"
    (
        cd "$build"
        git checkout --quiet --detach "$head"
        export KERNEL_OUTPUT
        KERNEL_OUTPUT="/usr/lib/modules/$(uname -r)/build"
        python3 -B -m unittest discover -s tools/gp104
        if [[ -n ${NV_RS_580_BINARY:-} ]]; then
            "${REA_PYTHON:-python3}" tools/check_gpu_acr_wpr_region_binary.py --chip-hal 0x1f
            NV_RS_ACR_WPR_REGION_ORACLE=target/gp104-memory/original-acr-wpr-region.txt \
                cargo test -p nv-rs-core --lib gpu::acr_wpr_region:: -- --include-ignored
        fi
        bash tools/validate_all.sh --offline | tee target-validation.log
        cargo test -p nv-rs-core --test gp104_first_open_inputs --test gp104_secure_staging -- --include-ignored
        ko=kernel-open/nvidia_rs.ko
        [[ $(modinfo -F name "$ko") == nvidia_rs ]]
        modinfo -F parm "$ko" | grep '^gp104_display_handoff:'
        read -r release _ < <(modinfo -F vermagic "$ko")
        [[ $release == "$(uname -r)" ]]
        python3 - "$ko" <<'PY'
import hashlib, json, pathlib, sys
gate = json.loads(pathlib.Path("reports/kernel-module-codegen-validation.json").read_text())
digest = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()
if not (gate["passed"] and gate["module_checks_run"] and gate["ibt_gate_enforced"]
        and gate["module_sha256"] == digest):
    sys.exit("Missing IBT or module identity proof")
PY
        install -m 0600 "$ko" ../nvidia_rs.ko
        sha256sum ../nvidia_rs.ko
    )
    read -r digest _ < <(sha256sum "$state/nvidia_rs.ko")
    printf '%s %s %s\n' "$head" "$(uname -r)" "$digest" > "$state/receipt"
    cat "$state/receipt"
    exit 0
fi
[[ $mode == handoff || $mode == inventory ]] || fail "Usage: $0 prepare|handoff|inventory|decode"
if (( EUID != 0 )); then
    [[ -n ${SSH_CONNECTION:-} ]] || fail "Use a separate SSH client. The local console will disappear."
    read -r peer _ _ _ <<< "$SSH_CONNECTION"
    [[ -n $peer && $peer != 127.* && $peer != ::1 && $peer != ::ffff:127.* ]] || fail "Loopback SSH"
    git diff --quiet HEAD -- tools/gp104 || fail "Laboratory tools changed"
    exec sudo /usr/bin/bash "$script" "$mode" "$(git rev-parse --verify HEAD)"
fi
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ -n ${SUDO_USER:-} && $# == 2 ]] || fail "Start from an unprivileged SSH session"
# Require a live sshd ancestor as well as a non-loopback client at invocation.
parent=$PPID
while (( parent > 1 )); do
    case $(<"/proc/$parent/comm") in sshd|sshd-session|sshd-auth) break;; esac
    parent=$(awk '/^PPid:/{print $2}' "/proc/$parent/status")
done
(( parent > 1 )) || fail "No independent SSH session"
read -r head release digest < "$state/receipt"
[[ $head =~ ^[0-9a-f]{40}$ && $head == "$2" && $release == "$(uname -r)" &&
   $digest =~ ^[0-9a-f]{64}$ ]] || fail "Stale receipt. Run prepare."
health() {
    local taint tasks
    taint=$(cat /proc/sys/kernel/tainted)
    (( (taint & 128) == 0 )) || fail "Kernel oops"
    tasks=$(ps -eo stat=,comm=)
    if awk '$1 ~ /^D/ && $2 ~ /^(nvidia|nv_open_q|nv_rs)/ {bad=1} END{exit !bad}' <<<"$tasks"; then
        fail "Driver task in D state"
    fi
}
health
read -ra args < /proc/cmdline
lab=false
blacklists=,
for arg in "${args[@]}"; do
    case $arg in
        systemd.unit=multi-user.target) lab=true ;;
        module_blacklist=*) blacklists+=${arg#*=}, ;;
    esac
done
"$lab" || fail "Boot the NVDRIVER Laboratory text entry"
systemctl is-active --quiet multi-user.target || fail "Text mode not ready"
if systemctl is-active --quiet graphical.target display-manager.service; then fail "Graphics active"; fi
for m in nvidia nvidia_drm nvidia_uvm nvidia_modeset nvidia_peermem nouveau; do
    [[ $blacklists == *",$m,"* && ! -d /sys/module/$m ]] || fail "Driver loaded or not blacklisted $m"
done
for pair in vendor:0x10de device:0x1be0 subsystem_vendor:0x1043 subsystem_device:0x1bf0; do
    [[ $(<"$pci/${pair%:*}") == "${pair#*:}" ]] || fail "PCI identity mismatch"
done
[[ ! -L $pci/driver && ! -d /sys/module/nvidia_rs && -L $pci/iommu_group ]] || fail "Binding or IOMMU"
[[ $(</proc/sys/kernel/modules_disabled) == 0 ]] || fail "Modules disabled"
boot=$(</proc/sys/kernel/random/boot_id)
dir="/var/log/nvdriver-gp104/$boot"
mkdir -p "$dir"
exec 9>"$dir/session.lock"
flock -n 9 || fail "Concurrent attempt"
for prior in "$dir"/*.attempt; do [[ ! -e $prior ]] || fail "Already attempted this boot"; done
out=$(mktemp -d "$dir/handoff-XXXXXX")
exec > >(tee -a "$out/session.log") 2>&1
printf 'REPORT=%s\nBOOT=%s BDF=%s KERNEL=%s HEAD=%s MODULE_SHA256=%s\n' "$out" "$boot" "$bdf" "$release" "$head" "$digest"
for tool in journalctl insmod timeout udevadm python3 objcopy cmp; do command -v "$tool" >/dev/null; done
ko="$out/nvidia_rs.ko"
install -m 0600 "$state/nvidia_rs.ko" "$ko"
printf '%s  %s\n' "$digest" "$ko" | sha256sum -c -
[[ $(modinfo -F name "$ko") == nvidia_rs ]] || fail "Module name"
read -r vermagic _ < <(modinfo -F vermagic "$ko")
[[ $vermagic == "$release" ]] || fail "Vermagic"
modinfo -F parm "$ko" | grep '^gp104_display_handoff:'
objcopy --dump-section .note.gnu.build-id="$out/build-id" "$ko" "$out/elf-copy"
[[ -s $out/build-id ]] || fail "No ELF build ID"
snapshot() {
    local fb
    cat /proc/iomem > "$out/$1.iomem"
    cat "$pci/resource" > "$out/$1.resource"
    for fb in /sys/class/graphics/fb[0-9]*; do
        [[ -e $fb ]] || continue
        printf '%s %s %s\n' "$fb" "$(<"$fb/name")" "$(realpath -e "$fb/device")"
    done > "$out/$1.fb"
    find -H "$pci" -mindepth 1 -maxdepth 1 -name 'simple-framebuffer.*' -print > "$out/$1.platform"
    cat "$out/$1.fb"
}
snapshot before
cp /proc/cmdline "$out/cmdline"
cp "$state/receipt" "$out/receipt"
journalctl -k -b -o cat --no-pager -g 'framebuffer|simpledrm|0000:01:00.0' > "$out/boot-display.log"
python3 -B tools/gp104/resources.py "$out" before
cursor=$(journalctl -k -b -n1 --show-cursor --no-pager | sed -n 's/^-- cursor: //p')
[[ -n $cursor ]] || fail "Kernel journal unavailable"
capture() {
    journalctl --sync || return 1
    journalctl -k -b --after-cursor="$cursor" -o cat --no-pager > "$out/kernel.log"
}
finish() {
    rc=$?
    set +e
    kill "$watch" 2>/dev/null
    wait "$watch" 2>/dev/null
    capture || rc=1
    python3 -B tools/gp104/report.py "$out" "$mode" | tee "$out/verdict" || rc=1
    printf 'LAB_EXIT=%d REPORT=%s\n' "$rc" "$out"
    sync -f "$out" || rc=1
    exit "$rc"
}
stdbuf -oL journalctl -k -b --after-cursor="$cursor" --follow -o short-monotonic > "$out/follow.log" &
watch=$!
trap finish EXIT
printf '%s %s %s\n' "$head" "$digest" "$mode" > "$dir/firmware.attempt"
echo BEFORE_INSMOD
sync -f "$out"
health
kill -0 "$watch"
timeout -k 2s 20s insmod "$ko" pci_target="$bdf" bringup=0 runtime_engines=1 \
    gp104_protection_diagnostic=1 gp104_display_handoff=1 gp104_cold_topology=0 \
    enable_resizable_bar=0 live_pci_irq=0 || fail "insmod failed or timed out"
health
udevadm settle --timeout=10
cmp "$out/build-id" /sys/module/nvidia_rs/notes/.note.gnu.build-id
for pair in "pci_target:$bdf" bringup:0 runtime_engines:Y gp104_display_handoff:Y \
    gp104_protection_diagnostic:Y gp104_cold_topology:N enable_resizable_bar:N live_pci_irq:N; do
    [[ $(<"/sys/module/nvidia_rs/parameters/${pair%:*}") == "${pair#*:}" ]] || fail "Parameter $pair"
done
echo verified > "$out/identity"
snapshot after
python3 -B tools/gp104/resources.py "$out" after
[[ $(realpath -e "$pci/driver") == /sys/bus/pci/drivers/nvidia_rs ]] || fail "Probe failed"
capture
python3 -B tools/gp104/report.py "$out" handoff > "$out/probe.verdict" || fail "Probe evidence incomplete or unexpected open"
[[ $mode == inventory ]] || exit 0
node=/dev/nvidia-rs-$bdf
[[ -c $node ]] || fail "Device node missing"
echo BEFORE_FIRST_OPEN
sync -f "$out"
health
timeout -k 2s 15s python3 - "$node" "$out/first-open.errno" <<'PY'
import os, sys
from pathlib import Path
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_CLOEXEC)
except OSError as exc:
    print(f"FIRST_OPEN_ERRNO={exc.errno}", flush=True)
    Path(sys.argv[2]).write_text(str(exc.errno) + "\n")
else:
    os.close(fd)
    sys.exit("Unexpected successful runtime open")
PY
health
