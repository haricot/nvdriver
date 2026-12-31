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
    # A package update can remove the running kernel's headers before
    # the next boot. Select one installed target for both Kbuild and EDU.
    # The live path still compares the receipt with the running kernel.
    target_release=$(uname -r)
    if [[ -n ${KERNEL_UNAME:-} && $KERNEL_UNAME != "$target_release" ]]; then
        [[ ${2:-} == --offline && $KERNEL_UNAME =~ ^[[:alnum:]][[:alnum:]_.+-]*$ ]] ||
            fail "A different installed kernel requires prepare --offline and a release name"
        target_release=$KERNEL_UNAME
        export NV_RS_VMLINUZ="/usr/lib/modules/$target_release/vmlinuz"
        [[ -s $NV_RS_VMLINUZ && -r $NV_RS_VMLINUZ ]] || fail "Missing target kernel image"
    fi
    target_build="/usr/lib/modules/$target_release/build"
    [[ -r $target_build/include/config/kernel.release &&
       $(<"$target_build/include/config/kernel.release") == "$target_release" ]] ||
        fail "Missing or mismatched kernel headers for $target_release"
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
        export KERNEL_UNAME="$target_release" KERNEL_OUTPUT="$target_build"
        python3 -B -m unittest discover -s tools/gp104
        # Firmware-only hosts do not need a private 580 object. Never use a
        # stale oracle from the caller or skip a failed reference generation.
        unset NV_RS_GP104_CONSOLE_ORACLE
        filter=(--skip console_services::compare_all_four_vga_phases_with_580)
        if [[ -n ${NV_RS_580_BINARY:-} ]]; then
            "${REA_PYTHON:-python3}" tools/check_gpu_acr_wpr_region_binary.py --chip-hal 0x1f
            NV_RS_ACR_WPR_REGION_ORACLE=target/gp104-memory/original-acr-wpr-region.txt \
                cargo test -p nv-rs-core --lib gpu::acr_wpr_region:: -- --include-ignored
            regions="$PWD/target/gp104-memory/initial-regions.txt"
            "${REA_PYTHON:-python3}" -B tools/gp104/emulate_workspace.py --initial-regions "$regions"
            NV_RS_GP104_INITIAL_REGION_ORACLE="$regions" \
                cargo test -p nv-rs-core --lib compare_original_gp104_initial_region -- --ignored
            export NV_RS_GP104_CONSOLE_ORACLE="$PWD/target/gp104-memory/console.oracle"
            "${REA_PYTHON:-python3}" -B tools/gp104/emulate_console_services.py > "$NV_RS_GP104_CONSOLE_ORACLE"
            filter=()
        fi
        bash tools/validate_all.sh --offline | tee target-validation.log
        cargo test -p nv-rs-core --test gp104_first_open_inputs --test gp104_secure_staging -- --include-ignored "${filter[@]}"
        ko=kernel-open/nvidia_rs.ko
        [[ $(modinfo -F name "$ko") == nvidia_rs ]]
        modinfo -F parm "$ko" | grep '^gp104_display_handoff:'
        modinfo -F parm "$ko" | grep '^gp104_rm_attach_check:'
        modinfo -F parm "$ko" | grep '^gp104_rm_runtime:'
        modinfo -F parm "$ko" | grep '^gp104_rm_initial:'
        modinfo -F parm "$ko" | grep '^gp104_rm_reserve_compute:'
        modinfo -F parm "$ko" | grep '^gp104_rm_test_extension:'
        modinfo -F parm "$ko" | grep '^gp104_rm_hold_gr:'
        modinfo -F parm "$ko" | grep '^gp104_rm_pfifo:'
        modinfo -F parm "$ko" | grep '^gp104_rm_execute:'
        modinfo -F parm "$ko" | grep '^gp104_rm_shared_ce:'
        modinfo -F parm "$ko" | grep '^gp104_rm_userd_l2:'
        modinfo -F parm "$ko" | grep '^gp104_rm_resident_end:'
        modinfo -F parm "$ko" | grep '^gp104_rm_ce_copy:'
        modinfo -F parm "$ko" | grep '^gp104_rm_sm61_compute:'
        modinfo -F parm "$ko" | grep '^gp104_rm_sm61_dma:'
        modinfo -F parm "$ko" | grep '^gp104_rm_context_prefix:'
        modinfo -F parm "$ko" | grep '^gp104_pmu_observe:'
        modinfo -F parm "$ko" | grep '^gp104_dma_observe:'
        modinfo -F parm "$ko" | grep '^gp104_scan_observe:'
        modinfo -F parm "$ko" | grep '^gp104_surface_observe:'
        modinfo -F parm "$ko" | grep '^gp104_schedule_window:'
        modinfo -F parm "$ko" | grep '^gp104_nvdec_observe:'
        modinfo -F parm "$ko" | grep '^gp104_nvdec_capacity:'
        modinfo -F parm "$ko" | grep '^gp104_nvdec_qualify:'
        modinfo -F parm "$ko" | grep '^gp104_nvdec_scrub:'
        modinfo -F parm "$ko" | grep '^gp104_vram_check:'
        modinfo -F parm "$ko" | grep '^gp104_acr_check:'
        modinfo -F parm "$ko" | grep '^gp104_fecs_check:'
        modinfo -F parm "$ko" | grep '^gp104_golden_check:'
        modinfo -F parm "$ko" | grep '^gp104_retained_console:'
        read -r release _ <<< "$(modinfo -F vermagic "$ko")"
        [[ $release == "$target_release" ]]
        python3 - "$ko" <<'PY'
import hashlib, json, pathlib, sys
gate = json.loads(pathlib.Path("reports/kernel-module-codegen-validation.json").read_text())
digest = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()
if not (gate["passed"] and gate["module_checks_run"] and gate["ibt_gate_enforced"]
        and gate["module_sha256"] == digest):
    sys.exit("Missing IBT or module identity proof")
PY
        install -m 0600 "$ko" ../nvidia_rs.ko
        mkdir -p ../evidence
        install -m 0600 target-validation.log ../evidence/validation.log
        install -m 0600 reports/kernel-module-codegen-validation.json ../evidence/
        sha256sum ../nvidia_rs.ko
    )
    read -r digest _ < <(sha256sum "$state/nvidia_rs.ko")
    python3 -IB tools/gp104/gates.py offline "$state" "$digest"
    printf '%s %s %s\n' "$head" "$target_release" "$digest" > "$state/receipt"
    cat "$state/receipt"
    exit 0
fi
source tools/gp104/session.sh
case "$mode" in
    check|status|local|live|handoff|inventory|pmu-observe|dma-observe|scan-observe|surface-observe|mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check|gp104-rm-attach|gp104-rm-runtime|gp104-rm-reserve|gp104-rm-extension|gp104-rm-gr|gp104-rm-pfifo|gp104-rm-execute)
        (( $# == 1 )) || fail "Un seul profil de laboratoire est autorisé"
        (( EUID != 0 )) || fail "Start from an unprivileged session"
        start_user
        exit 0 ;;
    control|worker) (( EUID == 0 )) || fail "Internal mode" ;;
    *) fail "Usage: $0 prepare|check|local|live|handoff|inventory|pmu-observe|dma-observe|scan-observe|surface-observe|mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check|gp104-rm-attach|gp104-rm-runtime|gp104-rm-reserve|gp104-rm-extension|gp104-rm-gr|gp104-rm-pfifo|gp104-rm-execute|status|decode" ;;
esac
phase=$mode
mode=${2:-}
[[ ( $phase == control && $# == 5 ) || ( $phase == worker && $# == 7 ) ]] || fail "Invalid internal arguments"
[[ ${3:-} =~ ^run-[a-zA-Z0-9]{8}$ ]] || fail "Invalid run"
run="$state/$3"
[[ $(<"$run/boot") == "$boot" ]] || fail "Stale boot"
read_receipt
[[ $head == "$4" && $digest == "$5" ]] || fail "Receipt changed"
lab_boot
mkdir -p "$dir"
exec 9>"$dir/session.lock"
flock -n 9 || fail "Concurrent attempt"
for prior in "$dir"/*.attempt; do [[ ! -e $prior && ! -L $prior ]] || fail "Already attempted this boot"; done
if [[ $phase == control ]]; then
    start_control
    exit 0
fi
[[ -n ${INVOCATION_ID:-} && $(</proc/self/cgroup) == *"/$unit" ]] || fail "Independent service required"
uid=$6 gid=$7
[[ $uid =~ ^[1-9][0-9]*$ && $gid =~ ^[0-9]+$ ]] || fail "Invalid report owner"
local_signal=false
case $mode in
    local) local_signal=true; mode=handoff ;;
    handoff|inventory) ;;
    *) uses_keyboard_signal || fail "Unsupported probe mode"
       local_signal=true ;;
esac
verified_live || fail "Missing isolated control"
for consent in "$dir"/rm-*.confirmed; do
    [[ ! -L $consent && ( ! -e $consent || $consent == "$dir/${mode#gp104-}.confirmed" ) ]] ||
        fail "Confirmation locale RM incompatible"
done
if [[ $mode == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]]; then
    consent="$dir/${mode#gp104-}.confirmed"
    [[ -f $consent ]] && printf '%s %s %s %s\n' "$run" "$head" "$digest" "$mode" | cmp -s - "$consent" ||
        fail "Confirmation locale RM absente ou périmée"
    if [[ $mode == gp104-rm-@(reserve|extension|gr|pfifo|execute) ]]; then
        # Consume this approval under the boot lock even if setup fails before insmod.
        ln -T "$consent" "$dir/${mode#gp104-}.attempt" || fail "Impossible d’enregistrer la tentative unique"
        sync -f "$dir"
    fi
fi
out=$(mktemp -d "$dir/handoff-XXXXXX")
echo "REPORT=$out"
exec > "$out/session.log" 2>&1
cursor= watch= attempted=false
capture() {
    timeout 8s journalctl --sync || return 1
    timeout 8s journalctl -k -b --after-cursor="$cursor" -o cat --no-pager > "$out/kernel.log" || return 1
    if [[ $mode == nvdec-qualification ]]; then
        # The managed attribute only checks retained host resources.
        timeout 3s cat "$pci/gp104_lsfm" > "$out/lsfm" || return 1
    elif [[ $mode == @(nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
        # On failure or quarantine the provider is not committed; still capture
        # kernel.log so the diagnostic verdict is complete.
        if [[ -r $pci/gp104_lsfm ]]; then
            timeout 3s cat "$pci/gp104_lsfm" > "$out/lsfm" || echo "unavailable" > "$out/lsfm"
        else
            echo "unavailable" > "$out/lsfm"
        fi
    fi
}
finish() {
    rc=$?
    trap - EXIT ERR
    set +e
    if [[ -n $watch ]]; then
        kill "$watch" 2>/dev/null
        wait "$watch" 2>/dev/null
    fi
    if "$attempted"; then
        capture || rc=1
        python3 -IB tools/gp104/report.py "$out" "$mode" --live > "$out/verdict" || rc=1
    fi
    sync -f "$out" || rc=1
    {
        echo "REPORT=$out"
        echo "LIVE=PASS VALIDATION=${lab_validation_total:-36}/${lab_validation_total:-36}"
        if [[ $mode == gp104-rm-@(attach|runtime|reserve|extension|gr|pfifo|execute) ]]; then
            echo "RM_BUILD=$head"
            echo "RM_MODULE_SHA256=$digest"
            echo "RM_KERNEL=$release"
        elif [[ $mode == pmu-observe ]]; then
            echo "PMU_BUILD=$head"
            echo "PMU_MODULE_SHA256=$digest"
            echo "PMU_KERNEL=$release"
        elif [[ $mode == @(dma-observe|scan-observe|surface-observe|mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
            echo "DMA_BUILD=$head"
            echo "DMA_MODULE_SHA256=$digest"
            echo "DMA_KERNEL=$release"
        fi
        tail -n 25 "$out/session.log" | grep -vE '^(BOOT=|REPORT=)' || true
        [[ ! -f $out/verdict ]] || cat "$out/verdict"
        printf 'LAB_EXIT=%d PHASE=%s\n' "$rc" "$phase"
    } > "$out/summary.tmp" &&
        mv "$out/summary.tmp" "$out/summary" && sync -f "$out" || exit 1
    publish_result || exit 1
    if "$local_signal" && "$attempted"; then
        if [[ $mode != handoff && $mode != pmu-observe ]]; then
            # The first publication must survive a power loss during the
            # signal. The second reports LED readback, never visibility.
            fin=NON_CONFIRMEE
            if signal_keyboard 4; then fin=OUI; fi
            sed "/^LAB_EXIT=/i RELECTURE_SIGNAL_FIN=$fin" "$out/summary" > "$out/summary.tmp" &&
                mv "$out/summary.tmp" "$out/summary" && sync -f "$out" || exit 1
            publish_result || exit 1
            [[ $fin == OUI ]] || exit 1
        else
            signal_keyboard 4 || exit 1
        fi
    fi
    exit "$rc"
}
trap finish EXIT
trap 'printf "STOP phase=%s line=%s rc=%s\n" "$phase" "$LINENO" "$?"' ERR
phase=identity
printf 'REPORT=%s\nBOOT=%s BDF=%s KERNEL=%s HEAD=%s MODULE_SHA256=%s\n' "$out" "$boot" "$bdf" "$release" "$head" "$digest"
for tool in journalctl insmod timeout udevadm python3 objcopy cmp setpriv; do command -v "$tool" >/dev/null; done
ko="$out/nvidia_rs.ko"
install -m 0600 "$state/nvidia_rs.ko" "$ko"
printf '%s  %s\n' "$digest" "$ko" | sha256sum -c -
[[ $(modinfo -F name "$ko") == nvidia_rs ]] || fail "Module name"
read -r vermagic _ <<< "$(modinfo -F vermagic "$ko")"
[[ $vermagic == "$release" ]] || fail "Vermagic"
modinfo -F parm "$ko" | grep '^gp104_display_handoff:'
probe_args=()
runtime=1
protection=
handoff=1
resource_mode=$mode
if [[ $mode == gp104-rm-@(attach|runtime|reserve|extension|gr|pfifo|execute) ]]; then
    verify_rm_inputs "$ko"
    rm_probe_arguments
elif [[ $mode == pmu-observe ]]; then
    modinfo -F parm "$ko" | grep '^gp104_pmu_observe:'
    probe_args=(gp104_pmu_observe=1)
elif [[ $mode == @(dma-observe|scan-observe|surface-observe|mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
    modinfo -F parm "$ko" | grep '^gp104_dma_observe:'
    runtime=0
    probe_args=(gp104_dma_observe=1 gp104_pmu_observe=0 hardware_inventory=0)
    if [[ $mode == @(mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
        modinfo -F parm "$ko" | grep '^gp104_retained_console:'
        probe_args+=(gp104_retained_console=1)
        if [[ $mode == @(window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
            modinfo -F parm "$ko" | grep '^gp104_schedule_window:'
            probe_args+=(gp104_schedule_window=1)
            if [[ $mode == @(nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                modinfo -F parm "$ko" | grep '^gp104_nvdec_observe:'
                probe_args+=(gp104_nvdec_observe=1)
                if [[ $mode == @(nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                    modinfo -F parm "$ko" | grep '^gp104_nvdec_capacity:'
                    probe_args+=(gp104_nvdec_capacity=1)
                    if [[ $mode == @(nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                        modinfo -F parm "$ko" | grep '^gp104_nvdec_qualify:'
                        probe_args+=(gp104_nvdec_qualify=1)
                        if [[ $mode == @(nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                            modinfo -F parm "$ko" | grep '^gp104_nvdec_scrub:'
                            probe_args+=(gp104_nvdec_scrub=1)
                            if [[ $mode == gp104-vram-check ]]; then
                                modinfo -F parm "$ko" | grep '^gp104_vram_check:'
                                probe_args+=(gp104_vram_check=1)
                            elif [[ $mode == gp104-acr-check ]]; then
                                modinfo -F parm "$ko" | grep '^gp104_acr_check:'
                                probe_args+=(gp104_acr_check=1)
                            elif [[ $mode == gp104-fecs-check ]]; then
                                modinfo -F parm "$ko" | grep '^gp104_fecs_check:'
                                probe_args+=(gp104_fecs_check=1)
                            elif [[ $mode == @(gp104-golden-check|gp104-residency-check) ]]; then
                                modinfo -F parm "$ko" | grep '^gp104_fecs_check:'
                                modinfo -F parm "$ko" | grep '^gp104_golden_check:'
                                probe_args+=(gp104_fecs_check=1 gp104_golden_check=1)
                                if [[ $mode == gp104-residency-check ]]; then
                                    modinfo -F parm "$ko" | grep '^gp104_residency_check:.*FECS to PRAMIN'
                                    probe_args+=(gp104_residency_check=1)
                                fi
                            fi
                        fi
                    fi
                fi
            fi
        fi
    fi
    if [[ $mode == @(scan|surface)-observe ]]; then
        modinfo -F parm "$ko" | grep '^gp104_scan_observe:'
        probe_args+=(gp104_scan_observe=1)
    fi
    if [[ $mode == surface-observe ]]; then
        modinfo -F parm "$ko" | grep '^gp104_surface_observe:'
        probe_args+=(gp104_surface_observe=1)
    fi
fi
if [[ $mode != gp104-rm-@(attach|runtime|reserve|extension|gr|pfifo|execute) ]]; then
    probe_args+=(gp104_rm_test_extension=0 gp104_rm_hold_gr=0 gp104_rm_pfifo=0
                 gp104_rm_execute=0 gp104_rm_shared_ce=0 gp104_rm_userd_l2=0
                 gp104_rm_resident_end=0 gp104_rm_ce_copy=0 gp104_rm_sm61_compute=0 gp104_rm_sm61_dma=0 gp104_rm_context_prefix=0)
fi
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
phase=before
snapshot before
cp "$state/receipt" "$out/receipt"
journalctl -k -b -o cat --no-pager | grep -E "framebuffer|simpledrm|0000:01:00.0" > "$out/boot-display.log" || true
python3 -IB tools/gp104/resources.py "$out" before "$resource_mode"
if [[ $mode == surface-observe ]]; then
    # resources.py just verified a single simpledrm console on this BDF.
    # fbdev may describe a shadow buffer. Missing attributes are allowed.
    read -r fb _ < "$out/before.fb"
    for attr in virtual_size bits_per_pixel stride; do
        if [[ -r $fb/$attr ]] && IFS= read -r value < "$fb/$attr"; then
            printf '%s\n' "$value"
        else
            echo -
        fi
    done > "$out/fb.geometry"
    # Cached x86 screen_info only. Do not copy the command line or any
    # other boot parameters. Missing information must remain unknown.
    if [[ -r /sys/kernel/boot_params/data ]]; then
        head -c 64 /sys/kernel/boot_params/data > "$out/screen.info" || : > "$out/screen.info"
    fi
fi
phase=journal
# Exercise the independent return path while the original display is intact.
echo "PROBE=PENDING REPORT=$out" > "$out/summary"
publish_result
cursor=$(journalctl -k -b -n1 --show-cursor --no-pager | sed -n 's/^-- cursor: //p')
[[ -n $cursor ]] || fail "Kernel journal unavailable"
stdbuf -oL journalctl -k -b --after-cursor="$cursor" --follow -o short-monotonic > "$out/follow.log" &
watch=$!
phase=probe
printf '%s %s %s\n' "$head" "$digest" "$mode" > "$dir/firmware.attempt"
echo BEFORE_INSMOD
sync -f "$out"
health
kill -0 "$watch"
attempted=true
limit=20s
if [[ $mode == @(mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check) ]]; then limit=55s; fi
if [[ $mode == gp104-acr-check ]]; then limit=85s; fi
if [[ $mode == gp104-fecs-check ]]; then limit=100s; fi
if [[ $mode == @(gp104-golden-check|gp104-residency-check) ]]; then limit=120s; fi
timeout -k 2s "$limit" insmod "$ko" pci_target="$bdf" bringup=0 runtime_engines="$runtime" \
    gp104_protection_diagnostic="${protection:-$runtime}" gp104_display_handoff="$handoff" gp104_cold_topology=0 \
    enable_resizable_bar=0 live_pci_irq=0 "${probe_args[@]}" || fail "insmod failed or timed out"
health
phase=after
udevadm settle --timeout=10
snapshot after
readlink "$pci/driver" > "$out/after.driver" || true
resources_rc=0
python3 -IB tools/gp104/resources.py "$out" after "$resource_mode" || resources_rc=$?
cmp "$out/build-id" /sys/module/nvidia_rs/notes/.note.gnu.build-id
verify_module_parameters /sys/module/nvidia_rs/parameters "$mode"
if uses_keyboard_signal && [[ $mode != pmu-observe ]]; then
    [[ ! -e /dev/nvidia-rs-$bdf ]] || fail "Unexpected GPU node"
fi
echo verified > "$out/identity"
(( resources_rc == 0 )) || fail "BAR resource check failed"
[[ $(realpath -e "$pci/driver") == /sys/bus/pci/drivers/nvidia_rs ]] || fail "Probe failed"
if [[ $mode == gp104-rm-@(attach|runtime|reserve|extension|gr|pfifo|execute) ]]; then
    phase=rm
    echo "BEFORE_RM_OPEN=$mode"
    if [[ $mode == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]]; then
        # Preserve evidence at the handoff boundary. The last close
        # replaces the after.* snapshots below, even on a failed recheck.
        mkdir "$out/pre-open"
        cp "$out"/after.{iomem,resource,fb,platform,driver} "$out/pre-open/"
        echo "RM_RUNTIME_ACTIVATION=EN_ATTENTE REPORT=$out" > "$out/summary"
        publish_result
    fi
    sync -f "$out"
    health
    timeout -k 2s "$rm_limit" python3 -IB tools/gp104/rm_attach.py "${rm_options[@]}" > "$out/${mode#gp104-}.json" ||
        fail "Ouverture RM refusée ou interrompue. Ne pas relancer."
    health
    snapshot after
    python3 -IB tools/gp104/resources.py "$out" after "$resource_mode"
    if [[ $mode == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]]; then
        [[ $(realpath -e "$pci/driver") == /sys/bus/pci/drivers/nvidia_rs ]] || fail "PCI driver changed"
        cmp "$out/build-id" /sys/module/nvidia_rs/notes/.note.gnu.build-id
        verify_module_parameters /sys/module/nvidia_rs/parameters "$mode"
    fi
    echo verified > "$out/rm-closed"
    phase=after
    exit 0
fi
capture
probe_mode=handoff
if [[ $mode == pmu-observe || $mode == @(dma-observe|scan-observe|surface-observe|mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then probe_mode=$mode; fi
python3 -IB tools/gp104/report.py "$out" "$probe_mode" --live > "$out/probe.verdict" || {
    if [[ $mode == @(window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
        fail "Contrôle des listes refusé ou incomplet. Conserver le bilan sans relancer."
    fi
    fail "Probe evidence incomplete or unexpected open"
}
[[ $mode == inventory ]] || exit 0
node=/dev/nvidia-rs-$bdf
[[ -c $node ]] || fail "Device node missing"
phase=inventory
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
