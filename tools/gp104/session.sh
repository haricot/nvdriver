# Sourced by laboratory.sh. Keep the system service independent of the VT.
boot=$(</proc/sys/kernel/random/boot_id)
dir="/var/log/nvdriver-gp104/$boot"
unit=nvdriver-gp104-handoff.service
led=/sys/class/leds/asus::kbd_backlight
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

uses_keyboard_signal() {
    [[ ${mode:-} == @(pmu-observe|dma-observe|scan-observe|surface-observe|mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check|gp104-rm-attach|gp104-rm-runtime|gp104-rm-reserve|gp104-rm-extension|gp104-rm-gr|gp104-rm-pfifo|gp104-rm-execute) ]]
}

health() {
    local taint tasks
    taint=$(cat /proc/sys/kernel/tainted)
    (( (taint & 128) == 0 )) || fail "Kernel oops"
    tasks=$(ps -eLo stat=,comm=)
    if awk '$1 ~ /^D/ && $2 ~ /^(nvidia|nv_open_q|nv_rs)/ {bad=1} END{exit !bad}' <<<"$tasks"; then
        fail "Driver task in D state"
    fi
}

lab_boot() {
    local arg m pair args lab=false blacklists=,
    health
    read -ra args < /proc/cmdline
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
}

# The runtime and attach use the same private misc nodes. Enabling the
# first owner also requires an explicit firmware operation and display loss.
rm_probe_arguments() {
    local reserve=0 extension=0 hold_gr=0 pfifo=0 execute=0
    probe_args=(hardware_inventory=0 driver_version=580.178.04 strict_version_check=1
                gsp_abi=580 compat_chardev_major=0 NVreg_DeviceFileMode=0600)
    protection=0
    case "$mode" in
        gp104-rm-attach)
            runtime=0 handoff=0 resource_mode=--rm-attach
            probe_args+=(gp104_rm_attach_check=1)
            rm_options=() rm_limit=15s ;;
        gp104-rm-runtime|gp104-rm-reserve|gp104-rm-extension|gp104-rm-gr|gp104-rm-pfifo|gp104-rm-execute)
            runtime=1 handoff=1 resource_mode=--rm-runtime
            probe_args+=(gp104_rm_runtime=1 gp104_rm_initial=1 gp104_nvdec_scrub=1)
            rm_options=(--runtime) rm_limit=30s
            if [[ $mode == gp104-rm-@(reserve|extension|gr|pfifo|execute) ]]; then
                reserve=1
                rm_options+=(--reserve-compute)
                if [[ $mode == gp104-rm-extension ]]; then
                    extension=1
                    rm_options+=(--test-extension)
                elif [[ $mode == gp104-rm-@(gr|pfifo|execute) ]]; then
                    hold_gr=1
                    rm_options+=(--hold-gr)
                    if [[ $mode == gp104-rm-@(pfifo|execute) ]]; then
                        pfifo=1
                        rm_options+=(--pfifo)
                    fi
                    if [[ $mode == gp104-rm-execute ]]; then
                        execute=1
                        rm_options+=(--execute)
                    fi
                fi
            fi ;;
        *) fail "Profil RM inconnu" ;;
    esac
    probe_args+=("gp104_rm_reserve_compute=$reserve" "gp104_rm_test_extension=$extension"
                 "gp104_rm_hold_gr=$hold_gr" "gp104_rm_pfifo=$pfifo"
                 "gp104_rm_execute=$execute" "gp104_rm_shared_ce=$execute" "gp104_rm_userd_l2=$execute"
                 gp104_rm_resident_end=0 gp104_rm_ce_copy=0 gp104_rm_sm61_compute=0 gp104_rm_sm61_dma=0 gp104_rm_context_prefix=0)
}

verify_acr_images() {
    python3 -IB tools/gp104/nvdec_image.py --acr-set --check-file /usr/lib/firmware/nvidia/gp104 ||
        fail "Ensemble linux-firmware GP104 incomplet ou incorrect"
}

verify_scrubber() {
    python3 -IB tools/gp104/nvdec_image.py --scrubber --check-file /usr/lib/firmware/nvidia/gp104/nvdec/scrubber.bin.zst ||
        fail "Scrubber NVDEC signé absent ou incorrect"
}

verify_nvdec_images() {
    python3 -IB tools/gp104/nvdec_image.py --check-file /usr/lib/firmware/nvidia-rs/580.178.04/gp104-nvdec-prod.bin ||
        fail "Image de production absente ou incorrecte"
    python3 -IB tools/gp104/nvdec_image.py --lsfm --check-file /usr/lib/firmware/nvidia-rs/580.178.04/gp104-lsfm.bin ||
        fail "Enregistrements LS absents ou incorrects"
}

verify_rm_inputs() {
    local params flag
    params=$(modinfo -F parm "$1") || fail "Module RM illisible"
    for flag in gp104_rm_attach_check gp104_rm_reserve_compute gp104_rm_test_extension \
                gp104_rm_hold_gr gp104_rm_pfifo gp104_rm_execute gp104_rm_shared_ce gp104_rm_userd_l2 \
                gp104_rm_resident_end gp104_rm_ce_copy gp104_rm_sm61_compute gp104_rm_sm61_dma gp104_rm_context_prefix; do
        grep -q "^$flag:" <<<"$params" || fail "Module sans $flag"
    done
    if [[ $mode == gp104-rm-attach ]]; then return 0; fi
    [[ $mode == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]] || fail "Profil RM inconnu"
    for flag in gp104_rm_initial gp104_rm_runtime gp104_nvdec_scrub gp104_display_handoff runtime_engines; do
        grep -q "^$flag:" <<<"$params" || fail "Module sans $flag"
    done
    verify_nvdec_images
    verify_scrubber
    # The Golden profile's sw_ctx, sw_bundle_init and sw_method_init are in this same set.
    verify_acr_images
}

verify_module_parameters() {
    local directory=$1 pair expected=N runtime=Y dma=N scan=N surface=N retained=N
    local rm=N handoff=Y active=N reserve=N extension=N hold_gr=N pfifo=N execute=N diagnostic
    if [[ ${2:-} == gp104-rm-attach ]]; then
        rm=Y runtime=N handoff=N
    elif [[ ${2:-} == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]]; then
        active=Y
        if [[ $2 == gp104-rm-@(reserve|extension|gr|pfifo|execute) ]]; then reserve=Y; fi
        if [[ $2 == gp104-rm-extension ]]; then extension=Y; fi
        if [[ $2 == gp104-rm-@(gr|pfifo|execute) ]]; then hold_gr=Y; fi
        if [[ $2 == gp104-rm-@(pfifo|execute) ]]; then pfifo=Y; fi
        if [[ $2 == gp104-rm-execute ]]; then execute=Y; fi
    fi
    if [[ $rm == Y || $active == Y ]]; then
        [[ $(<"$directory/hardware_inventory") == N ]] || fail "Diagnostic concurrent"
    fi
    if [[ $rm == Y || $active == Y || -e $directory/gp104_rm_reserve_compute ]]; then
        [[ $(<"$directory/gp104_rm_reserve_compute") == "$reserve" ]] || fail "Parameter gp104_rm_reserve_compute"
    fi
    for pair in gp104_rm_initial gp104_rm_runtime; do
        if [[ $active == Y || -e $directory/$pair ]]; then
            [[ $(<"$directory/$pair") == "$active" ]] || fail "Parameter $pair"
        fi
    done
    if [[ $rm == Y || $active == Y || -e $directory/gp104_rm_attach_check ]]; then
        [[ $(<"$directory/gp104_rm_attach_check") == "$rm" ]] || fail "Parameter gp104_rm_attach_check"
    fi
    local window=N nvdec=N capacity=N qualify=N scrub=$active vram=N acr=N fecs=N golden=N residency=N
    if [[ ${2:-} == gp104-residency-check ]]; then residency=Y; fi
    if [[ $residency == Y || -e $directory/gp104_residency_check ]]; then
        [[ $(<"$directory/gp104_residency_check") == "$residency" ]] || fail "Parameter gp104_residency_check"
    fi
    if [[ ${2:-} == @(gp104-golden-check|gp104-residency-check) ]]; then golden=Y; fi
    if [[ $golden == Y || -e $directory/gp104_golden_check ]]; then
        [[ $(<"$directory/gp104_golden_check") == "$golden" ]] || fail "Parameter gp104_golden_check"
    fi
    if [[ ${2:-} == @(gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then fecs=Y; fi
    if [[ $fecs == Y || -e $directory/gp104_fecs_check ]]; then
        [[ $(<"$directory/gp104_fecs_check") == "$fecs" ]] || fail "Parameter gp104_fecs_check"
    fi
    if [[ ${2:-} == gp104-acr-check ]]; then acr=Y; fi
    if [[ $acr == Y || -e $directory/gp104_acr_check ]]; then
        [[ $(<"$directory/gp104_acr_check") == "$acr" ]] || fail "Parameter gp104_acr_check"
    fi
    if [[ ${2:-} == gp104-vram-check ]]; then vram=Y; fi
    if [[ $vram == Y || -e $directory/gp104_vram_check ]]; then
        [[ $(<"$directory/gp104_vram_check") == "$vram" ]] || fail "Parameter gp104_vram_check"
    fi
    if [[ ${2:-} == @(nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then scrub=Y; fi
    if [[ $scrub == Y || -e $directory/gp104_nvdec_scrub ]]; then
        [[ $(<"$directory/gp104_nvdec_scrub") == "$scrub" ]] || fail "Parameter gp104_nvdec_scrub"
    fi
    if [[ ${2:-} == @(nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then qualify=Y; fi
    if [[ $qualify == Y || -e $directory/gp104_nvdec_qualify ]]; then
        [[ $(<"$directory/gp104_nvdec_qualify") == "$qualify" ]] || fail "Parameter gp104_nvdec_qualify"
    fi
    if [[ ${2:-} == @(nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then capacity=Y; fi
    if [[ $capacity == Y || -e $directory/gp104_nvdec_capacity ]]; then
        [[ $(<"$directory/gp104_nvdec_capacity") == "$capacity" ]] || fail "Parameter gp104_nvdec_capacity"
    fi
    if [[ ${2:-} == @(nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then nvdec=Y; fi
    if [[ $nvdec == Y || -e $directory/gp104_nvdec_observe ]]; then
        [[ $(<"$directory/gp104_nvdec_observe") == "$nvdec" ]] || fail "Parameter gp104_nvdec_observe"
    fi
    if [[ ${2:-} == @(window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then window=Y; fi
    if [[ $window == Y || -e $directory/gp104_schedule_window ]]; then
        [[ $(<"$directory/gp104_schedule_window") == "$window" ]] || fail "Parameter gp104_schedule_window"
    fi
    if [[ ${2:-} == @(mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then retained=Y; fi
    if [[ $retained == Y || -e $directory/gp104_retained_console ]]; then
        [[ $(<"$directory/gp104_retained_console") == "$retained" ]] || fail "Parameter gp104_retained_console"
    fi
    if [[ ${2:-} == surface-observe ]]; then surface=Y; fi
    if [[ $surface == Y || -e $directory/gp104_surface_observe ]]; then
        [[ $(<"$directory/gp104_surface_observe") == "$surface" ]] || fail "Parameter gp104_surface_observe"
    fi
    if [[ ${2:-} == @(scan|surface)-observe ]]; then scan=Y; fi
    if [[ $scan == Y || -e $directory/gp104_scan_observe ]]; then
        [[ $(<"$directory/gp104_scan_observe") == "$scan" ]] || fail "Parameter gp104_scan_observe"
    fi
    if [[ ${2:-} == @(dma-observe|scan-observe|surface-observe|mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
        runtime=N
        dma=Y
        [[ $(<"$directory/hardware_inventory") == N && $(<"$directory/gp104_pmu_observe") == N ]] ||
            fail "Diagnostic concurrent"
    fi
    if [[ $dma == Y || -e $directory/gp104_dma_observe ]]; then
        [[ $(<"$directory/gp104_dma_observe") == "$dma" ]] || fail "Parameter gp104_dma_observe"
    fi
    diagnostic=$runtime
    if [[ $active == Y ]]; then diagnostic=N; fi
    for pair in "pci_target:$bdf" bringup:0 runtime_engines:$runtime gp104_display_handoff:$handoff \
        gp104_protection_diagnostic:$diagnostic gp104_cold_topology:N enable_resizable_bar:N live_pci_irq:N \
        gp104_rm_test_extension:$extension gp104_rm_hold_gr:$hold_gr gp104_rm_pfifo:$pfifo \
        gp104_rm_execute:$execute gp104_rm_shared_ce:$execute gp104_rm_userd_l2:$execute \
        gp104_rm_resident_end:N gp104_rm_ce_copy:N gp104_rm_sm61_compute:N gp104_rm_sm61_dma:N gp104_rm_context_prefix:N; do
        [[ $(<"$directory/${pair%%:*}") == "${pair#*:}" ]] || fail "Parameter $pair"
    done
    if [[ ${2:-} == pmu-observe ]]; then expected=Y; fi
    if [[ $expected == Y || -e $directory/gp104_pmu_observe ]]; then
        [[ $(<"$directory/gp104_pmu_observe") == "$expected" ]] || fail "Parameter gp104_pmu_observe"
    fi
}

read_receipt() {
    read -r head release digest < "$state/receipt"
    [[ $head =~ ^[0-9a-f]{40}$ && $release == "$(uname -r)" &&
       $digest =~ ^[0-9a-f]{64}$ ]] || fail "Stale receipt. Run prepare."
    read -r lab_contract lab_offline_total lab_validation_total lab_offline_passed lab_offline_skipped \
        < <(python3 -IB tools/gp104/gates.py offline-meta "$state" "$digest")
    [[ $lab_contract =~ ^v[12]$ && $lab_offline_total =~ ^(35|80)$ && $lab_validation_total =~ ^(36|81)$ ]] \
        || fail "Invalid offline contract metadata"
}

# The laptop's keyboard light is independent of the GPU. Test it while
# the user can still decline. Always restore the previous brightness.
signal_keyboard() (
    if uses_keyboard_signal; then
        exec /usr/bin/python3 -IB tools/gp104/keyboard_signal.py "$1"
    fi
    local old maximum i
    old=$(<"$led/brightness")
    maximum=$(<"$led/max_brightness")
    [[ $old =~ ^[0-9]+$ && $maximum =~ ^[1-9][0-9]*$ ]] || exit 1
    trap 'printf "%s\n" "$old" > "$led/brightness"' EXIT
    for ((i=0; i<$1; i++)); do
        echo 0 > "$led/brightness" || exit 1
        sleep 0.45
        echo "$maximum" > "$led/brightness" || exit 1
        sleep 0.65
    done
    echo 0 > "$led/brightness" || exit 1
    sleep 0.45
)

last_status() {
    local path="$state/last" previous
    [[ -s $path/launch.log ]] || fail "Aucune tentative locale enregistree"
    cat "$path/launch.log"
    if [[ -s $path/result.log ]]; then
        cat "$path/result.log"
        if grep -q '^LAB_EXIT=' "$path/result.log"; then return 0; fi
        if grep -Eqx 'MODE=gp104-rm-(runtime|reserve|extension|gr|pfifo|execute)' "$path/launch.log"; then
            echo "Rapport RM incomplet. Ne pas relancer."
        fi
    elif grep -Eqx 'MODE=gp104-rm-(attach|runtime|reserve|extension|gr|pfifo|execute)' "$path/launch.log"; then
        echo "Rapport RM absent. Ne pas relancer."
    elif grep -Eqx 'MODE=(nvdec-(observe|capacity|qualification|scrub-trial)|gp104-(vram|acr|fecs|golden|residency)-check)' "$path/launch.log"; then
        echo "Rapport NVDEC absent. Aucune restitution confirmée. Ne pas relancer."
    elif grep -qx 'MODE=window-observe' "$path/launch.log"; then
        echo "Rapport des listes absent. Aucune restitution confirmée."
    elif grep -qx 'MODE=mire-observe' "$path/launch.log"; then
        echo "Rapport de mire absent. Aucun retour visuel confirmé."
    elif grep -qx 'MODE=surface-observe' "$path/launch.log"; then
        echo "Rapport des surfaces absent. Le contrôle 36/36 seul ne mesure pas l’affichage."
    elif grep -qx 'MODE=scan-observe' "$path/launch.log"; then
        echo "Rapport écran et canaux absent. Le contrôle 36/36 seul ne prouve aucune observation."
    elif grep -qx 'MODE=dma-observe' "$path/launch.log"; then
        echo "Rapport DMA absent. Le controle 36/36 seul ne prouve aucune vidange."
    elif grep -qx 'MODE=pmu-observe' "$path/launch.log"; then
        echo "Aucun rapport de sonde PMU enregistre pour ce lancement."
        if grep -qx 'LAUNCH_EXIT=130' "$path/launch.log"; then
            echo "Lancement interrompu. Le controle 36/36 seul ne mesure pas le PMU."
        fi
    fi
    # Include the partial kernel evidence if the worker never returned a
    # final verdict. Select the recorded boot even after several restarts.
    previous=$(tr -d '-' < "$path/boot")
    [[ $previous =~ ^[0-9a-f]{32}$ ]] || fail "Invalid boot identifier"
    journalctl -b "$previous" -u "$unit" --no-pager -o cat || true
    journalctl -k -b "$previous" -g 'nvidia_rs 0000:01:00.0: (gp104 |bringup note )|nvidia_rs: gp104 rm runtime stop ' --no-pager -o cat || true
}

confirm_local() {
    local answer confirmation=OUI token=LISTES
    if [[ $mode == @(window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
        if [[ $mode == @(nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
            token=CAPACITE
            if [[ $mode == @(gp104-golden-check|gp104-residency-check) ]]; then
                token=GOLDEN
                if [[ $mode == gp104-residency-check ]]; then
                    token=RESIDENCE
                    echo "Contrôle du contexte GR lié et de ses trois tampons pendant la création Golden."
                    echo "Mesure FECS vers PRAMIN puis retrait du contexte. Seule la copie hôte de MAIN est conservée."
                    echo "Aucune soumission CUDA. Aucun droit durable sur la VRAM ou les sept listes."
                fi
                echo "Exécution bornée Phase 5 : scrubber signé, load ACR SEC2, GR non-contexte, SEC2 LS -> bootstrap FECS/GPCCS, tables V2 + create_golden_diag_gp10x (sw_ctx/sw_bundle_init/sw_method_init), relecture PRAMIN + nettoyage scratch, arrêt inverse + unload ACR PMU (0x10a000 mbox0=0x1d)."
                echo "L'enveloppe +ca8 reste exclue ; horloges, tensions, ventilateurs, affichage et propriété VRAM ne sont pas modifiés ni accordés."
                echo "En cas d'arrêt GR, unload PMU (mbox0!=0x1d), WPR1 active, retrait PMU/SEC2 ou restauration BAR0_WINDOW non vérifiés : quarantaine stricte."
            elif [[ $mode == gp104-fecs-check ]]; then
                token=FECS
                echo "Exécution bornée : scrubber signé, load ACR sur SEC2, init GR non-contexte (sw_nonctx.bin), SEC2 LS -> bootstrap FECS/GPCCS, FECS_READY + FECS_CONTEXT_BYTES, arrêt inverse (GR off, SEC2 LS unload, unload ACR sur PMU 0x10a000 mbox0=0x1d)."
                echo "L'enveloppe +ca8 reste exclue ; horloges, tensions, ventilateurs, affichage, golden context et propriété VRAM ne sont pas modifiés ni accordés."
                echo "En cas d'arrêt GR, unload PMU (mbox0!=0x1d), WPR1 active, retrait PMU/SEC2 ou restauration BAR0_WINDOW non vérifiés : quarantaine stricte."
            elif [[ $mode == gp104-acr-check ]]; then
                token=ACR
                echo "Exécution bornée du scrubber signé, staging PRAMIN 3 clients, load ACR sur SEC2, lecture WPR1/WPR2, unload ACR sur PMU (0x10a000, mbox0=0x1d)."
                echo "L'enveloppe +ca8 reste exclue ; horloges, tensions, FECS, GPCCS et GR ne sont pas modifiés ni démarrés."
                echo "En cas d'unload PMU (mbox0!=0x1d), WPR1 active, retrait PMU/SEC2 ou restauration BAR0_WINDOW non vérifiés : quarantaine stricte."
            elif [[ $mode == gp104-vram-check ]]; then
                token=VRAM
                echo "Exécution bornée du scrubber signé, relevé FwSec +ca8 avant/après, puis test PRAMIN 64 o."
                echo "La page testée exclut [0,32 Mio), l'enveloppe WPR/VPR/+ca8, la zone staging et le haut VRAM."
                echo "Restauration intégrale vérifiée des 16 mots et de BAR0_WINDOW ; quarantaine stricte sinon."
            elif [[ $mode == nvdec-scrub-trial ]]; then
                token=SCRUB
                echo "Exécution bornée du scrubber NVIDIA signé sur NVDEC afin de tester le relâchement VPR/WPR2."
                echo "En cas d’arrêt NVDEC ou de retour PMC non vérifiés, quarantaine stricte (7 listes suspendues)."
                echo "Le signal HALT et mailbox0=0 ne constituent jamais une preuve d’authentification cryptographique."
            elif [[ $mode == nvdec-qualification ]]; then
                token=QUALIFICATION
                echo "Vérification de l’image de production sur CPU, sans transfert au Falcon."
                echo "Le pilote conserve ses objets LSFM et ACR et la référence d’alimentation jusqu’au retrait."
                echo "Double contrôle de l’arrêt et de DMACTL avant le retour du PMC."
            fi
            echo "Activation temporaire de NVDEC par le PMC pour lire les capacités IMEM et DMEM."
            echo "En cas de perte de contrôle, le moteur peut rester activé et les sept listes suspendues."
            echo "La carte peut rester inutilisable jusqu’à un redémarrage manuel qui peut se bloquer."
        elif [[ $mode == nvdec-observe ]]; then
            token=NVDEC
            echo "Deux relevés des prérequis NVDEC, sans activation du moteur."
        fi
        confirmation="OUI $token"
        echo "Reprise de la console, vidange PCI et suspension temporaire des sept listes."
        echo "Écriture du masque de programmation et des sélecteurs WPR/VPR, puis tentative de restitution."
        if [[ $mode == @(nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
            echo "Transfert PIO du scrubber signé sur NVDEC, attente HALT bornée puis arrêt et retour PMC vérifiés."
        elif [[ $mode == @(nvdec-capacity|nvdec-qualification) ]]; then
            echo "Tentative de retour au PMC initial. Aucun lancement de micrologiciel ou recyclage de VRAM."
        else
            echo "Aucun démarrage de firmware, reset ou recyclage de VRAM."
        fi
        echo "Risque de gel ou écran noir. Le redémarrage manuel peut se bloquer."
        echo "Entrée seule pour annuler. Ne rien taper à l’aveugle."
        echo "CONFIRMATION_${token}=EN_ATTENTE"
    elif [[ $mode == mire-observe ]]; then
        confirmation="OUI MIRE"
        echo "Transfert de la console, arrêt du bus master PCI et écriture de trois bandes pendant 2,5 s."
        echo "Observez les couleurs de gauche à droite puis vérifiez que le texte revient."
        echo "La mire sera retirée si les contrôles de propriété et du signal le permettent."
        echo "La dalle peut rester noire et nécessiter un redémarrage manuel qui peut se bloquer."
        echo "Entrée seule pour annuler. Ne rien taper à l’aveugle."
        echo "CONFIRMATION_MIRE=EN_ATTENTE"
    elif [[ $mode == surface-observe ]]; then
        confirmation="OUI EVO"
        echo "Retrait de la console, désactivation du bus master PCI et contrôle des transactions en cours."
        echo "Lecture de la classe EVO, des 17 contrôles et des 9 ports si le profil SOR 1 concorde."
        echo "Aucun acquittement d’événement, arrêt forcé, reset, chargement de firmware ou écriture VRAM."
        echo "La carte peut rester indisponible jusqu’au redémarrage manuel, qui peut se bloquer."
        echo "Entrée seule pour annuler. Ne rien taper à l’aveugle."
        echo "CONFIRMATION_EVO=EN_ATTENTE"
    elif [[ $mode == scan-observe ]]; then
        confirmation="OUI ECRAN"
        echo "Retrait de la console, désactivation du bus master PCI et contrôle des transactions en cours."
        echo "Deux relevés des listes, canaux et têtes d’affichage. Aucun arrêt forcé, reset, chargement de firmware ou écriture VRAM."
        echo "La carte peut rester indisponible jusqu’au redémarrage manuel, qui peut se bloquer."
        echo "Entrée seule pour annuler. Ne rien taper à l’aveugle."
        echo "CONFIRMATION_ECRAN=EN_ATTENTE"
    elif [[ $mode == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]]; then
        echo "Retrait de simpledrm dès la sonde. La console disparaît sans console de remplacement."
        echo "Première ouverture RM avec firmware NVDEC, SEC2, FECS et GR, écritures en VRAM et suspension des sept listes."
        if [[ $mode == gp104-rm-extension ]]; then
            confirmation="TESTER EXTENSION"
            token=EXTENSION
            echo "Réservation de 13 Mio à froid. Dans les 5 Mio de l’extension, le premier granule de 64 Kio reste exclu."
            echo "Le pilote écrit temporairement deux motifs par PRAMIN, l’un avant et l’autre après le cycle RM."
            echo "Il teste 64 octets par granule interne admissible de 64 Kio, soit 79 granules."
            echo "Après chaque motif, il tente de restaurer les octets d’origine et vérifie leur relecture."
            echo "Risque de corruption de la VRAM si le firmware utilise cette zone à notre insu."
            echo "En cas de restauration incertaine, mise en quarantaine avec les listes suspendues."
            echo "Aucun transfert DMA de calcul. Aucune soumission CUDA."
        elif [[ $mode == gp104-rm-@(gr|pfifo|execute) ]]; then
            if [[ $mode == gp104-rm-@(pfifo|execute) ]]; then
                echo "À la fermeture, le pilote tentera de publier puis de retirer un canal GR privé sur la liste 0."
                if [[ $mode == gp104-rm-execute ]]; then
                    confirmation="COMPARER PBDMA ET RAMFC"
                    token=PBDMA_RAMFC
                    echo "Sous contrôle PCI exclusif, le pilote tentera d’activer CE0 et CE1 avec GR déjà actif. Aucun transfert CE."
                    echo "Il tentera d’activer brièvement la liste 0 avec un seul paquet hôte pour écrire un sémaphore en VRAM via la GPFIFO."
                    echo "Les six autres listes restent suspendues. Le bus master PCI reste coupé. Aucun échange DMA avec l’hôte."
                    echo "Le pilote lira les interruptions PBDMA sans les acquitter et vérifiera GP_GET et le sémaphore."
                    echo "Le pilote lira USERD par BAR1 et PRAMIN. Il comparera GP_PUT et GP_GET puis Get et Put."
                    echo "En activité puis après suspension, il relèvera GP_GET, Get et Put sur les deux voies PBDMA et dans RAMFC."
                    echo "Il contrôlera le canal avant et après ces lectures successives. Ces relevés ne permettent pas à eux seuls le retrait."
                    echo "Si BAR1 avance avant PRAMIN, le pilote exigera le jeton exact du sémaphore et des relectures BAR1 confirmant la fin du paquet."
                    echo "Sous contrôle PCI exclusif, cet écart autorise alors une seule tentative de nettoyage et d’invalidation du cache L2 de toute la carte."
                    echo "Cette opération peut corrompre la VRAM ou geler la machine. L’accord reste obligatoire dans la même limite de 50 ms."
                    echo "Sans accord, sans jeton exact ou si GP_GET recule, le pilote refusera le retrait."
                    echo "La restitution exige le retrait du canal et l’arrêt vérifié de CE0 et CE1. Tout doute impose la quarantaine."
                    echo "Si la suspension échoue, la liste 0 peut rester active et le pilote conservera les ressources en quarantaine."
                else
                    confirmation="VERIFIER PFIFO"
                    token=PFIFO
                    echo "La file GPFIFO reste vide, les sept listes suspendues et le bus master PCI coupé."
                    echo "Le pilote contrôle les changements de base et de longueur. La lecture des descripteurs reste à démontrer."
                fi
                echo "Après retrait du canal, la liste vide peut conserver une adresse différente de son adresse initiale."
            else
                confirmation="MAINTENIR GR"
                token=GR_ACTIF
            fi
            echo "Réservation de 13 Mio à froid. Les écritures temporaires des tampons en VRAM utilisent une partie des 5 Mio supplémentaires."
            echo "Le pilote maintient le contexte GR lié pendant le contrôle du client RM et tente son retrait explicite à la fermeture."
            echo "Risque de corruption de la VRAM si le firmware utilise cette zone. Un retrait incertain impose la quarantaine."
            echo "Aucun transfert DMA de calcul. Aucune soumission CE. Aucune soumission CUDA."
        elif [[ $mode == gp104-rm-reserve ]]; then
            confirmation="RESERVER 13 MIO"
            token=RESERVATION_13MIO
            echo "Réservation de 13 Mio de VRAM à froid. Les écritures de contrôle restent dans les 8 Mio supérieurs."
            echo "Les 5 Mio supplémentaires restent sans écriture. Aucun transfert DMA de calcul. Aucune soumission CUDA."
        else
            confirmation="OUI RM ACTIF"
            token=RM_ACTIF
            echo "La plage de contrôle de 8 Mio reste à confirmer sur cette carte. Aucune soumission CUDA."
        fi
        echo "La fermeture tentera de restituer les listes. Le pilote restera lié, sans récupération automatique."
        echo "Un écran noir ou un gel peut imposer un redémarrage manuel qui peut lui aussi se bloquer."
        echo "Garder une session root de secours indépendante ouverte. Entrée seule pour annuler. Ne rien saisir à l’aveugle."
        echo "CONFIRMATION_${token}=EN_ATTENTE"
    elif [[ $mode == gp104-rm-attach ]]; then
        confirmation="OUI RM"
        echo "Ouverture RM sur la carte et lecture BAR0, avec conservation de simpledrm."
        echo "Aucun moteur de calcul ni transfert DMA. Le pilote reste lié à la carte."
        echo "Risque d’écran noir ou de blocage. Un redémarrage manuel peut lui aussi se bloquer."
        echo "Entrée seule pour annuler. Ne rien taper à l’aveugle."
        echo "CONFIRMATION_RM=EN_ATTENTE"
    elif [[ $mode == dma-observe ]]; then
        confirmation="OUI DMA"
        echo "Reprise de l'affichage, desactivation du bus master PCI et attente des transactions en cours."
        echo "Lecture des etats FIFO. Aucun arret force, ecriture VRAM, reset ou chargement de firmware."
        echo "La carte peut rester indisponible jusqu'au redemarrage manuel, qui peut se bloquer."
        echo "Entree seule pour annuler. Ne rien taper a l'aveugle."
        echo "CONFIRMATION_DMA=EN_ATTENTE"
    elif [[ $mode == pmu-observe ]]; then
        confirmation="OUI PMU"
        echo "Lecture des etats PMU et des entrees WPR. Aucun demarrage ni reset du PMU."
        echo "La reprise peut couper l'ecran et imposer un redemarrage manuel qui peut se bloquer."
        echo "Entree seule pour annuler. Ne rien taper a l'aveugle."
        echo "CONFIRMATION_PMU=EN_ATTENTE"
    fi
    echo "Si les 2 clignotements sont visibles et que tu acceptes la reprise, tape $confirmation puis Entree."
    IFS= read -r answer || fail "Reprise annulee"
    [[ $answer == "$confirmation" ]] || fail "Reprise annulee"
    if [[ $mode == @(window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then echo "CONFIRMATION_${token}=ACCEPTEE"; fi
    if [[ $mode == mire-observe ]]; then echo "CONFIRMATION_MIRE=ACCEPTEE"; fi
    if [[ $mode == pmu-observe ]]; then echo "CONFIRMATION_PMU=ACCEPTEE"; fi
    if [[ $mode == dma-observe ]]; then echo "CONFIRMATION_DMA=ACCEPTEE"; fi
    if [[ $mode == gp104-rm-attach ]]; then echo "CONFIRMATION_RM=ACCEPTEE"; fi
    if [[ $mode == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]]; then echo "CONFIRMATION_${token}=ACCEPTEE"; fi
    if [[ $mode == scan-observe ]]; then echo "CONFIRMATION_ECRAN=ACCEPTEE"; fi
    if [[ $mode == surface-observe ]]; then echo "CONFIRMATION_EVO=ACCEPTEE"; fi
}

start_user() {
    local run peer rc=0
    if [[ $mode == status ]]; then
        last_status | sed -E 's/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/<boot>/g; s@/home/[^/]+/@~/@g'
        return
    fi
    mkdir -p "$state"
    exec 8>"$state/prepare.lock"
    flock -n 8 || fail "Concurrent preparation or attempt"
    if [[ $mode != check && -s $state/last/launch.log ]] &&
            grep -Eqx 'CONFIRMATION_(RM(_ACTIF)?|RESERVATION_13MIO|EXTENSION|GR_ACTIF|PFIFO|EXECUTION_PFIFO|MOTEURS_PFIFO|USERD_PFIFO|BAR1_PFIFO|VISIBILITE_PFIFO|PBDMA_RAMFC)=ACCEPTEE' "$state/last/launch.log"; then
        fail "Essai RM déjà confirmé. Conserver le rapport sans relancer."
    fi
    if [[ $mode != check && -s $state/last/launch.log ]] &&
            grep -Eqx 'CONFIRMATION_(NVDEC|CAPACITE|QUALIFICATION|SCRUB|VRAM|ACR|FECS|GOLDEN|RESIDENCE)=ACCEPTEE' "$state/last/launch.log"; then
        fail "Essai NVDEC déjà confirmé. Conserver le rapport sans relancer."
    fi
    if uses_keyboard_signal; then
        # Preserve the last report if the module predates the sampler.
        [[ $(tty) =~ ^/dev/tty[0-9]+$ ]] || fail "Utiliser la console texte locale"
        read_receipt
        if [[ $mode == @(dma-observe|scan-observe|surface-observe|mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
            [[ -z ${SSH_CONNECTION:-} && -t 0 && -t 1 && -t 2 ]] || fail "Console locale requise"
            modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_dma_observe:' >/dev/null || fail "Module sans observation DMA"
            if [[ $mode == @(gp104-golden-check|gp104-residency-check) ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_fecs_check:' >/dev/null || fail "Module sans mode gp104-fecs-check"
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_golden_check:' >/dev/null || fail "Module sans mode gp104-golden-check"
                if [[ $mode == gp104-residency-check ]]; then
                    modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_residency_check:.*FECS to PRAMIN' >/dev/null || fail "Module sans mesure FECS vers PRAMIN"
                fi
                verify_acr_images
            fi
            if [[ $mode == gp104-fecs-check ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_fecs_check:' >/dev/null || fail "Module sans mode gp104-fecs-check"
                verify_acr_images
            fi
            if [[ $mode == gp104-acr-check ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_acr_check:' >/dev/null || fail "Module sans mode gp104-acr-check"
                verify_acr_images
            fi
            if [[ $mode == gp104-vram-check ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_vram_check:' >/dev/null || fail "Module sans mode gp104-vram-check"
            fi
            if [[ $mode == @(nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_nvdec_scrub:' >/dev/null || fail "Module sans mode nvdec-scrub-trial"
                verify_scrubber
            fi
            if [[ $mode == @(nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_nvdec_qualify:' >/dev/null || fail "Module sans contrôle d’arrêt NVDEC"
                verify_nvdec_images
            fi
            if [[ $mode == @(nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_nvdec_capacity:' >/dev/null || fail "Module sans mesure des capacités"
            fi
            if [[ $mode == @(nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_nvdec_observe:' >/dev/null || fail "Module sans observation NVDEC"
            fi
            if [[ $mode == @(window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_schedule_window:' >/dev/null || fail "Module sans contrôle des listes"
                if [[ -s $state/last/launch.log ]] && grep -qx CONFIRMATION_LISTES=ACCEPTEE "$state/last/launch.log"; then
                    fail "Essai déjà confirmé. Conserver le rapport."
                fi
            fi
            if [[ $mode == @(mire-observe|window-observe|nvdec-observe|nvdec-capacity|nvdec-qualification|nvdec-scrub-trial|gp104-vram-check|gp104-acr-check|gp104-fecs-check|gp104-golden-check|gp104-residency-check) ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_retained_console:' >/dev/null || fail "Module sans console fixe"
                if [[ -s $state/last/launch.log ]] && grep -qx 'CONFIRMATION_MIRE=ACCEPTEE' "$state/last/launch.log"; then
                    fail "Mire déjà autorisée. Consulter le rapport."
                fi
            fi
            if [[ $mode == @(scan|surface)-observe ]]; then
                modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_scan_observe:' >/dev/null || fail "Module sans observation écran"
                if [[ $mode == surface-observe ]]; then
                    modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_surface_observe:.*0208 EVO channel and class context' >/dev/null || fail "Module sans capture des canaux EVO 0208"
                fi
                [[ ! -e $state/last ]] || fail "Essai déjà enregistré. Consulter le rapport."
            fi
        elif [[ $mode == gp104-rm-@(attach|runtime|reserve|extension|gr|pfifo|execute) ]]; then
            [[ -z ${SSH_CONNECTION:-} && -t 0 && -t 1 && -t 2 ]] || fail "Console locale requise"
            verify_rm_inputs "$state/nvidia_rs.ko"
        else
            modinfo -F parm "$state/nvidia_rs.ko" | grep '^gp104_pmu_observe:' >/dev/null || fail "Module sans observation PMU"
        fi
        lab_boot
        if [[ -s $state/last/boot && $(<"$state/last/boot") == "$boot" ]]; then
            fail "Tentative deja enregistree pour ce demarrage. Consulter le rapport."
        fi
    fi
    if [[ $mode != check ]]; then
        run=$(mktemp -d "$state/run-XXXXXXXX")
        echo "$boot" > "$run/boot"
        ln -sfnT "${run##*/}" "$state/last"
        exec > >(tee -a "$run/launch.log") 2>&1
        trap 'echo "LAUNCH_EXIT=$?"' EXIT
        printf 'RAPPORT=%s/%s\nMODE=%s\n' "$PWD" "$run" "$mode"
        lab_boot
    fi
    if ! uses_keyboard_signal; then read_receipt; fi
    # Collector and documentation updates do not rebuild or relabel the module.
    [[ -z $(git status --porcelain) ]] || fail "Working tree changed"
    git merge-base --is-ancestor "$head" HEAD || fail "Unknown build"
    git diff --quiet "$head" HEAD -- . ':(exclude)tools/gp104/' ':(exclude)docs/GP104_MAXQ_LAB.md' ||
        fail "Driver or validation inputs changed. Run prepare."
    if [[ $mode == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]]; then
        echo "CONTROLES_REUSSIS=$lab_offline_passed/$lab_offline_total FACULTATIFS_OMIS=$lab_offline_skipped BUILD=$head"
    else
        echo "HORS_LIGNE=${lab_offline_total}/${lab_offline_total} BUILD=$head"
    fi
    if [[ $mode == check ]]; then
        python3 -IB tools/build_compat32_probe.py --node /dev/nvidia-rsctl --out "$state/compat32-check"
        return
    fi
    [[ $mode == live || $mode == local || $mode == handoff || $mode == inventory ]] || uses_keyboard_signal || fail "Unknown mode"
    if [[ $mode == local || ( $mode == handoff && -z ${SSH_CONNECTION:-} ) ]]; then
        [[ $(tty) =~ ^/dev/tty[0-9]+$ ]] || fail "Utiliser la console texte locale"
        mode=local
    elif [[ $mode != live ]] && ! uses_keyboard_signal; then
        read -r peer _ _ _ <<< "${SSH_CONNECTION:-}"
        [[ -n $peer && $peer != 127.* && $peer != ::1 && $peer != ::ffff:127.* ]] || fail "External SSH required"
    fi
    python3 -IB tools/build_compat32_probe.py --node /dev/nvidia-rsctl --out "$run/compat32-rust-driver"
    sync -f "$run"
    sudo /usr/bin/bash "$script" control "$mode" "${run##*/}" "$head" "$digest" || rc=$?
    if [[ -s $run/result.log ]]; then tail -n 3 "$run/result.log"; fi
    return "$rc"
}

verified_live() {
    cmp "$state/receipt" "$dir/control/passed" &&
        python3 -IB tools/gp104/gates.py live "$dir/control/live.json" "$digest"
}

rm_local_control() {
    local parent=$PPID name terminal
    [[ -t 0 && -z ${SSH_CONNECTION:-} ]] || return 1
    [[ $(tty) =~ ^/dev/tty[0-9]+$ ]] && return 0
    # sudo may allocate its own PTY. Follow only sudo's monitor and
    # front end back to the VT checked by the unprivileged launcher.
    while (( parent > 1 )); do
        name=$(<"/proc/$parent/comm") || return 1
        [[ $name == sudo || $name == sudo-monitor ]] || return 1
        terminal=$(ps -p "$parent" -o tty=) || return 1
        [[ $terminal =~ ^[[:space:]]*tty[0-9]+[[:space:]]*$ ]] && return 0
        parent=$(awk '/^PPid:/{print $2}' "/proc/$parent/status") || return 1
    done
    return 1
}

start_control() {
    local control="$dir/control" parent file consent
    [[ ${SUDO_UID:-} =~ ^[1-9][0-9]*$ && ${SUDO_GID:-} =~ ^[0-9]+$ ]] || fail "Start without sudo"
    if uses_keyboard_signal; then
        [[ -t 0 ]] || fail "Confirmation locale requise"
    fi
    if [[ $mode == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]]; then
        rm_local_control || fail "Console texte locale requise pour RM"
    fi
    for consent in "$dir"/rm-*.confirmed; do
        [[ ! -e $consent && ! -L $consent ]] || fail "Essai RM déjà confirmé pour ce démarrage"
    done
    if [[ $mode == inventory || $mode == handoff ]]; then
        parent=$PPID
        while (( parent > 1 )); do
            case $(<"/proc/$parent/comm") in sshd|sshd-session|sshd-auth) break;; esac
            parent=$(awk '/^PPid:/{print $2}' "/proc/$parent/status")
        done
        (( parent > 1 )) || fail "No independent SSH session"
    fi
    if [[ ! -d $control ]]; then
        mkdir -p "$control"/{tools,kernel-open,target}
        install -m 0600 "$state/nvidia_rs.ko" "$control/kernel-open/nvidia_rs.ko"
        for file in run_live_control live_control_test probe_original_clients probe_original_software_controls_replay; do
            install -m 0600 "tools/$file.py" "$control/tools/"
        done
        install -m 0700 "$run/compat32-rust-driver" "$control/target/"
        printf '%s  %s\n' "$digest" "$control/kernel-open/nvidia_rs.ko" | sha256sum -c -
        echo "LIVE_REPORT=$control/live.json"
        sync -f "$dir"
        health
        if ! python3 -IB "$control/tools/run_live_control.py" > "$control/live.json"; then
            python3 -IB tools/gp104/gates.py failure "$control/live.json" "$digest" || true
            fail "Echec live. Ne pas reessayer."
        fi
        lab_boot
        python3 -IB tools/gp104/gates.py live "$control/live.json" "$digest"
        cp "$state/receipt" "$control/passed"
        sync -f "$dir"
    fi
    verified_live || fail "Controle incomplet. Ne pas reessayer."
    echo "LIVE=PASS VALIDATION=${lab_validation_total}/${lab_validation_total}"
    [[ $mode != live ]] || return 0
    if [[ $mode == local ]] || uses_keyboard_signal; then
        if uses_keyboard_signal; then
            echo "Regardez le voyant Verr. Maj et le retroeclairage ASUS. Deux allumages de deux secondes."
            echo "Seul un signal vu sur le clavier compte. Les lignes de relecture ne suffisent pas."
            sleep 2
        else
            echo "Test du retroeclairage du clavier ASUS"
        fi
        signal_keyboard 2 || fail "Signal clavier non verifie. Reprise annulee."
        echo "La console peut rester noire jusqu'au redemarrage manuel. Aucun redemarrage automatique."
        echo "Attendre les 4 clignotements de fin de collecte. Ne pas relancer en cas de blocage."
        if uses_keyboard_signal; then
            echo "Signal de fin sur Verr. Maj. Deux allumages, quatre secondes de pause, deux allumages."
        fi
        confirm_local
        if [[ $mode == gp104-rm-@(runtime|reserve|extension|gr|pfifo|execute) ]]; then
            # Bind consent to this boot, profile, run and exact module.
            printf '%s %s %s %s\n' "$run" "$head" "$digest" "$mode" > "$dir/${mode#gp104-}.confirmed"
            sync -f "$dir"
        fi
    fi
    # No PTY, pipes or user-session lifetime dependency for the service.
    flock -u 9
    systemd-run --quiet --collect --wait --service-type=exec --unit="$unit" \
        --property=StandardOutput=journal --property=StandardError=journal \
        /usr/bin/bash "$script" worker "$mode" "${run##*/}" "$head" "$digest" "$SUDO_UID" "$SUDO_GID"
}

# Only copy text as the requesting user. Never redirect root output directly
# into a user-controlled file or export the raw kernel log or kernel cmdline.
publish_result() {
    setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
        /usr/bin/bash -c 'umask 077; cat > "$1/result.tmp" && mv -T "$1/result.tmp" "$1/result.log" && sync -f "$1"' \
        bash "$run" < "$out/summary"
}
