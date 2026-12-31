"""One Linux RM client on a GP104 Laboratory profile. No engine or memory ioctls.

The x86-64 envelopes are those of tools/check_rmapi_binary.py (580.178.04).
The attached device and IN_USE lifetime are checked against the replacement's
GpuTable and Node. In each runtime trial, first open also waits for
the parked control worker. The caller must separately check its kernel
stop message because close(2) cannot report the result of the final fput.
"""
import contextlib
import ctypes
import fcntl
import json
import os
from pathlib import Path
import stat
import struct
import sys

BDF = "0000:01:00.0"
PCI = Path("/sys/bus/pci/devices") / BDF
MODULE = Path("/sys/module/nvidia_rs")
CTL = "nvidia-rs-rmapi-ctl"
GPU = "nvidia-rs-rmapi-gpu0"
VERSION = "580.178.04"
GPU_ID, INVALID = 0x100, 0xffffffff
DEVICE, SUBDEVICE = 0x5c100001, 0x5c100002
CARD = struct.Struct("<B3xIBBBxHHIH2xQQQQI12x")
ALLOC = struct.Struct("<IIIIQQIIII")
CONTROL = struct.Struct("<IIIIQII")
FREE = struct.Struct("<IIII")
VERSION_REQ = struct.Struct("<II64s")
OFF = """gp104_rm_initial gp104_rm_runtime runtime_engines live_pci_irq enable_resizable_bar bringup_bar1
hardware_inventory pascal_cold_post_unverified compat_chardev_major
gp104_display_handoff gp104_retained_console gp104_cold_topology
gp104_protection_diagnostic gp104_pmu_observe gp104_dma_observe
gp104_scan_observe gp104_surface_observe gp104_schedule_window
gp104_nvdec_observe gp104_nvdec_capacity gp104_nvdec_qualify gp104_nvdec_scrub
gp104_vram_check gp104_acr_check gp104_fecs_check gp104_golden_check
gp104_residency_check gp104_rm_reserve_compute gp104_rm_test_extension
gp104_rm_hold_gr gp104_rm_pfifo gp104_rm_execute gp104_rm_shared_ce gp104_rm_userd_l2
gp104_rm_resident_end gp104_rm_ce_copy gp104_rm_sm61_compute gp104_rm_sm61_dma gp104_rm_context_prefix""".split()
PARAMETERS = dict.fromkeys(OFF, "N")
PARAMETERS.update(gp104_rm_attach_check="Y", pci_target=BDF, bringup="0",
                  driver_version=VERSION, strict_version_check="Y", gsp_abi="580",
                  NVreg_DeviceFileMode=str(0o600), enable_pcie_relaxed_ordering="0")
RUNTIME_PARAMETERS = dict(PARAMETERS, gp104_rm_attach_check="N", gp104_rm_runtime="Y",
                          gp104_rm_initial="Y", runtime_engines="Y",
                          gp104_display_handoff="Y", gp104_nvdec_scrub="Y")
RESERVE_PARAMETERS = dict(RUNTIME_PARAMETERS, gp104_rm_reserve_compute="Y")
EXTENSION_PARAMETERS = dict(RESERVE_PARAMETERS, gp104_rm_test_extension="Y")
GR_PARAMETERS = dict(RESERVE_PARAMETERS, gp104_rm_hold_gr="Y")
PFIFO_PARAMETERS = dict(GR_PARAMETERS, gp104_rm_pfifo="Y")
EXECUTE_PARAMETERS = dict(PFIFO_PARAMETERS, gp104_rm_execute="Y", gp104_rm_shared_ce="Y",
                          gp104_rm_userd_l2="Y")
PF_KTHREAD = 0x00200000  # include/linux/sched.h


def require(ok, label):
    if not ok:
        raise ValueError(f"GP104 RM: {label}")


def valid_bar0(base):
    # BAR0 may be relocated by the platform. BAR1 and BAR3 enclose the
    # known display apertures and must not intersect this 16 MiB window.
    return (type(base) is int and 0 < base < 1 << 64 and base % 0x1000000 == 0
            and not 0xb0000000 <= base < 0xc2000000)


def valid_client(handle):
    # The legacy internal modeset handle also has the user-client prefix.
    return type(handle) is int and handle >> 20 == 0xc1d and handle != 0xc1d0f000


def selected_profile(runtime, reserve_compute, test_extension=False, hold_gr=False, pfifo=False, execute=False):
    """The caller selects a profile independently of the observed module or JSON."""
    require(all(type(flag) is bool for flag in (runtime, reserve_compute, test_extension, hold_gr, pfifo, execute))
            and (runtime or not reserve_compute)
            and (reserve_compute or not (test_extension or hold_gr))
            and not (test_extension and hold_gr)
            and (hold_gr or not pfifo)
            and (pfifo or not execute),
            "invalid profile")
    if execute:
        return "gp104-rm-execute", EXECUTE_PARAMETERS
    if pfifo:
        return "gp104-rm-pfifo", PFIFO_PARAMETERS
    if hold_gr:
        return "gp104-rm-gr", GR_PARAMETERS
    if test_extension:
        return "gp104-rm-extension", EXTENSION_PARAMETERS
    if reserve_compute:
        return "gp104-rm-reserve", RESERVE_PARAMETERS
    if runtime:
        return "gp104-rm-runtime", RUNTIME_PARAMETERS
    return "gp104-rm-attach", PARAMETERS


def profile(runtime=False, reserve_compute=False, test_extension=False, hold_gr=False, pfifo=False, execute=False):
    """Check cached PCI identity, apertures and active Laboratory configuration."""
    _, parameters = selected_profile(runtime, reserve_compute, test_extension, hold_gr, pfifo, execute)
    require(os.geteuid() == 0 and not int(Path("/proc/sys/kernel/tainted").read_text()) & 128,
            "root and healthy kernel required")
    args = Path("/proc/cmdline").read_text().split()
    excluded = {m for arg in args if arg.startswith("module_blacklist=")
                for m in arg.partition("=")[2].split(",")}
    require("systemd.unit=multi-user.target" in args, "Laboratory only")
    for m in ("nvidia", "nvidia_drm", "nvidia_uvm", "nvidia_modeset", "nvidia_peermem", "nouveau"):
        require(m in excluded and not (MODULE.parent / m).exists(), m)
    for name, value in parameters.items():
        require((MODULE / "parameters" / name).read_text().strip() == value, name)
    require((PCI / "driver").resolve(strict=True) == Path("/sys/bus/pci/drivers/nvidia_rs")
            and (PCI / "driver/module").resolve(strict=True) == MODULE
            and (PCI / "iommu_group").is_symlink(), "PCI binding")
    identity = [int((PCI / key).read_text(), 16) for key in
                ("vendor", "device", "subsystem_vendor", "subsystem_device")]
    require(identity == [0x10de, 0x1be0, 0x1043, 0x1bf0], "PCI identity")
    graphics = Path("/sys/class/graphics")
    if runtime:
        # A successful initial admission already removed the platform child.
        # Enumerate both parents so a failed sysfs read cannot count as absence.
        require(not any(p.name.startswith("simple-framebuffer.") for p in PCI.iterdir())
                and not any(p.name.startswith("fb") and p.name[2:].isdigit()
                            for p in graphics.iterdir()), "display handoff")
    else:
        fb = graphics / "fb0"
        framebuffer = (fb / "device").resolve(strict=True)
        require((fb / "name").read_text().strip() == "simpledrmdrmfb"
                and framebuffer.parent == PCI.resolve(strict=True)
                and framebuffer.name.startswith("simple-framebuffer."), "simpledrm")
    resources = (PCI / "resource").read_text().splitlines()
    bar0 = int(resources[0].split()[0], 16)
    require(valid_bar0(bar0), "BAR0 location")
    for i, base, size in ((0, bar0, 0x1000000), (1, 0xb0000000, 0x10000000),
                          (3, 0xc0000000, 0x2000000)):
        start, end, flags = (int(s, 16) for s in resources[i].split())
        require(start == base and end - start + 1 == size
                and flags & 0x1f00 == 0x200 and not flags & 0x20000000,
                f"BAR{i}")
    return int((PCI / "irq").read_text()), int((PCI / "revision").read_text(), 16), bar0


def runtime_workers(proc=Path("/proc")):
    """Read kernel worker identities without opening another RM descriptor."""
    found = []
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            row = (entry / "stat").read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            continue  # unrelated short-lived task
        # comm may itself contain spaces, ')' or non-UTF8 bytes. The fields
        # following its last ')' begin with state, field 3 of proc_pid_stat.
        pid, left, rest = row.partition(b" (")
        name, right, tail = rest.rpartition(b") ")
        fields = tail.split()
        require(left and right and pid == entry.name.encode() and len(fields) >= 20,
                "process identity")
        require(fields[0] != b"D" or (b"nvidia" not in name and b"nv_open_q" not in name),
                "blocked driver task")
        if name.startswith(b"nvidia_rs_rt"):
            found.append(dict(name=name.decode("ascii"), pid=int(pid), flags=int(fields[6]),
                              start_ticks=int(fields[19])))
    return found


def worker_identity(sample, active):
    require(type(sample) is list and len(sample) == int(active), "runtime worker count")
    if not active:
        return None
    worker = sample[0]
    require(type(worker) is dict and worker.keys() == {"name", "pid", "start_ticks", "flags"}
            and worker["name"] == "nvidia_rs_rt0", "runtime worker slot")
    for field in ("pid", "start_ticks", "flags"):
        require(type(worker[field]) is int and worker[field] > 0, "runtime worker " + field)
    require(worker["pid"] < 1 << 31 and worker["start_ticks"] < 1 << 64, "runtime worker identity")
    require(worker["flags"] < 1 << 32 and worker["flags"] & PF_KTHREAD, "kernel thread")
    return worker["pid"], worker["start_ticks"]


@contextlib.contextmanager
def node(name):
    """Only these two private misc devices, with no stock major or symlink fallback."""
    require(name in (CTL, GPU), "node")
    path = Path("/dev") / name
    misc = Path("/sys/class/misc") / name
    dev = (misc / "dev").read_text().strip()
    major, minor = map(int, dev.split(":"))
    require(major == 10 and (Path("/sys/dev/char") / dev).resolve(strict=True)
            == misc.resolve(strict=True), "misc device identity")
    before = path.lstat()
    require(stat.S_ISCHR(before.st_mode) and before.st_rdev == os.makedev(major, minor)
            and before.st_uid == 0 and stat.S_IMODE(before.st_mode) == 0o600, name)
    fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        current = os.fstat(fd)
        require(os.path.samestat(before, current) and before.st_rdev == current.st_rdev
                and before.st_mode == current.st_mode and current.st_uid == 0, "node changed")
        yield fd
    finally:
        os.close(fd)


def ioctl(fd, escape, request):
    # _IOWR('F', escape, size). A nonzero RM status must also be rejected.
    command = 0xc0004600 | len(request) << 16 | escape
    buf = bytearray(request)
    require(fcntl.ioctl(fd, command, buf, True) == 0, f"escape {escape:#x}")
    return buf


def check_reply(layout, reply, status, label):
    fields = layout.unpack(reply)
    require(fields[status] == 0, f"{label} status {fields[status]:#x}")
    return fields


def alloc(fd, client, parent, handle, klass, params=b""):
    block = ctypes.create_string_buffer(params, len(params)) if params else None
    address = ctypes.addressof(block) if block is not None else 0
    request = ALLOC.pack(client, parent, handle, klass, address, 0, len(params), 0, INVALID, 0)
    fields = check_reply(ALLOC, ioctl(fd, 0x2b, request), 8, f"alloc {klass:#x}")
    if not klass:
        handle = fields[2]
        require(valid_client(handle), "client handle")
    require(fields[:4] == (client, parent, handle, klass or 0x41), "allocation identity")
    return handle


def control(fd, client, obj, cmd, count, first=0):
    words = (ctypes.c_uint32 * count)(first)
    request = CONTROL.pack(client, obj, cmd, 0, ctypes.addressof(words), ctypes.sizeof(words), INVALID)
    fields = check_reply(CONTROL, ioctl(fd, 0x2a, request), 6, f"control {cmd:#x}")
    require(fields[:3] == (client, obj, cmd), "control identity")
    return list(words)


def free(fd, client, parent, handle):
    request = FREE.pack(client, parent, handle, INVALID)
    fields = check_reply(FREE, ioctl(fd, 0x29, request), 3, "free")
    require(fields[:3] == (client, parent, handle), "free identity")
    return fields[2]


def expected_card(irq, bar0):
    return [1, 0, 1, 0, 0, 0x10de, 0x1be0, GPU_ID, irq,
            bar0, 0x1000000, 0xb0000000, 0x10000000, 0]


def validate(data):
    """Reject incomplete, mixed or inconsistent saved observations, without I/O."""
    require(type(data) is dict, "record")
    irq, revision, client = (data.get(k) for k in ("irq", "revision", "client"))
    require(type(irq) is int and 0 <= irq <= 0xffff, "irq")
    require(type(revision) is int and 0 <= revision < 255, "revision")
    require(valid_client(client), "client")
    card = data.get("card")
    require(type(card) is list and len(card) == 14 and valid_bar0(card[9]), "card")
    expected = dict(schema=1, bdf=BDF, version=VERSION, irq=irq, revision=revision,
                    card=expected_card(irq, card[9]), client=client, gpu_id=GPU_ID,
                    probed=[[GPU_ID], [GPU_ID]], attached=[[], [GPU_ID], []],
                    objects=[DEVICE, SUBDEVICE], freed=[SUBDEVICE, DEVICE, client],
                    architecture=[0x130, 4, 0xa1, 0],
                    pci=[0x1be010de, 0x1bf01043, revision, 0x1be0],
                    id_info=[[GPU_ID, bit, 0, 0, 0, GPU_ID, 0, INVALID] for bit in (0, 1, 0)],
                    in_use=[0, 1, 0])
    require(data.keys() == expected.keys(), "fields")
    # JSON booleans and floating-point values are not status or identity words.
    for key, value in expected.items():
        require(json.dumps(data[key]) == json.dumps(value), key)


def validate_runtime(data, reserve_compute=False, test_extension=False, hold_gr=False, pfifo=False, execute=False):
    """Validate the client's worker observations and all original control replies."""
    expected, _ = selected_profile(True, reserve_compute, test_extension, hold_gr, pfifo, execute)
    require(type(data) is dict and type(data.get("schema")) is int and data["schema"] == 2
            and data.get("profile") == expected, "runtime profile")
    record = data.copy()
    samples = record.pop("workers", None)
    require(type(samples) is list and len(samples) == 4, "runtime worker samples")
    worker_identity(samples[0], False)
    require(worker_identity(samples[1], True) == worker_identity(samples[2], True),
            "runtime worker changed")
    worker_identity(samples[3], False)
    del record["profile"]
    record["schema"] = 1
    validate(record)


def measure(runtime=False, reserve_compute=False, test_extension=False, hold_gr=False, pfifo=False, execute=False):
    def stage(label):
        if runtime:
            print(f"GP104_RM_STAGE={label}", file=sys.stderr, flush=True)

    def sample(active):
        workers = runtime_workers()
        identity = worker_identity(workers, active)
        data["workers"].append(workers)
        return identity

    flags = (runtime, reserve_compute, test_extension, hold_gr, pfifo, execute)
    name, _ = selected_profile(*flags)
    stage("profile")
    initial = profile(*flags)
    irq, revision, bar0 = initial
    require(0 <= irq <= 0xffff and 0 <= revision < 255, "PCI metadata")
    if runtime:
        worker_identity(runtime_workers(), False)
    stage("control-open")
    with node(CTL) as fd:
        version = ioctl(fd, 0xd2, VERSION_REQ.pack(0, 0, VERSION.encode()))
        require(version == VERSION_REQ.pack(0, 1, VERSION.encode()), "version reply")
        cards = ioctl(fd, 0xc8, bytes(32 * CARD.size))
        require(cards == CARD.pack(*expected_card(irq, bar0)) + bytes(31 * CARD.size), "card inventory")
        card = list(CARD.unpack_from(cards))
        client = alloc(fd, 0, 0, 0, 0)
        data = dict(schema=1, bdf=BDF, irq=irq, revision=revision, card=card, client=client,
                    version=version[8:].split(b"\0", 1)[0].decode("ascii"),
                    probed=[], attached=[], id_info=[], in_use=[], freed=[])

        def probed():
            words = control(fd, client, client, 0x214, 96)
            require(words == [GPU_ID] + [INVALID] * 63 + [0] * 32, "probed IDs")
            data["probed"].append(words[:1])

        def attached(count):
            words = control(fd, client, client, 0x201, 32)
            require(words == [GPU_ID] * count + [INVALID] * (32 - count), "attached IDs")
            data["attached"].append(words[:count])

        def info(bit):
            words = control(fd, client, client, 0x205, 8, GPU_ID)
            require(words == [GPU_ID, bit, 0, 0, 0, GPU_ID, 0, INVALID], "GPU ID info")
            data["id_info"].append(words)
            data["in_use"].append(words[1] & 1)
            return words

        probed()
        attached(0)
        require(profile(*flags) == initial, "changed before attach")
        if runtime:
            data.update(schema=2, profile=name, workers=[])
            sample(False)
        stage("gpu-open")
        # No retry or additional ioctl on any failure. Last close retires the
        # corresponding objects even if an explicit RM_FREE could not complete.
        with node(GPU):
            if runtime:
                stage("worker-check")
                worker = sample(True)
            stage("client")
            attached(1)
            before = info(0)
            params = struct.pack("<IIIIIIQQQII", before[2], client, 0, 0, 0, 0, 0, 0, 0, 2, 0)
            device = alloc(fd, client, client, DEVICE, 0x80, params)
            sub = alloc(fd, client, device, SUBDEVICE, 0x2080, struct.pack("<I", before[3]))
            data["objects"] = [device, sub]
            info(1)
            data["gpu_id"], = control(fd, client, sub, 0x20800142, 1)
            require(data["gpu_id"] == GPU_ID, "subdevice ID")
            data["architecture"] = control(fd, client, sub, 0x20801701, 4)
            require(data["architecture"] == [0x130, 4, 0xa1, 0], "architecture")
            data["pci"] = control(fd, client, sub, 0x20801801, 4)
            require(data["pci"] == [0x1be010de, 0x1bf01043, revision, 0x1be0], "subdevice PCI")
            data["freed"].append(free(fd, client, device, sub))
            data["freed"].append(free(fd, client, client, device))
            info(0)
            if runtime:
                require(sample(True) == worker, "runtime worker changed")
            stage("gpu-close")
        if runtime:
            stage("worker-stop-check")
            sample(False)
        attached(0)
        probed()
        data["freed"].append(free(fd, client, 0, client))
    require(profile(*flags) == initial, "changed after detach")
    if runtime:
        validate_runtime(data, reserve_compute, test_extension, hold_gr, pfifo, execute)
    else:
        validate(data)
    stage("complete")
    return data


def main(args):
    reserve = ["--runtime", "--reserve-compute"]
    pfifo = reserve + ["--hold-gr", "--pfifo"]
    require(args in ([], reserve[:1], reserve, reserve + ["--test-extension"], reserve + ["--hold-gr"],
                     pfifo, pfifo + ["--execute"]),
            "unexpected arguments")
    data = measure(runtime=bool(args), reserve_compute=len(args) >= 2,
                   test_extension="--test-extension" in args, hold_gr="--hold-gr" in args,
                   pfifo="--pfifo" in args, execute="--execute" in args)
    print(json.dumps(data, sort_keys=True))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, IndexError, struct.error) as error:
        sys.exit(str(error))
