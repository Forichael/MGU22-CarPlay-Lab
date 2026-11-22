"""Execute the carplay producer's SessionFinalized action and capture its proxy arguments."""
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM
from unicorn import arm64_const as arm

from .available import VERSIONS, _pages


def session_report(root, version, device_id, manual, handler=25):
    """Qt provides the selected transition; the ELF supplies reason, result, role and active ID."""
    digest = VERSIONS[version][0]
    shift = 0 if version == "007_022_010" else 0xF20
    at = lambda va: va - shift
    addresses = tuple(at(i) for i in (0x3D5B18, 0x3EA5E0, 0x3D556C, 0x3D592C, 0x3C8554,
                                     0x3C81AC, 0x3D6144, 0x3C8634, 0x3C8718, 0x3C82E4,
                                     0x3B8908, 0x3B89FC, 0x3C8E44))
    path = Path(root) / version / "elf/carplay"
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for page, data in _pages(path, digest, addresses, path.stat().st_mtime_ns).items():
        cpu.mem_map(page, 4096)
        cpu.mem_write(page, data)
    ram = 0x2100000
    cpu.mem_map(ram, 0x3000)
    got = 0x76A000 if shift == 0 else 0x768000
    cpu.mem_map(got - 0x1000, 0x4000)
    sp = ram + 0x2400
    cpu.reg_write(arm.UC_ARM64_REG_SP, sp)

    def put(addr, n, width=8):
        cpu.mem_write(addr, n.to_bytes(width, "little"))

    def read(addr, width):
        return int.from_bytes(cpu.mem_read(addr, width), "little")

    def x(reg, n=None):
        if n is None:
            return cpu.reg_read(arm.UC_ARM64_REG_X0 + reg)
        cpu.reg_write(arm.UC_ARM64_REG_X0 + reg, n)

    trace = []
    executed = []
    cpu.hook_add(UC_HOOK_CODE, lambda uc, pc, size, data: executed.append(pc))

    def block(label, start, end):
        executed.clear()
        cpu.emu_start(at(start), at(end), count=200)
        if cpu.reg_read(arm.UC_ARM64_REG_PC) != at(end):
            raise RuntimeError(f"carplay/{label} 未到达 {at(end):#x}")
        trace.append({"source": "carplay", "stage": label, "pc": hex(at(start)),
                      "end_pc": hex(at(end)), "instructions": len(executed), "stub_sites": []})

    context, session, req, manager = [ram + i for i in (0x200, 0x500, 0x700, 0x800)]
    active = session + 0x18
    put(got + 0x2000 + 0xAE8, ram)  # dynamic linker's __stack_chk_guard
    put(context, session)
    put(req, device_id, 2)
    put(manager + 0x50, session)
    x(20, context)
    x(21, req)
    block("EstablishConnectionRequest.storeActiveID", 0x3D5B18, 0x3D5B30)
    # Only the selection of the registered Qt transition is supplied.
    transition = 0x3D592C if manual else 0x3D556C
    block("Connected.DisconnectRequest" if manual else "Connected.SessionFinalized",
          transition, transition + 4)
    put(sp + 0xC, x(1), 4)  # setter's saved W1 argument, after logging
    x(19, manager)
    block("setDisconnectReason.store", 0x3C8554, 0x3C8564)
    x(0, active)
    block("Idle.activeDeviceNonzero", 0x3C81AC, 0x3C81C0)
    nonzero = bool(x(0))
    block("Idle.branchToReport", 0x3D6144, 0x3D6188 if nonzero else 0x3D614C)
    report = {"sha256": digest, "reason": read(active, 4), "registered_handler": handler,
              "transition": "DisconnectRequest then SessionFinalized" if manual else "SessionFinalized",
              "steps": trace, "proxy_arguments": None}
    if nonzero:
        x(19, active)
        block("reportDisconnectReason.readAndMap", 0x3C8634, 0x3C86D8)
        status = x(1)
        # The provider adapter receives the active-ID pointer and a reference
        # to the status value. Debug/logging and IPC marshalling are outside.
        provider, proxy, vtable, status_slot = [ram + i for i in (0x900, 0xA00, 0xB00, 0xC00)]
        put(status_slot, status, 4)
        put(provider + 0x20, proxy)
        put(provider + 0x60, handler, 1)
        put(proxy, vtable)
        put(vtable + 8, ram + 0xF00)
        x(0, active)
        x(19, provider)
        x(21, status_slot)
        block("reportActiveID.arguments", 0x3C82E4, 0x3C82F0)
        x(22, x(2))
        x(23, x(1))
        x(20, x(0))
        block("setConnectionStatus.proxyArgs", 0x3B8908, 0x3B898C)
        args = {"id": read(x(1), 2), "handler": read(x(2), 1), "role": read(x(3) + 8, 1),
                "result": read(x(4) + 8, 1)}
        report.update(internal_status=status, proxy_arguments=args)
        x(0, active)
        block("prepareForNewConnection.clearActiveID", 0x3C8E44, 0x3C8E50)
    report["active_id_after_cleanup"] = read(active + 6, 2)
    return report
