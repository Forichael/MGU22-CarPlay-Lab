"""Run bounded devicemanager AArch64 slices against one synthetic paired record.

The inputs to the skipped IPC, container operations and scheduler stages are
reported alongside the program counters. No historical replay output is read.
"""

from hashlib import sha256
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import (
    Uc, UcError, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_MODE_ARM,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
)


DEFAULT_ROOT = Path(__file__).resolve().parents[2] / "carplay-research/firmware-analysis/20261120-psdz-ivi"
DIGESTS = {
    "007_022_010": "d4e44c9af3c99eaae0fb18d4cc470a7cde50bac64e284cc71782d65bcf04f060",
    "006_012_003": "87e85c25461ee17750ad27f58671e82fe3ab617c32ebb224181453834d36ab00",
}

# Addresses in the isolated Unicorn address space, unrelated to real vehicle IDs.
RAM = 0x40000000
RECORD = RAM + 0x1000
GRADES = RAM + 0x3000
ROLE = RAM + 0x4000
CAPS = {5: RAM + 0x5000, 6: RAM + 0x5100}
RESULT = RAM + 0x6000
SP = RAM + 0x18000
IPC = RAM + 0x1F000
DEVICE_ID = 42
SEQUENCER = RAM + 0x7000
BACKEND = RAM + 0x8000
PROXY_NODE = RAM + 0x9000
STRINGS = RAM + 0xA000


class _Machine:
    def __init__(self, root, version):
        self.path = Path(root) / version / "elf/devicemanager"
        self.blob = self.path.read_bytes()
        self.digest = sha256(self.blob).hexdigest()
        if self.digest != DIGESTS[version]:
            raise ValueError(f"devicemanager SHA-256 不匹配 {self.path}: {self.digest}")
        elf = ELFFile(BytesIO(self.blob))
        self.segments = [s.header for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.newer = version == "007_022_010"
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(RAM, 0x20000)
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)
        self.uc.hook_add(UC_HOOK_CODE, self._instruction)
        self.steps = []
        # Dynamic linker would resolve this imported stack canary pointer.
        canary = self.address(0x1D93AB8, 0x1D47AB8)
        self._load_page(canary)
        self.put(canary, RAM)
        self.uc.reg_write(UC_ARM64_REG_SP, SP)
        self.put(ROLE + 8, 2, 1)
        self.bind_record(RECORD)

    def address(self, newer, older):
        return newer if self.newer else older

    def _load_page(self, addr):
        page = addr & ~4095
        for seg in self.segments:
            start = seg.p_vaddr
            if not start <= addr < start + seg.p_memsz:
                continue
            self.uc.mem_map(page, 4096)
            lo = max(page, start)
            hi = min(page + 4096, start + seg.p_filesz)
            if lo < hi:
                offset = seg.p_offset + lo - start
                self.uc.mem_write(lo, self.blob[offset:offset + hi - lo])
            return True
        return False

    def _unmapped(self, _uc, _access, addr, _size, _value, _data):
        return self._load_page(addr)

    def put(self, addr, value, width=8):
        self.uc.mem_write(addr, int(value).to_bytes(width, "little"))

    def read(self, addr, width):
        return int.from_bytes(self.uc.mem_read(addr, width), "little")

    def reg(self, index, value=None):
        register = UC_ARM64_REG_X0 + index  # X0..X28 are consecutive.
        if value is None:
            return self.uc.reg_read(register)
        self.uc.reg_write(register, value)

    def bind_record(self, addr):
        self.put(addr + 8, DEVICE_ID, 2)
        self.put(addr + 0x828, GRADES)
        self.put(addr + 0xD2, 1, 1)  # BluetoothDeviceRecord::isValid

    def string(self, addr, data, value):
        payload = value.encode("ascii")
        self.put(addr, data)
        self.put(addr + 8, len(payload))
        self.uc.mem_write(data, payload + b"\0")

    def _std_string(self, address):
        return bytes(self.uc.mem_read(self.read(address, 8), self.read(address + 8, 8)))

    def _fixture_compare(self, firmware_literal=False):
        left = self._std_string(self.reg(0))
        if firmware_literal:
            addr = self.reg(1)
            segment = next(s for s in self.segments if s.p_vaddr <= addr < s.p_vaddr + s.p_filesz)
            offset = segment.p_offset + addr - segment.p_vaddr
            right = self.blob[offset:self.blob.index(b"\0", offset, offset + 256)]
        else:
            right = self._std_string(self.reg(1))
        return ((left > right) - (left < right)) & 0xFFFFFFFF

    def _instruction(self, _uc, pc, _size, _data):
        if pc in self.stops:
            self.uc.emu_stop()
            return
        if pc in self.stubs:
            self.called_stubs.add(pc)
            value = self.stubs[pc]
            if callable(value):
                value = value()
            if value is not None:
                self.reg(0, value)
            self.uc.reg_write(UC_ARM64_REG_PC, pc + 4)
        else:
            self.count += 1

    def run(self, stage, start, *endpoints, stubs=None):
        self.stops = endpoints
        self.stubs = stubs or {}
        self.count = 0
        self.called_stubs = set()
        try:
            self.uc.emu_start(start, 0, count=1800)
        except UcError as exc:
            pc = self.uc.reg_read(UC_ARM64_REG_PC)
            raise RuntimeError(f"{stage} 在 {pc:#x} 执行失败") from exc
        pc = self.uc.reg_read(UC_ARM64_REG_PC)
        if pc not in endpoints:
            raise RuntimeError(f"{stage} 未到达已核验的终点，PC={pc:#x}")
        self.steps.append(dict(source="firmware", stage=stage, pc=hex(start),
                               end_pc=hex(pc), instructions=self.count,
                               stub_sites=[hex(address) for address in sorted(self.called_stubs)]))
        return pc

    def snapshot(self):
        return dict(device_id=self.read(RECORD + 8, 2), role2_grade=self.read(GRADES + 8, 4),
                    cap6_connected=bool(self.read(CAPS[6], 1)))

    def cap_lookup(self):
        return CAPS[self.reg(1)]

    def role_update(self):
        """Run both the native setFunctionStatus calculation and its record write."""
        p = self.address
        self.put(SP + 0x58, self.reg(0))
        self.put(SP + 0x50, self.reg(1))
        self.put(SP + 0x4C, self.reg(2), 4)
        self.put(SP + 0x4B, self.reg(3), 1)
        self.run("setFunctionStatus.calculate", p(0x111CEAC, 0x10F1644),
                 p(0x111CF38, 0x10F16D0))
        self.run("setFunctionStatus.write", p(0x111D17C, 0x10F1914),
                 p(0x111D1AC, 0x10F1944))

    def cleanup(self, manual):
        p = self.address
        reader_log = p(0x1123B68, 0x10F8300)
        if manual:
            gate = p(0x10EE7E4, 0x10C33E4)
            already_down = p(0x10EEB18, 0x10C3718)
            self.put(SP + 0x10, RECORD)
            pc = self.run("disconnectCarPlay.cap6", gate, gate + 0x1C, already_down,
                          stubs={gate + 8: self.cap_lookup, reader_log: None})
            if pc == already_down:
                return

        gate = p(0x10F4D68, 0x10C9AE0)
        role_down = p(0x10F5460, 0x10C9FC8)
        self.put(SP + 0x10, RECORD)
        if self.run("disconnectCarPlayRoles.role2", gate, gate + 0x30, role_down,
                    stubs={gate + 0x24: None}) == role_down:
            return
        gate = p(0x13A9D64, 0x13745F0)
        self.put(SP + 0x40, RECORD)
        if self.run("updateDataBtDisconnected.validBluetooth", gate, gate + 0x1C,
                    gate + 0x80) == gate + 0x1C:
            return
        gate = p(0x13A9DE4, 0x1374670)
        self.put(SP + 0x3C, 6, 4)
        pc = self.run("updateDataBtDisconnected.cap6", gate, gate + 0x58, gate + 0xC4,
                      stubs={gate + 8: lambda: int(self.reg(1) in CAPS),
                             gate + 0x28: self.cap_lookup, reader_log: None})
        if pc == gate + 0x58:
            return
        write = p(0x13AA11C, 0x13749A8)
        self.run("updateDataBtDisconnected.clearCap6", write, write + 0x14,
                 stubs={write + 8: self.cap_lookup, p(0x1123BB0, 0x10F8348): None})
        # This fixture supplies the one wireless mapped role, 2, and no USB usage.
        self.put(SP + p(0xB0, 0xC0) + 8, 2, 1)
        write = p(0x13AA974, 0x1375194)
        setter = p(0x111D88C, 0x10F2024)
        self.run("updateDataBtDisconnected.setConnected", write, setter)
        enabled = self.reg(2)
        # Start after diagnostics, with the native setter's frame explicitly restored.
        self.put(SP + 0x18, self.reg(0))
        self.put(SP + 0x10, self.reg(1))
        self.put(SP + 0xF, enabled, 1)
        self.run("setConnected.arguments", setter + 0x9C, p(0x111CE70, 0x10F1608))
        self.role_update()

    def hotspot_loss(self):
        p = self.address
        # updateRecord constructs a new local role on every State notification.
        # Stage the legacy Disconnected / previously Connected leg with AA inactive.
        frame_start = p(0xF17B44, 0xEEF634)
        self.run("WifiStationHandler.defaultRole", frame_start, frame_start + 8)
        self.string(SP + 0xC8, STRINGS, "Connected")
        previous = p(0xF18980, 0xEF0470)
        self.run("WifiStationHandler.previousState", previous, previous + 0x54,
                 stubs={p(0x6787A8, 0x667E6C): lambda: self._fixture_compare(True)})
        self.put(SP + 0x20, RECORD)
        dispatch = p(0xF18C1C, 0xEF0554)
        self.run("WifiStationHandler.updateDataWifiDisconnected.args", dispatch, dispatch + 12)
        # Receiver uses the same numeric stack offset as the station role. Preserve
        # the object across these independent function frames.
        wifi_role = self.read(self.reg(2) + 8, 1)
        self.put(RESULT + 8, wifi_role, 1)
        self.put(SP + 8, RESULT)
        self.put(SP + 0x10, RECORD)
        start = p(0x13AB4A8, 0x1375CB4)
        skip = p(0x13AB744, 0x1375F50)
        pc = self.run("updateDataWifiDisconnected.role8AndConfirmed", start,
                      start + 0x78, skip, stubs={start + 0x6C: None})
        self.steps[-1]["wifi_role"] = wifi_role
        return pc != skip

    def loss_callback(self, idle):
        p = self.address
        self.put(RESULT + 8, 5, 1)  # DeviceManagement.Types.Results.Disconnected
        self.put(SP + 0x40, RESULT)
        start = p(0x10F0C0C, 0x10C5898)
        reached = self.run("connStatusCarPlay.result3Or5", start, start + 0x50, start + 0xBC)
        if reached != start + 0x50:
            return False
        # Supply the state string at the external ABI and compare it to the
        # actual string literal loaded by connStatusCarPlay.
        self.string(SP + 0xB8, STRINGS, "Idle" if idle else "CarPlayConnection")
        compare = p(0x10F0CB4, 0x10C5940)
        self.run("connStatusCarPlay.compareIdle", compare - 0x10, compare + 0x18,
                 stubs={compare: lambda: self._fixture_compare(True)})
        follow = p(0x10F0CEC, 0x10C5978)
        return self.run("connStatusCarPlay.lossBranch", follow, follow + 8,
                        p(0x10F0F38, 0x10C5BC4)) == follow + 8

    def reload(self):
        p = self.address
        # A fresh record receives the same persistent device ID and the saved
        # role-2 capable bit. Current role state is not stored in that field.
        self.put(GRADES + 8, 0, 4)
        self.put(SP + 8, RECORD)
        self.put(SP + 0x3C, 2, 4)
        start = p(0x144A9B0, 0x14141A4)
        setter = p(0x111D738, 0x10F1ED0)
        self.run("convertStringToDeviceRecord.capableBit", start, setter, stubs={start + 8: 1})
        self.put(SP + 0x18, self.reg(0))
        self.put(SP + 0x10, self.reg(1))
        self.put(SP + 0xF, self.reg(2), 1)
        self.put(SP + 0xE, self.reg(3), 1)
        self.run("setCapable.arguments", setter + 0xA0, p(0x111CE70, 0x10F1608))
        self.role_update()
        self.put(SP + 8, RECORD)
        start = p(0x144A9F8, 0x14141EC)
        self.run("convertStringToDeviceRecord.emplaceCap6", start,
                 p(0x111F718, 0x10F3EB0), stubs={start + 0x2C: None})
        cap = CAPS[self.reg(1)]
        self.reg(0, cap)
        constructor = p(0x1123AB8, 0x10F8250)
        self.run("CapabilityState.defaultConnected", constructor, constructor + 0x18)
        self.uc.reg_write(UC_ARM64_REG_SP, SP)  # stopped mid-constructor

    def choose_role(self, trigger):
        p = self.address
        if trigger == "auto":
            # Already in the configured-function iteration. No ranking among other
            # devices or automatic candidate generation is implied.
            start = p(0x11BA57C, 0x118EFE4)
            self.bind_record(SP + 0x168)
            self.put(SP + 0x80, ROLE)
            pc = self.run("isEnableAllConfiguredNeeded.role2", start, start + 0x5C,
                          start + 0x68, stubs={start + 8: 1, start + 0x14: None,
                                              start + 0x50: None})
            if pc == start + 0x68:
                return "auto-filtered"
        self.bind_record(SP + 0x1B8)
        self.put(SP + 0x160 + 8, 2, 1)
        start = p(0x11BFB64, 0x11945CC)
        pc = self.run("isEnableCapabilityNeeded.capable", start, start + 0x28,
                      start + 0x12C, stubs={start + 0x1C: None})
        if pc == start + 0x28:
            return "not-capable"
        start = p(0x11C03B8, 0x1194E20)
        self.put(SP + 0xAC, 1, 1)  # all items initially considered confirmed
        self.put(SP + 0xAD, 0, 1)
        # Iteration's single group contains a single role. C++ iterator helpers
        # are replaced by their one-element/end results. The aggregate flags,
        # isConfirmed(Role) and final decision are firmware instructions.
        pc = self.run("isEnableCapabilityNeeded.confirmed", start, start + 0x90,
                      start + 0x13C, stubs={start + 0x14: None, start + 0x30: None,
                                           start + 0x3C: 0, start + 0x68: None,
                                           start + 0x74: 0})
        return "already-confirmed" if pc == start + 0x90 else None

    def dial(self):
        p = self.address
        start = p(0x11F813C, 0x11CC040)
        self.run("createFunctionCapabilityMap.singleRole", start, start + 0x24)
        first = self.read(SP + 0x418, 4)
        self.selected_role = self.read(SP + 0x418 + 16, 1)
        self.steps[-1].update(role=self.selected_role, capability=first)
        self.reg(19, self.read(RECORD + 8, 2))
        self.put(SP + 0xB8, SEQUENCER)
        start = p(0x11C4570, 0x1198F80)
        self.run("enableCapability.connectSequence", start, p(0x11DDD5C, 0x11B2714))
        self.steps[-1]["device_id"] = self.reg(1)
        self.put(SP + 0x18, self.reg(0))
        self.put(SP + 0x16, self.reg(1), 2)
        start = p(0x11DDDD4, 0x11B278C)
        if self.run("connectSequence.activeTarget", start, start + 0x14,
                    start + 0x60) == start + 0x14:
            self.steps[-1]["active_target"] = self.read(SEQUENCER + 0xCA, 2)
            return "sequence-active"
        start = p(0x11DDED8, 0x11B2890)
        self.run("connectSequence.storeTarget", start, start + 12)
        self.steps[-1]["device_id"] = self.read(SEQUENCER + 0xCA, 2)
        self.put(SP + 0xE0, first, 4)
        reader_log = p(0x1123B68, 0x10F8300)
        start = p(0x11A4B48, 0x11796D0)
        pc = self.run("connectCapability.cap6Connected", start, start + 0x54, start + 0xD0,
                      stubs={start + 8: lambda: int(self.reg(1) in CAPS),
                             start + 0x20: self.cap_lookup, reader_log: None})
        if pc == start + 0x54:
            return "cap6-connected"
        self.reg(20, self.read(RECORD + 8, 2))
        start = p(0x11A607C, 0x117AC04)
        self.run("connectCapability.startCarPlay", start, p(0x10EDA88, 0x10C2688))
        start = p(0x10ED988, 0x10C2588)
        self.bind_record(SP + 0x48)
        self.put(SP + 0x26, 1, 1)
        self.run("isCarPlayCapable.roleEnabledIdCapability", start, start + 0x44,
                 stubs={start + 0x28: lambda: int(self.reg(1) in CAPS)})
        if not self.reg(0):
            return "not-carplay-capable"
        start = p(0x10EEDA0, 0x10C3A00)
        self.put(SP, RECORD)
        pc = self.run("connectIAP.cap5Connected", start, start + 0x24, start + 0x17C,
                      stubs={start + 8: self.cap_lookup, reader_log: None})
        if pc == start + 0x17C:
            return "cap5-connected"
        start = p(0x10EEEDC, 0x10C3B3C)
        self.run("connectIAP.bluetoothBackendArgs", start, start + 0x18)
        self.steps[-1]["capability"] = self.reg(2)
        return None

    def proxy_dial(self, proxy):
        p = self.address
        # GCC red-black tree header and one (key, shared_ptr) node as used by
        # CAPIWrapper::connect. An unrelated registered service is a miss.
        header = BACKEND + 0x268 + 8
        self.put(SP + 0x58, BACKEND)
        self.put(header + 8, PROXY_NODE)
        self.put(header + 16, PROXY_NODE)
        self.put(header + 24, PROXY_NODE)
        self.put(header + 32, 1)
        self.put(PROXY_NODE + 8, header)
        requested_name = "BTservice.IAP.lab"
        self.string(SP + 0xC8, STRINGS, requested_name)
        self.string(PROXY_NODE + 32, STRINGS + 64, requested_name if proxy else "BTservice.IAP.another")
        proxy_object = RAM + 0xB000
        vtable = RAM + 0xC000
        self.put(PROXY_NODE + 64, proxy_object)
        self.put(proxy_object, vtable)
        self.put(vtable + 0x50, IPC)
        start = p(0x74B454, 0x73A674)
        pc = self.run("CAPIWrapper.connect.proxyCount", start, start + 0x24, start + 0x84,
                      stubs={p(0x7D8878, 0x7C5744): self._fixture_compare})
        if pc == start + 0x24:
            start = p(0x74B4C8, 0x73A6E8)
            self.run("CAPIWrapper.connect.missingProxyResult", start, start + 8)
            self.steps[-1]["callback_result"] = self.reg(1)
            return "missing-proxy"
        start = p(0x74B4F8, 0x73A718)
        self.run("CAPIWrapper.connect.proxyAvailable", start, start + 0x1B0,
                 stubs={start: 1})
        # Normal branch: a ready, disconnected proxy, no pending connection
        # requirements, ordinary (non-forced) connect, variant lookup succeeds.
        service_state = STRINGS + 128
        self.string(service_state, STRINGS + 192, "disconnected")
        start = p(0x74B70C, 0x73A92C)
        self.put(SP + 0x4A, 0, 1)
        self.run("CAPIWrapper.connect.serviceState", start, start + 0x2D4,
                 stubs={start + 0x24: service_state, start + 0xE8: service_state,
                        start + 0x22C: service_state,
                        p(0x6787A8, 0x667E6C): lambda: self._fixture_compare(True)})
        self.put(SP + 0x4C, 5, 4)
        self.put(SP + 0x78, 0, 1)
        start = p(0x74BA08, 0x73AC28)
        self.run("CAPIWrapper.connect.capabilityPolicy", start, start + 0x22C)
        # Library callback construction is excluded. The proxy returned for the
        # full service name supplies a synthetic IPC stub in its virtual table.
        self.reg(0, self.read(PROXY_NODE + 64, 8))
        start = p(0x74BD0C, 0x73AF2C)
        self.run("CAPIWrapper.connect.proxyMethod", start, start + 0x10)
        start = p(0x74BD98, 0x73AFB8)
        self.run("CAPIWrapper.connect.proxyCall", start, IPC)
        return "dial-requested"


def _begin_visit(firmware_root, version, exit_mode, callback, reload_record, proxy,
                 cap5_connected, initial_role_grade, initial_cap6_connected):
    if version not in DIGESTS:
        raise ValueError(f"未知的固件版本 {version}")
    if exit_mode not in {"manual", "lock"}:
        raise ValueError("exit_mode 须为 manual/lock")
    if callback not in {"idle", "early", "missing"} or initial_role_grade not in range(4):
        raise ValueError("callback 须为 idle/early/missing，角色等级须为 0..3")
    m = _Machine(firmware_root, version)
    m.put(GRADES + 8, initial_role_grade, 4)
    m.put(CAPS[6], initial_cap6_connected, 1)
    initial = m.snapshot()
    if exit_mode == "manual":
        m.cleanup(manual=True)
    elif m.hotspot_loss():
        m.cleanup(manual=True)
    if callback != "missing" and m.loss_callback(callback == "idle"):
        m.cleanup(manual=False)
    if reload_record:
        m.reload()
    m.put(CAPS[5], cap5_connected, 1)
    conditions = {
        "exit_mode": exit_mode, "callback": callback,
        "reload_record": reload_record, "proxy": proxy, "cap5_connected": cap5_connected,
        "initial_record": initial, "device_id": DEVICE_ID,
        "assumptions": [
            "合成设备 42 已配对且配置角色 2，具备有效蓝牙子记录，USB 与 Android Auto 无活动。",
            "热点输入为此前 Connected 的 legacy station 断开，投屏回调若送达则结果为 5，目标为同一记录。",
            "自动路径从已获调度的已配置功能初筛起步，列表路径从指定设备及单角色请求起步。",
            "单角色映射、配对和个性化资格均通过。初始活动序列为空，无取消或 OOB 等待，平台允许 CarPlay。",
            "能力容器、C++ 遍历、比较、日志和异步调度按切片给定。重建时假设持久化角色 2 能力位为真。",
            "能力 5 已存在，其返车 Connected 为显式输入。同名代理存在时假设已就绪，普通连接无需等待。",
        ],
    }
    return m, conditions


def _attempt(m, conditions, trigger, trace_start):
    if trigger not in {"auto", "list"}:
        raise ValueError("trigger 须为 auto/list")
    returned = m.snapshot()
    returned["cap5_connected"] = bool(m.read(CAPS[5], 1))
    outcome = m.choose_role(trigger)
    selected = None
    if outcome is None:
        outcome = m.dial() or m.proxy_dial(conditions["proxy"])
        if outcome != "sequence-active":
            selected = m.selected_role
    return dict(version=m.path.parents[1].name, elf=str(m.path), sha256=m.digest,
                conditions={**conditions, "trigger": trigger},
                initial_record=conditions["initial_record"], return_record=returned, role_selected=selected,
                role_requested=None if outcome == "auto-filtered" else 2,
                dial_requested=outcome == "dial-requested", outcome=outcome, steps=m.steps[trace_start:])


def evaluate(firmware_root: Path = DEFAULT_ROOT, version: str = "007_022_010", *,
             exit_mode: str, trigger: str, callback: str = "missing",
             reload_record: bool = False, proxy: bool = True, cap5_connected: bool = False,
             initial_role_grade: int = 3, initial_cap6_connected: bool = True) -> dict:
    """Run one previous-session teardown and one subsequent return on one device."""
    m, conditions = _begin_visit(firmware_root, version, exit_mode, callback, reload_record,
                                 proxy, cap5_connected, initial_role_grade, initial_cap6_connected)
    return _attempt(m, conditions, trigger, 0)


def evaluate_pair(firmware_root: Path = DEFAULT_ROOT, version: str = "007_022_010", *,
                  exit_mode: str, callback: str = "missing", reload_record: bool = False,
                  proxy: bool = True, cap5_connected: bool = False,
                  initial_role_grade: int = 3, initial_cap6_connected: bool = True) -> dict:
    """Try automatic selection, then the first list click in the same live VM."""
    m, conditions = _begin_visit(firmware_root, version, exit_mode, callback, reload_record,
                                 proxy, cap5_connected, initial_role_grade, initial_cap6_connected)
    conditions["between_attempts"] = "同一内存、同一设备记录；两次操作之间未注入异步回调或序列器重置。"
    automatic = _attempt(m, conditions, "auto", 0)
    if automatic["dial_requested"]:
        return {"auto": automatic, "list": None,
                "skipped_reason": "自动已提交蓝牙拨号，本轮停止点击。媒体结果待协议对端验证。"}
    first_click = _attempt(m, conditions, "list", len(m.steps))
    return {"auto": automatic, "list": first_click, "skipped_reason": None}
