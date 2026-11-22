"""在本地执行 devicemanager 的 UUID 映射和 libbssservice 的正常 SPP/SDP 客户端路径。"""

from functools import lru_cache
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import uuid

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM
from unicorn import arm64_const as arm

from .bluetooth import BluetoothPeer
from .firmware import RAM, SP, _Machine


STACK_PROFILES = {
    # 软件件、SPP 全局表和状态、__stack_chk_guard GOT、SDP 全局结构的 GOT/重定位指向。
    "007_022_010": ("0dbcf1c739384606f30e2a8433bab802dda9348995204a3a91306f7d34401768",
                    0x3EB230, 0x3EA150, 0x3A42C0, 0x3A4E90, 0x54C1F0),
    "006_012_003": ("7689e17e52c1adcd1263cbd2f83e4df653f0701d5532e7833df3334f8cf38e36",
                    0x3EA230, 0x3E9150, 0x3A32C0, 0x3A3E90, 0x54B1F0),
}


def _iap_uuid(root, version):
    # 同时取原构造指令传给 C++ map 的 key 和传给 string::operator= 的值。
    vm = _Machine(root, version)
    start = vm.address(0x8A3034, 0x88D7CC)
    vm.put(SP + 8, RAM + 0xA000)
    key = []

    def map_entry():
        key.append(vm.read(vm.reg(1), 4))
        return RAM + 0xB000

    vm.run("UUIDInterpreter.capabilityUUID", start, start + 0x30,
           stubs={start + 0x1C: map_entry})
    ptr = vm.reg(1)
    vm._load_page(ptr)
    if (ptr + 36) // 4096 != ptr // 4096:
        vm._load_page(ptr + 36)
    value = bytes(vm.uc.mem_read(ptr, 37)).rstrip(b"\x00").decode("ascii")
    return key[0], value, vm.steps[0]


@lru_cache(maxsize=2)
def _image(path, digest, modified_ns):
    data = path.read_bytes()
    if sha256(data).hexdigest() != digest:
        raise ValueError("libbssservice.so 的 SHA-256 不符")
    elf = ELFFile(BytesIO(data))
    segments = [(s["p_vaddr"], s["p_memsz"], s.data()) for s in elf.iter_segments(type="PT_LOAD")]
    symbols = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()
               if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    reloc = elf.get_section_by_name(".rela.plt")
    dyn = elf.get_section(reloc["sh_link"])
    plt = elf.get_section_by_name(".plt")["sh_addr"]
    imports = {plt + 32 + 16 * i: dyn.get_symbol(r["r_info_sym"]).name for i, r in enumerate(reloc.iter_relocations())}
    return segments, symbols, imports


class _Bss:
    REMOTE, UUID, ADDRESS, FRAME, FRAME_END = 0x1000100, 0x1001000, 0x1001100, 0x1002000, 0x100FFF0

    def __init__(self, root, version, transaction_id, acl_ready):
        digest, self.device, initialized, guard, sdp_got, self.globals = STACK_PROFILES[version]
        path = Path(root) / version / "elf/libbssservice.so"
        segments, self.symbol, imports = _image(path, digest, path.stat().st_mtime_ns)
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for address, size, data in segments:
            page = address & ~4095
            self.uc.mem_map(page, ((address + size + 4095) & ~4095) - page)
            self.uc.mem_write(address, data)
        self.uc.mem_map(0x1000000, 0x10000)
        self.put(guard, self.ADDRESS + 0x40)
        self.put(sdp_got, self.globals)
        self.put(self.globals + 0x2791C8, transaction_id, 2)
        self.put(initialized, 1, 4)
        self.put(self.REMOTE + 0x18, 1, 1)  # BR/EDR
        self.put(self.REMOTE + 0x3A, 3, 1)  # 现役远端
        self.put(self.REMOTE + 0x2BE, 2, 1)  # 合成已打开的 SDP L2CAP 通道
        self.put(self.REMOTE + 0x210, 0x41, 2)
        head = self.REMOTE + 0x218
        self.put(head, head)
        self.put(head + 8, head)
        self.trace = []
        self.request = None
        self.channel = None
        self.stop = None
        self.acl_ready = acl_ready
        self.imports = imports
        self.watch = {self.symbol[name]: name for name in (
            "BssSpp__WT_CB_Connect", "SPPDRV_Spp_connect", "spp_acl_make_acl", "CMGR_CreateDataLink",
            "SPP_Open", "SDP_Query",
            "StartNextQuery", "L2CAP_SendData", "SdpClientProcessResp", "SDP_ParseAttributes",
            "queryCallback", "RF_OpenClientChannel")}
        self.platform = {self.symbol[name]: lambda: 0 for name in (
            "XlogReport", "XLOG_Test", "CMGR_RegisterHandler", "SPPOS_FlushRx", "SPPOS_FlushTx",
            "SPPOS_LockDev", "SPPOS_UnlockDev", "CMGR_RemoveDataLink", "CMGR_DeregisterHandler")}
        self.platform.update({
            self.symbol["bdaddr_aton"]: lambda: int(bytes(self.uc.mem_read(self.reg(0), 17)).replace(b":", b""), 16),
            self.symbol["CMGR_CreateDataLink"]: lambda: 0 if self.acl_ready else 2,
            self.symbol["CMGR_GetRemoteDevice"]: lambda: self.REMOTE if self.acl_ready else 0,
            self.symbol["L2CAP_GetTxMtu"]: lambda: 672,
        })
        self.uc.hook_add(UC_HOOK_CODE, self.instruction)

    def put(self, address, value, width=8):
        self.uc.mem_write(address, value.to_bytes(width, "little"))

    def read(self, address, width):
        return int.from_bytes(self.uc.mem_read(address, width), "little")

    def reg(self, n):
        return self.uc.reg_read(arm.UC_ARM64_REG_X0 + n)

    def instruction(self, uc, pc, size, data):
        name = self.watch.get(pc)
        if name:
            self.trace.append({"function": name, "pc": hex(pc)})
        if name == "L2CAP_SendData":
            packet = self.reg(1)
            # BtPacket 给出独立的头、主负载及尾段。接收端拿到的是这些实际字段的串联。
            header_size = self.read(packet + 0x41, 1)
            if header_size != 5:
                raise RuntimeError("SDP 请求头长度不符")
            self.request = bytes(uc.mem_read(packet + 0x3C, header_size))
            self.request += bytes(uc.mem_read(self.read(packet + 0x10, 8), self.read(packet + 0x18, 2)))
            self.request += bytes(uc.mem_read(self.read(packet + 0x48, 8), self.read(packet + 0x50, 2)))
            self.stop = name
            uc.emu_stop()
            return
        if name == "RF_OpenClientChannel":
            self.channel = self.reg(1)
            self.stop = name
            uc.emu_stop()
            return
        if pc == self.symbol["sppos_app_report"]:
            self.stop = "sppos_app_report"
            uc.emu_stop()
            return
        if pc == self.symbol["OS_DelayedAbort"]:
            message = bytes(uc.mem_read(self.reg(2), 150)).split(b"\x00", 1)[0]
            raise RuntimeError(f"蓝牙栈断言 {message!r}")
        if pc in self.platform:
            value = self.platform[pc]()
        elif pc in self.imports:
            fn = self.imports[pc]
            if fn == "StarRec_TraceOut_trace":
                value = 0
            elif fn == "StarRec_PAL_memcmp":
                count = self.reg(2)
                if count > 4096:
                    raise ValueError("台架比较超长")
                left, right = (bytes(uc.mem_read(self.reg(i), count)) for i in (0, 1))
                value = int(left > right) - int(left < right)
            elif fn in {"StarRec_PAL_memcpy", "memcpy", "memmove", "StarRec_PAL_memset"}:
                count = self.reg(2)
                if count > 4096:
                    raise ValueError("台架复制超长")
                buf = (bytes([self.reg(1) & 255]) * count if fn == "StarRec_PAL_memset"
                       else bytes(uc.mem_read(self.reg(1), count)))
                uc.mem_write(self.reg(0), buf)
                value = self.reg(0)
            else:
                raise RuntimeError(f"未接入的蓝牙平台导入 {fn}")
        else:
            return
        uc.reg_write(arm.UC_ARM64_REG_X0, value)
        uc.reg_write(arm.UC_ARM64_REG_PC, uc.reg_read(arm.UC_ARM64_REG_LR))

    def invoke(self, name, *args):
        self.stop = None
        self.uc.reg_write(arm.UC_ARM64_REG_LR, self.FRAME_END)
        self.uc.reg_write(arm.UC_ARM64_REG_SP, self.FRAME_END - 0x1000)
        for i, v in enumerate(args):
            self.uc.reg_write(arm.UC_ARM64_REG_X0 + i, v)
        try:
            self.uc.emu_start(self.symbol[name], self.FRAME_END, count=12000)
        except UcError as exc:
            raise RuntimeError(f"{name} 在 {self.uc.reg_read(arm.UC_ARM64_REG_PC):#x} 失败") from exc
        if self.stop is None and self.uc.reg_read(arm.UC_ARM64_REG_PC) != self.FRAME_END:
            raise RuntimeError(f"{name} 超出正常路径的指令预算")

    def connect_worker(self, service):
        # 该工作消息是私有 GCF/队列边界后的合成输入。工作线程函数自行读取
        # 当前实例、目标地址、UUID 缓冲区及回调，再调用完整的 SPP 驱动。
        event, message, config, binding, slot = (self.FRAME + i * 0x400 for i in range(5))
        self.put(event + 8, message)
        self.put(message, config)
        self.put(message + 0x20, self.ADDRESS)
        self.put(message + 0x30, self.UUID)
        self.put(message + 0xF0, binding)
        self.put(binding + 8, 0)
        self.put(binding + 0x10, self.ADDRESS + 0x50)
        self.put(config + 0x28, slot)
        self.put(slot + 0x98, 1, 1)  # 已分配实例 0
        self.uc.mem_write(self.UUID, uuid.UUID(service).bytes)
        self.uc.mem_write(self.ADDRESS, b"02:00:00:00:00:2A\x00")
        self.invoke("BssSpp__WT_CB_Connect", event)


def exercise_btservice(firmware_root, version, *, dial_requested, channel=25, transaction_id=1, acl_ready=True):
    """把两版固件提交到 L2CAP 的字节交给合成手机，再把手机的原始 SDP 回包交还固件。"""
    if not 0 <= transaction_id <= 65535:
        raise ValueError("事务号必须为 16 位无符号数")
    peer = BluetoothPeer(channel)
    report = {"source": "devicemanager + libbssservice.so (Unicorn), local SDP peer",
              "cafe_queries": 0, "request_hex": None, "response_hex": None,
              "channel": None, "rfcomm_requested": False, "steps": [],
              "ipc_boundary": "CommonAPI/Genivi/GCF 转发由台架连接，能力号和 UUID 来自设备管理器映射；"
                              "链路管理答复、已有 SDP 通道、MTU 和手机 SDP 服务是台架输入。"}
    if not dial_requested:
        return report
    capability, service, step = _iap_uuid(firmware_root, version)
    report.update(capability=capability, registered_uuid=service, mapping=step)
    bss = _Bss(firmware_root, version, transaction_id, acl_ready)
    bss.connect_worker(service)
    report.update(steps=bss.trace, elf_sha256=STACK_PROFILES[version][0])
    if bss.request is None:
        return report
    reply = peer.answer(bss.request)
    report.update(request_hex=bss.request.hex(), response_hex=reply.hex(), cafe_queries=1)
    bss.uc.mem_write(bss.FRAME, reply)
    bss.invoke("SdpClientProcessResp", bss.REMOTE, len(reply), bss.FRAME)
    report.update(channel=bss.channel, rfcomm_requested=bss.channel is not None, receive_boundary=bss.stop)
    return report
