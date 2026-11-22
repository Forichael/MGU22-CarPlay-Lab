"""从两版 GeniviBTService 的正常设备断开事件解码到设备实例选择和属性写入。"""

import json
import struct
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM
from unicorn import arm64_const as arm

from .firmware import DEFAULT_ROOT, DIGESTS
from .inbound223 import acl_release

GENIVI = {
    "007_022_010": "e47c53708492a4866d94159e9d74837382dbbe11aa995198cd59514e386dae3c",
    "006_012_003": "51ea2dbe61ae7c1dc2da586e90d6477ea11c27d9bfc199f95cb74130c11b3667",
}
BASE, STACK, STOP = 0x4000000, 0x4070000, 0x407F000
ADDR = "02:00:00:00:00:2A"
OTHER = "02:00:00:00:00:2B"


class Image:
    def __init__(self, path, digest=None):
        data = path.read_bytes()
        self.sha = sha256(data).hexdigest()
        if digest and self.sha != digest:
            raise ValueError(f"固件摘要不符 {path}")
        self.elf = elf = ELFFile(BytesIO(data))
        self.segs = [
            (s["p_vaddr"], s["p_memsz"], s.data())
            for s in elf.iter_segments(type="PT_LOAD")
        ]
        table = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        self.syms = {
            s.name: (s["st_value"], s["st_size"])
            for s in table.iter_symbols()
            if s["st_value"]
        }
        reloc = elf.get_section_by_name(".rela.plt")
        dyn = elf.get_section(reloc["sh_link"])
        plt = elf.get_section_by_name(".plt")["sh_addr"]
        self.imports = {
            dyn.get_symbol(r["r_info_sym"]).name: plt + 32 + 16 * i
            for i, r in enumerate(reloc.iter_relocations())
        }
        for n, pc in self.imports.items():
            self.syms.setdefault(n, (pc, 16))

    def sym(self, text):
        if text in self.syms:
            return self.syms[text][0]
        hits = {
            a
            for k, (a, _) in self.syms.items()
            if text in k and not k.startswith(("_ZTh", "_ZTv", "_ZGV"))
        }
        if len(hits) != 1:
            raise ValueError(f"{text} {hits}")
        return hits.pop()

    def data(self, pc, size):
        for start, _, data in self.segs:
            if start <= pc and pc + size <= start + len(data):
                return data[pc - start : pc - start + size]
        raise ValueError(hex(pc))

    def calls(self, caller, callee):
        address = self.sym(caller)
        size = next(z for a, z in self.syms.values() if a == address and z)
        target = self.sym(callee)
        targets = {
            target,
            *(
                self.imports[n]
                for n, (pc, _) in self.syms.items()
                if pc == target and n in self.imports
            ),
        }
        result = []
        for i, (ins,) in enumerate(struct.iter_unpack("<I", self.data(address, size))):
            if ins >> 26 not in (5, 37):
                continue
            rel = ins & 0x3FFFFFF
            pc = address + 4 * i
            if pc + 4 * (rel - ((rel & 0x2000000) << 1)) in targets:
                result.append(hex(pc))
        if not result:
            raise ValueError(f"缺调用 {caller} -> {callee}")
        return result


@lru_cache(maxsize=2)
def genivi(root, version):
    return Image(Path(root) / version / "elf/GeniviBTService", GENIVI[version])


class Route:
    def __init__(self, image, newer, fields):
        self.im, self.fields = image, fields
        self.newer = newer
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for a, n, data in image.segs:
            page = a & ~4095
            self.uc.mem_map(page, ((a + n + 4095) & ~4095) - page)
            self.uc.mem_write(a, data)
        self.uc.mem_map(BASE, 0x80000)
        self.next = BASE + 0x20000
        self.hooks = {}
        self.watch = {}
        self.trace = []
        self.read_fields = []
        self.observed = []
        self.end = None
        self.sym = image.sym
        self.put(self.p(0x2BDFA8, 0x2BCFA8), BASE + 0x1F00)
        for name, pc in image.imports.items():
            fn = None
            if "getParamString" in name:
                fn = self.param_string
            elif "getParamEnum" in name and "List" not in name:
                fn = self.param_enum
            elif "getParamInt" in name and "List" not in name:
                fn = self.param_int
            elif name == "strlen":
                fn = lambda: len(self.cstr(self.r(0)))
            elif name == "memcpy":
                fn = self.memcpy
            elif "_M_create" in name:
                fn = lambda: self.alloc(self.read(self.r(1)) + 1)
            elif "_M_erase" in name:
                fn = self.erase
            elif name.endswith("7compareEmmPKc"):
                fn = lambda: self.cmp(
                    self.sval(self.r(0))[self.r(1) : self.r(1) + self.r(2)],
                    self.cstr(self.r(3)),
                )
            elif name.startswith("_Z3log"):
                fn = lambda: 0
            elif name == "memcmp":
                fn = lambda: self.cmp(
                    bytes(self.uc.mem_read(self.r(0), self.r(2))),
                    bytes(self.uc.mem_read(self.r(1), self.r(2))),
                )
            elif name.endswith("7compareEPKc"):
                fn = lambda: self.cmp(self.sval(self.r(0)), self.cstr(self.r(1)))
            elif "basic_string" in name and (
                "9_M_assign" in name or "EEC1ERKS" in name
            ):
                fn = lambda: self.string(self.r(0), self.sval(self.r(1)))
            elif "10_M_replace" in name:
                fn = lambda: self.string(
                    self.r(0), bytes(self.uc.mem_read(self.r(3), self.r(4)))
                )
            elif name == "__dynamic_cast":
                fn = self.cast
            elif any(word in name for word in ("WaitMutex", "SignalMutex")):
                fn = lambda: 0
            if fn:
                self.hooks[pc] = fn
        self.hooks[self.sym("_Znwm")] = lambda: self.alloc(self.r(0))
        self.hooks[self.sym("_ZdlPv")] = lambda: 0
        self.reg_pc_hook(
            "device_reason", "DeviceStubDefault25fireDisconnectReasonEvent", self.reason
        )
        self.reg_pc_hook("lookup", "17CBtStackDeviceMgr9getDeviceER", None)
        self.reg_pc_hook(
            "device_setter", "15CDeviceStubImpl21setConnectedAttribute", None
        )
        self.hooks[self.sym("15CDeviceStubImpl9connErrorEv")] = self.conn_error
        self.hooks[self.p(0x70900, 0x70700)] = self.construct
        self.hooks[self.p(0xA3730, 0xA2C50)] = self.no_adapter
        self.hooks[self.p(0x7792C, 0x7772C)] = self.construct
        self.uc.hook_add(UC_HOOK_CODE, self.hook)

    def p(self, new, old):
        return new if self.newer else old

    def reg_pc_hook(self, label, fragment, fn):
        pc = self.sym(fragment)
        self.watch[pc] = label
        if fn:
            self.hooks[pc] = fn

    def r(self, index):
        return self.uc.reg_read(arm.UC_ARM64_REG_X0 + index)

    def set(self, index, value):
        self.uc.reg_write(arm.UC_ARM64_REG_X0 + index, value)

    def put(self, pc, value, n=8):
        self.uc.mem_write(pc, value.to_bytes(n, "little"))

    def read(self, pc, n=8):
        return int.from_bytes(self.uc.mem_read(pc, n), "little")

    def alloc(self, n):
        pc = self.next
        self.next += max(16, (n + 15) & ~15)
        return pc

    def cstr(self, a):
        return bytes(self.uc.mem_read(a, 160)).split(b"\0", 1)[0]

    def sval(self, a):
        return bytes(self.uc.mem_read(self.read(a), self.read(a + 8)))

    def string(self, a, data):
        ptr = a + 16 if len(data) < 16 else self.alloc(len(data) + 1)
        self.uc.mem_write(ptr, data + b"\0")
        self.put(a, ptr)
        self.put(a + 8, len(data))
        return a

    def construct(self):
        return self.string(
            self.r(0), bytes(self.uc.mem_read(self.r(1), self.r(2) - self.r(1)))
        )

    def memcpy(self):
        self.uc.mem_write(self.r(0), bytes(self.uc.mem_read(self.r(1), self.r(2))))
        return self.r(0)

    def erase(self):
        value = self.sval(self.r(0))
        return self.string(
            self.r(0), value[: self.r(1)] + value[self.r(1) + self.r(2) :]
        )

    def cast(self):
        obj = self.r(0)
        return obj if self.read(self.read(obj) - 8) == self.r(2) else 0

    @staticmethod
    def cmp(a, b):
        return (a > b) - (a < b)

    def param_string(self):
        name = self.cstr(self.r(1)).decode()
        self.read_fields.append(name)
        self.string(self.r(2), self.fields[name].encode())
        return 1

    def param_int(self):
        name = self.cstr(self.r(1)).decode()
        self.read_fields.append(name)
        if name in self.fields:
            self.put(self.r(2), int(self.fields[name]), 4)
            return 1
        return 0

    def param_enum(self):
        name = self.cstr(self.r(1)).decode()
        self.read_fields.append(name)
        value = self.fields[name].encode() + b"\0"
        ptr = self.alloc(len(value))
        self.uc.mem_write(ptr, value)
        self.put(self.r(2), ptr)
        return 1

    def no_adapter(self):
        self.put(self.r(0), 0)
        self.put(self.r(0) + 8, 0)
        return self.r(0)

    def reason(self):
        self.observed.append(
            {"object": hex(self.r(0)), "reason_enum": self.read(self.r(1) + 8, 1)}
        )
        return 0

    def conn_error(self):
        self.observed.append({"error_hook_for": hex(self.r(0))})
        return 0

    def hook(self, uc, pc, size, _):
        if pc in self.watch:
            self.trace.append([self.watch[pc], hex(pc)])
        if pc in self.stops:
            self.end = pc
            uc.emu_stop()
        elif pc in self.hooks:
            value = self.hooks[pc]()
            self.set(0, value & ((1 << 64) - 1))
            uc.reg_write(arm.UC_ARM64_REG_PC, uc.reg_read(arm.UC_ARM64_REG_LR))

    def run(self, pc, stops):
        self.end, self.stops = None, stops
        self.uc.reg_write(arm.UC_ARM64_REG_SP, STACK)
        self.uc.reg_write(arm.UC_ARM64_REG_LR, STOP)
        try:
            self.uc.emu_start(pc, 0, count=9000)
        except Exception as exc:
            raise RuntimeError(
                f"Genivi 在 {self.uc.reg_read(arm.UC_ARM64_REG_PC):#x} 中断"
            ) from exc
        if self.end is None:
            raise RuntimeError(
                f"未到正常路径终点 {self.uc.reg_read(arm.UC_ARM64_REG_PC):#x} {self.trace} {self.observed}"
            )

    def exercise(self, devices, service=False):
        # 设备对象序列、各自的注册路径和初值为夹具。地址比较、模式、先后和返回指针由固件决定。
        manager, module, vec = BASE + 0x1000, BASE + 0x2000, BASE + 0x3000
        setter = self.sym("15CDeviceStubImpl21setConnectedAttribute")
        vtable, size = self.im.syms["_ZTV15CDeviceStubImpl"]
        table = self.im.data(vtable, size)
        off = table.index(setter.to_bytes(8, "little")) - 0x2B0
        vptr = vtable + off
        self.put(manager + 0x18, vec)
        self.put(manager + 0x20, vec + len(devices) * 16)
        self.put(module + 0x30, manager)
        self.put(STACK + 0x18, module)
        objects = []
        for i, (label, addr, ble, up) in enumerate(devices):
            obj = BASE + 0x4000 + i * 0x1000
            objects.append(obj)
            self.put(vec + 16 * i, obj)
            self.put(obj, vptr)
            self.put(obj + 0xA1, int(up), 1)
            self.put(obj + 0x358, int(ble), 4)
            self.string(obj + 0x370, addr.encode())
            self.string(obj + 0x268, label.encode())
        self.set(1, BASE)
        decoder = self.sym(
            "CBtStackGcfDecoder42decodeGcfEvent_BSS_GAP_DEVICE_DISCONNECTED"
        )
        if service:
            decoder = self.sym(
                "CBtStackGcfDecoder43decodeGcfEvent_BSS_GAP_SERVICE_DISCONNECTED"
            )
        # 从已解析的 GCF 类型和事件名入手，实际前缀/后缀分派和解码器产生队列参数。
        self.watch[decoder] = "decoded_service" if service else "decoded_device"
        name_bytes = self.fields.get("event", "BSS_GAP_SERVICE_DISCONNECTED").encode()
        name_ptr = self.alloc(len(name_bytes) + 1)
        self.uc.mem_write(name_ptr, name_bytes + b"\0")
        self.put(BASE, 4, 4)
        self.put(BASE + 0x20, name_ptr)
        self.set(0, BASE + 0x120)
        self.set(1, BASE)
        handler_impl = self.read(self.im.sym("_ZTV26CBtServiceCoreEventHandler") + 16)
        push = self.sym("13CBtStackQueue14reqMessagePush")
        self.run(handler_impl, {push})
        event = self.r(1)
        if not self.trace or self.trace[-1][1] != hex(decoder):
            raise RuntimeError("GCF 解码器与输入名称不匹配")
        if (
            self.sval(event + (0x48 if service else 0x28)).decode()
            != self.fields["address"]
            or self.sval(event + (0x90 if service else 0x48)).decode()
            != self.fields["reason"]
        ):
            raise ValueError("GCF 字段未进入事件对象")
        self.set(19, event)
        self.set(self.p(20, 23), event)
        self.set(self.p(24, 26), self.p(0x2B5000, 0x2B4000))
        # 已经由事件弹出且适配器已开，直接从真实分派表执行到设备 setter 的实际存储。
        switch = self.p(0x7AD04, 0x7AAD8)
        join = self.p(0x7DC44, 0x7D208)
        write_done = setter + 0x164
        if service:
            service_lookup = self.sym("15CDeviceStubImpl9getSvcObj")
            self.run(switch, {service_lookup, self.p(0x7DF10, 0x7DC1C)})
            match = self.end == service_lookup
            return {
                "gcf": self.fields,
                "loaded_fields": self.read_fields,
                "type": self.read(event + 0x1C, 4),
                "selected_device": self.sval(self.r(0) + 0x268).decode()
                if match
                else None,
                "getSvcObj_argument": self.sval(self.r(1)).decode() if match else None,
                "end_pc": hex(self.end),
                "trace": self.trace,
            }
        self.run(switch, {join, write_done})
        if not any(t[0] == "lookup" for t in self.trace):
            raise RuntimeError("分派没有进入设备列表查询")
        selected = self.read(STACK + 0xB0)

        def label(ptr):
            return self.sval(ptr + 0x268).decode() if ptr else None

        return {
            "input": devices,
            "read_fields": self.read_fields,
            "event_type": self.read(event + 0x1C, 4),
            "dispatch_pc": hex(switch),
            "selected_instance_fixture": label(selected),
            "observed": self.observed,
            "connected_after": {
                label(obj): self.read(obj + 0xA1, 1) for obj in objects
            },
            "end_pc": hex(self.end),
            "trace": self.trace,
        }


def record_lookup(root, version, callback_instance, records):
    """从订阅回调随附的实例名开始，执行固件自己的记录链表、有效位及全名比较。"""
    from .firmware import RAM, SP, _Machine

    vm = _Machine(root, version)
    manager, input_name = RAM + 0x2000, RAM + 0x1800
    head = manager + 0x20
    nodes = [RAM + 0x4000 + 0x2000 * i for i in range(len(records))]
    order = [head, *nodes]
    for i, node in enumerate(order):
        vm.put(node, order[(i + 1) % len(order)])
        vm.put(node + 8, order[i - 1])
    for node, (name, ident) in zip(nodes, records):
        rec = node + 0x10
        vm.put(rec + 8, ident, 2)
        vm.put(rec + 0xD2, 1, 1)
        vm.string(rec + 0x70, rec + 0x900, name)
    vm.string(input_name, RAM + 0x1900, callback_instance)
    vm.reg(0, manager)
    vm.reg(1, input_name)
    vm.reg(8, RAM + 0xE000)
    entry = vm.address(0x1129070, 0x10FD808)
    stop = vm.run(
        "getRecordByBtCapiInstance",
        entry,
        entry + 0xA8,
        entry + 0xE0,
        stubs={
            entry + 0x74: lambda: int(
                vm._std_string(vm.reg(0)) == vm._std_string(vm.reg(1))
            )
        },
    )
    return {
        "callback_instance": callback_instance,
        "records_fixture": records,
        "lookup_pc": hex(entry),
        "end_pc": hex(stop),
        "global_id": vm.read(vm.reg(1) + 8, 2) if stop == entry + 0xA8 else None,
    }


def released_fields(version, reason):
    from .release225 import A, DEVICE, SERVICE, experiment

    label = "last_service" if reason == 0x13 else "remote_vs_local"
    close = ("callback", {"handle": 1})
    actions = [("acl", {"reason": reason}), close]
    if reason == 0x13:
        actions.append(close)
    case = experiment(
        version,
        label,
        [(A, "SPP")],
        actions,
        subscriptions=(("BTSTACK", (DEVICE, SERVICE)),),
    )
    sent = [
        (s["pc"], s["message"])
        for step in case["steps"]
        for s in step["sites"]
        if s["stage"] == "router_submit" and s["message"]["name"] == DEVICE
    ]
    if len(sent) != 1:
        raise RuntimeError(f"{label} 释放次数错误")
    pc, msg = sent[0]
    if msg["destination"] != "BTSTACK":
        raise RuntimeError("BSS 未投给台架订阅的模块")
    fields = {"event": msg["name"], **msg["fields"]}
    if fields != acl_release(version, reason, False)["submitted_event"]:
        raise ValueError("立即与延迟通知字段不符")
    service = next(
        s["message"]["fields"]
        for step in case["steps"]
        for s in step["sites"]
        if s.get("message", {}).get("name") == "BSS_GAP_SERVICE_DISCONNECTED"
    )
    return label, pc, fields, service


def command_context(image, newer):
    # 两个独立待办的下游事务号和上层原始请求号均不同，并加入“找不到”的负对照。
    vm = Route(image, newer, {})
    queue = BASE + 0x400
    head = queue
    members = [(0xA31, 0x175), (0xB27, 0x284)]
    nodes = [BASE + 0x800 + i * 0x200 for i in range(2)]
    vm.put(head, nodes[0])
    for i, (child, original) in enumerate(members):
        n = nodes[i]
        context, ref, request = n + 0x40, n + 0x80, n + 0xC0
        vm.put(n, nodes[i + 1] if i + 1 < len(nodes) else head)
        vm.put(n + 0x10, context)
        vm.put(context + 8, request)
        vm.put(context + 0x10, ref)
        vm.put(ref, context + 0x10)
        vm.put(ref + 0x10, child, 4)
        vm.put(request + 0x10, original, 4)
    pc = image.sym("20CBtStackContextQueue29searchAssociatedOrigRequestId")
    checks = []
    for incoming, expected in [*members, (0xC42, 0)]:
        vm.set(0, queue)
        vm.set(1, incoming)
        vm.run(pc, {STOP})
        actual = vm.r(0)
        if actual != expected:
            raise ValueError("原始请求号关联错误")
        checks.append({"response_transaction": incoming, "original_request": actual})
    return {"fixture_child_original_pairs": members, "pc": hex(pc), "results": checks}


def registered_module(common, gen, newer):
    """以启动线程的实际模块号注册，在 libCommonGcfLib 真实模块表按名查找。"""
    vm = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for a, n, data in common.segs:
        page = a & ~4095
        vm.mem_map(page, ((a + n + 4095) & ~4095) - page)
        vm.mem_write(a, data)
    vm.mem_map(BASE, 0x80000)

    def read_num(pc):
        return int.from_bytes(vm.mem_read(pc, 8), "little")

    def cstr(pc):
        return bytes(vm.mem_read(pc, 80)).split(b"\0", 1)[0]

    def hook(uc, pc, _size, _data):
        if pc == STOP:
            uc.emu_stop()
        elif pc == common.imports["StarRec_PAL_strcmp"]:
            a = cstr(uc.reg_read(arm.UC_ARM64_REG_X0))
            b = cstr(uc.reg_read(arm.UC_ARM64_REG_X1))
            uc.reg_write(arm.UC_ARM64_REG_X0, int(a != b))
            uc.reg_write(arm.UC_ARM64_REG_PC, uc.reg_read(arm.UC_ARM64_REG_LR))

    vm.hook_add(UC_HOOK_CODE, hook)

    def invoke(pc, arg1, arg2=0):
        vm.reg_write(arm.UC_ARM64_REG_X0, BASE)
        vm.reg_write(arm.UC_ARM64_REG_X1, arg1)
        vm.reg_write(arm.UC_ARM64_REG_X2, arg2)
        vm.reg_write(arm.UC_ARM64_REG_SP, STACK)
        vm.reg_write(arm.UC_ARM64_REG_LR, STOP)
        vm.emu_start(pc, 0, count=1000)
        if vm.reg_read(arm.UC_ARM64_REG_PC) != STOP:
            raise ValueError("模块路由未返回")
        return vm.reg_read(arm.UC_ARM64_REG_X0)

    site = 0x97594 if newer else 0x97114
    register = next(
        pc for n, pc in gen.imports.items() if "registerMessageHandler" in n
    )
    # mov w1,#0；bl registerMessageHandler，二者须相邻，避免仅凭符号猜测模块号。
    word = int.from_bytes(gen.data(site, 4), "little")
    imm = word & 0x3FFFFFF
    if (
        gen.data(site - 4, 4) != bytes.fromhex("01008052")
        or word >> 26 != 37
        or site + 4 * (imm - ((imm & 0x2000000) << 1)) != register
    ):
        raise ValueError("模块注册位置不符")
    register_impl = common.sym("registerMessageHandler")
    table = common.sym("_ZL11evntHandler")
    name = cstr(read_num(table)).decode()
    handler = BASE + 0x100
    invoke(register_impl, 0, handler)
    getter = common.sym("findGCFMessageHandler")
    checks = {}
    for target in (name, "NO_SUCH_MODULE"):
        vm.mem_write(BASE + 0x300, target.encode() + b"\0")
        checks[target] = invoke(getter, BASE + 0x300) == handler
    if checks != {"BTSTACK": True, "NO_SUCH_MODULE": False}:
        raise ValueError("BTSTACK 模块表不符")
    return {
        "module": name,
        "startup_module_zero_pc": hex(site - 4),
        "register_pc": hex(register_impl),
        "find_pc": hex(getter),
        "resolved_module": checks,
        "core_handler_vtable_entry": hex(
            int.from_bytes(
                gen.data(gen.sym("_ZTV26CBtServiceCoreEventHandler") + 16, 8), "little"
            )
        ),
    }


def evidence(root, version, gen):
    newer = version == "007_022_010"
    dest = Path(root) / version / "elf"
    common = Image(dest / "libCommonGcfLib.so")
    transport = Image(dest / "libwicomeconnectionservice.so")
    dm = Image(dest / "devicemanager", DIGESTS[version])
    event = "26CBtServiceCoreEventHandler14handleGcfEvent"
    response = "26CBtServiceCoreEventHandler17handleGcfResponse"
    entry = "26CBtServiceCoreEventHandler22decodeGcfMsgFromWicome"
    context = "20CBtStackContextQueue29searchAssociatedOrigRequestId"
    dev_lookup = "16GlobalDeviceList25getRecordByBtCapiInstance"
    service_decoder = "CBtStackGcfDecoder43decodeGcfEvent_BSS_GAP_SERVICE_DISCONNECTED"
    cmd_decoder = "CBtStackGcfDecoder39decodeGcfResp_BSS_GAP_ServiceDisconnect"
    gcf_decoder = "CGeniviServiceWicomeInterface22decodeGcfMsgFromWicome"
    edges = [
        (transport, "SASSubChannelRead_Thread", "GCFRouter_CheckGCFMsg"),
        (common, gcf_decoder, "GCFParse_Parse"),
        (common, gcf_decoder, "findGCFMessageHandler"),
        (gen, entry, event),
        (gen, entry, response),
        (gen, entry, "13CBtStackQueue14reqMessagePush"),
        (gen, event, "CBtStackGcfDecoder42decodeGcfEvent_BSS_GAP_DEVICE_DISCONNECTED"),
        (gen, event, service_decoder),
        (gen, response, cmd_decoder),
        (gen, cmd_decoder, context),
        (dm, "11CAPIWrapper11cbConnected", dev_lookup),
        (dm, "11CAPIWrapper11cbConnected", "21BluetoothDeviceRecord12setConnectedEb"),
        (dm, "11CAPIWrapper11cbStatusSub", dev_lookup),
        (dm, "11CAPIWrapper24cbDeviceDisconnectReason", dev_lookup),
    ]
    audited = []
    for image, caller, callee in edges:
        audited.append(
            {
                "caller": caller,
                "entry": hex(image.sym(caller)),
                "target": callee,
                "sites": image.calls(caller, callee),
            }
        )
    # 设备、服务为不同的 CommonAPI 对象。校验整个虚表中的相邻槽，
    # 并对照 Genivi 在服务事件臂读取这些槽的实际指令。
    types = {
        "device": (
            "_ZTV15CDeviceStubImpl",
            "DeviceStubDefault25fireDisconnectReasonEvent",
            "15CDeviceStubImpl21setConnectedAttribute",
            0x2B0,
        ),
        "service": (
            "_ZTV16CServiceStubImpl",
            "ServiceStubDefault25fireDisconnectReasonEvent",
            "16CServiceStubImpl18setStatusAttribute",
            0xB8,
        ),
    }
    tables = {}
    for kind, (vname, reason_name, setter_name, slot) in types.items():
        start, size = gen.syms[vname]
        table = gen.data(start, size)
        reason, setter = gen.sym(reason_name), gen.sym(setter_name)
        offset = table.index(setter.to_bytes(8, "little")) - slot
        if struct.unpack_from("<Q", table, offset + 0x20)[0] != reason:
            raise ValueError("虚表属性槽和原因事件不属于同一对象")
        tables[kind] = {
            "address_point": hex(start + offset),
            "reason_slot_0x20": hex(reason),
            "setter_slot": hex(slot),
            "setter": hex(setter),
        }
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

    dis = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def audit(pc, mnemonic, operand):
        ins = next(dis.disasm(gen.data(pc, 4), pc))
        if ins.mnemonic != mnemonic or operand not in ins.op_str:
            raise ValueError(f"错误指令 {pc:#x} {ins.mnemonic} {ins.op_str}")
        return {"pc": hex(pc), "instruction": f"{ins.mnemonic} {ins.op_str}"}

    service_sites = (
        (0x7DEEC, 0x7ECF8, 0x7EDCC, 0x7EDE0)
        if newer
        else (0x7DBF8, 0x7EB04, 0x7EBD4, 0x7EBE8)
    )
    actual = [
        audit(service_sites[0], "bl", hex(gen.sym("17CBtStackDeviceMgr9getDeviceER"))),
        audit(service_sites[1], "bl", hex(gen.sym("15CDeviceStubImpl9getSvcObj"))),
        audit(service_sites[2], "ldr", "#0x20]"),
        audit(service_sites[3], "ldr", "#0xb8]"),
    ]
    return {
        "registered_module": registered_module(common, gen, newer),
        "static_call_sites": audited,
        "service_event_normal_branch": actual,
        "virtual_targets": tables,
        "command_context": command_context(gen, newer),
        "dm_command_reply_callback": hex(dm.sym("11CAPIWrapper12cbDisconnectE")),
        "binary_sha256": {
            "libCommonGcfLib.so": common.sha,
            "libwicomeconnectionservice.so": transport.sha,
            "devicemanager": dm.sha,
            "GeniviBTService": gen.sha,
        },
    }


def run_version(root, version):
    im = genivi(root, version)
    newer = version == "007_022_010"
    good = ("dev.current", ADDR, False, True)
    old = ("dev.previous", ADDR, False, True)
    other = ("dev.other", OTHER, False, True)
    le = ("dev.le", ADDR, True, True)
    cases = [
        ("current_after_other", [other, good], "dev.current"),
        ("same_address_le_first", [le, good], "dev.current"),
        ("same_address_previous_first", [old, good], "dev.previous"),
        ("same_address_current_first", [good, old], "dev.current"),
        ("previous_removed", [good], "dev.current"),
        ("only_other", [other], None),
        ("only_le", [le], None),
        ("same_already_down", [("dev.current", ADDR, False, False)], "dev.current"),
    ]
    rows = []
    for reason in (0x13, 0x16):
        release_case, release_pc, fields, service = released_fields(version, reason)
        for name, devices, expected in cases:
            r = Route(im, newer, fields).exercise(devices)
            if r["selected_instance_fixture"] != expected:
                raise ValueError(f"{name} 选择错误")
            originally_up = {k: up for k, _, _, up in devices}
            if len(r["observed"]) != int(
                expected is not None and originally_up[expected]
            ):
                raise ValueError(f"{name} 通知数量错误")
            for k, state in r["connected_after"].items():
                if state != (originally_up[k] and k != expected):
                    raise ValueError(f"{name} 意外属性写入")
            rows.append(
                {
                    "case": name,
                    "gcf": fields,
                    "release_case": release_case,
                    "release_pc": release_pc,
                    **r,
                }
            )
    service_rows = []
    for case, values, devices, target in (
        ("released", service, [other, good], "dev.current"),
        (
            "changed_instance_only",
            {**service, "instance": "other.fixture"},
            [other, good],
            "dev.current",
        ),
        (
            "changed_service_only",
            {**service, "service": "HFP"},
            [other, good],
            "dev.current",
        ),
        ("wrong_address", service, [other], None),
    ):
        row = Route(im, newer, values).exercise(devices, service=True)
        if row["selected_device"] != target or row["getSvcObj_argument"] != (
            values["service"] if target else None
        ):
            raise ValueError("服务查找参数与原生解码分派不符")
        service_rows.append({"case": case, **row})
    dm_inputs = [("dev.previous", 625), ("dev.current", 906), ("dev.other", 473)]
    joins = []
    for case in (
        "same_address_previous_first",
        "same_address_current_first",
        "previous_removed",
    ):
        actual_path = next(
            r["selected_instance_fixture"] for r in rows if r["case"] == case
        )
        for records in (
            dm_inputs,
            [item for item in dm_inputs if item[0] != actual_path],
        ):
            join = record_lookup(root, version, actual_path, records)
            if join["global_id"] != dict(records).get(actual_path):
                raise ValueError("回调实例名命中错误的设备 ID")
            joins.append({"upstream_case": case, **join})
    return {
        "genivi_sha256": im.sha,
        "device_routes": rows,
        "conditional_dm_delivery": joins,
        "service_routes": service_rows,
        "distinct_routes": evidence(root, version, im),
    }


def main():
    out = Path(__file__).resolve().parents[1] / "out/225/route.json"
    result = {
        "scope": [
            "BSS 的 BTSTACK 对设备和服务事件的订阅位是实验输入。该模块名、启动线程注册号 0、按名查得处理器和其虚表目标另由本版固件核验。未运行车载 IPC、调度、设备创建或订阅表初始化。",
            "暂存释放后取固件真实输出，将 GCF 类型、名称和字段交给 Genivi 的正常事件分派；解析库字段访问、libstdc++ 字符串、互斥和内存分配为 ABI 替身。已弹出事件并开启适配器时从真实 switch 继续。",
            "设备指针与模式、地址、初值、路径及排列均为夹具。上层 CommonAPI 交付用选中对象的同一完整路径作输入。未观测 204 的进程状态或本车实例。",
            "设备原因广播在实现入口计数；设备 Connected 在无活动适配器的 setter 写入点计量；未发送真实 CommonAPI 广播。服务事件回放到 getSvcObj 的入参；后续虚表为静态核验。通用 SPP 输入未映射为 iAP。命令回执的原始事务查找独立执行。",
        ],
        "versions": {v: run_version(DEFAULT_ROOT, v) for v in GENIVI},
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(out)


if __name__ == "__main__":
    main()
