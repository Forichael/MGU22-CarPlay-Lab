"""两版 00009FC6 普通 ACL 通知暂存、业务回调与 GCF 路由的连续原生回放。"""
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from unicorn import arm64_const as arm

from .btservice import STACK_PROFILES
from .firmware import DEFAULT_ROOT
from .inbound223 import _Ingress

OUT = Path(__file__).resolve().parents[1] / "out/225/release.json"
A = "02:00:00:00:00:2A"
B = "02:00:00:00:00:2B"
SERVICE = "BSS_GAP_SERVICE_DISCONNECTED"
DEVICE = "BSS_GAP_DEVICE_DISCONNECTED"
SERVICE_REASON = "BSS_DISCONNECT_REASON_OTHER"
OK = "BSS_GAP_ERROR_NONE"
BUSY = "BSS_GAP_ERROR_BUSY"
TIMEOUT = "BSS_GAP_ERROR_TIMEOUT"


class _Release(_Ingress):
    def __init__(self, version, records, subscriptions, connecting_handles):
        super().__init__(version)
        self.delta = 0 if version == "007_022_010" else -0x1000
        self.gap, self.records = self.FRAME + 0x1000, self.FRAME + 0x2800
        self.alloc = self.FRAME + 0x5000
        self.steps = []
        self.messages = {}
        self.logs = []
        self.sites = []
        self.queue = {}
        self.readers = {}
        self.strings = {}
        bcm, bdm = 0x3E85B8 + self.delta, 0x3ABE38 + self.delta
        self.put(bcm + 0x1C8, 1, 4)
        self.put(bcm + 0x1D0, self.symbol["bdm_globalEventHandler"])
        self.put(bdm + 0x2D8, self.symbol["BDMEventCB"])
        self.put(bdm + 0x2E0, self.gap)
        self.put(0x3A4D60 + self.delta, self.gap)
        # 正常的 BDM I/O 句柄与蓝牙设备/业务记录夹具。
        file, driver = self.FRAME + 0x3200, self.FRAME + 0x3300
        self.put(self.gap + 0x20, file)
        self.put(file, driver)
        self.put(file + 0x14, 0xDEADBEEF, 4)
        self.put(driver + 0x18, self.symbol["BDM_write"])
        self.put(self.gap + 0xF4, len(records), 4)
        self.put(self.gap + 0xF8, len(records), 4)
        self.put(self.gap + 0x2F8, self.records)
        self.put(0x3AD8D8 + self.delta, 2, 4)
        self.put(0x3AD910 + self.delta, len(records), 4)
        for i, addr in enumerate((A, B)):
            self.uc.mem_write(0x3CDEA8 + self.delta + i * 0x2A0, addr.encode() + b"\0")
        for i, (address, service) in enumerate(records):
            history = 0x3AD924 + self.delta + i*0x8A
            self.uc.mem_write(history, address.encode() + b"\0")
            self.uc.mem_write(history+0x12, service.encode() + b"\0")
            rec = self.records + i * 0x30
            self.put(rec, 1, 4)
            self.put(rec + 4, int(i+1 not in connecting_handles), 4)
            self.put(rec + 8, 1, 1)  # BR/EDR；Am I connected 的地址扫描使用此字段。
            for offset, value in zip((0x10, 0x18, 0x20, 0x28),
                                     ("fixture-device", f"fixture-{i + 1}", address, service)):
                self.put(rec + offset, self.string(value))
        # 真正的 GetNextEventDestination 按固件事件名表和每个目的地的独立订阅位遍历。
        dest_table = self.FRAME + 0x3700
        self.put(self.gap + 0xE8, dest_table)
        self.put(self.gap + 0xF0, len(subscriptions), 4)
        for i, (name, events) in enumerate(subscriptions):
            row = dest_table + i * 0xB0
            self.put(row, self.string(name))
            for event in events:
                table = 0x3A1808 + self.delta
                idx = next(j for j in range(41) if self.string_at(self.read(table + j*8, 8)) == event)
                self.put(row + 8 + idx*4, 1, 4)
        self.watch.update({self.symbol[n]: n for n in (
            "btAclCb", "bdm_globalEventHandler", "BDMEventCB", "CallServiceDisconnectedCB",
            "CallServiceConnectedCB", "GetServiceConnection", "RemoveServiceConnection", "IsDeviceConnected",
            "GetDevDiscPendingEvntIndex", "DoneServiceConnect", "DoneServiceDisconnect",
            "ExecDeviceDisconnectWithoutResp", "BDM_write", "BCM_disconnect", "ME_FindRemoteDeviceP",
            "EvntDeviceDisconnected.isra.0", "GetNextEventDestination", "DL_findRecord", "DL_getRecordPtr")})
        self.observers = {
            0x1014A0: lambda: self.observe("stored_acl"),
            0xFBE88: lambda: self.observe("bdm_write_result", self.reg(0) & 0xFFFFFFFF),
            0xFBC74: lambda: self.observe("clear_slot_after_service_disconnect", self.reg(0)),
            0xFB6FC: lambda: self.observe("clear_slot_after_service_connect", self.reg(0)),
            0x100424: lambda: self.observe("clear_slot_before_immediate_acl", self.reg(0)),
        }
        imports = {n: p for p,n in self.imports.items()}
        handlers = {
            "StarRec_PAL_strcmp": lambda: int(self.string_at(self.reg(0)) != self.string_at(self.reg(1))),
            "StarRec_PAL_strncpy": self.copy_string,
            "StarRec_PAL_zfreeSetNULL": lambda: self.put(self.reg(0), 0) or 0,
            "StarRec_PAL_MutexWait": lambda: 0, "StarRec_PAL_MutexSignal": lambda: 0,
            "StarRec_PAL_TimerStop": lambda: 0,
            "StarRec_LL_search": self.search_command, "StarRec_LL_remove": self.remove_command,
            "GCFStruct_CreateEvnt": self.event, "GCFStruct_CreateRespHeader": self.response,
            "GCFStruct_GetIdentifier": self.get_field, "GCFStruct_GetInteger": self.get_field,
            "GCFStruct_GetString": self.get_reply_string,
            "GCFStruct_AppendStringFV": self.append, "GCFStruct_AppendIdentFV": self.append,
            "CDispatcher_SendGCFStruct2Router": self.send,
            "CDispatcher_SendError2Router": self.diagnostic, "CDispatcher_SendInfo2Router": self.diagnostic,
        }
        self.platform.update({imports[n]: f for n,f in handlers.items()})

    def string(self, value):
        if value not in self.strings:
            self.strings[value] = self.alloc
            self.uc.mem_write(self.alloc, value.encode() + b"\0")
            self.alloc += 0x80
        return self.strings[value]

    def copy_string(self):
        count = self.reg(2)
        raw = self.string_at(self.reg(1)).encode()[:count].ljust(count, b"\0")
        self.uc.mem_write(self.reg(0), raw)
        return self.reg(0)

    def slots(self):
        occupied = []
        for i in range(7):
            base = self.gap + 0x100 + i * 0x20
            if self.read(base, 4):
                occupied.append(dict(index=i, address=self.string_at(base+4),
                                     reason=self.string_at(self.read(base+0x18, 8))))
        return occupied

    def observe(self, stage, value=None):
        pc = self.uc.reg_read(arm.UC_ARM64_REG_PC)
        self.sites.append(dict(stage=stage, pc=hex(pc), value=value, slots=self.slots()))

    def message(self, kind, name, destination, ptr):
        identifier = self.FRAME + 0x4200 + len(self.messages)*8
        self.messages[identifier] = dict(kind=kind, name=name, destination=destination, fields={})
        self.put(ptr, identifier)

    def event(self):
        self.message("event", self.string_at(self.reg(1)), self.string_at(self.reg(0)), self.reg(2))
        return 0

    def response(self):
        self.message("response", "service_callback_ack", "callback-caller", self.reg(1))
        return 0

    def append(self):
        self.messages[self.reg(0)]["fields"][self.string_at(self.reg(1))] = self.string_at(self.reg(2))
        return 0

    def send(self):
        msg = self.messages[self.reg(1)]
        self.sites.append(dict(stage="router_submit", pc=hex(self.uc.reg_read(arm.UC_ARM64_REG_LR)-4),
                               message=msg, slots=self.slots()))
        return 0

    def diagnostic(self):
        self.logs.append(self.string_at(self.reg(1)))
        return 0

    def get_field(self):
        self.put(self.reg(2), self.readers[self.string_at(self.reg(1))])
        return 0

    def get_reply_string(self):
        msg = self.messages[self.reg(0)]
        self.put(self.reg(2), self.string(msg["fields"][self.string_at(self.reg(1))]))
        return 0

    def search_command(self):
        elem = self.queue.get(self.reg(0))
        if not elem or self.read(elem + 0x10, 4) != self.read(self.reg(2), 4):
            return 1
        self.put(self.reg(1), elem)
        return 0

    def remove_command(self):
        del self.queue[self.reg(0)]
        return 0

    def run_step(self, entry, args, inputs):
        trace, sites, logs = len(self.trace), len(self.sites), len(self.logs)
        before = self.slots()
        self.invoke(entry, *args)
        self.steps.append(dict(entry=entry, inputs=inputs, before=before, after=self.slots(),
                               sites=self.sites[sites:], diagnostics=self.logs[logs:], trace=self.trace[trace:]))

    def acl(self, address=A, reason=0x13):
        event, peer = self.FRAME, self.FRAME + 0x100
        self.put(event, 7, 1)
        self.put(event + 1, reason, 1)
        self.put(event + 0x10, peer)
        self.uc.mem_write(peer+0x19, bytes.fromhex(address.replace(":", ""))[::-1])
        self.run_step("btAclCb", (event,), dict(address=address, controller_reason=hex(reason)))

    def callback(self, handle, *, connect=False, error=OK, command=False, controller_record=None):
        if controller_record:
            # 同址另有低层 remote state=1，已有服务回调到来时设备表状态是独立输入。
            peer = self.globals + 0x520
            self.uc.mem_write(peer+0x1F, bytes.fromhex(controller_record.replace(":", ""))[::-1])
            self.put(peer+0x3A, 1, 1)
            for head in (self.globals+0x10, peer+0x28):
                self.put(head, head)
                self.put(head+8, head)
        argument, handle_ptr = self.FRAME + 0x400, self.FRAME + 0x408
        self.put(handle_ptr, handle, 4)
        self.readers = {"handle": handle_ptr, "error": self.string(error), "reason": self.string(SERVICE_REASON)}
        entry = "CallServiceConnectedCB" if connect else "CallServiceDisconnectedCB"
        if command:
            rec = self.records + (handle - 1)*0x30
            elem, queue = self.FRAME + 0x450, self.FRAME + 0x500
            self.message("response", "pending_service_command", "service-command-caller", elem)
            msg = self.messages[self.read(elem, 8)]
            msg["fields"] = {key:self.string_at(self.read(rec+offset, 8))
                             for key,offset in (("address", 0x20), ("service", 0x28))}
            self.put(elem+8, self.FRAME+0x600)
            self.put(elem+0x10, handle, 4)
            self.put(self.gap+(0x920 if connect else 0x970), queue)
            self.queue[queue] = elem
        self.run_step(entry, (self.gap, argument), dict(handle=handle, error=error,
                      service_reason=None if connect else SERVICE_REASON, outstanding_command=command,
                      controller_record_added=controller_record))


SUBSCRIPTIONS = (("fixture-service-subscriber", (SERVICE,)), ("fixture-device-subscriber", (DEVICE,)))


def experiment(version, name, records, actions, subscriptions=SUBSCRIPTIONS, *, connecting_handles=()):
    vm = _Release(version, records, subscriptions, connecting_handles)
    for entry, args in actions:
        getattr(vm, entry)(**args)
    return dict(name=name, service_table_input=records, initially_connecting_handles=connecting_handles,
                subscribers=subscriptions, steps=vm.steps)


def cases(version):
    one = [(A, "SPP")]
    acl = ("acl", {})
    close = ("callback", {"handle": 1})
    second = ("callback", {"handle": 2})
    return [
        experiment(version, "last_service", one, [acl, close, close]),
        experiment(version, "remote_vs_local", one, [("acl", {"reason":0x16}), close]),
        experiment(version, "same_address_two_services", [*one, (A, "HFP")], [acl, close, second]),
        experiment(version, "other_address", [*one, (B, "HFP")], [acl, second, close]),
        experiment(version, "service_without_acl", one, [close]),
        experiment(version, "busy_then_last", one, [acl, ("callback", {"handle":1, "error":BUSY}), close]),
        experiment(version, "duplicate_acl_before_close", one,
                   [acl, ("acl", {"reason":0x16}), close, ("acl", {"reason":0x16})]),
        experiment(version, "no_device_subscriber", one, [acl, close], SUBSCRIPTIONS[:1]),
        experiment(version, "service_command_and_unsolicited_acl", one,
                   [acl, ("callback", {"handle":1, "command":True})]),
        experiment(version, "connect_failed", one, [acl, ("callback", {
            "handle":1, "connect":True, "command":True, "error":TIMEOUT})], connecting_handles=(1,)),
        experiment(version, "connect_ok", one, [acl, ("callback", {"handle":1, "connect":True, "command":True})],
                   connecting_handles=(1,)),
        experiment(version, "controller_record_still_present", one,
                   [acl, ("callback", {"handle":1, "controller_record":A}), ("acl", {"reason":0x16})]),
    ]


def static_callers(version):
    """在完整 .text 识别跳向两个关键具名函数的 AArch64 BL/B；间接分派不计入。"""
    with (DEFAULT_ROOT / version / "elf/libbssservice.so").open("rb") as stream:
        elf = ELFFile(stream)
        section = elf.get_section_by_name(".text")
        symbols = {s.name: (s["st_value"], s["st_size"])
                   for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
        targets = {symbols[n][0]: n for n in ("GetDevDiscPendingEvntIndex", "EvntDeviceDisconnected.isra.0")}
        result = {name: [] for name in targets.values()}
        for i, (word,) in enumerate(struct.iter_unpack("<I", section.data())):
            if word & 0x7C000000 != 0x14000000:
                continue
            pc = section["sh_addr"] + i*4
            offset = word & 0x3FFFFFF
            target = pc + 4*(offset - (1 << 26) if offset & (1 << 25) else offset)
            if target in targets:
                owner = next(n for n,(a,size) in symbols.items() if a <= pc < a+size)
                result[targets[target]].append(dict(caller=owner, pc=hex(pc), target=hex(target)))
    return result


def main():
    versions = {v: dict(sha256=p[0], direct_callers=static_callers(v), cases=cases(v))
                for v,p in STACK_PROFILES.items()}
    result = dict(conditions=[
        "每案同一 VM，正常 btAclCb 调度输入。GAP/BDM 回调表、业务表、BR/EDR 地址、订阅位、服务命令队列与返回参数为夹具。",
        "业务表的 transport=1，已分配业务连接记录。控制器设备表默认已无该地址；另有一组加入同址 state=1 的低层记录。真实 BDM_write/BCM_disconnect 与查找运行。",
        "GCF 容器、路由成功返回、锁、定时器和 PAL 链表为平台边界。目的地名称为合成订阅者。真实订阅分派、消息字段写入调用和槽清除指令运行。",
        "未执行 GCF 消息在其他进程中的消费；回复由所在回调或命令上下文标记，事件名和字段来自固件。"],
        versions=versions)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    print({v:len(r["cases"]) for v,r in versions.items()})


if __name__ == "__main__":
    main()
