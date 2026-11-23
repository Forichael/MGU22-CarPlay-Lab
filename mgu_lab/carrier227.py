"""沿正常的 GCF 连接工作项追到 SPP 回执与路由器交付边界。"""

import json
import re
import uuid
from pathlib import Path

from unicorn import arm64_const as arm

from .bluetooth import BluetoothPeer
from .btservice import STACK_PROFILES, _Bss, _iap_uuid
from .firmware import DEFAULT_ROOT, DIGESTS


class Carrier(_Bss):
    """GCF 导入只提供字段存取与队列交付，保留固件写入的指针和参数。"""

    INSTANCE = 1
    # 两个版本中 BssSpp__WT_CB_Connect 对应的 ELF RELATIVE 重定位目标槽。
    WORKER_GOT = {"007_022_010": 0x3A4D58, "006_012_003": 0x3A3D58}

    def __init__(self, root, version, address, service):
        super().__init__(root, version, 1, False)
        self.address = address
        self.version = version
        self.bindings = []
        self.service = service
        self.upper = []
        self.requests = []
        self.registered = []
        self.queued = []
        self.headers = []
        self.fields = {}
        self.typed_events = []
        self.report_codes = []
        self.cleared_addresses = []
        self.heap = self.FRAME + 0x5000
        self.config, self.call, self.work, self.binding, self.slot, self.router = (
            self.FRAME + offset
            for offset in (0x1000, 0x1400, 0x1800, 0x2100, 0x2300, 0x2600)
        )
        self.device_entry = self.device + 0x480 * self.INSTANCE
        self.record = self.FRAME + 0x2800
        self.put(self.config, self.router)
        self.put(self.config + 0x20, self.work - self.INSTANCE * 0x108)
        self.put(self.config + 0x28 + 8 * self.INSTANCE, self.slot)
        self.put(
            self.config + 0xA8, 1, 2
        )  # 实例 0 普通 SPP，实例 1 为按 UUID 注册的实例。
        self.put(self.call, 1, 4)
        self.put(self.work, self.config)
        self.put(self.work + 0xF0, self.binding)
        self.put(self.binding + 0x10, self.alloc(256))
        self.put(self.slot + 0x98, 1, 1)
        self.put(self.device_entry + 8, 2, 1)
        self.field_ptr = {
            key: self.string(val)
            for key, val in (
                ("instance", "lab-spp"),
                ("address", address),
                ("uuid", service),
            )
        }
        self.put(self.device_entry + 0x438, self.field_ptr["uuid"])
        self.put(self.device_entry + 0x440, self.UUID)
        self.uc.mem_write(self.UUID, uuid.UUID(service).bytes)
        assert (
            self.read(self.WORKER_GOT[version], 8)
            == self.symbol["BssSpp__WT_CB_Connect"]
        )
        self.put(self.record + 0x18, 0x20, 1)
        self.put(self.REMOTE + 0x3A, 0, 1)
        self.put(self.REMOTE + 0x2BE, 0, 1)

        self.platform.pop(self.symbol["CMGR_CreateDataLink"])
        for k, f in {
            "CMGR_RegisterHandler": self.register,
            "DS_FindDeviceEx": self.find_record,
            "ME_CreateLink": self.create_link,
            "CMGR_GetRemoteDevice": lambda: self.REMOTE,
            "IsNodeOnList": lambda: int(self.reg(1) == self.registered[0][0]),
            "BSS_SendMsg": self.queue,
        }.items():
            self.platform[self.symbol[k]] = f
        external = {
            "GCFStruct_CreateRespHeader": self.create_header,
            "GCFStruct_GetString": self.get_string,
            "GCFStruct_AppendIntFV": self.append_int,
            "GCFStruct_AppendIdentFV": self.append_ident,
            "CDispatcher_SendGCFStruct2Router": self.send,
            "StarRec_PAL_strcmp": self.strcmp,
            "StarRec_PAL_strlen": lambda: len(self.cstr(self.reg(0))),
            "StarRec_PAL_strncpy": self.strncpy,
            "StarRec_PAL_zcalloc": lambda: self.alloc(self.reg(0) * self.reg(1)),
            "StarRec_PAL_snprintf": self.format_name,
            "memset": self.memset,
            "CDispatcher_SendInfo2Router": lambda: 0,
            "StarRec_PAL_zfreeSetNULL": self.clear_ptr,
            "GCFStruct_FreeGCFStruct": lambda: 0,
        }
        for pc, name in self.imports.items():
            if name in external:
                self.platform[pc] = external[name]
        for name in (
            "BssSpp__GCF_CB_Connect",
            "BSS_SendMsg",
            "BssSpp__Callback",
            "sppos_app_report",
            "make_event",
            "BssSpp__SendGCFResp.constprop.0",
            "CmgrCreateDataLinkEx.part.0",
            "ME_CreateLink",
            "SppDrv_ClearBdAddrFromHandle",
        ):
            self.watch[self.symbol[name]] = name

    def alloc(self, size):
        result = self.heap
        self.heap += (size + 15) & ~15
        if self.heap > self.FRAME + 0xA000:
            raise ValueError("GCF 工作内存越界")
        return result

    def string(self, value):
        raw = value.encode("ascii") + b"\0"
        dest = self.alloc(len(raw))
        self.uc.mem_write(dest, raw)
        return dest

    def cstr(self, ptr):
        return bytes(self.uc.mem_read(ptr, 256)).split(b"\0", 1)[0]

    def strcmp(self):
        a, b = (self.cstr(self.reg(i)) for i in (0, 1))
        return (a > b) - (a < b)

    def memset(self):
        self.uc.mem_write(self.reg(0), bytes([self.reg(1) & 255]) * self.reg(2))
        return self.reg(0)

    def strncpy(self):
        self.uc.mem_write(
            self.reg(0), self.cstr(self.reg(1))[: self.reg(2)].ljust(self.reg(2), b"\0")
        )
        return self.reg(0)

    def clear_ptr(self):
        self.put(self.reg(0), 0)
        return 0

    def format_name(self):
        if self.cstr(self.reg(2)) != b"%s%s":
            raise ValueError("实例名格式未知")
        text = self.cstr(self.reg(3)) + self.cstr(self.reg(4))
        self.uc.mem_write(self.reg(0), text[: self.reg(1) - 1] + b"\0")
        return len(text)

    def create_header(self):
        assert self.reg(0) == self.call
        header = self.alloc(64)
        self.put(self.reg(1), header)
        self.headers.append(header)
        return 0

    def get_string(self):
        assert self.reg(0) == self.call
        self.put(self.reg(2), self.field_ptr[self.cstr(self.reg(1)).decode()])
        return 0

    def append(self, value):
        assert self.reg(0) == self.headers[0]
        self.fields[self.cstr(self.reg(1)).decode()] = value
        return 0

    def append_int(self):
        return self.append(self.reg(2) & 0xFFFFFFFF)

    def append_ident(self):
        return self.append(self.cstr(self.reg(2)).decode())

    def caller(self):
        return hex(self.uc.reg_read(arm.UC_ARM64_REG_LR) - 4)

    def bound(self, slot, offset, message, symbol):
        slot -= 0x1000 if self.version == "006_012_003" else 0
        name = self.cstr(self.read(slot - offset, 8)).decode()
        cb = self.read(slot, 8)
        assert name == message and cb == self.symbol[symbol]
        self.bindings.append(
            {
                "message": name,
                "slot": hex(slot),
                "callback": hex(cb),
                "function": symbol,
            }
        )
        return symbol

    def send(self):
        assert self.reg(1) == self.headers[0] and self.reg(0) == self.router
        self.upper.append(
            {
                "destination": "CDispatcher_SendGCFStruct2Router",
                "native_callsite": self.caller(),
                "response_object": hex(self.reg(1)),
                "original_header_reused": True,
                "fields": dict(self.fields),
            }
        )
        return 0

    def queue(self):
        self.queued.append(self.reg(0))
        return 1

    def register(self):
        self.registered.append((self.reg(0), self.reg(1)))
        return 0

    def find_record(self):
        self.uc.mem_write(self.record + 0x12, bytes(self.uc.mem_read(self.reg(0), 6)))
        return self.record

    def create_link(self):
        wire = bytes(self.uc.mem_read(self.reg(1), 6))
        self.requests.append(
            {
                "address_bytes": wire.hex(),
                "address": wire[::-1].hex(":").upper(),
                "native_caller": self.caller(),
            }
        )
        self.put(self.reg(3), self.REMOTE)
        return 2

    def instruction(self, uc, pc, size, data):
        if pc == getattr(self, "pause_at", None):
            self.stop = "external_delivery"
            uc.emu_stop()
            return
        if pc == self.symbol["sppos_app_report"]:
            self.report_codes.append(self.reg(1))
            self.trace.append({"function": "sppos_app_report", "pc": hex(pc)})
            return  # 执行原函数，223 在这里提前停止。
        if pc == self.symbol["BssSpp__Callback"]:
            ctx = self.reg(1)
            assert ctx == self.work
            self.typed_events.append(
                {
                    "event": self.read(self.reg(0), 4),
                    "address": self.cstr(self.read(ctx + 0x20, 8)).decode(),
                    "response_object": hex(self.read(ctx + 0x38, 8)),
                }
            )
        if pc == self.symbol["SppDrv_ClearBdAddrFromHandle"]:
            self.cleared_addresses.append(
                {
                    "handle": self.reg(0),
                    "before": bytes(uc.mem_read(self.device_entry + 0x458, 6)).hex(),
                }
            )
        super().instruction(uc, pc, size, data)

    def begin(self):
        self.invoke(
            self.bound(0x3A6EA0, 24, "BSS_USPP_Connect", "BssSpp__GCF_CB_Connect"),
            self.config,
            self.call,
        )
        if len(self.queued) != 1 or len(self.headers) != 1:
            raise ValueError(("GCF 未生成唯一工作项和响应头", self.fields))
        (queued,) = self.queued
        entry = self.read(queued, 8)
        assert entry == self.symbol["BssSpp__WT_CB_Connect"]
        assert self.read(queued + 8, 8) == self.work
        assert self.headers[0] == self.read(self.work + 0x38, 8)
        self.invoke("BssSpp__WT_CB_Connect", queued)
        if (
            len(self.registered) != 1
            or len(self.requests) != 1
            or self.requests[0]["address"] != self.address
        ):
            raise ValueError(("承载申请未接入", self.requests, self.trace))


class GapBridge:
    """用同一服务句柄继续已登记的正常事件，外部队列和 GCF 字段操作由台架提供。"""

    def __init__(self, b, version):
        self.b = b
        self.got = 0x3A3000 if version.startswith("007") else 0x3A2000
        self.global_ctx = b.read(self.got + 0x1D60, 8)
        self.handle = 3  # GAP 事务，区别于 SPP 实例的 handle=1。
        self.messages = {}
        self.sent = []
        self.pending = []
        self.timer = None
        self.stopped_timers = []
        self.comparisons = []
        self.queue_args = None
        self.sys = None
        self.instance = b.alloc(0x180)
        self.btctrl = b.alloc(0x80)
        b.put(self.btctrl, b.router)
        b.put(self.btctrl + 8, b.config)
        self.original_call = self.message(
            "BSS_GAP_ServiceConnect",
            "call",
            {
                "address": b.address,
                "service": b.service,
                "device": "lab-adapter",
                "instance": "lab-spp",
            },
        )
        self.ll = b.alloc(64)
        b.put(self.global_ctx + 0x920, self.ll)
        b.put(self.global_ctx + 0xF4, self.handle, 4)
        table = b.alloc(0x30 * self.handle)
        b.put(self.global_ctx + 0x2F8, table)
        self.table_entry = table + 0x30 * (self.handle - 1)
        b.put(self.table_entry, 1, 4)
        b.put(self.table_entry + 4, 2, 4)
        for k, v in {
            "BSS_EnterCriticalSection": lambda: 0,
            "BSS_LeaveCriticalSection": lambda: 0,
            "BtCtrl_GetInstByName": self.get_instance,
            "EvntPairingError.isra.0": lambda: 1,
        }.items():
            b.platform[b.symbol[k]] = v
        external = {
            "GCFStruct_CreateEvnt": lambda: self.new_message("event", 2),
            "GCFStruct_CreateCallHeader": lambda: self.new_message("call", 3),
            "GCFStruct_CreateRespHeader": self.response,
            "GCFStruct_GetString": self.get,
            "GCFStruct_GetIdentifier": self.get,
            "GCFStruct_GetInteger": self.get,
            "GCFStruct_AppendStringFV": self.append,
            "GCFStruct_AppendIdentFV": self.append,
            "GCFStruct_AppendIntFV": lambda: self.append(True),
            "CDispatcher_SendGCFStruct2Router": self.send,
            "SysCallMgr_GetNextCallId": self.next_call,
            "SysCallMgr_InitSysCallRespData": self.init_sys,
            "GCFMsgMgr_InsertEvent": self.enq,
            "StarRec_PAL_zmalloc": lambda: b.alloc(b.reg(0)),
            "StarRec_PAL_zfree": lambda: 0,
            "StarRec_LL_addFirst": self.add_first,
            "StarRec_PAL_TimerStart": self.start_timer,
            "StarRec_PAL_TimerStop": self.stop_timer,
            "StarRec_LL_remove": self.remove,
        }
        self.ext = {name: pc for pc, name in b.imports.items()}
        b.platform.update({self.ext[name]: f for name, f in external.items()})
        for name in (
            "CallServiceConnectCB",
            "sBtCtrl_EvntServiceConnect",
            "BtCtrl_GcfMsgMgr_Event_ServiceConnectCB",
            "BtCtrl_SppConnect_Call",
            "BtCtrl_SppConnect_CallDataComposeFunc",
            "BtCtrl_SppConnect_RespDataDecompFunc",
            "BtCtrl_BssServiceConnected_Call",
            "CallServiceConnectedCB",
            "DoneServiceConnect",
            "RespServiceConnect",
            "TimeoutServiceConnect",
            "RespCommon",
            "ServiceConnectCompare",
            "BSS_StartTimer",
            "BSS_timerCb",
            "BSS_workerCb",
            "BSS_StopTimer",
        ):
            b.watch[b.symbol[name]] = name

    def message(self, name, kind, fields):
        obj = self.b.alloc(64)
        self.messages[obj] = {"name": name, "kind": kind, "fields": dict(fields)}
        return obj

    def new_message(self, kind, index):
        b = self.b
        msg = self.message(b.cstr(b.reg(1)).decode(), kind, {})
        b.put(b.reg(index), msg)
        return 0

    def response(self):
        b = self.b
        msg = self.messages[b.reg(0)]
        b.put(b.reg(1), self.message(msg["name"], "response", {}))
        return 0

    def get(self):
        b = self.b
        d = self.messages[b.reg(0)]["fields"]
        name = b.cstr(b.reg(1)).decode()
        if name not in d:
            return 1
        v = d[name]
        if isinstance(v, int):
            dest = b.alloc(8)
            b.put(dest, v, 4)
        else:
            dest = b.string(v)
        b.put(b.reg(2), dest)
        return 0

    def append(self, integer=False):
        b = self.b
        fields = self.messages[b.reg(0)]["fields"]
        fields[b.cstr(b.reg(1)).decode()] = (
            b.reg(2) & 0xFFFFFFFF if integer else b.cstr(b.reg(2)).decode()
        )
        return 0

    def send(self):
        b = self.b
        self.sent.append(b.reg(1))
        return 0

    def next_call(self):
        self.b.put(self.b.reg(1), 227, 4)
        return 0

    def get_instance(self):
        self.b.put(self.b.reg(2), self.instance)
        return 0

    def start_timer(self):
        b = self.b
        context = b.reg(3)
        self.pal_timer = (b.reg(2), context, b.reg(1))
        self.timer = (b.read(context, 8), b.read(context + 8, 8))
        b.put(b.reg(4), 77, 4)
        return 0

    def stop_timer(self):
        self.stopped_timers.append(self.b.reg(1))
        return 0

    def add_first(self):
        b = self.b
        assert b.reg(0) == self.ll
        self.pending.insert(0, b.reg(1))
        return 0

    def remove(self):
        self.pending.remove(self.b.reg(1))
        return 0

    def init_sys(self):
        b = self.b
        self.sys = dict(
            name=b.cstr(b.reg(2)).decode(),
            input=b.reg(3),
            compose=b.reg(4),
            output=b.reg(5),
            decode=b.reg(6),
            descriptor=b.reg(0),
        )
        return 0

    def enq(self):
        b = self.b
        self.queue_args = b.reg(1), b.reg(2)
        return 0

    def setup_request(self):
        b = self.b
        base = b.symbol["CallServiceConnectCB"]
        b.put(self.global_ctx + 0x360, 3, 4)
        b.put(self.global_ctx + 0xE4, 1, 4)
        b.pause_at = base + 0x308
        b.invoke(
            b.bound(0x3A84D8, 24, "ServiceConnect", "CallServiceConnectCB"),
            self.global_ctx,
            self.original_call,
        )
        assert b.uc.reg_read(arm.UC_ARM64_REG_PC) == b.pause_at
        b.pause_at = None
        sp = b.uc.reg_read(arm.UC_ARM64_REG_SP)
        self.initial = b.read(sp + 0x48, 8)
        assert self.messages[self.initial]["fields"] == {
            "address": b.address,
            "service": b.service,
        }
        node = b.alloc(32)
        b.put(sp + 0x70, node)
        for n, v in ((0, node), (20, self.got), (22, self.handle), (23, self.got)):
            b.uc.reg_write(arm.UC_ARM64_REG_X0 + n, v)
        # 已通过接入检查，刚分配节点；真实代码写入原响应对象、句柄、启动定时器并发布工作事件。
        b.uc.emu_start(base + 0x8D0, base + 0xB64, count=2000)
        assert b.uc.reg_read(arm.UC_ARM64_REG_PC) == base + 0xB64 and self.pending == [
            node
        ]
        assert (
            self.timer[0] == b.symbol["TimeoutServiceConnect"]
            and self.timer[1] == node + 0x10
        )
        assert self.messages[self.sent[0]]["fields"]["handle"] == self.handle

    def nested(self, pc, *args):
        b = self.b
        save = b.uc.context_save()
        try:
            b.uc.reg_write(arm.UC_ARM64_REG_SP, b.FRAME_END - 0x3000)
            b.uc.reg_write(arm.UC_ARM64_REG_LR, b.FRAME_END)
            for i, v in enumerate(args):
                b.uc.reg_write(arm.UC_ARM64_REG_X0 + i, v)
            b.uc.emu_start(pc, b.FRAME_END, count=3000)
            assert b.uc.reg_read(arm.UC_ARM64_REG_PC) == b.FRAME_END
            return b.reg(0)
        finally:
            b.uc.context_restore(save)

    def resume(self, retval, until):
        b = self.b
        pc = b.uc.reg_read(arm.UC_ARM64_REG_LR)
        b.uc.reg_write(arm.UC_ARM64_REG_X0, retval)
        b.uc.emu_start(pc, until, count=10000)
        assert b.uc.reg_read(arm.UC_ARM64_REG_PC) == until

    def begin_uspp(self):
        b = self.b
        name = self.messages[self.sent[0]]["name"]
        b.invoke(
            b.bound(0x39F678, 8, name, "sBtCtrl_EvntServiceConnect"),
            self.btctrl,
            self.sent[0],
        )
        payload, callback = self.queue_args
        assert callback == b.symbol["BtCtrl_GcfMsgMgr_Event_ServiceConnectCB"]
        b.pause_at = self.ext["SysCallMgr_Send"]
        b.invoke("BtCtrl_GcfMsgMgr_Event_ServiceConnectCB", payload, 1)
        assert (
            b.uc.reg_read(arm.UC_ARM64_REG_PC) == b.pause_at
            and b.reg(1) == self.sys["descriptor"]
        )
        self.deadline_arg = b.reg(2)
        b.pause_at = None
        assert self.sys["decode"] == b.symbol["BtCtrl_SppConnect_RespDataDecompFunc"]
        req = self.message(self.sys["name"], "call", {})
        assert self.nested(self.sys["compose"], req, self.sys["input"]) == 0
        composed = self.messages[req]
        assert composed["name"] == "BSS_USPP_Connect"
        assert composed["fields"] == {
            "address": b.address,
            "instance": "lab-spp",
            "uuid": b.service,
        }
        self.uspp_request = composed
        return composed

    def deliver_uspp(self, fields):
        b = self.b
        reply = self.message(self.sys["name"], "response", fields)
        assert self.nested(self.sys["decode"], reply, self.sys["output"]) == 0
        self.decoded = {
            "result_enum": b.read(self.sys["output"], 4),
            "spp_handle": b.read(self.sys["output"] + 4, 4),
        }
        self.resume(0, b.FRAME_END)
        assert self.messages[self.sent[-1]]["name"] == "BSS_GAP_ServiceConnected"

    def finish(self, timeout):
        b = self.b
        b.pause_at = self.ext["StarRec_LL_search"]
        if timeout:
            assert self.pal_timer[0] == b.symbol["BSS_timerCb"]
            b.invoke("BSS_timerCb", 77, self.pal_timer[1])
            (queued,) = b.queued
            assert b.read(queued, 8) == b.symbol["BSS_workerCb"]
            b.invoke("BSS_workerCb", queued)
        else:
            name = self.messages[self.sent[-1]]["name"]
            b.invoke(
                b.bound(0x3A7F38, 24, name, "CallServiceConnectedCB"),
                self.global_ctx,
                self.sent[-1],
            )
        assert b.uc.reg_read(arm.UC_ARM64_REG_PC) == b.pause_at
        b.pause_at = None
        assert b.reg(0) == self.ll and b.reg(3) == b.symbol["ServiceConnectCompare"]
        (node,) = self.pending
        got = self.nested(b.reg(3), node, b.reg(2))
        self.comparisons.append(
            {
                "queried_handle": b.read(b.reg(2), 4),
                "pending_handle": b.read(node + 0x10, 4),
                "compare": got,
            }
        )
        assert got == 0
        b.put(b.reg(1), node)
        # 取到原 GAP 请求回执后即停止；独立的配对错误广播采用导入边界。
        b.pause_at = self.ext["CDispatcher_SendGCFStruct2Router"]
        self.resume(0, b.pause_at)
        self.send()
        b.pause_at = None
        assert self.sent[-1] == self.initial
        return self.messages[self.initial]

    def report(self, mode, fields):
        if mode == "failed":
            self.deliver_uspp(fields)
        timeout = mode == "timeout"
        final = self.finish(timeout) if mode in ("failed", "timeout") else None
        if final:
            expected = "BSS_GAP_ERROR_TIMEOUT" if timeout else "BSS_GAP_ERROR_DEFAULT"
            assert final == {
                "name": "BSS_GAP_ServiceConnect",
                "kind": "response",
                "fields": {
                    "address": self.b.address,
                    "service": self.b.service,
                    "error": expected,
                },
            }
        if mode == "failed":
            assert self.decoded == {"result_enum": 4, "spp_handle": self.b.INSTANCE}
            assert self.stopped_timers == [77]
        else:
            assert not self.stopped_timers
        return {
            "emitted": [self.messages[ptr] for ptr in self.sent],
            "uspp_request": self.uspp_request,
            "trace": self.b.trace,
            "registered_timer": {
                "callback": hex(self.timer[0]),
                "pal_delay_argument": self.pal_timer[2],
                "pal_callback": hex(self.pal_timer[0]),
                "delivered": timeout,
            },
            "dispatch_bindings": self.b.bindings,
            "wait_argument": self.deadline_arg,
            "decoded_spp": self.decoded if mode == "failed" else None,
            "handle_comparison": self.comparisons,
            "stopped_timers": self.stopped_timers,
            "gap_response": final,
            "final_response_object_identity": self.sent[-1] == self.initial,
            "boundary": "GCF/队列交付、已分配的服务槽、UUID及实例绑定为夹具。响应头的地址和服务由原函数从请求复制；回调地址及两个服务的结果由原代码产生。",
        }


def run(root, version, completion, address=None):
    address = "02:00:00:00:00:2A" if address is None else address.upper()
    if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", address):
        raise ValueError("需要六字节蓝牙地址")
    if completion not in ("pending", "failed", "ready", "timeout"):
        raise ValueError(completion)
    _, service, _ = _iap_uuid(root, version)
    bridge = GapBridge(Carrier(root, version, address, service), version)
    bridge.setup_request()
    wire = bridge.begin_uspp()["fields"]
    b = Carrier(root, version, wire["address"], wire["uuid"])
    b.field_ptr["instance"] = b.string(wire["instance"])
    b.begin()
    handle, cb = b.registered[0]
    callback = None
    if completion in ("ready", "failed"):
        status = int(completion == "failed")
        callback = {
            "pc": hex(cb),
            "handle": hex(handle),
            "event": 1,
            "status": status,
            "delivery": "台架调用固件刚登记的函数",
        }
        if completion == "ready":
            b.put(b.REMOTE + 0x3A, 3, 1)
            b.put(b.REMOTE + 0x2BE, 2, 1)
        b.symbol["registered_link_callback"] = cb
        b.watch[cb] = "registered_link_callback"
        b.invoke("registered_link_callback", handle, 1, status)
    tid = None
    if b.request:
        tid = int.from_bytes(b.request[1:3], "big")
        reply = BluetoothPeer(25).answer(b.request)
        b.uc.mem_write(b.FRAME, reply)
        b.invoke("SdpClientProcessResp", b.REMOTE, len(reply), b.FRAME)
    row = {
        "completion": completion,
        "data_link_requests": b.requests,
        "registered": {"pc": hex(cb), "handle": hex(handle)},
        "callback": callback,
        "gcf_request": {
            "address": address,
            "uuid": service,
            "instance_handle": b.fields["handle"],
            "response_object": hex(b.headers[0]),
            "worker_context": hex(b.work),
        },
        "spp_report_codes": b.report_codes,
        "bss_callback_events": b.typed_events,
        "upper_events": b.upper,
        "sdp_transaction_id": tid,
        "cafe_request_hex": b.request.hex() if b.request else None,
        "rfcomm_channel": b.channel,
        "cleared_addresses": b.cleared_addresses,
        "driver_address_after": bytes(b.uc.mem_read(b.device_entry + 0x458, 6)).hex(),
        "boundary": {
            "pending": "已受理，无完成事件或定时器交付",
            "failed": "已送至原 GAP 请求的响应发送入口，GCF 路由交付由台架提供",
            "timeout": "无 CMGR 完成通知；台架独立交付 GAP 服务事务已登记的超时回调",
            "ready": "可用 SDP 链路及手机应答为输入，固件请求打开 RFCOMM 通道",
        }[completion],
        "trace": b.trace,
        "dispatch_bindings": b.bindings,
    }
    if completion == "failed":
        assert len(b.upper) == len(b.typed_events) == len(b.cleared_addresses) == 1
        assert (
            b.upper[0]["fields"]["handle"] == b.INSTANCE
            and b.typed_events[0]["address"] == address
        )
        assert row["driver_address_after"] == "000000000000"
    else:
        assert not b.upper and not b.typed_events
    assert bool(b.request) == (completion == "ready") and b.channel == (
        25 if completion == "ready" else None
    )
    row["gap_bridge"] = bridge.report(
        completion, b.upper[0]["fields"] if b.upper else None
    )
    return row


def cases(root, version):
    return {
        mode: run(root, version, mode)
        for mode in ("pending", "failed", "ready", "timeout")
    }


def main():
    output = Path(__file__).resolve().parents[1] / "out/227/carrier.json"
    result = {
        "versions": {v: cases(DEFAULT_ROOT, v) for v in DIGESTS},
        "other_address_control": {
            v: run(DEFAULT_ROOT, v, "failed", "02:00:00:00:00:2B")["gap_bridge"][
                "gap_response"
            ]
            for v in DIGESTS
        },
        "firmware_sha256": {v: STACK_PROFILES[v][0] for v in DIGESTS},
        "boundaries": [
            "GCF 字段、响应头分配、已注册按 UUID 的 SPP 实例和工作队列交付为台架输入。",
            "回执关联依据是同一响应对象和原生工作上下文。未观察 GCF 线上事务号或跨进程送达。",
            "控制器受理和 CMGR 完成回调按用例注入。另一路交付原 GAP 服务事务定时器的回调，控制器未报告超时。",
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(output)


if __name__ == "__main__":
    main()
