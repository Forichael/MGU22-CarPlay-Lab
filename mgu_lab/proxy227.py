"""双固件能力 5 服务代理的建立、可用通知、销毁任务与目标拨号。"""

import json
import re
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP

from .firmware import BACKEND, DEFAULT_ROOT, DIGESTS, IPC, RAM, SP, _Machine
from .route225 import Image


TARGET = "lab.adapter.device42"
OLD = "lab.previous.device42"
OTHER = "lab.adapter.device43"
CREATE = "11CAPIWrapper13serviceCreate"
AVAIL = "11CAPIWrapper12serviceAvail"
DESTROY = "11CAPIWrapper14serviceDestroy"
CONNECT = "11CAPIWrapper7connectE"
NAME = RAM + 0x11000
NODE = RAM + 0xE000
RECORD_NODE = RAM + 0xD000
OBJECT = RAM + 0xF000
VTABLE = RAM + 0x10000
DIS = Cs(CS_ARCH_ARM64, CS_MODE_ARM)


@lru_cache(maxsize=2)
def image(version):
    return Image(DEFAULT_ROOT / version / "elf/devicemanager", DIGESTS[version])


def literal(im, pc):
    page, add = list(DIS.disasm(im.data(pc, 8), pc))
    assert page.mnemonic == "adrp" and add.mnemonic == "add"
    a = int(page.op_str.split("#")[1], 16) + int(add.op_str.split("#")[1], 0)
    return im.data(a, 96).split(b"\0", 1)[0].decode()


@lru_cache(maxsize=2)
def evidence(version):
    im = image(version)
    ctor = im.sym("15UUIDInterpreterC2E")
    cap = next(DIS.disasm(im.data(ctor + 0x3E0, 4), ctor + 0x3E0))
    assert cap.op_str == "w0, #5"
    suffix = literal(im, ctor + 0x3FC)
    separator = literal(im, im.sym("11CAPIWrapper18getServiceInstance") + 0x84)
    bindings = []
    for caller, off, target, submit in [
        (
            "11CAPIWrapper11deviceAvail",
            0xD9C,
            "11CAPIWrapper17createServiceList",
            0xDFC,
        ),
        (CREATE, 0x34C, AVAIL, 0x3B8),
        (AVAIL, 0x408, "11CAPIWrapper20serviceSubscriptions", 0x474),
        (AVAIL, 0x724, DESTROY, 0x788),
    ]:
        start = im.sym(caller)
        pc = start + off
        a, b = list(DIS.disasm(im.data(pc, 8), pc))
        assert a.mnemonic == "adrp" and b.mnemonic == "ldr"
        page = int(a.op_str.split("#")[1], 16)
        got = page + int(re.search(r"#(0x[0-9a-f]+)", b.op_str)[1], 16)
        assert int.from_bytes(im.data(got, 8), "little") == im.sym(target)
        endpoint = "9subscribeE" if caller == CREATE else "14startTimedTaskE"
        at = next(DIS.disasm(im.data(start + submit, 4), start + submit))
        assert at.mnemonic == "bl" and any(
            endpoint in name and addr == int(at.op_str[1:], 16)
            for name, (addr, _) in im.syms.items()
        )
        bindings.append(
            dict(
                caller=caller,
                callback=target,
                slot=hex(got),
                submit=hex(start + submit),
            )
        )
    return {
        "sha256": im.sha,
        "capability": 5,
        "suffix": suffix,
        "separator": separator,
        "bindings": bindings,
        "enumeration_create": im.calls("11CAPIWrapper17createServiceList", CREATE),
        "record_lookup_on_available": im.calls(AVAIL, "25getRecordByBtCapiInstance"),
        "write_on_available": im.calls(AVAIL, "18setServiceInstanceER"),
        "erase_on_destroy": im.calls(DESTROY, "15eraseCapabilityE"),
    }


def service(version, device):
    e = evidence(version)
    return device + e["separator"] + e["suffix"]


def tree(m, header, nodes):
    """Materialize the libstdc++ tree header and sorted key nodes for read-only traversals."""

    def link(items, parent):
        if not items:
            return 0
        mid = len(items) // 2
        ptr = items[mid]
        m.put(ptr + 8, parent)
        m.put(ptr + 16, link(items[:mid], ptr))
        m.put(ptr + 24, link(items[mid + 1 :], ptr))
        return ptr

    m.put(header + 8, link(nodes, header))
    m.put(header + 16, nodes[0] if nodes else header)
    m.put(header + 24, nodes[-1] if nodes else header)
    m.put(header + 32, len(nodes))


def proxy_table(m, proxies, key):
    nodes = []
    for j, (name, value) in enumerate(sorted(proxies.items())):
        node = NODE + 0x100 * j
        m.string(node + 32, node + 96, name)
        obj = OBJECT + 0x40 * j
        m.put(node + 64, obj)
        m.put(obj, VTABLE)
        m.put(obj + 8, int(value["ready"]), 1)
        nodes.append(node)
    tree(m, BACKEND + 0x270, nodes)
    m.put(VTABLE + 0x18, IPC + 4)
    m.put(VTABLE + 0x50, IPC)
    m.string(NAME, NAME + 0x40, key)
    return {name: nodes[j] + 64 for j, name in enumerate(sorted(proxies))}


def native(m, im, caller, begin, *ends, stubs=None):
    base = im.sym(caller)
    return (
        m.run(
            caller + "." + hex(begin),
            base + begin,
            *(base + x for x in ends),
            stubs=stubs,
        )
        - base
    )


def compare_stubs(m):
    return {m.address(0x7D8878, 0x7C5744): m._fixture_compare}


def lookup_name(m, version, device):
    """Execute getServiceInstance's name builder with ordinary host string operations."""
    im = image(version)
    caller = "11CAPIWrapper18getServiceInstance"
    base = im.sym(caller)
    e = evidence(version)
    m.string(NAME + 0xB00, NAME + 0xB80, device)
    m.string(SP + 0x28, NAME + 0xC00, e["suffix"])
    m.put(SP + 0x10, NAME + 0xB00)
    out = NAME + 0xC80
    m.reg(19, out)

    def append(delimiter):
        lhs = m._std_string(m.reg(0)).decode()
        rhs = e["separator"] if delimiter else m._std_string(m.reg(1)).decode()
        destination = m.reg(8)
        m.string(destination, NAME + (0xD00 if delimiter else 0xE00), lhs + rhs)
        return destination

    native(
        m,
        im,
        caller,
        0x60,
        0xA4,
        stubs={
            base + 0x64: lambda: int(not m._std_string(m.reg(0))),
            base + 0x90: lambda: append(True),
            base + 0xA0: lambda: append(False),
        },
    )
    return m._std_string(out).decode()


def dial(m, row):
    """Use the exact final service map and target instance on an existing device-manager VM."""
    version = "007_022_010" if m.newer else "006_012_003"
    im = image(version)
    key = lookup_name(m, version, row["target_device_instance"])
    proxy_table(m, row["proxy_table"], key)
    m.string(SP + 0xC8, NAME + 0x100, key)
    m.put(SP + 0x58, BACKEND)
    base = im.sym(CONNECT)
    hit = native(m, im, CONNECT, 0x4A8, 0x4CC, 0x52C, stubs=compare_stubs(m))
    if hit == 0x4CC:
        native(m, im, CONNECT, 0x51C, 0x524)
        assert m.reg(1) == 2
        return "missing-proxy"

    # The native map subscript, pointer dereference and virtual slot select the actual object.
    native(m, im, CONNECT, 0x52C, 0x54C, stubs=compare_stubs(m))
    obj = m.reg(0)
    assert m.reg(1) == IPC + 4
    ready = m.read(obj + 8, 1)
    if (
        native(m, im, CONNECT, 0x54C, 0x564, 0x6FC, stubs={base + 0x54C: ready})
        == 0x564
    ):
        return "proxy-unavailable"

    # Same ordinary disconnected service, granted variant and callback setup as 219.
    state = NAME + 0x200
    m.string(state, state + 64, "disconnected")
    m.put(SP + 0x4A, 0, 1)
    start = base + 0x760
    m.run(
        "connect.serviceState",
        start,
        start + 0x2D4,
        stubs={
            start + 0x24: state,
            start + 0xE8: state,
            start + 0x22C: state,
            m.address(0x6787A8, 0x667E6C): lambda: m._fixture_compare(True),
        },
    )
    native(m, im, CONNECT, 0xA34, 0xA3C)
    m.put(SP + 0x4C, 5, 4)
    m.put(SP + 0x78, 0, 1)
    native(m, im, CONNECT, 0xA5C, 0xC88)
    native(m, im, CONNECT, 0xD4C, 0xD70, stubs=compare_stubs(m))
    assert m.reg(19) == obj and m.reg(20) == IPC
    m.run("connect.proxyCall", base + 0xDEC, IPC)
    return "dial-requested"


TIMER_RAM = RAM + 0x22000


@contextmanager
def runtime_for_timer(m, im):
    """Use the firmware std::bind/std::function, with external libstdc++ storage supplied here."""
    if not any(lo <= TIMER_RAM <= hi for lo, hi, _ in m.uc.mem_regions()):
        m.uc.mem_map(TIMER_RAM, 0x20000)
    cursor = TIMER_RAM + 0x1000

    def alloc(n):
        nonlocal cursor
        p = cursor
        cursor += max(32, (n + 15) & ~15)
        if cursor > TIMER_RAM + 0x20000:
            raise ValueError("回放定时器夹具空间不足")
        return p

    def copy_string():
        value = m._std_string(m.reg(1)).decode()
        m.string(m.reg(0), alloc(len(value) + 1), value)
        return m.reg(0)

    def callback_manager():
        if m.reg(2) == 2:  # std::__clone_functor
            m.put(m.reg(0), m.read(m.reg(1), 8))
        return 0

    funcs = {
        im.sym("_Znwm"): lambda: alloc(m.reg(0)),
        TIMER_RAM: callback_manager,
        im.sym(
            "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC1ERKS4_"
        ): copy_string,
        im.sym(
            "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC1EOS4_"
        ): copy_string,
    }

    def dispatch(uc, pc, _size, _):
        m.reg(0, funcs[pc]())
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    hooks = [m.uc.hook_add(UC_HOOK_CODE, dispatch, begin=p, end=p) for p in funcs]
    try:
        yield
    finally:
        for handle in hooks:
            m.uc.hook_del(handle)


def unavailable(m, row, budget_ms=None, *, initial_elapsed_ms=0, on_tick=None):
    """Run one request across native 500 ms retry callbacks; on_tick returns its next proxy snapshot."""
    version = "007_022_010" if m.newer else "006_012_003"
    im = image(version)
    start = len(m.steps)
    m.put(SP + 0x18, BACKEND)
    native(m, im, "11CAPIWrapperC1ESt10shared_ptrI13GlobalManager", 0x298, 0x2AC)
    constructor_budget = m.read(BACKEND + 0x5A0, 8)
    assert constructor_budget == 5000 and m.read(BACKEND + 0x5A8, 8) == 0
    if budget_ms is None:
        budget_ms = constructor_budget
    if not (0 <= initial_elapsed_ms < 1 << 64 and 0 <= budget_ms < 1 << 64):
        raise ValueError("额度和累计值必须是无符号64位数")
    base = im.sym(CONNECT)
    vptr = im.sym("_ZTV11CAPIWrapper") + 16
    assert int.from_bytes(im.data(vptr + 0x68, 8), "little") == base
    m.put(BACKEND, vptr)
    m.put(BACKEND + 0x5A0, budget_ms)
    m.put(BACKEND + 0x5A8, initial_elapsed_ms)
    scheduled, reentries = [], []
    callback_result = None
    current = row
    target = row["target_device_instance"]
    with runtime_for_timer(m, im):
        cb = TIMER_RAM + 0x100
        token = 227
        m.put(cb, token)
        m.put(cb + 16, TIMER_RAM)
        m.put(cb + 24, TIMER_RAM + 4)
        while True:
            if current["target_device_instance"] != target:
                raise ValueError("重试绑定的目标设备与输入快照不一致")
            outcome = dial(m, current)
            if outcome != "proxy-unavailable":
                callback_result = 2 if outcome == "missing-proxy" else None
                break
            m.put(SP + 0x58, BACKEND)
            m.put(SP + 0x40, cb)
            gate = native(m, im, CONNECT, 0x564, 0x57C, 0x5D4)
            if gate == 0x57C:
                m.run("connect.unavailableTimeoutReply", base + 0x5C4, TIMER_RAM + 4)
                assert m.read(m.reg(0), 8) == token and m.read(m.reg(1), 4) == 2
                m.uc.reg_write(UC_ARM64_REG_SP, SP)
                callback_result, outcome = 2, "proxy-unavailable-timeout"
                break
            native(m, im, CONNECT, 0x61C, 0x630)
            m.string(NAME, NAME + 64, target)
            m.put(SP + 0x50, NAME)
            m.put(SP + 0x4C, 5, 4)
            for off in (0x4B, 0x4A, 0x49):
                m.put(SP + off, 0, 1)
            m.reg(19, TIMER_RAM + 0x200)
            timer = im.sym("14startTimedTaskESt8functionIFvvEEl")
            m.run("connect.bindAndSchedule", base + 0x660, timer)
            delay = m.reg(2)
            assert delay == 500
            scheduled.append(delay)
            # TaskManager's delivery time is an input. Invoke the exact stored std::function.
            function = m.reg(1)
            invoke = m.read(function + 24, 8)
            if on_tick:
                current = on_tick(sum(scheduled), current)
            m.reg(0, function)
            m.uc.reg_write(UC_ARM64_REG_SP, SP - 0x1000)
            m.run("TaskManager.deliverBoundFunction", invoke, base)
            assert m.reg(0) == BACKEND and m._std_string(m.reg(1)).decode() == target
            assert [m.reg(i) for i in (2, 3, 5, 6)] == [5, 0, 0, 0]
            assert m.read(m.reg(4), 8) == token
            reentries.append(
                {
                    "at_ms": sum(scheduled),
                    "target": target,
                    "capability": m.reg(2),
                    "entry": hex(base),
                    "member_vtable_slot": "0x68",
                }
            )
            m.uc.reg_write(UC_ARM64_REG_SP, SP)
    return {
        "outcome": outcome,
        "callback_result": callback_result,
        "constructor_budget_ms": constructor_budget,
        "budget_ms": budget_ms,
        "initial_elapsed_ms": initial_elapsed_ms,
        "scheduled_ms": scheduled,
        "reentries": reentries,
        "elapsed_counter_ms": m.read(BACKEND + 0x5A8, 8),
        "trace": m.steps[start:],
    }


def timer_cases(version, rows):
    m = _Machine(DEFAULT_ROOT, version)
    result = {}
    for key, budget, initial, change_at, next_row, count, outcome in (
        ("exhausted", 0, 0, None, None, 0, "proxy-unavailable-timeout"),
        ("one_ms_left", 500, 499, None, None, 1, "proxy-unavailable-timeout"),
        ("exact_500", 500, 0, None, None, 1, "proxy-unavailable-timeout"),
        ("501", 501, 0, None, None, 2, "proxy-unavailable-timeout"),
        ("already_over", 500, 501, None, None, 0, "proxy-unavailable-timeout"),
        ("restored_next_tick", 500, 0, 500, "target_available", 1, "dial-requested"),
        ("removed_next_tick", 500, 0, 500, "destroyed", 1, "missing-proxy"),
        ("other_ready", 500, 0, 500, "other_only", 1, "missing-proxy"),
        ("default_timeout", None, 0, None, None, 10, "proxy-unavailable-timeout"),
        (
            "default_restored_last_tick",
            None,
            0,
            5000,
            "target_available",
            10,
            "dial-requested",
        ),
    ):

        def change(t, old):
            return rows[next_row] if t == change_at else old

        observed = unavailable(
            m,
            rows["created_no_status"],
            budget,
            initial_elapsed_ms=initial,
            on_tick=change,
        )
        assert (
            observed["scheduled_ms"] == [500] * count and observed["outcome"] == outcome
        )
        assert observed["callback_result"] == (
            None if outcome == "dial-requested" else 2
        )
        assert observed["elapsed_counter_ms"] == (
            0 if outcome == "dial-requested" else initial + count * 500
        )
        result[key] = observed
    return result


class Visit:
    def __init__(self, version, m):
        self.version, self.m, self.im = version, m, image(version)
        self.records = {TARGET: None, OTHER: None}
        self.devices = {TARGET, OTHER}
        self.proxies = {}
        self.available = set()
        self.pending = []
        self.events = []
        self.generation = 0

    def run(self, f, begin, *ends, stubs=None):
        return native(self.m, self.im, f, begin, *ends, stubs=stubs)

    def cap_by_name(self, device, key):
        m = self.m
        f = "18GlobalDeviceRecord13hasCapabilityENSt7"
        base = self.im.sym(f)
        m.string(NAME, NAME + 64, key)
        record = RAM + 0x12000
        header = record + 0x7C8 + 8
        has = self.records.get(device) is not None
        tree(m, header, [RECORD_NODE] if has else [])
        if has:
            m.put(RECORD_NODE + 32, 5, 4)
            m.string(RECORD_NODE + 32 + 0x48, RECORD_NODE + 0xA0, self.records[device])
        m.put(SP + 8, record)
        m.put(SP, NAME)
        # The only external iterator operation advances the one-node tree to its end.
        self.run(
            f,
            0x2C,
            0xB0,
            stubs={
                base + 0x70: lambda: int(
                    m._std_string(m.reg(0)) == m._std_string(m.reg(1))
                ),
                **self.iterator_increment(header),
            },
        )
        return m.reg(0)

    def iterator_increment(self, header):
        # Resolve the exact call site in hasCapability's iterator increment wrapper.
        p = self.im.sym("18GlobalDeviceRecord13hasCapabilityENSt7") + 0x90
        target = int(next(DIS.disasm(self.im.data(p, 4), p)).op_str[1:], 16)
        return {target + 0x18: header}

    def list_gate(self, key, up):
        m = self.m
        names = sorted(self.available)
        data = NAME + 0x500
        for j, val in enumerate(names):
            m.string(data + j * 32, data + 0x200 + j * 128, val)
        m.put(BACKEND + 0xD0, data)
        m.put(BACKEND + 0xD8, data + len(names) * 32)
        m.put(SP + 0x18, BACKEND)
        m.string(NAME, NAME + 64, key)
        m.put(SP, NAME)
        base = self.im.sym(AVAIL)

        # Native vector begin/end and iterator comparison surround host std::find semantics.
        def find():
            first, end, needle = m.reg(0), m.reg(1), m._std_string(m.reg(2))
            return next(
                (ptr for ptr in range(first, end, 32) if m._std_string(ptr) == needle),
                end,
            )

        if up:
            return (
                self.run(AVAIL, 0x25C, 0x2B4, 0x49C, stubs={base + 0x284: find})
                == 0x2B4
            )
        return self.run(AVAIL, 0x650, 0x6A8, 0x7B0, stubs={base + 0x678: find}) == 0x6A8

    def registered(self, caller, off, yes, no, key):
        m = self.m
        proxy_table(m, self.proxies, key)
        m.put(SP + 0x18, BACKEND)
        m.put(SP + (8 if caller == DESTROY else 0), NAME)
        return self.run(caller, off, yes, no, stubs=compare_stubs(m)) == yes

    def create(self, device):
        m = self.m
        key = lookup_name(m, self.version, device)
        m.reg(0, int(device in self.devices))
        if self.run(CREATE, 0x90, 0xA4, 0x3E0) == 0x3E0:
            return "no-device-proxy"
        m.put(SP + 0x2C, self.cap_by_name(device, key), 4)
        if self.run(CREATE, 0x114, 0x120, 0x184) == 0x120:
            return "record-already-has-instance"
        # CommonAPI construction outcome supplied by the fixture. Assignment is keyed by full name.
        proxy_table(m, self.proxies, key)
        m.put(SP + 0x18, BACKEND)
        m.put(SP + 0x10, NAME)
        self.run(CREATE, 0x184, 0x190)
        assert m.reg(0) == BACKEND + 0x268
        assert m._std_string(m.reg(1)).decode() == key
        self.generation += 1
        self.proxies[key] = {"ready": False, "generation": self.generation}
        slots = proxy_table(m, self.proxies, key)
        slot = slots[key]
        obj = m.read(slot, 8)
        m.put(slot, 0)  # new map entry allocated by std::map::operator[]
        m.put(slot + 8, 0)
        m.put(SP + 0x40, obj)  # non-null CommonAPI buildProxy result
        m.put(SP + 0x48, 0)
        m.reg(19, slot)
        self.run(CREATE, 0x200, 0x210)
        assert m.read(slot, 8) == obj
        assert self.run(CREATE, 0x26C, 0x290, 0x2DC, stubs=compare_stubs(m)) == 0x2DC
        return "built-awaiting-status"

    def notice(self, device, up, *, online=None):
        m = self.m
        key = service(self.version, device)
        if online is not None and key in self.proxies:
            self.proxies[key]["ready"] = online
        m.put(SP + 0x10, NAME + 0x1E0)
        m.put(NAME + 0x1E0, 1 if up else 2, 4)
        first = self.run(AVAIL, 0x40, 0x50, 0x5F4)
        if first == 0x5F4:
            assert self.run(AVAIL, 0x5F4, 0x604, 0x9D8) == 0x604
            if not self.list_gate(key, up=False):
                return "not-previously-available"
            self.pending.append(device)
            return "destroy-queued"
        if not self.registered(AVAIL, 0xC8, 0xEC, 0x5A4, key):
            return "proxy-already-destroyed"
        m.reg(0, (43 if device == OTHER else 42) if device in self.records else 0)
        if self.run(AVAIL, 0x1C4, 0x1DC, 0x4EC) == 0x4EC:
            return "no-device-record"
        m.put(SP + 0x2C, 5, 4)
        m.put(SP + 0x2B, 1, 1)
        assert self.run(AVAIL, 0x1F8, 0x218, 0x25C) == 0x25C
        if not self.list_gate(key, up=True):
            return "already-listed"
        m.put(SP, NAME)
        setter = self.im.sym("15CapabilityState18setServiceInstanceER")
        cap_state = RECORD_NODE + 0x180
        m.reg(0, cap_state)
        self.run(
            AVAIL,
            0x338,
            0x340,
            stubs={
                setter + 0x20: lambda: m.string(
                    m.reg(0), cap_state + 0xC0, m._std_string(m.reg(1)).decode()
                )
            },
        )
        self.records[device] = m._std_string(cap_state + 0x40).decode()
        self.available.add(key)
        return "capability-written-and-subscriptions-queued"

    def destroy(self):
        m = self.m
        device = self.pending.pop(0)
        key = service(self.version, device)
        m.reg(0, int(device in self.records))
        if self.run(DESTROY, 0x8C, 0xA4, 0x380) == 0xA4:
            cap = self.cap_by_name(device, key)
            m.put(SP + 0x24, cap, 4)
            if self.run(DESTROY, 0xC8, 0xD4, 0x3C8) == 0xD4:
                assert self.run(DESTROY, 0x1C4, 0x264, 0x208) == 0x264
                self.run(DESTROY, 0x31C, 0x324)
                assert m.reg(1) == 5
                self.records[device] = None
        if self.registered(DESTROY, 0x3C8, 0x3EC, 0x480, key):
            self.run(DESTROY, 0x470, 0x47C)
            assert (
                m.reg(0) == BACKEND + 0x268 and m._std_string(m.reg(1)).decode() == key
            )
            del self.proxies[key]
        self.available.discard(key)
        return "destroy-executed"

    def step(self, event, device=TARGET):
        key = service(self.version, device)
        start = len(self.m.steps)
        if event == "create":
            result = self.create(device)
        elif event in ("up", "down", "late-up"):
            result = self.notice(
                device, event != "down", online={"up": True, "down": False}.get(event)
            )
        elif event == "run-destroy":
            assert self.pending[0] == device
            result = self.destroy()
        elif event == "old-record":
            self.records[TARGET] = key
            result = "fixture-initial-record"
        elif event == "old-device":
            self.records[device] = None
            self.devices.add(device)
            result = "fixture-existing-device"
        elif event == "device-proxy-missing":
            self.devices.remove(device)
            result = "fixture-device-removed"
        else:
            raise ValueError(event)
        self.events.append(
            {
                "event": event,
                "device_instance": device,
                "result": result,
                "native": self.m.steps[start:],
            }
        )


def cases(version):
    m = _Machine(DEFAULT_ROOT, version)
    scenarios = {
        "empty": ([], "missing-proxy"),
        "created_no_status": (["create"], "proxy-unavailable"),
        "target_available": (["create", "up"], "dial-requested"),
        "duplicate_create": (["create", "up", "create"], "dial-requested"),
        "duplicate_available": (["create", "up", "up"], "dial-requested"),
        "old_same_record_only": (["old-record", "create"], "missing-proxy"),
        "old_different_record": (
            [("old-record", OLD), "create", "up"],
            "dial-requested",
        ),
        "other_only": ([("create", OTHER), ("up", OTHER)], "missing-proxy"),
        "other_removed_target_remains": (
            [
                "create",
                "up",
                ("create", OTHER),
                ("up", OTHER),
                ("down", OTHER),
                ("run-destroy", OTHER),
            ],
            "dial-requested",
        ),
        "unavailable_before_first_up": (["create", "down"], "proxy-unavailable"),
        "destroy_pending": (["create", "up", "down"], "proxy-unavailable"),
        "destroyed": (["create", "up", "down", "run-destroy"], "missing-proxy"),
        "late_after_destroy": (
            ["create", "up", "down", "run-destroy", "late-up"],
            "missing-proxy",
        ),
        "recreated_same": (
            ["create", "up", "down", "run-destroy", "create", "up"],
            "dial-requested",
        ),
        "same_name_late_notice": (
            ["create", "up", "down", "run-destroy", "create", "late-up"],
            "proxy-unavailable",
        ),
        "available_before_pending_destroy": (
            ["create", "up", "down", "up", "run-destroy"],
            "missing-proxy",
        ),
        "different_instance_late": (
            [
                ("old-device", OLD),
                ("create", OLD),
                ("up", OLD),
                ("down", OLD),
                "create",
                "up",
                ("run-destroy", OLD),
            ],
            "dial-requested",
        ),
        "missing_device": (
            ["device-proxy-missing", "create", "late-up"],
            "missing-proxy",
        ),
    }
    rows = {}
    for tag, (steps, expected) in scenarios.items():
        v = Visit(version, m)
        m.uc.reg_write(UC_ARM64_REG_SP, SP)
        for step in steps:
            v.step(*(step if isinstance(step, tuple) else (step,)))
        row = dict(
            target_device_instance=TARGET,
            proxy_table=v.proxies,
            records=v.records,
            available_list=sorted(v.available),
            pending_destroy=v.pending,
            events=v.events,
            assumptions="设备和服务名为合成夹具。CommonAPI 建立成功，远端就绪随普通 up/down 输入独立提供；迟到通知不更新当前句柄就绪值。任务按给定顺序交付。",
        )
        start = len(m.steps)
        result = dial(m, row)
        assert result == expected, (tag, expected, result)
        key = service(version, TARGET)
        row.update(
            dial_result=result,
            target_proxy_available=result == "dial-requested",
            selected_instance=key if key in v.proxies else None,
            dial_trace=m.steps[start:],
        )
        rows[tag] = row
    return rows


def main():
    path = Path(__file__).resolve().parents[1] / "out/227/proxy.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    versions = {v: {"evidence": evidence(v), "cases": cases(v)} for v in DIGESTS}
    for version, result in versions.items():
        result["timers"] = timer_cases(version, result["cases"])
    comparison = [
        {
            name: (
                row["dial_result"],
                row["records"],
                row["proxy_table"],
                row["pending_destroy"],
                [e["result"] for e in row["events"]],
            )
            for name, row in result["cases"].items()
        }
        for result in versions.values()
    ]
    assert comparison[0] == comparison[1]
    path.write_text(
        json.dumps({"versions": versions}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print({v: len(data["cases"]) for v, data in versions.items()})


if __name__ == "__main__":
    main()
