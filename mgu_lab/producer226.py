"""回放 HMI 明确选择、设备实例可用及搜索取消，记录哪个输入产生了定向请求。"""
import argparse
import json
import struct
from bisect import bisect_right
from functools import lru_cache
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP

from .firmware import DEFAULT_ROOT, DIGESTS, RAM, ROLE, SEQUENCER, SP, _Machine
from .search import ITEM, _cancel_and_schedule, _dispatch_pending, _idle_notification


@lru_cache(maxsize=2)
def image_metadata(path):
    elf = ELFFile(BytesIO(path.read_bytes()))
    table = elf.get_section_by_name(".dynsym")
    names = elf.get_section(table["sh_link"]).data()
    symbols = {}
    for name, _, _, _, value, size in struct.iter_unpack("<IBBHQQ", table.data()):
        if value:
            symbols[names[name:names.index(0, name)].decode()] = (value, size)
    pages = {}
    for address, info, target in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if info == 1027:
            pages.setdefault(address & ~4095, {})[address] = target
    plt = elf.get_section_by_name(".plt")["sh_addr"] + 32
    imports = {plt + 16 * i: table.get_symbol(r["r_info_sym"]).name
               for i, r in enumerate(elf.get_section_by_name(".rela.plt").iter_relocations())}
    return symbols, pages, imports


class Producer(_Machine):
    def __init__(self, root, version):
        self.symbols, self.pages, self.imports = image_metadata(root / version / "elf/devicemanager")
        self.heap = RAM + 0x20000
        self.now_ms = 1000
        super().__init__(root, version)
        self.uc.mem_map(self.heap, 0x20000)
        self.deque = SEQUENCER + self.address(0x320, 0x2E8)
        # 为 deque 提供一个空块。生产者必须自行移动尾迭代器并构造回调。
        for iterator in (self.deque + 16, self.deque + 48):
            for offset, value in enumerate((ITEM, ITEM, ITEM + 3 * 160, RAM + 0x11000)):
                self.put(iterator + 8 * offset, value)
        self.put(RAM + 0x11000, ITEM)

    def _load_page(self, addr):
        if not super()._load_page(addr):
            return False
        for site, target in self.pages.get(addr & ~4095, {}).items():
            self.put(site, target)
        return True

    def _instruction(self, uc, pc, size, data):
        name = self.imports.get(pc)
        if pc == self.address(0x76fe28, 0x75edb4):
            self.reg(0, self.now_ms)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        elif name in ("_Znwm", "_ZdlPv", "_ZdlPvm"):
            if name == "_Znwm":
                count = self.reg(0)
                if not 0 < count <= 2048 or self.heap + count >= RAM + 0x40000:
                    raise ValueError(("unexpected allocation", count))
                self.reg(0, self.heap)
                self.heap += (count + 15) & ~15
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        else:
            super()._instruction(uc, pc, size, data)

    def symbol(self, name):
        matches = [a for k, (a, _) in self.symbols.items() if k.startswith(name)]
        if len(matches) != 1:
            raise ValueError((name, matches))
        return matches[0]

    def count_queue(self):
        count, remainder = divmod(self.read(self.deque + 48, 8) - self.read(self.deque + 16, 8), 160)
        if remainder:
            raise ValueError("单块队列的首尾迭代器未对齐到原生元素")
        return count

    def construct_tuple(self, site):
        # 内含多层 std::tuple 与 std::function 拷贝，超过公共短切片的 1800 条上限。
        self.stops, self.stubs, self.count = (site + 4,), {}, 0
        self.uc.emu_start(site, site + 4, count=16000)
        check(self.uc.reg_read(UC_ARM64_REG_PC) == site + 4, "tuple 构造未返回")
        self.steps.append(dict(stage="queueRequest.buildTuple", pc=hex(site),
                               end_pc=hex(site + 4), instructions=self.count, stub_sites=[]))

    def reset_stack(self):
        # 回到新的外部事件边界。栈外的记录、队列和函数对象保持在同一份 VM 内存。
        self.uc.mem_write(SP - 0x4000, bytes(0x6000))
        self.uc.reg_write(UC_ARM64_REG_SP, SP)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def hmi_entry(m, device, role, main):
    front = m.symbol("_ZN26DevicePresentationFrontend16enableCapabilityE")
    vtable = m.symbol("_ZTV26MainGlobalCommandInterface") + 16
    check(m.pages[(vtable + 0x118) & ~4095][vtable + 0x118] == main, "HMI 虚调用目标变化")
    m.reset_stack()
    m.put(ROLE + 8, role, 1)
    interface = RAM + 0x9800
    m.put(interface, vtable)
    for idx, value in enumerate((RAM + 0x9600, device, ROLE, RAM + 0x9900)):
        m.reg(idx, value)
    # 提供主命令接口、普通 HMI 身份和空应答回调。角色拷贝、模式和设备号均由原指令转发。
    m.run("DevicePresentationFrontend.enableCapability", front, main, stubs={
        front + 0x44: interface, front + 0x6c: None, front + 0x84: None,
        front + 0xbc: None, front + 0xc8: None})


def automatic_entry(m, device, role, main):
    """从自动重连已选定的单角色集合开始，由原生迭代器取出角色并交给命令接口。"""
    reconnect = m.symbol("_ZN19ReconnectionHandler15connectSequenceE")
    interface = RAM + 0x9800
    m.put(interface, m.symbol("_ZTV26MainGlobalCommandInterface") + 16)
    m.reset_stack()
    node = RAM + 0xce00
    m.put(SP + 0xb0, node)
    m.put(SP + 0xb8, 1)
    m.put(node + 16, role, 1)
    m.put(SP, RAM + 0xc900)
    m.put(RAM + 0xc900, device, 2)
    m.put(SP + 8, RAM + 0xc940)
    m.run("ReconnectionHandler.singleSelectedRole", reconnect + 0x6d4, reconnect + 0x710)
    m.run("ReconnectionHandler.checkSpecialRole", reconnect + 0x794, reconnect + 0x7d0)
    m.reg(0, interface)
    m.run("ReconnectionHandler.commandInterface", reconnect + 0x7fc, main, stubs={
        reconnect + 0x868: None, reconnect + 0x874: None})


def submit(m, device, role, state, *, automatic=False):
    main = m.symbol("_ZN26MainGlobalCommandInterface16enableCapabilityE")
    enable = m.symbol("_ZN15GlobalSequencer16enableCapabilityE")
    queue = m.symbol("_ZN15GlobalSequencer12queueRequestE")
    if automatic:
        automatic_entry(m, device, role, main)
    else:
        hmi_entry(m, device, role, main)
    m.run("MainGlobalCommandInterface.enableCapability", main, enable, stubs={main + 0x50: SEQUENCER})
    params = {"device": m.reg(1), "role": m.read(m.reg(2) + 8, 1),
              "frontend": m.reg(4), "queue_mode": m.reg(5), "flag6": m.reg(6)}
    flag = int(not automatic)
    check(params == dict(device=device, role=role, frontend=flag, queue_mode=1, flag6=flag), params)
    m.run("enableCapability.saveArguments", enable, enable + 0x5c)
    # 跳过请求日志、前端 HMI 上下文处理。复制传入角色后从实际队列优先级检查继续。
    m.run("enableCapability.copyRole", enable + 0x11c, enable + 0x128)
    gate = m.address(0x11c1954, 0x11963bc)
    direct = m.address(0x11c30ac, 0x1197abc)
    busy = m.address(0x11c1c98, 0x1196700)
    pc = m.run("enableCapability.busyQueueGate", gate, direct, busy,
               stubs={gate + 0x10: int(state == "Idle")})
    if pc == direct:
        return {"source": params, "outcome": "immediate-evaluation"}
    anew = m.address(0x11c1d24, 0x119678c)
    duplicate = m.address(0x11c1f6c, 0x11969d4)
    bind = m.address(0x11c1ddc, 0x1196844)
    pc = m.run("enableCapability.testExistingDeque", anew, duplicate, bind)
    if pc == duplicate:
        return {"source": params, "outcome": "already-queued"}
    # std::bind、两个 std::function 和携带 role 的 variant 均由生产者原生构造。
    m.run("enableCapability.buildTimeoutCallback", bind, bind + 0x54)
    m.run("enableCapability.bindDeferredEnable", bind + 0x54, bind + 0xbc)
    m.run("enableCapability.buildDeferredFunction", bind + 0xbc, bind + 0xc0)
    m.run("enableCapability.buildQueueArguments", bind + 0xc0, queue)
    queue_args = {"device": m.reg(4), "request_enum": m.reg(5), "timeout": m.reg(2)}
    check(queue_args == dict(device=device, request_enum=2, timeout=10000 if automatic else 0), queue_args)
    m.run("queueRequest.validCallback", queue, queue + 0x60)
    check(m.reg(0) == 1, "入队回调为空")
    # 提供当前状态名。原生字符串比较决定是直接执行还是排队。
    def state_name():
        m.string(m.reg(8), RAM + 0xd200, state)
    pc = m.run("queueRequest.testIdle", queue + 0x60, queue + 0xA0, queue + 0xec,
               stubs={queue + 0x6c: state_name, queue + 0x80: lambda: m._fixture_compare(True),
                      queue + 0x94: None})
    check(pc == queue + 0xec, "队列写入要求非 Idle 状态")
    due = m.run("queueRequest.checkTimeout", pc, queue + 0x100, queue + 0x308)
    timer = None
    if due == queue + 0x100:
        # 定时服务由台架提供。核对超时回调存在、请求发往定时器的延时和队列内部绝对期限。
        m.run("queueRequest.timeoutCallbackExists", queue + 0x1c4, queue + 0x1d8)
        m.reg(19, RAM + 0x9e00)
        m.run("queueRequest.startTimeout", queue + 0x284,
              m.symbol("_ZN11TaskManager14startTimedTaskESt10shared_ptrI10TaskResultElb"))
        timer = m.reg(2)
        check(timer == queue_args["timeout"], timer)
    # 免超时分支仅跳过日志。cancelHint=0 的辅助函数只执行日志后返回。
    m.run("queueRequest.prepareTuple", queue + 0x39c, queue + 0x46c,
          stubs={queue + 0x3c4: None})
    m.construct_tuple(queue + 0x46c)
    m.run("queueRequest.appendTuple", queue + 0x470, queue + 0x480)
    return {"source": params, "outcome": "enqueued", "queue_arguments": queue_args, "timer_ms": timer}


def found(m, device, bt_state, before):
    """已配对记录的 BlueZ 设备实例可用事件；Macho 状态由调用方选择。"""
    m.reset_stack()
    available = m.symbol("_ZN11CAPIWrapper11deviceAvailE")
    setter = m.symbol("_ZN21BluetoothDeviceRecord10setPresentE")
    update = m.symbol("_ZN16GlobalDeviceList12updateRecordE")
    record = SP + 0x168
    present = record + 0x10 + 0xc1
    m.put(record + 8, device, 2)
    m.put(present, before, 1)
    m.put(SP + 0x90, RAM + 0xa500)
    m.put(RAM + 0xa500, 1, 4)
    m.run("deviceAvail.availableStatus", available + 0x48, available + 0x58)
    # GlobalDeviceList 查得记录的副本在回调栈上。真实 getGlobalId 检查已有设备。
    m.run("deviceAvail.existingGlobalId", available + 0x280, available + 0x470)
    key = "_ZZN5Macho4LinkIN14BluetoothState"
    search_token = m.symbol(key + "26BtDiscoveryPairableVisible")
    guard = m.symbol("_ZGVZN5Macho4LinkIN14BluetoothState26BtDiscoveryPairableVisible")
    if not any(lo <= guard <= hi for lo, hi, _ in m.uc.mem_regions()):
        m._load_page(guard)
    m.put(guard, 1, 1)
    tokens = {"BtDiscoveryPairableVisible": search_token, "BtOn": m.symbol(key + "4BtOn"),
              "BtDiscovery": m.symbol(key + "11BtDiscovery")}
    m.reg(19, tokens[bt_state])
    m.run("deviceAvail.materializeBluetoothStateKey", available + 0x59c, available + 0x5b0)
    expected = m.reg(0)
    check(expected == search_token, "蓝牙状态比较常量与 ELF 令牌不符")
    m.run("deviceAvail.compareBluetoothState", available + 0x5b0, setter,
          stubs={available + offset: None for offset in (0x5c0, 0x5c8, 0x5d0, 0x5d8, 0x5e0)})
    selected = m.reg(1)
    check(m.reg(0) == record + 0x10, "选错蓝牙子记录")
    flag = m.address(0x111a7e4, 0x10eef7c)
    # 实际 setter/原记录等值分支；临时副本不持有列表对象。后面单独核对 updateRecord 入参。
    m.run("BluetoothDeviceRecord.setPresent", setter, setter + 0xe0,
          stubs={flag: None, setter + 0x6c: None, setter + 0x74: None})
    m.uc.reg_write(UC_ARM64_REG_SP, SP)
    m.reg(0, RAM + 0x9f00)
    m.run("deviceAvail.submitUpdateRecord", available + 0x718, update)
    check(m.reg(1) == record and m.read(present, 1) == selected, "更新记录与呈现状态不符")
    return {"input_id": device, "state": bt_state, "input_state_key": hex(tokens[bt_state]),
            "compared_key": hex(expected), "present_before": before, "present_submitted": selected,
            "submitted_record_id": m.read(m.reg(1) + 8, 2), "update_flags": [m.reg(i) for i in (2, 3, 4)]}


def cancel(m):
    m.reset_stack()
    front = m.symbol("_ZN26DevicePresentationFrontend12cancelAddNewE")
    main = m.symbol("_ZN26MainGlobalCommandInterface13cancelRequestE")
    cancel_request = m.symbol("_ZN15GlobalSequencer13cancelRequestE")
    interface = RAM + 0x9800
    m.put(interface, m.symbol("_ZTV26MainGlobalCommandInterface") + 16)
    m.reg(0, RAM + 0x9600)
    m.run("cancelAddNew.frontendToSequencer", front, cancel_request,
          stubs={front + 0x18: interface, main + 0x1c: SEQUENCER})
    check(m.reg(0) == SEQUENCER and (m.reg(1), m.reg(2)) == (1, 0), "取消参数有变")
    m.reset_stack()
    delay = _cancel_and_schedule(m)
    m.put(SP + 0x28, SEQUENCER)
    start = m.address(0x11F70B8, 0x11CAFBC)
    pc = m.run("dispatchNextRequests.queueEmpty", start, start + 0x18, start + 0x64)
    empty = pc == start + 0x18
    expired = False
    if not empty:
        deadline = m.address(0x11f7130, 0x11cb034)
        valid = m.address(0x11f72f8, 0x11cb1fc)
        expired = m.run("dispatchNextRequests.checkDeadline", deadline, deadline + 0x50, valid) != valid
        if expired:
            m.run("dispatchNextRequests.removeExpired", deadline + 0x14c, deadline + 0x378,
                  deadline + 0x3a0)
    return {"delay": delay, "request": None if empty or expired else _dispatch_pending(m),
            "expired": expired, "idle_notification": _idle_notification(m) if empty else None}


def open_search(m, role):
    """普通 HMI 开始添加，检查实参到达 GlobalSequencer::addNew 的位置。"""
    m.reset_stack()
    front = m.symbol("_ZN26DevicePresentationFrontend12addNewDeviceE")
    main = m.symbol("_ZN26MainGlobalCommandInterface11startAddNewE")
    add = m.symbol("_ZN15GlobalSequencer6addNewE")
    interface = RAM + 0x9800
    m.put(interface, m.symbol("_ZTV26MainGlobalCommandInterface") + 16)
    m.put(ROLE + 8, role, 1)
    for idx, value in enumerate((RAM + 0x9600, ROLE, RAM + 0x9900)):
        m.reg(idx, value)
    m.run("addNewDevice.saveArguments", front, front + 0x34)
    m.run("addNewDevice.startAddNew", front + 0xa8, main, stubs={
        front + 0xc0: interface, front + 0xec: None,
        front + 0x104: None, front + 0x110: None})
    m.run("startAddNew.forward", main, add, stubs={main + 0x4c: SEQUENCER})
    check(m.read(m.reg(1) + 8, 1) == role, "搜索发起未保留输入角色")
    return {"entry": hex(add), "role": role, "device_parameter": None}


def named_calls(m):
    """指令级 B/BL 反查；不把无符号区强行归属给前一个函数。"""
    elf = ELFFile(BytesIO(m.blob))
    section = elf.get_section_by_name(".text")
    table = elf.get_section_by_name(".dynsym")
    strings = elf.get_section(table["sh_link"]).data()
    funcs = {addr: (strings[idx:strings.index(0, idx)].decode(), size)
             for idx, info, _, _, addr, size in struct.iter_unpack("<IBBHQQ", table.data())
             if info & 15 == 2 and addr and size}
    starts = sorted(funcs)
    targets = {m.symbol(prefix): label for label, prefix in (
        ("hmi_enable", "_ZN26DevicePresentationFrontend16enableCapabilityE"),
        ("hmi_start_search", "_ZN26DevicePresentationFrontend12addNewDeviceE"),
        ("hmi_cancel", "_ZN26DevicePresentationFrontend12cancelAddNewE"),
        ("hmi_select_result", "_ZN26DevicePresentationFrontend15selectNewDeviceE"),
        ("sequencer_enable", "_ZN15GlobalSequencer16enableCapabilityE"))}
    references = {name: [] for name in targets.values()}
    for i, word in enumerate(memoryview(section.data()).cast("I")):
        if word & 0x7c000000 != 0x14000000:
            continue
        pc = section["sh_addr"] + i * 4
        delta = ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000
        target = pc + delta * 4
        if target in targets:
            start = starts[bisect_right(starts, pc) - 1]
            name, size = funcs[start]
            references[targets[target]].append({"pc": hex(pc), "target": hex(target),
                                                 "caller": name if pc < start + size else None})
    return references


def run_version(root, version):
    m = Producer(root, version)
    direct_calls = named_calls(m)
    cases = {}

    def scenario(name, events=(), discover=None, start_role=2):
        m = Producer(root, version)
        initial = open_search(m, start_role)
        seen = found(m, *discover) if discover else None
        submissions = []
        for device, role in events:
            submission = submit(m, device, role, "AddingNew")
            submissions.append({**submission, "queue_size": m.count_queue()})
        length = m.count_queue()
        dispatch = cancel(m)
        expected_head = {"device_id": events[0][0], "role": events[0][1]} if events else None
        check(length == len(set(events)) and dispatch["request"] == expected_head,
              (name, length, dispatch, expected_head))
        if seen is not None:
            check(seen["present_submitted"] == int(discover[1] == "BtDiscoveryPairableVisible"),
                  (name, seen))
        cases[name] = {"open": initial, "found": seen, "submissions": submissions,
                       "size_before_cancel": length, "dispatch": dispatch, "native": m.steps}

    scenario("cancel_empty")
    for state in ("BtOn", "BtDiscovery", "BtDiscoveryPairableVisible"):
        for old in (0, 1):
            scenario(f"found_{state}_original{old}", discover=(42, state, old))
    scenario("found_other", discover=(43, "BtDiscoveryPairableVisible", 0))
    scenario("explicit_carplay", [(42, 2)])
    scenario("explicit_other_device", [(43, 2)])
    scenario("explicit_telephone", [(42, 9)])
    scenario("duplicate_carplay", [(42, 2), (42, 2)])
    scenario("other_then_target", [(43, 2), (42, 2)])
    scenario("telephone_then_carplay", [(42, 9), (42, 2)])
    scenario("found_target_request_other", [(43, 2)], discover=(42, "BtDiscoveryPairableVisible", 0))
    scenario("found_other_request_target", [(42, 2)], discover=(43, "BtDiscoveryPairableVisible", 0))
    idle = Producer(root, version)
    immediate = submit(idle, 42, 2, "Idle")
    check(immediate["outcome"] == "immediate-evaluation" and idle.count_queue() == 0, immediate)
    timing = []
    for automatic in (True, False):
        for elapsed in (9999, 10000, 10001):
            timed = Producer(root, version)
            submission = submit(timed, 42, 2, "AddingNew", automatic=automatic)
            check(timed.count_queue() == 1, "单项未入队")
            timed.now_ms += elapsed
            dispatch = cancel(timed)
            expired = automatic and elapsed > 10000
            check(dispatch["expired"] == expired and
                  dispatch["request"] == (None if expired else {"device_id": 42, "role": 2}), dispatch)
            if expired:
                check(timed.count_queue() == 0, "过期请求仍在队列")
            timing.append({"automatic": automatic, "elapsed_ms": elapsed, "submit": submission,
                           "dispatch": dispatch, "native": timed.steps})
    return {"elf_sha256": m.digest, "cases": cases, "deadline_controls": timing, "idle_control": immediate,
            "idle_native": idle.steps, "direct_b_bl": direct_calls}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[1]
                        / "out/226/producer.json")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    args = parser.parse_args()
    versions = {v: run_version(args.root, v) for v in DIGESTS}
    comparison = [{name: (row["dispatch"], row["size_before_cancel"],
                          row["found"]["present_submitted"] if row["found"] else None)
                   for name, row in version["cases"].items()} for version in versions.values()]
    check(comparison[0] == comparison[1], "两个版本的实验结果不同")
    report = {"versions": versions, "compared_equal": True, "scope": [
        "起点为空 deque。HMI 输入为 DevicePresentation frontend 的设备号、角色；真实前端虚调用、角色和队列模式转发、去重、绑定、复制和 deque 写入均由同版固件执行。普通 HMI 实例、空应答函数和分配器由台架提供，跳过诊断日志、普通 HMI 上下文处理及无取消提示的辅助调用。",
        "open 到 addNew 入口为止，AddingNew 与返回 Idle 的调度为实验条件。cancel 使用同一 VM 及生产者写入的队列，空新建名且没有点选搜索结果。只计队首回调抵达 enableCapability；不推断连续派发剩余项、已拨号或投屏。",
        "自动对照从重连处理器已选中一个候选、只剩单角色开始；计时器服务边界不投递独立超时回调，人工时钟只驱动队列期限读数，检验派发器自身的截止比较和过期移除。",
        "found 的前提是设备实例可用通知及已有匹配记录，手工提供当前蓝牙状态令牌。实际状态常量、比较、setPresent 及提交给 updateRecord 的参数来自原件。未回放 updateRecord 后续写回、订阅回调或车内异步后效。",
        "扫描全部 .text 的直接 B/BL，间接虚调用、异步回调和未导出局部符号另计。HMI 按键到 CommonAPI 的车内消息与实际运行状态未采得。",
    ]}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{len(comparison[0])} search cases + Idle + 6 deadline controls per firmware; {args.out}")


if __name__ == "__main__":
    main()
