"""执行取消未选设备的搜索、Idle 分派和先前绑定的 enableCapability 回调。"""
from pathlib import Path
from io import BytesIO
from struct import iter_unpack
from elftools.elf.elffile import ELFFile
from unicorn.arm64_const import UC_ARM64_REG_SP

from .firmware import RAM, SEQUENCER, SP, _Machine


STATE = RAM + 0x9000
INTERFACE = RAM + 0xA000
ITEM = RAM + 0xC000
EMPTY_CALLBACK = RAM + 0xD000


def _link(m):
    p = m.address
    sites = {
        p(0x1D8E180, 0x1D42208), p(0x1D932E8, 0x1D47300), p(0x1D92BA0, 0x1D46BC8),
        p(0x1D81EE8, 0x1D35FA8), p(0x1D845E8, 0x1D386A8),
    }
    # 两个已登记 ARM64 PIE 在基址 0 下解析 R_AARCH64_RELATIVE，目标全部取自 ELF。
    section = ELFFile(BytesIO(m.blob)).get_section_by_name(".rela.dyn")
    entries = {addr: addend for addr, info, addend in iter_unpack("<QQq", section.data())
               if addr in sites and info == 1027}
    if len(entries) != len(sites):
        raise ValueError("原件缺少搜索、虚表或队列成员函数所需的 ELF 重定位")
    mapped = {start for start, _, _ in m.uc.mem_regions()}
    for addr, target in entries.items():
        page = addr & ~4095
        if page not in mapped:
            m._load_page(addr)
            mapped.add(page)
        m.put(addr, target)


def _cancel_and_schedule(m):
    p = m.address
    start = p(0x118E56C, 0x1163628)
    m.put(SP + 8, SEQUENCER)
    m.run("cancelRequest.bindAddNewFinished", start, start + 0x48,
          stubs={p(0x12F101C, 0x12BCF84): ITEM + 0x500})  # operator new(32)
    on_finish = m.read(SP + 0x68, 8)
    if on_finish != p(0x11DC3C4, 0x11B0D94):
        raise ValueError("搜索结束成员函数不匹配")
    # 搜索状态的外部服务持有这份 std::function；绑定对象保留在该次运行的模拟堆。
    m.uc.mem_write(STATE + 8, bytes(m.uc.mem_read(SP + 0xC8, 32)))
    # std::string::empty 由传入的实际对象长度计算；两版都从“已取得新建名”处开始。
    m.string(SP + 0x48, ITEM, "")
    start = p(0x1369FE8, 0x1334A80)
    trivial = {start + 4: lambda: int(m.read(m.reg(0) + 8, 8) == 0)}
    finish = p(0x136A280, 0x1334C28)
    trivial[p(0x136A168, 0x1334B84)] = None  # 析构临时空字符串
    if m.newer:
        for site in (0x136A178, 0x136A180, 0x136A18C, 0x136A198, 0x136A1B0, 0x136A1B8):
            trivial[site] = None  # 日志与临时日志上下文
    m.put(SP + 8, STATE)
    m.run("cancelAddNewDeleteCheck.emptyCreatedName", start, finish, stubs=trivial)
    send = p(0x136A2F4, 0x1334C9C)
    invoke_callback = p(0x5A09B8, 0x591738)
    m.run("cancelAddNewFinished.signal", send, on_finish, stubs={send + 4: STATE, send + 0x10: STATE})
    m.uc.reg_write(UC_ARM64_REG_SP, SP)  # 后续切片使用独立栈帧。

    # 结束信号与状态机服务异步送达；把返回时仍为 AddingNew 的状态对象送给虚调用。
    exit_member = p(0x1368C34, 0x13336CC)
    m.put(STATE, p(0x1D81EE8, 0x1D35FA8) - 0x168)
    m.reg(0, STATE)
    virtual_call = p(0x11DD040, 0x11B19F8)
    m.run("addNewFinished.exitAddNew", virtual_call, exit_member)

    # 状态机进入 Idle，注入服务提供的状态数据、非空序列器指针。
    start = p(0x13671D0, 0x1331C68)
    reset = p(0x118A54C, 0x115F69C)
    m.put(SP + 0x18, STATE)
    m.run("Idle.init.resetOnIdle", start, reset,
          stubs={start + 4: STATE, start + 0x10: STATE, start + 0x1C: 1,
                 start + 0x30: STATE, start + 0x38: SEQUENCER})
    dispatch = p(0x11F6FC0, 0x11CAEC4)
    start = p(0x118AB20, 0x115FC68)
    m.put(SP + 8, SEQUENCER)
    m.run("resetOnIdle.bindDispatch", start, start + 0x38,
          stubs={p(0x12EE744, 0x12BAA98): ITEM + 0x600})  # operator new(24)
    if m.read(SP + 0x50, 8) != dispatch:
        raise ValueError("Idle 定时回调未指向 dispatchNextRequests")
    timer = p(0x14899D4, 0x14531C8)
    m.run("resetOnIdle.startTimedTask", start + 0x38, timer)
    delay = m.reg(2)
    m.reg(0, m.reg(1))  # 取 startTimedTask 收到的函数对象，台架代为交付。
    m.run("stdFunction.deliverIdleTask", invoke_callback, dispatch)
    m.uc.reg_write(UC_ARM64_REG_SP, SP)
    return delay


def _idle_notification(m):
    p = m.address
    compare = p(0x11F75C8, 0x11CB4CC)
    m.reg(19, STATE)
    m.reg(0, STATE)  # 当前状态和 Idle 类型令牌为同一个，比较和条件跳转由 ELF 执行。
    m.run("dispatchNextRequests.tailIdle", compare, compare + 0x24,
          stubs={compare + 0x10: None, compare + 0x18: None})
    notify = p(0x13F8070, 0x13C1B34)
    m.put(INTERFACE, p(0x1D845E8, 0x1D386A8) - 0x10)
    m.reg(19, INTERFACE)
    start = p(0x11F761C, 0x11CB520)
    m.run("dispatchNextRequests.onConditionsChanged", start, notify)
    return {"event": m.reg(1), "role": m.read(m.reg(2) + 8, 1), "device_id": m.read(m.reg(3), 2)}


def _bind_pending(m, queued):
    p = m.address
    enable = p(0x11C1730, 0x1196198)
    device, role = queued
    m.put(SP + 0xB8, SEQUENCER)
    m.put(SP + 0xB6, device, 2)
    m.put(SP + 0x138 + 8, role, 1)
    m.put(SP + 0xA0, EMPTY_CALLBACK)
    m.put(SP + 0x98, EMPTY_CALLBACK + 0x80)
    start = p(0x11C1E30, 0x1196898)
    m.run("enableCapability.bindQueuedArguments", start, start + 0x60)
    # 队首的 std::function 成员偏移由真实容器访问器求出。
    front = p(0x11F7398, 0x11CB29C)
    m.put(SP + 0x28, SEQUENCER)
    m.run("dispatchNextRequests.frontFunction", front, front + 0x10)
    slot = m.reg(0)
    if not ITEM <= slot < ITEM + 0x80:
        raise ValueError("队首回调落在合成记录之外")
    # std::function 的存储由台架提供，指向上一步真实构造的 bind 对象；
    # 由原构造函数末段写入 invoker 和 manager 两个指针。
    m.put(slot, SP + 0xC68)
    m.put(SP + 0x28, slot)
    start = p(0x127D530, 0x124CFC4)
    m.run("stdFunction.installOriginalInvoker", start, start + 0x20)


def _dispatch_pending(m):
    p = m.address
    enable = p(0x11C1730, 0x1196198)
    m.put(SP + 0x28, SEQUENCER)
    deadline = p(0x11F7130, 0x11CB034)
    valid = p(0x11F72F8, 0x11CB1FC)
    m.run("dispatchNextRequests.validDeadline", deadline, valid)
    front = p(0x11F7398, 0x11CB29C)
    def allocate():
        if m.reg(0) != 112:
            raise ValueError("队列 std::function 申请了未登记的存储大小")
        return ITEM + 0x400

    m.run("dispatchNextRequests.copyQueuedFunction", front, front + 0x1C,
          stubs={p(0x132E76C, 0x12F9728): allocate})
    invoke = p(0x11F74A4, 0x11CB3A8)
    m.run("dispatchNextRequests.invokePendingEnable", invoke, enable)
    return {"device_id": m.reg(1), "role": m.read(m.reg(2) + 8, 1)}


def exit_search(firmware_root: Path, version: str, queued: tuple[int, int] | None = None) -> dict:
    if queued is not None and not (0 < queued[0] <= 65535 and 0 < queued[1] <= 255):
        raise ValueError("队列请求须为有效设备号和角色")
    m = _Machine(firmware_root, version)
    _link(m)
    # 以 deque 的起止迭代器构造空队列或一个有效请求。由 ELF 的 deque::empty 决定分支。
    m.put(SP + 0x28, SEQUENCER)
    deque = SEQUENCER + m.address(0x320, 0x2E8)
    m.put(deque + 0x10, ITEM)
    m.put(deque + 0x30, ITEM if queued is None else ITEM + 0x80)
    if queued is not None:
        _bind_pending(m, queued)
    delay = _cancel_and_schedule(m)
    m.put(SP + 0x28, SEQUENCER)
    start = m.address(0x11F70B8, 0x11CAFBC)
    branch = m.run("dispatchNextRequests.queueEmpty", start, start + 0x18, start + 0x64)
    notification = request = None
    if branch == start + 0x18:
        notification = _idle_notification(m)
    else:
        request = _dispatch_pending(m)
    return dict(version=version, elf_sha256=m.digest, dispatch_delay=delay,
                outcome="queued_enable" if request else "idle_notification",
                request=request, idle_notification=notification, steps=m.steps,
                inputs={"created_device_name": "", "queue": list(queued) if queued else [],
                        "async_delivery": "台架送达结束回调、进入 Idle、执行零延时任务。"
                                          "队首是未过期的先前请求；无新点击或候选重算结果注入。"})
