"""在同一 devicemanager 实例内保留连接回调，再送入返回结果或状态超时。"""

from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP

from .firmware import DEVICE_ID, RECORD, ROLE, SEQUENCER, SP
from .lifecycle import global_state, require

# 单独的实验对象区。_Machine 的代理对象与 lifecycle.HANDLER 恰好重叠。
ARENA = 0x43000000
HANDLER = ARENA
CAP_NODE = ARENA + 0x400
CAP_PAIR = ARENA + 0x500
STATE = ARENA + 0x600


def _arena(m):
    if hasattr(m, "_exit_heap"):
        return
    m.uc.mem_map(ARENA, 0x10000)
    m._exit_heap = ARENA + 0x1000

    def libc(uc, pc, _size, _data):
        if pc == malloc:
            size = m.reg(0)
            require(0 < size < 1024, "意外的回调分配大小")
            m.reg(0, _alloc(m, size))
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    p = m.address
    malloc = p(0x590900, 0x581650)
    for pc in (malloc, p(0x58EB80, 0x57F8D0), p(0x58FE00, 0x580B50)):
        m.uc.hook_add(UC_HOOK_CODE, libc, begin=pc, end=pc)


def _alloc(m, size):
    ptr = m._exit_heap
    m._exit_heap += (size + 15) & ~15
    require(m._exit_heap < ARENA + 0x10000, "回调实验对象已满")
    return ptr


def _save_callable(m, address):
    # std::function 的管理器和实际 invoker 由固件提供。台架保持副本的存活期。
    saved = _alloc(m, 32)
    m.uc.mem_write(saved, bytes(m.uc.mem_read(address, 32)))
    return saved


def _atomic_stubs(m):
    # Unicorn 默认核心缺少 LSE CASAL。单线程 VM 执行同一 32 位比较交换。
    def casal():
        address = m.reg(3)
        old = m.read(address, 4)
        if old == (m.reg(0) & 0xFFFFFFFF):
            m.put(address, m.reg(4) & 0xFFFFFFFF, 4)
        return old

    return {m.address(0x59CDD8, 0x58DB58): casal}


def _frame(m):
    m.uc.reg_write(UC_ARM64_REG_SP, SP)


def capture(m):
    """在 auto/list 已走到 IAP 之后补执行该轮蓝牙和 CarPlay 的回调绑定。"""
    _arena(m)
    _frame(m)
    p = m.address
    active = m.read(SEQUENCER + 0xCA, 2)
    require(active > 0 and active == m.read(RECORD + 8, 2), "需要已发起的对应设备")
    # 该标记只避免台架在同一次 _attempt 上重复构造闭包，不参与固件的应答判断。
    starts = [
        i
        for i, row in enumerate(m.steps)
        if row["stage"] == "connectSequence.storeTarget"
    ]
    require(
        starts
        and any(
            row["stage"] == "connectIAP.bluetoothBackendArgs"
            for row in m.steps[starts[-1] :]
        ),
        "本轮没有提交 IAP 能力 5",
    )
    if getattr(m, "_exit_captured_at", None) == starts[-1]:
        return dict(device_id=active, callback=m._exit_iap, capability=5, steps=[])
    begin = len(m.steps)
    m.put(SP + 0x18, SEQUENCER)
    incr = p(0x11DDF7C, 0x11B2934)
    m.run("connectSequence.incrementExitWaitCount", incr, incr + 0x18)
    m.put(SP + 0xC8, SEQUENCER)
    m.reg(19, HANDLER)
    site = p(0x11A6024, 0x117ABAC)
    m.run("connectCapability.bindSequencerResult", site, p(0x10EDA88, 0x10C2688))
    require((m.reg(0), m.reg(1)) == (HANDLER, active), "CarPlay 回调接收对象错误")
    m.put(SP + 8, m.reg(2))
    m.put(SP + 0x18, HANDLER)
    m.put(SP + 0x16, active, 2)
    site = p(0x10EDAE0, 0x10C26E0)
    m.run("startConnection.retainCurrentCallback", site, site + 0x10)
    site = p(0x10EDCE8, 0x10C28E8)
    m.run("startConnection.setTarget", site, site + 0x38)
    saved = _bind_backend_callbacks(m, RECORD)
    m._exit_iap = saved
    m._exit_captured_at = starts[-1]
    # 一个候选、一个能力，候选队列中的 STL 节点由台架提供。
    m.put(SEQUENCER + 0x108, CAP_NODE)
    m.put(CAP_NODE, 0)
    mapped = next(
        row
        for row in reversed(m.steps[: starts[-1]])
        if row["stage"] == "createFunctionCapabilityMap.singleRole"
    )
    m.put(CAP_PAIR, mapped["capability"], 4)
    m.put(CAP_PAIR + 16, mapped["role"], 1)
    return dict(device_id=active, callback=saved, capability=5, steps=m.steps[begin:])


def _bind_backend_callbacks(m, record):
    p = m.address
    m.put(SP + 8, HANDLER)
    m.put(SP, record)
    site = p(0x10EEE7C, 0x10C3ADC)
    m.run("connectIAP.bindCapturedDeviceAndCommandResult", site, site + 0x78)
    require(m.reg(2) == 5 and m.reg(4) == SP + 0x98, "未绑定能力 5")
    # 后端保存 std::function。保留其存储，回调本体和 invoker 均由固件构造。
    saved = _save_callable(m, m.reg(4))
    # 中间两层会处理 BT 状态和 pending cancel。CAPI 拿到最外层闭包。
    for label, owner, site, end in (
        (
            "Sequencer.bindBTResult",
            ARENA + 0x800,
            p(0x86DD78, 0x858624),
            p(0x86DDDC, 0x858688),
        ),
        (
            "BtConnecting.bindProxyResult",
            ARENA + 0xA00,
            p(0x722AA0, 0x7117E8),
            p(0x722B0C, 0x711854),
        ),
    ):
        m.put(SP + 0x18, owner)
        m.put(SP, saved)
        m.put(SP + 0xC, 5, 4)
        m.put(SP + 0xB, 1, 1)
        m.run(label, site, end)
        require(m.reg(2) == 5, "能力5未传给下一层")
        saved = _save_callable(m, m.reg(4))
    return saved


def capture_other(m, device_id, *, known=True, cap5_connected=False):
    """供应另一个先前配对设备的一次 IAP 调用。仅复建其后端闭包，不替换本轮回调。"""
    _arena(m)
    _frame(m)
    require(
        device_id != m.read(RECORD + 8, 2) and 0 < device_id < 65536, "需要另一设备号"
    )
    record = _alloc(m, 0x980)
    grades = _alloc(m, 0x100)
    cap = _alloc(m, 8)
    m.put(record + 8, device_id, 2)
    m.put(record + 0x828, grades)
    m.put(grades + 8, 1, 4)
    m.put(cap, cap5_connected, 1)
    begin = len(m.steps)
    saved = _bind_backend_callbacks(m, record)
    if known:
        if not hasattr(m, "_exit_others"):
            m._exit_others = {}
        m._exit_others[device_id] = (grades, cap)
    return dict(
        device_id=device_id, callback=saved, capability=5, steps=m.steps[begin:]
    )


def _exit(m, state):
    p = m.address
    _frame(m)

    def pc(n):
        return p(n, n - 0x2B520)

    m.put(SP + 0x38, SEQUENCER)
    m.reg(19, STATE if state == "ConnectingDevice" else STATE + 8)
    m.reg(0, STATE)
    if m.run(
        "exitConnection.requireConnectingDevice",
        pc(0x11AEF70),
        pc(0x11AF030),
        pc(0x11AEF94),
        stubs={pc(0x11AEF80): None, pc(0x11AEF88): None},
    ) == pc(0x11AEF94):
        return "ignored-global-state"
    m.run("exitConnection.lookupLiveTarget", pc(0x11AF040), p(0x11241A0, 0x10F8938))
    m.steps[-1]["lookup_id"] = m.reg(1)
    m.run("exitConnection.noNewAAP", pc(0x11AF058), pc(0x11AF1E8))
    branch = m.run(
        "exitConnection.stageAndWaitCount", pc(0x11AF1E8), pc(0x11AF210), pc(0x11AFD54)
    )
    if branch == pc(0x11AF210):
        # 无待处理的蓝牙退出任务。外部状态读取不在此切片。
        m.reg(19, 0)
        if m.run(
            "exitConnection.remainingWait", pc(0x11AF30C), pc(0x11AF31C), pc(0x11AF3CC)
        ) != pc(0x11AF3CC):
            return "remaining-exit-count-needs-bt-state"
        m.run(
            "exitConnection.cancelRetainedTimerIfPresent",
            pc(0x11AF3CC),
            pc(0x11AF40C),
            stubs=_atomic_stubs(m),
        )
        # 案例仅含正在尝试的角色，先前没有连通的能力需要另外断开。
        # 写阶段4并实际检查断开列表，非空时应等待断开回调。
        m.run(
            "exitConnection.setStageAndCheckDisconnectList",
            pc(0x11AFBD4),
            pc(0x11AFCC8),
            stubs={pc(0x11AFBE4): 1},
        )
        m.run(
            "exitConnection.finishDisconnectCheck",
            pc(0x11AFCC8),
            pc(0x11AFD54),
            stubs={
                pc(a): None
                for a in (0x11AFCD0, 0x11AFCEC, 0x11AFD08, 0x11AFD24, 0x11AFD40)
            },
        )
    if m.run(
        "exitConnection.stage4", pc(0x11AFD54), pc(0x11AFD64), pc(0x11B14F4)
    ) != pc(0x11AFD64):
        return "exit-stage-pending"
    m.run("exitConnection.leaveStage4", pc(0x11AFDAC), pc(0x11AFDB4))
    reset = p(0x11B1D5C, 0x118683C)
    m.run("exitConnection.resetSequence", pc(0x11AFF44), reset)
    require(m.reg(0) == SEQUENCER, "重置了其他序列器")
    m.put(SP + 8, m.reg(0))
    store = p(0x11B1DEC, 0x11868CC)
    m.run("resetConnectSequenceVariables.clearActiveId", store, store + 8)
    return "reset-active"


def _schedule(m, pending):
    p = m.address

    def pc(n):
        return p(n, n - 0x2B648)

    m.put(SP + 8, SEQUENCER)
    start = pc(0x11E2834)
    m.run("scheduleConnectionRequests.emptyCapabilityList", start, pc(0x11E28A8))
    m.put(SP + 0x1F, 0, 1)
    start = pc(0x11E2A30)
    # 空/非空是设备记录返回的待状态角色集合；前端本轮没有强制退出标志。
    dest = m.run(
        "scheduleConnectionRequests.pendingRoles",
        start,
        pc(0x11E2A58),
        pc(0x11E2B34),
        stubs={pc(0x11E2A3C): int(not pending)},
    )
    if dest == pc(0x11E2B34):
        # 上一任务若仍锁得住，原生 slot+0x18 先取消旧任务。省略诊断日志。
        guard = m.run(
            "scheduleConnectionRequests.findPreviousTimer",
            pc(0x11E2B34),
            pc(0x11E2B5C),
            pc(0x11E2BBC),
            stubs=_atomic_stubs(m),
        )
        if guard == pc(0x11E2B5C):
            m.run(
                "scheduleConnectionRequests.cancelPreviousTimer",
                pc(0x11E2BA4),
                pc(0x11E2BBC),
            )
        m.run(
            "scheduleConnectionRequests.bindTimeoutMember", pc(0x11E2C38), pc(0x11E2C64)
        )
        require(m.reg(22) == p(0x11D7340, 0x11ABD10), "计时任务绑定目标不符")
        m.run(
            "scheduleConnectionRequests.constructTimerTask",
            pc(0x11E2C64),
            pc(0x11E2C74),
        )
        m.run(
            "scheduleConnectionRequests.keepTaskReference", pc(0x11E2C74), pc(0x11E2C80)
        )
        m.run("scheduleConnectionRequests.saveWeakTimer", pc(0x11E2C88), pc(0x11E2C98))
        m.run(
            "scheduleConnectionRequests.submitTimeout",
            pc(0x11E2CC8),
            p(0x14893C8, 0x1452BBC),
        )
        m._exit_timer = m.read(m.reg(1), 8)
        m.steps[-1]["timer_object"] = m._exit_timer
        m.steps[-1]["delay_ms"] = m.reg(2)
        return "timer-armed"
    m.reg(21, STATE)
    m.reg(0, STATE)
    m.reg(19, 0)
    m.reg(20, 0)
    m.run("scheduleConnectionRequests.exitIfConnecting", pc(0x11E2AA0), pc(0x11E2ADC))
    m.run(
        "scheduleConnectionRequests.noPendingExit",
        pc(0x11E2B24),
        p(0x11AEEB0, 0x1183990),
    )
    return _exit(m, "ConnectingDevice")


def _result(m, saved, result, state, pending, row, bt_connecting, source):
    p = m.address
    site = p(0x74B4C8, 0x73A6E8)
    row["result_source"] = source
    if source == "backend":
        # CAPI 异步应答已获上游批准投递，从 std::function 参数 ABI 起步。
        site = p(0x6E94C0, 0x6D8060)
        m.reg(0, saved)
        m.reg(1, result)
    elif source == "missing-proxy" and result == 2:
        m.put(SP + 0x40, saved)
    else:
        raise ValueError("缺代理回调只能返回2；后端投递须使用 backend")
    m.run("CAPI.commandResult.invokeBTStateClosure", site, p(0x722630, 0x711378))
    require(m.reg(0) == ARENA + 0xA00 and m.reg(1) == result, "蓝牙状态回调绑定错误")
    bt_callback = _save_callable(m, m.reg(2))
    _frame(m)
    m.put(SP + 8, bt_callback)
    m.put(SP + 0x14, result, 4)
    m.reg(19, STATE if bt_connecting else STATE + 8)
    m.reg(0, STATE)
    site = p(0x722728, 0x711470)
    if (
        m.run(
            "BtConnecting.cbConnecting.checkLiveState",
            site,
            site + 0x24,
            site + 0x270,
            stubs={site + 0x10: None, site + 0x18: None},
        )
        == site + 0x270
    ):
        return "ignored-bt-state"
    m.run(
        "BtConnecting.cbConnecting.classifyResult",
        site + 0x24,
        site + 0x30,
        site + 0xC0,
        site + 0x110,
    )
    # 状态转换的 Macho 调度是边界；各普通结果分支均汇入 0x7228b8。
    site = p(0x7228B8, 0x711600)
    m.run("BtConnecting.forwardSequencerResult", site, p(0x86DF00, 0x8587AC))
    require(m.reg(0) == ARENA + 0x800 and m.reg(1) == result, "蓝牙序列器绑定错误")
    iap_callback = _save_callable(m, m.reg(2))
    _frame(m)
    m.put(SP + 0x18, ARENA + 0x800)
    m.put(SP + 0x14, result, 4)
    m.put(SP + 8, iap_callback)
    site = p(0x86DF94, 0x858840)
    m.run("Sequencer.cbConnect.noPendingCancel", site, p(0x86E028, 0x8588D4))
    m.run(
        "Sequencer.cbConnect.forwardIAPResult",
        p(0x86E028, 0x8588D4),
        p(0x10EF0D4, 0x10C3D60),
    )
    handler, code, incoming = (m.reg(i) for i in range(3))
    require(handler == HANDLER and code == result, "回调绑定或结果出错")
    row.update(captured_device_id=incoming, command_result=code)
    _frame(m)
    m.put(SP + 0x18, handler)
    m.put(SP + 0x14, code, 4)
    m.put(SP + 0x12, incoming, 2)
    site = p(0x10EF1B8, 0x10C3E44)
    if (
        m.run(
            "connectionResultIAP.successAndCancel",
            site,
            site + 0x24,
            p(0x10EF7BC, 0x10C4448),
        )
        == site + 0x24
    ):
        return "iap-ok-support-query"
    site = p(0x10EF804, 0x10C4490)
    m.run("connectionResultIAP.disableCapturedTarget", site, p(0x10F40D0, 0x10C8E48))
    m.put(SP + 8, m.reg(0))
    m.put(SP + 6, m.reg(1), 2)
    site = p(0x10F4138, 0x10C8EB0)
    m.run("disableDevice.lookupCapturedId", site, p(0x11241A0, 0x10F8938))
    require(m.reg(1) == incoming, "禁用记录 ID 不符")
    cap_lookup = m.cap_lookup
    if incoming == m.read(RECORD + 8, 2):
        m.bind_record(SP + 0x98)
    else:
        other = getattr(m, "_exit_others", {}).get(incoming)
        if other is None:
            return "other-record-lookup-boundary"
        grades, cap = other
        m.put(SP + 0x98 + 8, incoming, 2)
        m.put(SP + 0x98 + 0x828, grades)

        def cap_lookup():
            require(m.reg(1) == 5, "旧记录查询了意外的能力")
            return cap

    site = p(0x10F420C, 0x10C8F84)
    if (
        m.run(
            "disableDevice.cap5",
            site,
            site + 0x1C,
            p(0x10F43AC, 0x10C9124),
            stubs={site + 8: cap_lookup, p(0x1123B68, 0x10F8300): None},
        )
        == site + 0x1C
    ):
        return "await-cap5-disconnect"
    for site, off, unmatched in (
        (p(0x10F444C, 0x10C91C4), 0x78, p(0x10F4564, 0x10C92DC)),
        (p(0x10F45A4, 0x10C931C), 0xA88, p(0x10F4A04, 0x10C977C)),
    ):
        matched = (
            global_state(m, site, off, state, site + 0x38, unmatched) == site + 0x38
        )
        if matched:
            break
    if not matched:
        return "ignored-handler-state"
    if off == 0x78:
        return "wifi-state-boundary"
    # CarPlayConnection::exitCarPlayConnection transitions back to its saved alias.
    # 由调度器提供恢复后的 ConnectingDevice；本层不模拟整台 Macho 机器。
    site = p(0x10F4640, 0x10C93B8)
    m.put(STATE + 0x40, p(0x1D7F338, 0x1D333F8) + 16)
    m.reg(0, STATE + 0x40)
    m.run("disableDevice.exitCarPlayState", site, p(0x1372DB8, 0x133D760))
    site = p(0x10F4668, 0x10C93E0)
    if (
        m.run(
            "disableDevice.role2Connected",
            site,
            site + 0x2C,
            p(0x10F499C, 0x10C9714),
            stubs={site + 0x20: None},
        )
        == site + 0x2C
    ):
        return "connected-role-cleanup-boundary"
    site = p(0x10F49E4, 0x10C975C)
    cb = p(0x11AAA3C, 0x117F51C)
    m.run("disableDevice.invokeCurrentSequencerCallback", site, cb)
    require((m.reg(0), m.reg(1)) == (SEQUENCER, 2), "结束回调参数错误")
    _frame(m)
    return _cb_connecting(m, pending, row)


def _cb_connecting(m, pending, row):
    p = m.address

    def pc(n):
        return p(n, n - 0x2B520)

    m.put(SP + 0x18, SEQUENCER)
    m.put(SP + 0x14, 2, 4)
    m.reg(19, STATE)
    m.reg(0, STATE)
    if m.run(
        "cbConnecting.checkStateAndCapList",
        pc(0x11AAAC0),
        pc(0x11AABD8),
        pc(0x11AAB8C),
        stubs={pc(0x11AAAD0): None, pc(0x11AAAD8): None},
    ) == pc(0x11AAB8C):
        return "ignored-empty-cap-list"
    # 前置夹具把一个 role2/cap6 候选放入实际 forward_list 头。
    m.run(
        "cbConnecting.readFrontCandidate",
        pc(0x11AABD8),
        pc(0x11AAC20),
        stubs={pc(0x11AABEC): CAP_PAIR, pc(0x11AAC04): CAP_PAIR, pc(0x11AAC10): None},
    )
    cap = m.read(SP + 0x30, 4)
    require(cap == 6, "当前序列不是 CarPlay 能力 6")
    m.run("cbConnecting.lookupCurrentDevice", pc(0x11AACD4), p(0x11241A0, 0x10F8938))
    row.update(sequencer_device_id=m.reg(1), sequencer_capability=cap)
    m.uc.mem_write(SP + 0x1B8, bytes(m.uc.mem_read(RECORD, 0x980)))
    # 完整配对、普通设备、未超过能力失败次数、单一候选，CarPlay 支持为真。
    m.put(SP + 0x22, 5, 1)
    m.run(
        "cbConnecting.failureLimit",
        pc(0x11AAD7C),
        pc(0x11AAE70),
        stubs={pc(0x11AAD88): STATE + 0x20},
    )
    m.run("cbConnecting.halfPair", pc(0x11AAE70), pc(0x11AAF08))
    m.run(
        "cbConnecting.lastCandidate",
        pc(0x11AAF08),
        pc(0x11AAF68),
        stubs={pc(0x11AAF14): CAP_PAIR, pc(0x11AAF40): CAP_PAIR, pc(0x11AAF5C): 1},
    )
    # 省略已失败候选信息的容器复制。固定该节点为单候选、可选能力。
    m.run("cbConnecting.ordinaryCarPlayFailure", pc(0x11AAF88), pc(0x11AB754))
    m.run("cbConnecting.carPlaySupportLookup", pc(0x11AB788), p(0x11241A0, 0x10F8938))
    require(m.reg(1) == row["sequencer_device_id"], "支持标志查表目标变了")
    m.uc.mem_write(SP + 0xBA8, bytes(m.uc.mem_read(RECORD, 0x980)))
    m.put(SP + 0xBA8 + 0x94E, 1, 1)  # 记录接口返回 CarPlay 支持
    m.run(
        "cbConnecting.supportAvoidsDeconfiguration",
        pc(0x11AB7A0),
        pc(0x11ABA48),
        stubs={pc(0x11AB7D8): None, pc(0x11AB7E8): None},
    )
    # 最后一个失败候选由固件真正摘除。
    end = p(0x12C0CF8, 0x128E228)
    m.run("cbConnecting.popLastCapability", pc(0x11ABA48), end)
    require(m.read(SEQUENCER + 0x108, 8) == 0, "最后一个能力未移出")
    _frame(m)
    m.run("cbConnecting.noMoreCandidates", pc(0x11ABA60), pc(0x11ABE3C))
    m.run("cbConnecting.nonAAPContinue", pc(0x11AC7B4), pc(0x11AC91C))
    m.run("cbConnecting.continue", pc(0x11AC91C), p(0x11DE1A4, 0x11B2B5C))
    m.put(SP + 8, SEQUENCER)
    m.run(
        "connectSequenceContinue.schedule",
        p(0x11DE3CC, 0x11B2D84),
        p(0x11E27AC, 0x11B7164),
    )
    return _schedule(m, pending)


def apply(
    m,
    event,
    *,
    callback=None,
    device_id=DEVICE_ID,
    capability=None,
    transaction=None,
    state=None,
    pending=False,
    result=2,
    bt_connecting=True,
    timer=None,
    source=None,
):
    """交付一个事件；外部轮次/事务只作为注释，绝不当成固件检查。"""
    from tools.replay_teardown_delivery import delivery

    _arena(m)
    _frame(m)
    begin = len(m.steps)
    before = m.read(SEQUENCER + 0xCA, 2)
    row = dict(event=event, active_before=before, transaction_annotation=transaction)
    if event == "none":
        outcome = "not-delivered"
    elif event in ("timeout", "timer-task", "claim-timeout", "resume-timeout"):
        # timeout 是已送达回调 ABI 的输入。timer-task 验证真实计时器取消守卫。
        site = m.address(0x11D7340, 0x11ABD10)
        if event != "timeout":
            task = timer if timer is not None else getattr(m, "_exit_timer", None)
            if not task:
                raise ValueError("需要真实已登记的连接状态定时任务")
            row["timer_object"] = task
            fire = m.address(0x59D218, 0x58DF98)
            if event == "resume-timeout":
                if task not in getattr(m, "_exit_claims", set()):
                    raise ValueError("该任务没有越过取消守卫")
                m._exit_claims.remove(task)
            else:
                m.reg(0, task)
                hit = m.run(
                    "TimerTask.checkEnabledAndCallable", fire, fire + 0x64, fire + 0x70
                )
                _frame(m)
                if hit == fire + 0x70:
                    row.update(
                        active_after=before,
                        outcome="timer-cancelled",
                        steps=m.steps[begin:],
                    )
                    return row
                if event == "claim-timeout":
                    if not hasattr(m, "_exit_claims"):
                        m._exit_claims = set()
                    m._exit_claims.add(task)
                    row.update(
                        active_after=before,
                        outcome="timer-past-cancel-check",
                        steps=m.steps[begin:],
                    )
                    return row
            m.put(SP + 0x18, task)
            m.run("TimerTask.invokeBoundSequencerTimeout", fire + 0x64, site)
            require(m.reg(0) == SEQUENCER, "超时回调绑定对象错误")
            _frame(m)
        m.put(SP + 8, SEQUENCER)
        m.run(
            "connectionStatusTimeout.callback",
            site + 0x2C,
            site + 0xD0,
            stubs={
                site + off: None
                for off in (0x44, 0x58, 0x78, 0x80, 0x90, 0xA4, 0xC4, 0xCC)
            },
        )
        m.run(
            "connectionStatusTimeout.exitConnection",
            site + 0xD0,
            m.address(0x11AEEB0, 0x1183990),
        )
        row["abi_fields"] = ["sequencer"]
        outcome = _exit(m, state or "ConnectingDevice")
    elif event == "status-routing":
        role = m.read(ROLE + 8, 1)
        row.update(
            device_id=device_id,
            role=role,
            abi_fields=["device_id", "role", "result", "handler"],
        )
        outcome = delivery(m, state == "Idle", device_id, before, 0)
    elif event == "iap-result":
        if capability not in (None, 5):
            raise ValueError(
                "能力 5 专用闭包。其他能力请使用其独立来源，不能改写该闭包的 ABI"
            )
        saved = callback if callback is not None else capture(m)["callback"]
        row["abi_fields"] = ["result", "captured_device_id"]
        source = source or ("missing-proxy" if result == 2 else "backend")
        outcome = _result(
            m,
            saved,
            result,
            state or "CarPlayConnection",
            pending,
            row,
            bt_connecting,
            source,
        )
    else:
        raise ValueError(event)
    _frame(m)
    row.update(
        active_after=m.read(SEQUENCER + 0xCA, 2), outcome=outcome, steps=m.steps[begin:]
    )
    return row


def smoke(version):
    """双版本定向回归。仅验证活动设备号与首次列表的拨号边界。"""
    from .choice223 import teardown
    from .firmware import DEFAULT_ROOT, _Machine, _attempt

    def start():
        m = _Machine(DEFAULT_ROOT, version)
        initial = teardown(m, DEFAULT_ROOT, version, "missing_proxy")["initial"]
        conditions = {"proxy": False, "initial_record": initial}
        require(
            _attempt(m, conditions, "auto", len(m.steps))["outcome"] == "missing-proxy",
            "自动入口",
        )
        handle = capture(m)["callback"]
        require(capture(m)["callback"] == handle, "重复读取改变了同轮回调")
        conditions["proxy"] = True
        return m, conditions, handle

    for event, inputs, outcome, active in (
        ("none", {}, "not-delivered", 42),
        ("iap-result", {}, "reset-active", 0),
        ("iap-result", {"pending": True}, "timer-armed", 42),
        ("iap-result", {"bt_connecting": False}, "ignored-bt-state", 42),
        ("iap-result", {"state": "Idle"}, "ignored-handler-state", 42),
        ("iap-result", {"result": 0}, "iap-ok-support-query", 42),
        ("timeout", {"state": "Idle"}, "ignored-global-state", 42),
        ("status-routing", {"device_id": 43}, "queued", 42),
        ("status-routing", {"device_id": 42}, "direct", 42),
    ):
        m, conditions, _ = start()
        row = apply(m, event, **inputs)
        require(
            (row["outcome"], row["active_after"]) == (outcome, active),
            (event, inputs, row),
        )
        first = _attempt(m, conditions, "list", len(m.steps))["outcome"]
        require(
            first == ("sequence-active" if active else "dial-requested"), (event, first)
        )

    m, conditions, old = start()
    require(
        apply(m, "iap-result", pending=True)["outcome"] == "timer-armed", "没有登记任务"
    )
    require(
        apply(m, "claim-timeout")["outcome"] == "timer-past-cancel-check",
        "任务没有越过守卫",
    )
    # 单独送入已到达的退出回调。真实任务调度是否允许这次交错没有作为已知输入。
    require(apply(m, "timeout")["active_after"] == 0, "原轮未结束")
    require(
        _attempt(m, conditions, "list", len(m.steps))["dial_requested"],
        "首次列表未重拨",
    )
    capture(m)
    require(
        apply(m, "timer-task")["outcome"] == "timer-cancelled", "已取消旧任务进入新轮"
    )
    require(
        apply(m, "resume-timeout")["active_after"] == 0,
        "已过守卫的退出回调未使用当前设备号",
    )

    m, conditions, old = start()
    require(apply(m, "iap-result", callback=old)["active_after"] == 0, "原轮未结束")
    require(
        _attempt(m, conditions, "list", len(m.steps))["dial_requested"],
        "首次列表未发起",
    )
    capture(m)
    row = apply(
        m, "iap-result", callback=old, source="backend", transaction="前轮，已到达回调"
    )
    require(
        (row["captured_device_id"], row["sequencer_device_id"], row["active_after"])
        == (42, 42, 0),
        "迟到的同设备已交付回调",
    )

    for known, connected, outcome in (
        (True, False, "reset-active"),
        (True, True, "await-cap5-disconnect"),
        (False, False, "other-record-lookup-boundary"),
    ):
        m, _, _ = start()
        old = capture_other(m, 43, known=known, cap5_connected=connected)
        row = apply(m, "iap-result", callback=old["callback"], source="backend")
        require(
            row["captured_device_id"] == 43 and row["outcome"] == outcome,
            (outcome, row),
        )
        if outcome == "reset-active":
            require(
                row["sequencer_device_id"] == 42 and row["active_after"] == 0,
                "共享回调未读当前目标",
            )


if __name__ == "__main__":
    from .firmware import DIGESTS

    for version in DIGESTS:
        smoke(version)
        print(version, "回调、真实计时任务、跨轮及首次列表定向回归通过")
