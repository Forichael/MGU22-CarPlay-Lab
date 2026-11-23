"""退出空搜索后执行重连资格缓存、候选阶段及配对记录的角色判断。"""

import json
from io import BytesIO
from pathlib import Path
from struct import iter_unpack

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn.arm64_const import UC_ARM64_REG_SP

from .choice223 import candidate
from .firmware import DEFAULT_ROOT, DIGESTS, GRADES, RAM, RECORD, ROLE, SP, _Machine
from .lifecycle import RECONNECT, require
from .producer226 import Producer
from .search import exit_search
from .target import select_target


def run_case(version, notice, *, polled=True, cached_allowed=True, ongoing=False, task=None, allowed=True,
             mode=3, phase=0, present=True, grade=1, configured=True, user_disconnected=False,
             roles=True, last_id=42, old_target=91):
    m = _Machine(DEFAULT_ROOT, version)
    p = m.address
    # 此两函数的本轮基本块，两版本相对布局相同。候选构造器两版不同，单独指定地址。
    def pc(newer):
        return p(newer, newer - 0x3653C)

    def run(name, start, *ends, replies=None):
        return m.run(name, pc(start), *(pc(end) for end in ends),
                     stubs={pc(addr): reply for addr, reply in (replies or {}).items()})

    m.put(RECONNECT + 0x48, int(cached_allowed), 1)
    m.put(RECONNECT + 0x58, old_target, 2)
    m.put(RECONNECT + 0x128, mode, 4)
    m.put(RECONNECT + 0x12C, phase, 4)
    inputs = dict(search_time_eligibility_check=polled, initial_allowed_cache=cached_allowed, reconnecting=ongoing,
                  task_finished=task, current_eligibility_reply=allowed, bluetooth_mode=mode,
                  starting_phase=phase, present=present, confirmed_grade=grade,
                  configured=configured, user_disconnected=user_disconnected,
                  reconnectable_roles=[2] if roles else [], last_id=last_id, previous_target=old_target)
    report = dict(inputs=inputs, steps=m.steps, phase_results=[], lookup=None)
    def finish(reason):
        report.update(outcome=reason, final_phase=m.read(RECONNECT + 0x12C, 4),
                      handler_target=m.read(RECONNECT + 0x58, 2))
        return report

    if polled:
        # 已知状态字符串和原件的 Idle 字面量交给 C++ 比较适配，再执行原生拒绝和缓存写入。
        m.put(SP + 8, RECONNECT)
        m.string(SP + 0x48, RAM + 0x13000, "AddingNew")
        stop = run("isReconnectionAllowed.compareGlobalState", 0x13F79FC, 0x13F7A2C, 0x13F7A88,
                   replies={0x13F7A0C: lambda: int(m._fixture_compare(True) != 0),
                            0x13F7A18: None, 0x13F7A20: None})
        require(stop == pc(0x13F7A2C), "非 Idle 资格检查未走拒绝路径")
        run("isReconnectionAllowed.cacheNonIdle", 0x13F7A7C, 0x13F7E20)
    report["previous_allowed"] = bool(m.read(RECONNECT + 0x48, 1))
    m.put(ROLE + 8, notice["role"], 1)
    for index, val in enumerate((RECONNECT, notice["event"], ROLE, RAM + 0x13100)):
        m.reg(index, val)
    m.put(RAM + 0x13100, notice["device_id"], 2)
    run("onConditionsChanged.captureArguments", 0x13F8090, 0x13F80A0)
    run("onConditionsChanged.ordinaryRole", 0x13F8120, 0x13F8604)
    # task 弱引用及调度器谓词由夹具提供。未完标志由原件取反存储。
    m.put(RAM + 0x13300, RAM + 0x13400)
    run("onConditionsChanged.idleTask", 0x13F8604, 0x13F8664,
        replies={0x13F8624: None, 0x13F862C: int(task is not None),
                 0x13F8640: RAM + 0x13300, 0x13F8650: int(bool(task))})
    m.reg(0, int(ongoing))  # isReconnecting() 的返回
    branch = run("onConditionsChanged.reconnectingOrUnfinished", 0x13F86F4, 0x13F8720, 0x13F8764)
    if branch == pc(0x13F8720):
        run("onConditionsChanged.earlyReturn", 0x13F8760, 0x13F904C)
        return finish("ongoing_or_unfinished")
    branch = run("onConditionsChanged.previousAllowed", 0x13F87A4, 0x13F87B8, 0x13F87FC)
    if branch == pc(0x13F87B8):
        run("onConditionsChanged.irrelevantReturn", 0x13F87F8, 0x13F904C)
        return finish("previously_allowed")
    branch = run("onConditionsChanged.currentAllowed", 0x13F87FC, 0x13F8810, 0x13F8944,
                 replies={0x13F8800: int(allowed)})
    if branch == pc(0x13F8944):
        run("onConditionsChanged.noNewCycleTimer", 0x13F8944, 0x13F8A78)
        return finish("denied_no_new_cycle_timer")

    run("onConditionsChanged.reconnectSequence", 0x13F8938, 0x13F908C)
    # 原生 pair 移动赋值覆盖先前的目标 ID；集合移动/析构的 STL 工作不在切片内。
    m.put(SP + 0x18, RECONNECT)
    run("reconnectSequence.defaultCandidateId", 0x13F9118, 0x13F9124)
    ctor = p(0x1404730, 0x13CE0CC)
    m.put(SP + 0xC8, 0xFFFF, 2)
    m.run("reconnectSequence.makeDefaultPair", pc(0x13F9144), pc(0x13F9154),
          stubs={ctor + 0x3C: None})
    require(m.read(SP + 0xC8, 2) == 0, "构造的默认候选号未归零")
    move = p(0x1404780, 0x13CE11C)
    m.reg(19, RECONNECT + 0x58)
    m.run("reconnectSequence.assignDefaultId", pc(0x13F9154), move + 0x2C)
    report["reset_target"] = m.read(RECONNECT + 0x58, 2)
    require(report["reset_target"] == 0, "重连序列没有清除旧目标")
    # 恢复序列栈帧。上一个切片停在移动赋值完成 ID 写入处。
    m.uc.reg_write(UC_ARM64_REG_SP, SP)
    m.put(SP + 0x18, RECONNECT)
    branch = run("reconnectSequence.mode", 0x13F9174, 0x13FCDB8, 0x13F91F8,
                 replies={0x13F9178: int(allowed)})
    if branch == pc(0x13FCDB8):
        return finish("presence_check_list_first")
    run("reconnectSequence.queryRoles", 0x13F91F8, 0x13FCFD8)
    m.reg(0, int(not roles))  # getReconnectableRoles 的集合是否为空
    branch = run("reconnectSequence.roleSetEmpty", 0x13F9210, 0x13F93F0, 0x13F93D8)
    if branch == pc(0x13F93F0):
        run("reconnectSequence.presenceFallback", 0x13F93F8, 0x13FCDB8)
        return finish("empty_roles_presence_fallback")

    m.put(ROLE + 8, 2, 1)
    m.put(RECORD + 0xD1, int(present), 1)
    m.put(RECORD + 0x840, RAM + 0x13800)
    m.put(RAM + 0x13800, int(configured) << 2)
    m.put(GRADES + 8, grade, 4)
    device = None
    while run("reconnectSequence.phaseLimit", 0x13F93D8, 0x13F9228, 0x13F93F0) == pc(0x13F9228):
        row = {"phase": m.read(RECONNECT + 0x12C, 4)}
        report["phase_results"].append(row)
        m.run("reconnectSequence.buildDevices", pc(0x13F929C), p(0x13FDE70, 0x13C77BC))
        # 已到普通分支中合成配对设备的一次迭代。无额外 link loss、投影或影子角色。
        m.put(SP + 0x38, RECONNECT)
        m.put(SP + 0x98, RECORD)
        m.put(SP + 0xA8, ROLE)
        start = p(0x13FE9DC, 0x13C8328)
        reject = p(0x13FEF6C, 0x13C8908)
        branch = m.run("devicesToReconnect.presentForPhase", start, start + 0x3C, reject)
        row["presence_gate"] = branch != reject
        accepted = False
        if branch != reject:
            m.put(SP + 0x258 + 8, 2, 1)
            start = p(0x13FEA54, 0x13C83A0)
            m.run("devicesToReconnect.readConfigured", start, start + 0x18)
            start = p(0x13FEA80, 0x13C83CC)
            m.run("devicesToReconnect.readConfirmed", start, start + 0x18)
            row.update(configured=bool(m.read(SP + 0x44, 1)), confirmed=bool(m.read(SP + 0x45, 1)))
            m.put(SP + 0x46, int(user_disconnected), 1)
            m.put(SP + 0x56, 1, 1)  # 上游配对/角色匹配条件允许
            m.put(SP + p(0x4F, 0x4E), 0, 1)  # 非特殊角色
            m.put(SP + 0x50, 0, 1)
            gate = p(0x13FECE4, 0x13C8674)
            insert, reject_role = p(0x13FEE48, 0x13C87E4), p(0x13FEE54, 0x13C87F0)
            branch = m.run("devicesToReconnect.evaluateRole", gate, insert, reject_role,
                           stubs={p(0x13FED50, 0x13C86EC): 1})  # 本记录角色2属于 last-confirmed 集合
            if branch == insert:
                m.run("devicesToReconnect.offerRole", insert, insert + 8)
                row["role_at_insert"] = m.read(m.reg(1) + 8, 1)
                start = p(0x13FF3A4, 0x13C8D40)
                m.run("devicesToReconnect.idForRankedPair", start, start + 0x20)
                row["id_at_pair"] = m.read(m.reg(0), 2)
                require(row["role_at_insert"] == 2 and row["id_at_pair"] == m.read(RECORD + 8, 2),
                        "原生角色或配对设备号不符")
                accepted = True
        # 排名容器的 STL 构造与排序用单节点适配。nextDevice 执行两项周期过滤及实际 ID 复制。
        device = candidate(m, accepted)
        require(device == row.get("id_at_pair"), "候选构造与 nextDevice 返回不同设备")
        row["next_id"] = device
        m.put(SP + 0x18, RECONNECT)
        m.put(RECONNECT + 0x58, device or 0, 2)
        branch = run("reconnectSequence.advanceIfEmpty", 0x13F93A8, 0x13F93D8, 0x13F93EC,
                     replies={0x13F93C0: None})
        if branch == pc(0x13F93EC):
            break
    if device is None:
        run("reconnectSequence.presenceFallback", 0x13F93F8, 0x13FCDB8)
        return finish("no_role_candidate_presence_fallback")
    lookup = select_target(DEFAULT_ROOT, version, candidate_id=device, last_id=last_id,
                           phase=m.read(RECONNECT + 0x12C, 4))
    report["lookup"] = lookup
    return finish(lookup["decision"])


CASES = {
    "no_poll": (dict(polled=False), "previously_allowed"),
    "cache_already_false": (dict(polled=False, cached_allowed=False), "record_lookup"),
    "active": (dict(ongoing=True), "ongoing_or_unfinished"),
    "unfinished": (dict(task=False), "ongoing_or_unfinished"),
    "denied": (dict(allowed=False), "denied_no_new_cycle_timer"),
    "presence_mode": (dict(mode=1), "presence_check_list_first"),
    "no_roles": (dict(roles=False), "empty_roles_presence_fallback"),
    "present_after_poll": (dict(), "record_lookup"),
    "finished_task": (dict(task=True), "record_lookup"),
    "absent_phase0": (dict(present=False), "record_lookup"),
    "phase1_wrong_last": (dict(phase=1, last_id=43), "next_device"),
    "present_phase0_wrong_last": (dict(last_id=43), "record_lookup"),
    "absent_phase0_wrong_last": (dict(present=False, last_id=43), "next_device"),
    "grade3": (dict(grade=3), "no_role_candidate_presence_fallback"),
    "unconfigured": (dict(configured=False), "no_role_candidate_presence_fallback"),
    "user_disconnected": (dict(user_disconnected=True), "no_role_candidate_presence_fallback"),
}


def eligibility_calls(version):
    """列出 .text 内到资格函数的直接 BL；虚调用和定时投递不在这个计数中。"""
    m = _Machine(DEFAULT_ROOT, version)
    text = ELFFile(BytesIO(m.blob)).get_section_by_name(".text")
    address = text["sh_addr"]
    target = m.address(0x13F779C, 0x13C1260)
    callers = {}
    names = {m.address(0x13F8800, 0x13C22C4): "onConditionsChanged",
             m.address(0x13F9178, 0x13C2C3C): "reconnectSequence",
             m.address(0x13F98C4, 0x13C3388): "reconnectSequence",
             m.address(0x13FAFCC, 0x13C4A90): "connectSequence"}
    for index, (word,) in enumerate(iter_unpack("<I", text.data())):
        if word >> 26 == 0b100101:
            immediate = word & 0x03FFFFFF
            displacement = immediate - ((immediate >> 25) << 26)
            site = address + 4 * index
            if site + 4 * displacement == target:
                callers[site] = names[site]
    require(callers.keys() == names.keys(), "资格函数的直接调用点不符")
    return [{"site": hex(site), "caller": name, "target": hex(target)} for site, name in callers.items()]


def discovery_edges(version):
    """静态核对两版正常搜索链上的调度点、虚表和目标 Macho 状态号。"""
    m = Producer(DEFAULT_ROOT, version)
    p = m.address
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    evidence = []

    def instruction(site, name, mnemonic, operand=None):
        segment = next(s for s in m.segments if s.p_vaddr <= site < s.p_vaddr + s.p_filesz)
        offset = segment.p_offset + site - segment.p_vaddr
        ins = next(decoder.disasm(m.blob[offset:offset + 4], site))
        require(ins.mnemonic == mnemonic and (operand is None or ins.op_str == operand), name)
        evidence.append(dict(stage=name, pc=hex(site), instruction=ins.mnemonic + " " + ins.op_str))

    def slot(name, table, member, target):
        site = m.symbol(table) + 16 + member
        relocation(name, site, target)

    def relocation(name, site, target):
        resolved = m.pages[site & ~4095][site]
        require(resolved == m.symbol(target), name)
        evidence.append(dict(stage=name, relocation=hex(site), target=hex(resolved), symbol=target))

    power = m.symbol("_ZN15GlobalSequencer13cbTechPowerOn")
    powered = m.symbol("_ZN11GlobalState11ANPoweredOn12tryStartDisc")
    slot("ANPoweredOn.tryStartDisc", "_ZTVN11GlobalState11ANPoweredOn", 0x70,
         "_ZN11GlobalState11ANPoweredOn12tryStartDisc")
    instruction(power + 0xFA8, "cbTechPowerOn.tryStartDiscSlot", "add", "x0, x0, #0x70")
    callback_ref = p(0x1D924F8, 0x1D46530)
    instruction(power + 0xFB0, "cbTechPowerOn.callbackPage", "adrp", f"x0, #{callback_ref & ~4095:#x}")
    instruction(power + 0xFB4, "cbTechPowerOn.callbackSlot", "ldr", f"x24, [x0, #{callback_ref & 4095:#x}]")
    relocation("cbTechPowerOn.bindBluetoothCallback", callback_ref, "_ZN15GlobalSequencer13cbBTStartDisc")
    instruction(power + 0x1004, "cbTechPowerOn.tryStartDisc", "blr", "x20")
    instruction(powered + 0xD8, "tryStartDisc.bluetoothTechnology", "cmp", "w0, #1")
    instruction(powered + 0x100, "tryStartDisc.startDiscoverySlot", "add", "x0, x0, #0x30")
    instruction(powered + 0x15C, "tryStartDisc.startDiscovery", "blr", "x20")
    slot("BluetoothBackend.startDiscovery", "_ZTV16BluetoothBackend", 0x30,
         "_ZN16BluetoothBackend14startDiscovery")
    sequencer = m.symbol("_ZN9Sequencer14startDiscovery")
    instruction(m.symbol("_ZN16BluetoothBackend14startDiscovery") + 0xD4,
                "BluetoothBackend.Sequencer.startDiscovery", "bl", f"#{sequencer:#x}")
    instruction(sequencer + 0x94, "startDiscovery.checkCurrentState", "b.eq",
                f"#{sequencer + 0x18C:#x}")
    instruction(sequencer + 0x110, "startDiscovery.tryStartPairableSlot", "add", "x0, x0, #0xb8")
    instruction(m.symbol("_ZN9Sequencer12cbStartDPairE") + 0x164,
                "cbStartDPair.tryStartVisibleSlot", "add", "x0, x0, #0x98")
    instruction(m.symbol("_ZN9Sequencer11cbStartDVisE") + 0x168,
                "cbStartDVis.tryStartDiscoverySlot", "add", "x0, x0, #0x78")
    table = "_ZTVN14BluetoothState17BtVisiblePairable"
    slot("BtVisiblePairable.tryStartDiscovery", table, 0x78,
         "_ZN14BluetoothState17BtVisiblePairable17tryStartDiscovery")
    slot("BtVisiblePairable.startDiscovery", table, 0x70,
         "_ZN14BluetoothState17BtVisiblePairable14startDiscovery")
    callback = m.symbol("_ZN14BluetoothState17BtVisiblePairable7cbStart")
    instruction(callback + 0xA8, "cbStart.checkResult", "cmp", "w0, #0")
    instruction(callback + 0xAC, "cbStart.unsuccessful", "b.ne", f"#{callback + 0xF0:#x}")
    instruction(callback + 0xDC, "cbStart.successSlot", "add", "x1, x1, #0x70")
    instruction(callback + 0xE4, "cbStart.successTransition", "blr", "x1")
    helper = p(0x72D35C, 0x71C0A4)
    for event in ("17BtVisiblePairable14startDiscovery", "18BtVisibleDiscovery13startPairable",
                  "19BtDiscoveryPairable12startVisible"):
        instruction(m.symbol("_ZN14BluetoothState" + event) + 0x14, event, "bl", f"#{helper:#x}")
    getter = p(0x731D9C, 0x720AE4)
    instruction(helper + 0x24, "resolveTargetState", "bl", f"#{getter:#x}")
    addr = p(0x1D8D2E8, 0x1D41388)
    instruction(getter + 0x14, "targetStatePage", "adrp", f"x0, #{addr & ~4095:#x}")
    instruction(getter + 0x18, "targetStateSlot", "ldr", f"x0, [x0, #{addr & 4095:#x}]")
    relocation("targetStateID", addr, "_ZN5Macho7StateIDIN14BluetoothState26BtDiscoveryPairableVisible")
    return dict(edges=evidence, limit="静态条件路径；依赖 BtOn 起点、命令成功回调及实际当前状态。")


def main():
    results = {}
    for version in DIGESTS:
        notice = exit_search(DEFAULT_ROOT, version)
        args = notice["idle_notification"]
        require(args == {"event": 0, "role": 0, "device_id": 0}, "退出空搜索的通知参数改变")
        rows = {}
        for name, (parameters, expected) in CASES.items():
            row = run_case(version, args, **parameters)
            require(row["outcome"] == expected, f"{version} {name}: {row['outcome']}")
            rows[name] = row
        results[version] = {"source": notice, "direct_eligibility_calls": eligibility_calls(version),
                            "search_discovery_edges": discovery_edges(version), "cases": rows}
    path = Path(__file__).resolve().parents[1] / "out/226/idle.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(dict(versions=results, limits=(
        "退出通知由空搜索回放获得。搜索中是否发生一次在非 Idle 的资格检查是独立输入；"
        "调度器/当前系统资格、可用角色集合、普通配对记录和外部状态均为夹具。"
        "允许时跳过计时任务取消与日志。单设备、无 link loss，角色2属上次确认角色，"
        "周期排除集为空；候选集合 STL 插入/排名/传递用一节点适配。"
        "结果止于候选、查表或在场补查入口，不计拨号或邀请。"
    )), ensure_ascii=False, indent=2), encoding="utf-8")
    print(path)


if __name__ == "__main__":
    main()
