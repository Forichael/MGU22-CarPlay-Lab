"""把 deviceAvail 提交的在场值写回已有配对记录，并用原生 PRESENT 候选门槛读取。"""
from .firmware import DEFAULT_ROOT, RAM, SP
from .producer226 import Producer, found


def apply_update(m, manager, source, live, copy_revision):
    """执行同 ID 记录的查找、版本分支、赋值入口及蓝牙子记录的实际在场字段复制。"""
    root = m.symbol("_ZN16GlobalDeviceList12updateRecordE")
    write = m.symbol("_ZN16GlobalDeviceList20updateRecordInternalE")
    m.put(source, copy_revision)
    m.reg(0, manager)
    m.reg(1, source)
    for i, x in enumerate((1, 1, 0), 2):
        m.reg(i, x)
    m.run("updateRecord.lookupExisting", root, write)
    if m.reg(1) != live or m.reg(2) != source:
        raise ValueError("全局 ID 未匹配到预期的实际列表节点")
    branch = m.run("updateRecordInternal.compareRevision", write, write+0x70, write+0xb8)
    if branch == write + 0x70:
        m.run("updateRecordInternal.revisionMismatch", branch, write+0xb8,
              stubs={write+0xa4:None, write+0xb4:None})
    def target(pc):
        if not any(lo <= pc <= hi for lo, hi, _ in m.uc.mem_regions()):
            m._load_page(pc)
        w = m.read(pc, 4)
        if w >> 26 != 37:
            raise ValueError("记录复制调用点改变")
        return pc + 4 * (((w & 0x3ffffff) ^ 0x2000000) - 0x2000000)
    assign = target(write + 0xd4)
    bt_assign = target(assign + 0x5c)
    m.run("updateRecordInternal.copyGlobalRecord", write+0xb8, bt_assign)
    m.run("recordCopy.bluetoothArguments", bt_assign, bt_assign+0x14)
    # 跳过与本次读写无关的值类型/字符串成员；保留原有源、目的和原生字段指令。
    m.run("recordCopy.presentByte", bt_assign+0x11c, bt_assign+0x12c)
    return branch == write + 0x70


def sample(version, states, *, stale_last=False):
    m = Producer(DEFAULT_ROOT, version)
    manager, node = RAM+0x1500, RAM+0x9000
    live = node + 16
    head = manager + 0x20
    for addr, other in ((head,node),(node,head)):
        m.put(addr, other)
        m.put(addr+8, other)
    m.put(live+8, 42, 2)
    m.put(live+0xd2, 1, 1)
    m.put(live, 7)
    results = []
    for i, state in enumerate(states):
        before = m.read(live+0xd1, 1)
        revision = m.read(live, 8)
        trace = found(m, 42, state, before)
        src = m.reg(1)
        mismatch = apply_update(m, manager, src, live, revision - int(stale_last and i == len(states)-1))
        m.reset_stack()
        m.put(SP+0x38, RAM+0x11200)
        m.put(SP+0x98, live)
        start = m.address(0x13fe9dc, 0x13c8328)
        branch = m.run("devicesToReconnect.phaseZeroReadLiveRecord", start, start+0x3c,
                       m.address(0x13fef6c, 0x13c8908))
        value = m.read(live+0xd1, 1)
        if (m.read(live, 8) != revision + 1 or value != trace["present_submitted"]
                or bool(value) != (branch == start+0x3c)):
            raise ValueError((state, trace, value))
        results.append({"state": state, "submitted": trace["present_submitted"], "live": value,
                        "mismatch_path": mismatch, "phase0_gate": branch == start+0x3c})
    return results


def cases(version):
    visible, on = "BtDiscoveryPairableVisible", "BtOn"
    rows = {"visible": sample(version,[visible]), "on": sample(version,[on]),
            "visible_then_on":sample(version,[visible,on]), "on_then_visible":sample(version,[on,visible]),
            "older_revision_on_submitted_last":sample(version,[visible,on],stale_last=True)}
    if not rows["older_revision_on_submitted_last"][-1]["mismatch_path"]:
        raise AssertionError("版本不符对照未进入诊断路径")
    return rows
