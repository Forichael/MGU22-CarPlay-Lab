"""Replay bounded native DM event handlers on one paired record per visit."""
import argparse
import json
from pathlib import Path
from unicorn.arm64_const import UC_ARM64_REG_SP

from mgu_lab.firmware import (
    CAPS, DEFAULT_ROOT, DEVICE_ID, DIGESTS, RAM, RECORD, RESULT, ROLE, SEQUENCER,
    SP, STRINGS, _Machine, _attempt,
)
from tools.replay_teardown_delivery import delivery, lookup
from mgu_lab.projection import session_report

HANDLER = RAM + 0xC000
DEVICE_LIST = RAM + 0xD000
RECONNECT = RAM + 0xE000
CLOSURE = RAM + 0xF000
CALLABLE = CLOSURE + 0x80
DM_INTERFACE = RAM + 0xF100

# Each item is one externally scheduled event. The two return decisions always
# share the VM of the preceding events. Only click if auto did not submit a dial.
SCENARIOS = {
    "manual-complete": ("manual", "hotspot", "hci", "property", "finalize", "auto", "list"),
    "manual-list-only": ("manual", "hotspot", "hci", "property", "finalize", "list"),
    "lock-complete": ("hotspot", "hci", "finalize", "property", "ack", "auto", "list"),
    "lock-ack-missing": ("hotspot", "hci", "finalize", "property", "auto", "list"),
    "lock-ack-after-auto": ("hotspot", "hci", "finalize", "property", "auto", "ack", "list"),
    "lock-ack-after-click": ("hotspot", "hci", "finalize", "property", "auto", "list", "ack"),
    "lock-ack-in-idle": ("hotspot", "hci", "finalize", "property", "idle", "ack", "auto", "list"),
    "lock-finalize-missing": ("hotspot", "hci", "property", "auto", "list"),
    "lock-hci-only": ("hotspot", "hci", "auto", "list"),
    "lock-property-before-finalize": ("hotspot", "hci", "property", "finalize", "auto", "list"),
    "lock-ack-before-property": ("hotspot", "hci", "finalize", "ack", "property", "auto", "list"),
    "lock-second-ack": ("hotspot", "hci", "finalize", "ack", "property", "ack", "auto", "list"),
    "lock-idle-finalize": ("hotspot", "hci", "property", "idle", "finalize", "auto", "list"),
    "lock-finalize-after-auto": ("hotspot", "hci", "property", "idle", "auto", "finalize", "list"),
    "lock-finalize-after-click": ("hotspot", "hci", "property", "idle", "auto", "list", "finalize"),
    "manual-prior-43": ("history43", "manual", "hotspot", "hci", "property", "finalize", "auto", "list"),
    "lock-prior-43": ("history43", "hotspot", "hci", "finalize", "property", "ack", "auto", "list"),
    "bt-exit-before-lock-complete": ("hci", "property", "media-live", "media-close", "finalize", "hotspot", "auto", "list"),
    "bt-exit-before-lock-no-finalize": ("hci", "property", "media-live", "media-close", "hotspot", "auto", "list"),
    "bt-exit-before-lock-late-finalize": ("hci", "property", "media-live", "media-close", "hotspot", "auto", "list", "finalize"),
    "bt-exit-before-lock-property-delayed": ("hci", "media-live", "media-close", "finalize", "hotspot", "property", "auto", "list"),
    "bt-exit-before-lock-idle-before-ack": (
        "hci", "media-live", "media-close", "finalize", "hotspot", "property", "idle", "ack", "auto", "list"),
    "bt-exit-before-lock-idle-after-ack": (
        "hci", "media-live", "media-close", "finalize", "hotspot", "property", "ack", "idle", "auto", "list"),
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def snapshot(m):
    return {**m.snapshot(), "cap5_connected": bool(m.read(CAPS[5], 1)),
            "last_id": m.read(DEVICE_LIST + 0x1C, 2), "disconnect_iap": bool(m.read(HANDLER + 0x3B, 1)),
            "manual_pending": bool(m.read(HANDLER + 0x3C, 1)), "cancel_carplay": bool(m.read(HANDLER + 0x3D, 1)),
            "active_target": m.read(SEQUENCER + 0xCA, 2)}


def connected_record(m):
    """Supply a normal connection notification; native stores produce the starting state."""
    p = m.address
    for cap in (5, 6):
        s = p(0x13A85DC, 0x1372E68)
        m.put(SP + 0x1C, cap, 4)
        m.put(SP + 0x20, RECORD)
        m.run("updateDataBtConnected.setConnected", s, s + 0x14,
              stubs={s + 8: m.cap_lookup, p(0x1123BB0, 0x10F8348): None})
        m.steps[-1]["capability"] = cap
    m.put(SP + 0x50, RECORD)
    call = p(0x10F010C, 0x10C4D98)
    setter = p(0x111D9DC, 0x10F2174)
    m.run("connStatusCarPlay.confirmCurrentProjection", call, setter)
    m.put(SP + 0x18, m.reg(0))
    m.put(SP + 0x10, m.reg(1))
    m.put(SP + 0xF, m.reg(2), 1)
    m.run("setConfirmed.arguments", setter + 0x9C, p(0x111CE70, 0x10F1608))
    m.role_update()
    require(m.snapshot()["role2_grade"] == 3, "projection did not confirm role 2")


def prepare_manual(m, record=RECORD):
    p = m.address
    m.put(SP + 0x18, HANDLER)
    m.put(SP + 0x10, record)
    s = p(0x10EE800, 0x10C3400)
    m.run("disconnectCarPlay.captureManualTarget", s, s + 0x30, stubs={s + 0x18: None})


def manual_done(m, record):
    p = m.address
    m.put(SP + 0x58, HANDLER)
    m.put(SP + 0x50, record)
    s = p(0x10F0750, 0x10C53DC)
    loss = p(0x10F0C0C, 0x10C5898)
    if m.run("connStatusCarPlay.consumeManualFlag", s, s + 0x18, loss) == loss:
        return False
    s = p(0x10F07F8, 0x10C5484)
    m.reg(19, DEVICE_LIST)
    m.run("connStatusCarPlay.setLastCarplayActiveID", s, s + 0x18,
          stubs={p(0x1132498, 0x1106C30): None})
    return True


def clear_capability(m, cap, rec):
    """The record-update ABI is also the boundary for an independently delivered BT property."""
    p = m.address
    m.put(SP + 0x40, rec)
    m.put(SP + 0x3C, cap, 4)
    s = p(0x13A9D64, 0x13745F0)
    require(m.run("updateDataBtDisconnected.validBluetooth", s, s + 0x1C, s + 0x80) == s + 0x80,
            "invalid Bluetooth record")
    s = p(0x13A9DE4, 0x1374670)
    if m.run("updateDataBtDisconnected.capability", s, s + 0x58, s + 0xC4,
             stubs={s + 8: lambda: int(m.reg(1) in CAPS), s + 0x28: m.cap_lookup,
                    p(0x1123B68, 0x10F8300): None}) == s + 0x58:
        return
    s = p(0x13AA11C, 0x13749A8)
    m.run("updateDataBtDisconnected.clearCapability", s, s + 0x14,
          stubs={s + 8: m.cap_lookup, p(0x1123BB0, 0x10F8348): None})
    # Use the actual switch, not a cap5->role2 assumption. Collapse the
    # one-element vector and the external no-USB/no-other-role configuration.
    m.put(SP + 4, cap, 4)
    base = p(0x111B780, 0x10EFF18)
    s = m.run("getUserFunction.mapCapability", base + 0x3C, base + 0x154, base + 0x17C)
    role = m.reg(1)
    require((cap, role) in ((5, 5), (6, 2)), f"unexpected native map {cap}/{role}/{s:x}")
    m.steps[-1].update(capability=cap, role=role)
    m.put(SP + p(0xB0, 0xC0) + 8, role, 1)
    s = p(0x13AA974, 0x1375194)
    setter = p(0x111D88C, 0x10F2024)
    m.run("updateDataBtDisconnected.setMappedRoleOff", s, setter)
    m.put(SP + 0x18, m.reg(0))
    m.put(SP + 0x10, m.reg(1))
    m.put(SP + 0xF, m.reg(2), 1)
    m.run("setConnected.arguments", setter + 0x9C, p(0x111CE70, 0x10F1608))
    m.role_update()


def global_state(m, s, offset, state, success, failure):
    m.string(SP + offset, STRINGS, state)
    return m.run("disableDevice." + state, s, success, failure,
                 stubs={s + 0x10: lambda: m._fixture_compare(True), s + 0x24: None, s + 0x2C: None})


def disable(m, state):
    """Continue from a native disableDevice(device_id, 0) call on this same record."""
    p = m.address
    dev_id = m.reg(1)
    require(dev_id == m.read(RECORD + 8, 2) and m.reg(0) == HANDLER, "wrong disable target")
    m.put(SP + 8, m.reg(0))
    m.put(SP + 6, dev_id, 2)
    local = SP + 0x98
    m.bind_record(local)
    s = p(0x10F420C, 0x10C8F84)
    cap_down = p(0x10F43AC, 0x10C9124)
    pc = m.run("disableDevice.readCap5", s, s + 0x1C, cap_down,
               stubs={s + 8: m.cap_lookup, p(0x1123B68, 0x10F8300): None})
    if pc != cap_down:
        s = p(0x10F42FC, 0x10C9074)
        m.run("disableDevice.bindDisconnectCallback", s, s + 0x24,
              stubs={p(0x10F61FC, 0x10CAAA8): CLOSURE})  # operator new(24)
        # External backend retains the registered callable until completion.
        m.uc.mem_write(CALLABLE, bytes(m.uc.mem_read(SP + 0xA88, 32)))
        require(m.read(CALLABLE, 8) == CLOSURE, "callback storage not bound")
        s = p(0x10F4320, 0x10C9098)
        m.run("BluetoothBackend.disconnect.requestArguments", s, s + 0x18)
        require(m.reg(2) == 5 and m.read(CLOSURE, 2) == dev_id, "wrong cap5 disconnect ABI")
        m.steps[-1].update(capability=m.reg(2), device_id=m.read(CLOSURE, 2))
        return "request-cap5-disconnect"
    s = p(0x10F444C, 0x10C91C4)
    require(global_state(m, s, 0x78, state, s + 0x38, p(0x10F4564, 0x10C92DC)) != s + 0x38,
            "unexpected WiFi connection state")
    s = p(0x10F45A4, 0x10C931C)
    out = p(0x10F4A04, 0x10C977C)
    branch = "state-skips-cap6-cleanup"
    if global_state(m, s, 0xA88, state, s + 0x38, out) != out:
        branch = "role2-already-down"
        s = p(0x10F4668, 0x10C93E0)
        if m.run("disableDevice.role2Connected", s, s + 0x2C, p(0x10F499C, 0x10C9714),
                 stubs={s + 0x20: None}) == s + 0x2C:
            target = p(0x13A9BE8, 0x1374474)
            m.put(DM_INTERFACE, p(0x1D83AC8, 0x1D37B88) + 16)
            m.reg(0, DM_INTERFACE)
            s = p(0x10F46C0, 0x10C9438)
            m.run("disableDevice.updateDataBtDisconnected", s, target)
            require(m.reg(1) == local and m.reg(2) == 6, "wrong virtual record update")
            clear_capability(m, m.reg(2), m.reg(1))
            branch = "cap6-cleared"
        # Re-establish the disable frame after nested setter frames and the UI notifications.
        m.put(SP + 8, HANDLER)
        s = p(0x10F49F4, 0x10C976C)
    else:
        m.put(SP + 8, HANDLER)
        s = out
    m.run("disableDevice.finishFlags", s, out + 8)
    return branch


def completion(m, state):
    p = m.address
    # The real invoker loads the externally supplied CommandResults enum and
    # calls the closure installed for BluetoothBackend.disconnect(capability=5).
    m.put(RESULT, 0, 4)
    m.reg(0, CALLABLE)
    m.reg(1, RESULT)
    s = m.read(CALLABLE + 0x18, 8)
    cb = p(0x10F3558, 0x10C82D0)
    m.run("BluetoothBackend.disconnect.invokeCommandResult", s, cb)
    m.uc.reg_write(UC_ARM64_REG_SP, SP)  # Subsequent slices use the callback's independent frame.
    m.put(SP + 8, m.reg(0))
    m.put(SP + 4, m.reg(1), 4)
    require(m.run("disconnectCallback.successGuard", cb + 0x34, cb + 0x40, cb + 0x4C4) == cb + 0x40,
            "callback was not successful")
    s = cb + 0x74
    m.run("disconnectCallback.getRecordByCapturedId", s, p(0x11241A0, 0x10F8938))
    require(m.reg(1) == m.read(RECORD + 8, 2), "closure references another device")
    m.bind_record(SP + 0x78)
    s = cb + 0xF4
    reenter = cb + 0x48C
    pc = m.run("disconnectCallback.roleAndPending", s, cb + 0x15C, reenter,
               stubs={cb + 0x150: None})
    if pc != reenter:
        # A prior callback may re-issue a request with its pending flag cleared.
        target = p(0x13A9BE8, 0x1374474)
        m.put(DM_INTERFACE, p(0x1D83AC8, 0x1D37B88) + 16)
        m.reg(0, DM_INTERFACE)
        s = cb + 0x18C
        m.run("disconnectCallback.clearRole2BeforeReentry", s, target)
        require(m.reg(2) == 6, "unexpected callback capability")
        clear_capability(m, m.reg(2), m.reg(1))
    m.put(SP + 8, CLOSURE)
    m.run("disconnectCallback.clearPendingAndDisableSameId", reenter, p(0x10F40D0, 0x10C8E48))
    return disable(m, state)


def finish_projection(m, state, args):
    p = m.address
    idle = state == "Idle"
    incoming = args["id"]
    result = args["result"]
    require(args["handler"] == 25, "unregistered sender")
    m.put(ROLE + 8, args["role"], 1)
    require(delivery(m, idle, incoming, m.read(SEQUENCER + 0xCA, 2), 0) == "direct",
            "unexpected queue for this single-target fixture")
    require(lookup(m, incoming, DEVICE_ID), "same record not found")
    m.put(RESULT + 8, result, 1)
    m.put(SP + 0x20, RESULT)
    m.put(SP + 0x28, ROLE)
    m.bind_record(SP + 0x110)
    s = p(0x11D4450, 0x11A8E20)
    require(m.run("connectionStatus.nonOK", s, s + 0x20, p(0x11D4988, 0x11A9358)) != s + 0x20,
            "unexpected OK")
    s = p(0x11D49DC, 0x11A93AC)
    require(m.run("connectionStatus.routeRole2", s, s + 0x20, s + 0xA8) == s + 0x20, "wrong role")
    m.reg(19, HANDLER)
    m.run("connectionStatus.forwardResult", p(0x11D4A2C, 0x11A93FC), p(0x10EFC68, 0x10C48F4))
    require((m.read(m.reg(1)+8, 2), m.reg(2), m.read(m.reg(3)+8, 1), m.read(m.reg(4)+8, 1))
            == (incoming, 0, result, 2), "wrong projection notification")
    m.steps[-1].update(device_id=incoming, result=result, role=2)
    m.put(SP + 0x58, HANDLER)
    m.put(SP + 0x50, RECORD)
    m.put(SP + 0x4F, 0, 1)
    s = p(0x10EFEEC, 0x10C4B78)
    end = p(0x10F19E4, 0x10C675C)
    if m.run("connStatusCarPlay.validIdAndCancel", s, p(0x10F0708, 0x10C5394), end) == end:
        return "cancelled-or-invalid"
    if manual_done(m, RECORD):
        return "write-last-id"
    # Use native result and state comparisons. loss_callback() in the previous
    # experiment fixes result=5; here the actual incoming enum is preserved.
    s = p(0x10F0C0C, 0x10C5898)
    m.put(SP + 0x40, RESULT)
    require(m.run("connStatusCarPlay.results3or5", s, s+0x50, s+0xBC) == s+0x50, "unhandled result")
    cmp = p(0x10F0CB4, 0x10C5940)
    m.string(SP + 0xB8, STRINGS, state)
    m.run("connStatusCarPlay.compareIdle", cmp-0x10, cmp+0x18,
          stubs={cmp: lambda: m._fixture_compare(True)})
    s = p(0x10F0CEC, 0x10C5978)
    if m.run("connStatusCarPlay.idleBranch", s, s+8, p(0x10F0F38, 0x10C5BC4)) == s+8:
        m.reg(0, SEQUENCER)
        flag = p(0x10F0D20, 0x10C59AC)
        common = p(0x10F0E4C, 0x10C5AD8)
        m.run("connStatusCarPlay.optionalLinkLostMarker", flag,
              p(0x10F0DC8, 0x10C5A54), common, stubs={flag+0xC: None})
        m.run("connStatusCarPlay.disconnectCarPlayRoles.args", common, common+0x1C,
              stubs={common+8: lambda: m.put(m.reg(0)+8, m.reg(1), 1)})
        require(m.reg(1) == RECORD and m.read(m.reg(2)+8, 1) == 1, "wrong idle cleanup args")
        m.cleanup(manual=False)
        return "idle-cleanup"
    s = p(0x10F0F78, 0x10C5C04)
    require(global_state(m, s, 0xB8, state, s+0x38, p(0x10F11F4, 0x10C5F28)) == s+0x38,
            "unexpected global state")
    s = p(0x10F10D4, 0x10C5D60)
    m.string(SP + 0xB8, STRINGS, "BtIdle")
    m.run("connStatusCarPlay.compareBtConnecting", s, s+0x2C,
          stubs={p(0x6787A8, 0x667E6C): lambda: m._fixture_compare(True)})
    require(m.reg(24) == 0, "unexpected BtConnecting")
    s = p(0x10F11B0, 0x10C5E3C)
    if m.run("connStatusCarPlay.disablePending", s, s+0x18, end) == end:
        return "already-pending"
    s = p(0x10F11C8, 0x10C5E9C)
    m.run("connStatusCarPlay.setPendingAndDisable", s, p(0x10F40D0, 0x10C8E48))
    return disable(m, state)


def auto_target(m):
    p = m.address
    s = p(0x13F9760, 0x13C3224)
    m.reg(0, DEVICE_LIST)
    m.run("reconnectSequence.getLastCarplayActiveID", s, s + 12,
          stubs={p(0x1132458, 0x1106BF0): None})
    m.put(SP + 0x18, RECONNECT)
    m.put(SP + 0x31, 1, 1)
    m.put(RECONNECT + 0x58, DEVICE_ID, 2)
    m.put(RECONNECT + 0x12C, 1, 4)
    s = p(0x13F97C4, 0x13C3288)
    if m.run("reconnectSequence.lastIDFilter", s, s+0x3C, s+0xEC) == s+0x3C:
        return None
    s += 0xEC
    require(m.run("reconnectSequence.checkCandidate", s, s+0x38, p(0x13FA7A0, 0x13C4264),
                  stubs={s+0x14: 1}) == s+0x38, "eligible candidate refused")
    m.reg(0, DEVICE_LIST)
    s = p(0x13F99C4, 0x13C3488)
    m.run("reconnectSequence.lookupId", s, p(0x11241A0, 0x10F8938))
    return m.reg(1)


def run_case(version, scenario, firmware_root=DEFAULT_ROOT):
    m = _Machine(firmware_root, version)
    schedule = SCENARIOS[scenario]
    events = []
    if schedule[0] == "history43":
        # A separate device's prior manual completion precedes this projection.
        historical_record = RAM + 0x11800
        m.put(historical_record + 8, 43, 2)
        before = snapshot(m)
        prepare_manual(m, historical_record)
        require(manual_done(m, historical_record), "history write skipped")
        events.append(dict(input="history43", branch="prior-device-manual-completion",
                           before=before, after=snapshot(m), steps=list(m.steps)))
        schedule = schedule[1:]
    start = len(m.steps)
    before = snapshot(m)
    connected_record(m)
    normal = snapshot(m)
    events.append(dict(input="establish-normal-projection", branch="confirmed",
                       before=before, after=normal, steps=m.steps[start:]))
    conditions = {"initial_record": normal, "proxy": True}
    state = "CarPlayConnection"
    automatic = first_click = None
    outstanding = 0
    requested = 0
    manual = False
    for event in schedule:
        before = snapshot(m)
        start = len(m.steps)
        detail = {}
        producer = None
        if event == "manual":
            prepare_manual(m)
            m.cleanup(manual=True)
            manual = True
            branch = "manual-request"
        elif event == "hotspot":
            require(not m.hotspot_loss(), "unexpected role8 Wi-Fi notification")
            branch = "wifi-role0"
        elif event == "hci":
            branch = "physical-observation-only"
        elif event in ("media-live", "media-close"):
            branch = "external-media-observation-only"
        elif event == "property":
            clear_capability(m, 5, RECORD)
            branch = "dm-cap5-property-disconnected"
        elif event == "idle":
            state = "Idle"
            branch = "external-global-state-transition"
        elif event == "finalize":
            producer = session_report(firmware_root, version, normal["device_id"], manual)
            detail = producer["proxy_arguments"]
            require(detail is not None, "producer did not issue the report")
            branch = finish_projection(m, state, detail)
        elif event == "ack":
            require(outstanding > 0, "no pending BluetoothBackend.disconnect callback to deliver")
            outstanding -= 1
            detail = {"command_result": 0, "captured_id": m.read(CLOSURE, 2)}
            branch = completion(m, state)
        elif event in ("auto", "list"):
            if event == "list" and automatic and automatic["dial_requested"]:
                branch = "omitted-auto-dial-submitted"
            else:
                target = auto_target(m) if event == "auto" else DEVICE_ID
                if target is None:
                    attempt = {"outcome": "last-id-filtered", "dial_requested": False, "role_requested": None}
                else:
                    require(target == DEVICE_ID, "wrong return target")
                    attempt = _attempt(m, conditions, event, start)
                result = {k: attempt[k] for k in ("outcome", "dial_requested", "role_requested")}
                result["candidate_id"] = DEVICE_ID
                result["target_id"] = target
                result["record"] = before
                branch = result["outcome"]
                if event == "auto":
                    automatic = result
                else:
                    first_click = result
        else:
            raise ValueError(event)
        if branch == "request-cap5-disconnect":
            outstanding += 1
            requested += 1
        events.append(dict(input=event, arguments=detail, dm_state=state, branch=branch, before=before,
                           after=snapshot(m), outstanding_commands=outstanding, steps=m.steps[start:]))
        if producer:
            events[-1]["sender"] = producer
    return dict(version=version, scenario=scenario, elf_sha256=m.digest, device_id=DEVICE_ID,
                initial_record=normal, requested_disconnects=requested, outstanding_commands=outstanding,
                events=events, automatic=automatic, first_click=first_click, final_record=snapshot(m))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    report = {"schema": 1, "scope": [
        "每个场景独立 DM VM，从正常连接字段的固件写指令开始，同号记录连续保留到点击以后。投屏进程另用该版本 carplay ELF 打包四实参，夹具按事件次序交给 DM。",
        "物理 HCI 断开仅作输入标记。能力5服务状态通知从 DM 的 updateDataBtDisconnected 入口切片给入，断开命令完成另行投递。",
        "容器查找/单角色遍历、状态查询、原生切片间的 Qt/IPC 调度、可用蓝牙代理及关联设备均为夹具条件。",
        "独立结束在所给的全局状态执行。进入 CarPlayConnection 或 Idle 的具体调度时刻、BtIdle、空活动目标和无 USB 均为场景输入。未安排的结束通知只能说明在测量窗内未执行。",
        "自动从已生成的候选42开始，阶段 LAST_CONNECTED。列表点击按设备42，自动已拨时免点。",
        "本模块结束于设备管理代理发出拨号。未回放的通知、自动候选生成、实车 HCI 到车内消息的送达及实际计时均未知。",
    ], "versions": {v: [run_case(v, name) for name in SCENARIOS] for v in DIGESTS}}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
