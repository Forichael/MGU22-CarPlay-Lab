"""成对回放 204 的普通服务查询与被动等待，并标出蓝牙服务到车内选择的缺口。"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from unicorn import UC_HOOK_CODE

from .btservice import STACK_PROFILES, _Bss
from .captures import SOURCES
from .firmware import CAPS, DEFAULT_ROOT, DEVICE_ID, DIGESTS, RAM, RECORD, SP, _Machine, _attempt
from .lifecycle import (
    RECONNECT, auto_target, clear_capability, completion, connected_record, finish_projection,
    manual_done, prepare_manual, require, snapshot,
)
from .projection import session_report

LAB = Path(__file__).resolve().parents[1]
SCENARIOS = ("clean", "role3", "history43", "clean-list", "empty-list")
CAP3 = RAM + 0x5200


def load_air(capture, tshark):
    with capture.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    require(digest == SOURCES["bt204"][2], "204 蓝牙文件摘要不符")
    # 解码原件提供字段方向和实际 PDU 字节。避免从 UUID 列重新构造续传请求。
    frames = (8452, 8470, 8475, 8478)
    selection = "frame.number in {" + ",".join(map(str, frames)) + "}"
    data = subprocess.check_output([str(tshark), "-n", "-r", str(capture), "-Y", selection,
                                    "-T", "jsonraw", "-j", "btsdp"])
    packets = json.loads(data)
    require(len(packets) == len(frames), "原件缺少已登记的 SDP 帧")
    pdus = {frame: packet["_source"]["layers"]["btsdp_raw"][0]
            for frame, packet in zip(frames, packets)}
    raw = json.loads((LAB / "docs/222-返车输入.json").read_text(encoding="utf-8"))
    require(raw["sources"]["bt204"]["sha256"] == digest, "时间线和原件的摘要不同")
    events = []
    for item in raw["events"]:
        if item["source"] != "bt204" or item["phase"] != "return_combined":
            continue
        row = {key: item[key] for key in ("kind", "frame", "rel_ms", "direction", "details")}
        if row["frame"] in pdus:
            row["pdu_hex"] = pdus[row["frame"]]
        events.append(row)
    require([e["frame"] for e in events if e["kind"] == "sdp_request"] == list(frames),
            "204 的普通 SDP 输入或消息顺序有变化")
    wifi = [dict(kind=e["kind"], source=e["source"], frame=e["frame"], rel_ms=e["rel_ms"],
                 direction=e["direction"], details=e["details"])
            for e in raw["events"]
            if e["phase"] == "return_combined" and e["kind"] in (
                "dhcp_ack", "ctrl_ptr", "ctrl_reply", "ctrl_announcement", "receiver_airplay_srv")]
    return {"capture": SOURCES["bt204"][0], "sha256": digest, "events": events,
            "common_wifi_observations": wifi}


def parse_air(version, air, root):
    stack = _Bss(root, version, 1, acl_ready=True)
    names = ("SdpServParseQuery", "SdpServHandleServiceSearchAttribReq", "SdpValidateQueryParms")
    path = []

    def mark(uc, pc, size, name):
        path.append({"stage": name, "pc": hex(pc)})
        if name == "accepted-parameters":
            stack.stop = name
            uc.emu_stop()

    for name in names:
        pc = stack.symbol[name]
        stack.uc.hook_add(UC_HOOK_CODE, mark, name, begin=pc, end=pc)
    # 两版 ELF 中 SdpValidateQueryParms 非零返回的条件跳转终点。
    end = stack.symbol[names[1]] + 0xEC
    stack.uc.hook_add(UC_HOOK_CODE, mark, "accepted-parameters", begin=end, end=end)
    reads = []
    for item in air:
        if item["kind"] != "sdp_request":
            continue
        pdu = bytes.fromhex(item["pdu_hex"])
        # 从 parser 入口开始。记录库、协议回复及会话释放不在切片内。
        # 每次重设 parser busy，以便独立检验下一份请求。
        info = stack.FRAME + 0x800
        stack.put(info + 0xc9, 0, 1)
        stack.uc.mem_write(stack.FRAME, pdu)
        path.clear()
        stack.invoke(names[0], info, len(pdu), stack.FRAME)
        require(stack.stop == "accepted-parameters" and [p["stage"] for p in path[:-1]] == list(names),
                "普通 SDP 未通过原生服务端参数校验")
        tid = int.from_bytes(stack.uc.mem_read(info + 0x3d, 2), "big")
        require(tid == int(item["details"]["tid"], 16), "原生事务号与抓包不符")
        reads.append({"frame": item["frame"], "tid": tid, "uuid16": item["details"]["uuid16"],
                      "hex": item["pdu_hex"], "trace": list(path)})
    return reads


def teardown(m, root, version, scenario):
    steps = []
    if scenario == "history43":
        hist = RAM + 0x11800
        m.put(hist + 8, 43, 2)
        prepare_manual(m, hist)
        require(manual_done(m, hist), "另一配对设备 43 的收尾未写入")
        steps.append(("history43", snapshot(m)))
    connected_record(m)
    initial = snapshot(m)
    steps.append(("normal-projection", initial))
    steps.extend((s, snapshot(m)) for s in ("physical-bt-exit", "media-continues", "media-close"))
    sender = session_report(root, version, initial["device_id"], False)
    branch = finish_projection(m, "CarPlayConnection", sender["proxy_arguments"])
    require(branch == "request-cap5-disconnect", "未生成能力5断开回调")
    steps.append((branch, snapshot(m)))
    require(not m.hotspot_loss(), "热点退场出现意外角色")
    steps.append(("hotspot-loss", snapshot(m)))
    clear_capability(m, 5, RECORD)
    steps.append(("cap5-disconnected", snapshot(m)))
    if scenario == "role3":
        steps.append(("enter-idle", snapshot(m)))
        branch = completion(m, "Idle")
    else:
        branch = completion(m, "CarPlayConnection")
    steps.append(("cap5-ack-" + branch, snapshot(m)))
    if scenario != "role3":
        steps.append(("enter-idle", snapshot(m)))
    return {"initial": initial, "events": steps, "report": sender["proxy_arguments"],
            "sender_sha256": sender["sha256"],
            "recipient_native": list(m.steps)}


def candidate(m, populated):
    # 单节点 std::list，节点内的设备号来自上次真实记录。当前周期的已检查集合、
    # 已重连集合均为空。迭代、两个成员检查分支及被取用的节点地址由 ELF 产生。
    header, node = RAM + 0x12500, RAM + 0x12800
    for offset in (0, 8):
        m.put(header + offset, node if populated else header)
        m.put(node + offset, header)
    m.put(header + 16, int(populated))
    m.put(node + 16, m.read(RECORD + 8, 2), 2)
    m.put(SP + 0x10, header)
    m.put(SP + 0x18, RECONNECT)
    base = m.address(0x13FC76C, 0x13C6230)
    result = RAM + 0x12900
    m.put(result, 0xffff, 2)
    m.reg(19, result)
    constructor = m.address(0x1404730, 0x13CE0CC)
    m.run("nextDevice.constructEmptyResult", base + 0x38, base + 0x74,
          stubs={base + 0x58: None, constructor + 0x3c: None})
    require(m.read(result, 2) == 0, "原生候选结果未初始化为空")
    pc = m.run("nextDevice.iteratePairedCandidate", base + 0xD8, base + 0x14C,
               base + 0x15C, base + 0x218, stubs={base + 0x114: 0, base + 0x12C: 0})
    if pc == base + 0x14C:
        assign = m.address(0x1406BA4, 0x13D0540)
        m.run("nextDevice.takeNodeId", pc, base + 0x218, stubs={assign + 0x3c: None})
    else:
        require(pc == base + 0x218, "收到未纳入台架的周期命中")
    pc = m.run("nextDevice.readResultId", base + 0x238, base + 0x248, base + 0x274)
    device = m.read(result, 2)
    m.steps[-1]["candidate_id"] = device or None
    require(bool(device) == (pc == base + 0x274), "返回设备号与判断分支不一致")
    return device or None


def attempt(m, trigger, initial, populated=True):
    start = len(m.steps)
    before = snapshot(m)
    if trigger == "auto":
        proposed = candidate(m, populated)
        # 221 的角色集合、LAST_CONNECTED 和资格答复。校验切片两端的 ID。
        require(proposed in (DEVICE_ID, None), "候选与共用的记录夹具不一致")
        target = auto_target(m) if proposed is not None else None
    else:
        proposed = None
        target = DEVICE_ID
    if target is None:
        outcome = {"outcome": "no-candidate" if proposed is None else "last-id-filtered",
                   "role_requested": None, "dial_requested": False}
    else:
        require(target == before["device_id"], "选择了别的配对记录")
        obs = _attempt(m, {"initial_record": initial, "proxy": True}, trigger, start)
        outcome = {k: obs[k] for k in ("outcome", "role_requested", "dial_requested")}
    return {**outcome, "candidate_id": proposed, "target_id": target, "before": before,
            "native": m.steps[start:]}


def property_sensitivity(m, notification):
    # 只执行记录写入和对应能力到角色的 switch。其他服务的通知、调度及角色同步
    # 无法由普通 HCI 推出，因此它们不自动进入两组主实验。
    cap = 5 if notification == "iap-up" else 3
    slot = CAPS[5] if cap == 5 else CAP3
    p = m.address
    start = len(m.steps)
    # UUIDInterpreter 的 C++ map 节点存储由夹具提供，key 及字符串指针均由构造指令产生。
    constructor = p(0x8A3034, 0x88D7CC)
    begin = constructor if cap == 5 else constructor - 0x9c
    m.put(SP + 8, RAM + 0xa000)
    keys = []
    def map_slot():
        keys.append(m.read(m.reg(1), 4))
        return RAM + 0xb000
    m.run("UUIDInterpreter.capabilityUUID", begin, begin + 0x30, stubs={begin + 0x1c: map_slot})
    address = m.reg(1)
    seg = next(s for s in m.segments if s.p_vaddr <= address < s.p_vaddr + s.p_filesz)
    offset = seg.p_offset + address - seg.p_vaddr
    uuid = m.blob[offset:offset + 36].decode("ascii")
    require(keys == [cap], "UUID 映射键与能力不符")
    before = m.read(slot, 1)
    begin = p(0x13A85DC, 0x1372E68)
    m.put(SP + 0x1c, cap, 4)
    m.put(SP + 0x20, RECORD)
    def lookup():
        require(m.reg(0) == RECORD and m.reg(1) == cap, "能力记录参数不符")
        return slot
    m.run("updateDataBtConnected.setConnected", begin, begin + 0x14,
          stubs={begin + 8: lookup, p(0x1123BB0, 0x10F8348): None})
    after_up = m.read(slot, 1)
    require(after_up == 1, "假设的服务上线未改变能力记录")
    m.put(SP + 4, cap, 4)
    mapping = p(0x111B780, 0x10EFF18)
    m.run("getUserFunction.mapCapability", mapping + 0x3c, mapping + 0x154)
    role = m.reg(1)
    if notification.endswith("-down"):
        m.put(SP + 0x40, RECORD)
        m.put(SP + 0x3c, cap, 4)
        begin = p(0x13A9DE4, 0x1374670)
        require(m.run("updateDataBtDisconnected.checkCapability", begin, begin + 0x58, begin + 0xc4,
                      stubs={begin + 8: 1, begin + 0x28: lookup, p(0x1123B68, 0x10F8300): None})
                == begin + 0xc4, "已连接普通服务未通过断开检查")
        begin = p(0x13AA11C, 0x13749A8)
        m.run("updateDataBtDisconnected.clearCapability", begin, begin + 0x14,
              stubs={begin + 8: lookup, p(0x1123BB0, 0x10F8348): None})
    return {"notification": notification, "capability": cap, "uuid": uuid, "mapped_role": role,
            "before": before, "after_up": after_up, "at_trigger": m.read(slot, 1), "native": m.steps[start:]}


def run_one(root, version, scenario, air=None, notification=None):
    m = _Machine(root, version)
    previous = teardown(m, root, version, scenario)
    state = snapshot(m)
    ordinary = parse_air(version, air, root) if air else []
    prop = property_sensitivity(m, notification) if notification else None
    auto = None if scenario == "clean-list" else attempt(m, "auto", previous["initial"], scenario != "empty-list")
    first = None if auto and auto["dial_requested"] else attempt(m, "list", previous["initial"])
    return {"teardown": previous, "pre_air_dm_record": state,
            "wifi_fixture": "source.common_wifi_observations", "bss_elf_sha256": STACK_PROFILES[version][0],
            "dm_elf_sha256": m.digest, "air_frames": [e["frame"] for e in air or []],
            "ordinary_sdp_native": ordinary, "hypothetical_property": prop,
            "automatic": auto, "first_click": first}


def generate(capture, tshark, root=DEFAULT_ROOT):
    air = load_air(capture, tshark)
    versions, sensitivity = {}, {}
    for version in DIGESTS:
        versions[version] = {}
        for name in SCENARIOS:
            versions[version][name] = {
                "passive": run_one(root, version, name),
                "ordinary": run_one(root, version, name, air["events"]),
            }
        sensitivity[version] = {item: run_one(root, version, "clean", notification=item)
                                for item in ("a2dp-up", "a2dp-up-down", "iap-up")}
    return {"schema": 1, "source": air, "versions": versions, "sensitivity": sensitivity,
            "scope": [
                "锁车前已配对且投屏，物理蓝牙先退、媒体继续、控制关闭；随后由同版 carplay 出参接入设备管理器。每一对用独立 VM 执行相同的收尾。",
                "两组共用 source.common_wifi_observations 的 204 DHCP、PTR、设备发现及答复帧；这些是外部已观测条件，未向 DM 注入 Wi-Fi 已选或恢复回调。场景内同一自动/列表触发在两组位置相同，普通组在选择前回放完整短暂 ACL 窗口内的 SDP 请求。现场首次按键绝对时刻未知。",
                "普通组使用 204 窗口的 SDP 请求原始字节，两版固件实际执行服务端 PDU 分派、事务号读取和参数有效性检查。ACL 创建/断开及 SDP 回复按原包标记；车端控制器、回复生成、续传状态验证、普通 ACL 到设备管理器的 IPC 均未重建。被动组不产生手机侧的这组主动业务；这是受控干预，不是 iPhone 全部行为。",
                "两组的设备管理器从相同可用记录以及相同候选清单开始。默认清单仅含 42，empty-list 独立对照输入空清单。nextDevice 原生迭代，构造返回默认号、取节点号、判断 None；两个周期集合查找由夹具返回 0。整车 devicesToReconnect/devicesToCheckPresence 如何生成清单、Qt/IPC 调度未知。自动按 LAST_CONNECTED，列表由外部点名 42。",
                "主组相同的拨号结果只说明在相同车内输入下的条件性路径，无法判定普通业务是否会改变真实车内清单、活动目标、服务状态或自动触发。拨号计在原生代理调用入口。",
                "敏感性仅额外投递指定能力状态到记录 setter；普通例取固件 UUIDInterpreter capability 3 (0000110A A2DP Audio Source)，iAP 对照取能力5。getUserFunction 原生映射。未模拟整个属性处理器、平台广播或其他角色的通知；204 的查询本身不表示这些服务已连。"
            ]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, default=LAB.parent / "docs" / SOURCES["bt204"][0])
    parser.add_argument("--tshark", default=os.environ.get("MGU_TSHARK") or shutil.which("tshark")
                        or r"D:\Program Files\Wireshark\tshark.exe")
    parser.add_argument("--out", type=Path, default=LAB / "out/223/choice.json")
    args = parser.parse_args()
    report = generate(args.capture, args.tshark)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
