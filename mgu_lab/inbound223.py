"""204 已存普通 SDP 的接收分支，以及两版固件普通蓝牙设备断开通知的离线对照。"""
from hashlib import sha256
import json
from pathlib import Path

from unicorn import arm64_const as arm

from .btservice import STACK_PROFILES, _Bss
from .firmware import CAPS, DEFAULT_ROOT, DIGESTS, RAM, SP, _Machine

OUT = Path(__file__).resolve().parents[1] / "out/223"
REQUESTS = {
    8452: "060000000f350319120003f035050a0000ffff00",
    8470: "060000000f350319010003f035050a0000ffff00",
    8475: "0600010010350319010003f035050a0000ffff0101",
    8478: "060000000f350319112e03f035050a0000ffff00",
}
REPLIES = {8452: 8456, 8470: 8474, 8475: 8477, 8478: 8481}
REPLY_HASH = {
    8456: "7630155e861eae520cae0d298c33c21d33982a90455fc03c60d6f2f6a5eb11e7",
    8474: "b998e73b419fef38812f30d9bf4d24fa34bc96c03f57ac1a68ffe3e7277a5938",
    8477: "3cb5e540229261cedae1e8db027de2762c2b4e8bdb051c662c44c2ca4de7bc54",
    8481: "0d26e69b5313ee519e5e2dbe777406a469527f62ca6d9b2e0ade106a8fc17de4",
}


class _Ingress(_Bss):
    """沿用实验室的固件映像校验、栈和平台导入模拟。"""
    def __init__(self, version):
        self.boundaries = {}
        self.observers = {}
        super().__init__(DEFAULT_ROOT, version, 1, False)

    def instruction(self, uc, pc, size, data):
        if pc in self.observers:
            self.observers[pc]()
        if pc in self.boundaries:
            self.stop = self.boundaries[pc]
            uc.emu_stop()
            return
        super().instruction(uc, pc, size, data)

    def string_at(self, ptr):
        return bytes(self.uc.mem_read(ptr, 128)).split(b"\0", 1)[0].decode("ascii")


def _element(data, start):
    """返回归档 SDP 数据元素的值起点与末尾；调用方也可取编码原文。"""
    size_index = data[start] & 7
    value = start + 1
    if size_index < 5:
        length = 1 << size_index
    else:
        width = 1 << (size_index - 5)
        length = int.from_bytes(data[value:value + width], "big")
        value += width
    if value + length > len(data):
        raise ValueError("归档属性未完整重组")
    return value, value + length


def _catalogue(m, packets):
    """从原车正常响应重组测试目录；不将这个目录当作独立推断出的固件配置。"""
    pages = {}
    for f, digest in REPLY_HASH.items():
        pdu = bytes.fromhex(packets[f]["sdp_hex"])
        if sha256(pdu).hexdigest() != digest:
            raise ValueError(f"归档目录页摘要不符：{f}")
        pages[f] = pdu[7:7 + int.from_bytes(pdu[5:7], "big")]
    records = {}
    for block in (pages[8456], pages[8474] + pages[8477], pages[8481]):
        pos, end = _element(block, 0)
        while pos < end:
            attr, pos = _element(block, pos)
            attrs = {}
            while attr < pos:
                if block[attr] != 9:
                    raise ValueError("归档属性键不是 16 位")
                key = int.from_bytes(block[attr + 1:attr + 3], "big")
                at = attr + 3
                _, attr = _element(block, at)
                attrs[key] = block[at:attr]
            handle = int.from_bytes(attrs[0][1:], "big")
            if handle in records and records[handle] != attrs:
                raise ValueError("同句柄属性不一致")
            records[handle] = attrs
    head = m.globals + 0x277880
    prev = head
    payload = m.FRAME + 0x5000
    for index, (handle, attrs) in enumerate(sorted(records.items())):
        rec = m.FRAME + 0x1000 + 0x200 * index
        entries = rec + 0x40
        m.put(prev, rec)
        m.put(rec + 8, prev)
        m.put(rec + 0x10, len(attrs) - 2, 1)
        m.put(rec + 0x18, entries)
        m.put(rec + 0x24, handle, 4)
        m.put(rec + 0x28, int.from_bytes(attrs[2][1:], "big"), 4)
        for key, encoded in attrs.items():
            if key in (0, 2):
                continue
            m.put(entries, key, 2)
            m.put(entries + 8, payload)
            m.uc.mem_write(payload, encoded)
            payload += len(encoded)
            entries += 24
        prev = rec
    m.put(prev, head)
    m.put(head + 8, prev)
    return len(records)


def ordinary_sdp(version, packets):
    """四个固定请求共享目录，通用查询与其续页共享同一个服务端上下文。"""
    m = _Ingress(version)
    record_count = _catalogue(m, packets)
    m.watch.update({m.symbol[n]: n for n in ("SdpServParseQuery", "SdpServHandleServiceSearchAttribReq",
                                              "SdpValidateQueryParms", "SdpVerifyParmLength", "SdpServMarkMatches",
                                              "SdpServFinishUpPacket")})
    rows = []
    for frame, fixed_hex in REQUESTS.items():
        p = packets[frame]
        response = packets[REPLIES[frame]]
        if p["sdp_hex"] != fixed_hex or p["direction"] != "phone_to_car" or response["direction"] != "car_to_phone":
            raise ValueError(f"204 归档请求或方向不符：{frame}")
        data = bytes.fromhex(fixed_hex)
        reply = bytes.fromhex(response["sdp_hex"])
        if reply[:3] != bytes([7]) + data[1:3] or len(reply) != 5 + int.from_bytes(reply[3:5], "big"):
            raise ValueError(f"204 归档响应不匹配：{frame}")
        mark = len(m.trace)
        branch = []
        m.observers = {0x1B3464: lambda: branch.append("local_record_search"),
                       0x1B35F0: lambda: branch.append("continuation")}
        m.uc.mem_write(m.FRAME, data)
        context = m.FRAME + (0x400 if frame == 8452 else 0x600)
        m.put(context + 0x10, m.FRAME + 0x800)
        m.put(context + 0xBA, 1, 2)
        m.put(context + 0xC9, 0, 1)  # 前一条已发送、发送缓冲区已释放
        m.uc.reg_write(arm.UC_ARM64_REG_LR, m.FRAME_END)
        m.uc.reg_write(arm.UC_ARM64_REG_SP, m.FRAME_END - 0x1000)
        for i, value in enumerate((context, len(data), m.FRAME)):
            m.uc.reg_write(arm.UC_ARM64_REG_X0 + i, value)
        m.request = None
        m.uc.emu_start(m.symbol["SdpServParseQuery"], m.FRAME_END, count=750000)
        result_type = m.read(context + 0x3C, 1)
        tid = bytes(m.uc.mem_read(context + 0x3D, 2))
        if m.stop != "L2CAP_SendData" or not m.request or result_type != reply[0] or tid != reply[1:3]:
            raise ValueError(f"原生 SDP 服务端未选择预期应答：{frame}")
        rows.append(dict(frame=frame, observed_reply_frame=response["frame"], observed_reply_bytes=len(reply),
                         source_uuid=f"0x{int.from_bytes(data[8:10], 'big'):04x}", firmware_response_pdu=result_type,
                         tid=tid.hex(), branch=branch, boundary=m.stop, end_pc=hex(m.symbol["L2CAP_SendData"]),
                         catalogue_record_count=record_count, produced_bytes=len(m.request),
                         matches_observed=m.request == reply, produced_sha256=sha256(m.request).hexdigest(),
                         observed_sha256=sha256(reply).hexdigest(), trace=m.trace[mark:],
                         request_sha256=sha256(data).hexdigest()))
    return rows


def acl_release(version, reason, connected):
    """两种正常终止原因，两种服务列表状态。GCF 取参数的导入调用是输出测点。"""
    m = _Ingress(version)
    # 本库的三个启动后驻留表地址。上下文、对端和已订阅接收者是夹具。
    delta = 0 if version == "007_022_010" else -0x1000
    bcm, bdm, gap_got = 0x3E85B8 + delta, 0x3ABE38 + delta, 0x3A4D60 + delta
    event, peer, gap, records, outmsg = (m.FRAME + d for d in (0, 0x100, 0x1000, 0x2800, 0x3000))
    m.put(event, 7, 1)
    m.put(event + 1, reason, 1)
    m.put(event + 0x10, peer)
    m.uc.mem_write(peer + 0x19, bytes.fromhex("2a0000000002"))
    m.uc.mem_write(m.ADDRESS, b"02:00:00:00:00:2A\0")
    m.put(bcm + 0x1C8, 1, 4)
    m.put(bcm + 0x1D0, m.symbol["bdm_globalEventHandler"])
    m.put(bdm + 0x2D8, m.symbol["BDMEventCB"])
    m.put(bdm + 0x2E0, gap)
    m.put(gap_got, gap)
    m.put(gap + 0xF4, 1, 2)
    m.put(gap + 0x2F8, records)
    m.put(records + 0x20, m.ADDRESS)
    m.put(records + 8, int(connected), 1)
    fields = {}
    events = []
    names = ("btAclCb", "bdm_globalEventHandler", "bdm_tell_application", "BDMEventCB",
             "IsDeviceConnected", "GetDevDiscPendingEvntIndex", "EvntDeviceDisconnected.isra.0")
    m.watch.update({m.symbol[n]: n for n in names})
    for name in ("bdm_globalEventHandler", "BDMEventCB"):
        m.observers[m.symbol[name]] = lambda name=name: events.append(
            dict(receiver=name, event=m.read(m.reg(0), 4), reason=m.read(m.reg(0) + 8, 4)))
    imported = {v: k for k,v in m.imports.items()}
    def create():
        fields["event"] = m.string_at(m.reg(1))
        m.put(m.reg(2), outmsg)
        return 0
    def append():
        fields[m.string_at(m.reg(1))] = m.string_at(m.reg(2))
        return 0
    def copy_address():
        m.uc.mem_write(m.reg(0), bytes(m.uc.mem_read(m.reg(1), m.reg(2))))
        return m.reg(0)
    m.platform.update({
        imported["StarRec_PAL_strcmp"]: lambda: int(m.string_at(m.reg(0)) != m.string_at(m.reg(1))),
        imported["StarRec_PAL_strncpy"]: copy_address,
        m.symbol["GetNextEventDestination"]: lambda: 1,
        imported["GCFStruct_CreateEvnt"]: create,
        imported["GCFStruct_AppendStringFV"]: append,
        imported["GCFStruct_AppendIdentFV"]: append,
    })
    m.boundaries = {imported["CDispatcher_SendGCFStruct2Router"]: "device_event_router_call",
                    0x1014A0: "device_event_stored_pending"}
    m.invoke("btAclCb", event)
    if m.stop not in m.boundaries.values():
        raise ValueError("普通蓝牙终止未到达设备事件边界")
    saved = m.string_at(m.read(gap + 0x118, 8)) if m.read(gap + 0x100, 4) else None
    return dict(reason_input=hex(reason), same_address_record_connected=connected, boundary=m.stop,
                pending_reason=saved, submitted_event=fields or None, internal_events=events, trace=m.trace,
                end_pc=hex(next(k for k,v in m.boundaries.items() if v == m.stop)))


def device_connection(version):
    m = _Machine(DEFAULT_ROOT, version)
    p = m.address
    state_ptr = RAM + 0x9000
    bt = SP + 0xB8 + 0x10
    m.put(SP + 0x10, state_ptr)
    m.put(bt + 0xB8, 1, 1)  # 已配对
    rows = []
    for cap5 in (0, 1):
        m.put(CAPS[5], cap5, 1)
        for new in (1, 0):
            mark = len(m.steps)
            m.put(state_ptr, new, 1)
            s = p(0x761A9C, 0x750AE0)
            setter = p(0x11316E0, 0x1105E78)
            m.run("cbConnected.writeDevice", s, s + 0x20, stubs={setter+0x2C: 100})
            gate = p(0x761C90, 0x750CD4)
            selected = m.run("cbConnected.didVersionGate", gate, gate + 0x3C, p(0x761D7C, 0x750DC0))
            rows.append(dict(input_device_connected=bool(new), device_connected=bool(m.read(bt + 0x121, 1)),
                             initial_cap5=bool(cap5), after_device_setter_cap5=bool(m.read(CAPS[5], 1)),
                             enters_did_version_subscription=selected == gate + 0x3C, steps=m.steps[mark:]))
    return rows


def main():
    capture = json.loads((OUT / "204-return-sdp.json").read_text(encoding="utf-8-sig"))
    if capture["sha256"] != "5a8129b0521c9077aca0785d28f8301cd74b5492d0bf0f2e9070e50d52aa88a9":
        raise ValueError("非 204 指定 HCI")
    packets = {p["frame"]: p for p in capture["packets"]}
    result = {"field": {"hci_sha256": capture["sha256"], "dm_messages_observed": None,
                        "bmw_controller_disconnect_reason": None},
              "conditions": [
                  "SDP 从交付到服务端的完整原始 PDU 起步。合成的已开放通道 MTU 为 672，同一通用查询的续页复用相同上下文。",
                  "本地 SDP 目录由四个实车应答重组。回复内容的复现以此目录为条件，不能独立证明固件启动时的服务配置。",
                  "ACL 对照从已调度的 btAclCb 事件 7 起步，输入车端原因为 0x13 或 0x16。手机未观测到车端控制器的实际原因和订阅列表。",
                  "BCM、BDM 安装正常消费者，GCF 提供一个目的地，GCF 字段由生产指令逐项传出，在路由调用处停止。四组均有可用的待处理槽。",
                  "设备 Connected 是另一次独立的 CommonAPI 属性输入；设备已配对、能力 5 初值分别取 0 和 1。中间 IPC 和异步订阅交付未运行。"
              ], "versions": {}}
    for version in DIGESTS:
        sdp = ordinary_sdp(version, packets)
        acl = [acl_release(version, reason, present) for reason in (0x13, 0x16) for present in (False, True)]
        device = device_connection(version)
        result["versions"][version] = dict(
            sha256={"libbssservice.so": STACK_PROFILES[version][0], "devicemanager": DIGESTS[version]},
            sdp=sdp, acl_release=acl, device_connection=device,
            metrics=dict(sdp_requests=len(sdp), native_response_headers=sum(r["firmware_response_pdu"]==7 for r in sdp),
                         native_complete_response_bodies=sum(r["boundary"] == "L2CAP_SendData" for r in sdp),
                         captured_catalogue_exact_sdp_responses=sum(r["matches_observed"] for r in sdp),
                         outbound_client_sdp_queries_during_server_replay=sum(
                             s["function"] == "SDP_Query" for r in sdp for s in r["trace"]),
                         observed_complete_sdp_pdus=len(sdp),
                         immediate_device_notifications=sum(r["submitted_event"] is not None for r in acl),
                         stored_pending_notifications=sum(r["pending_reason"] is not None for r in acl),
                         field_cap5=None, field_reconnect_queue=None))
    (OUT / "ingress.json").write_text(json.dumps(result, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    print({v:r["metrics"] for v,r in result["versions"].items()})


if __name__ == "__main__":
    main()
