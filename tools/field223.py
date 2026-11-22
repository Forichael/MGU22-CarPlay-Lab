"""从手机记录器重读普通 SDP、定向查询、连接生命周期和受邀证据。"""
import hashlib
import json
import os
import struct
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from compare_field_visits import EXTRA, LAB, phone_log, read_fields
from mgu_lab.captures import CAFE, SHANGHAI, SOURCES


DOCS = LAB.parent / "docs"
TSHARK = os.environ.get("MGU_TSHARK", r"D:\Program Files\Wireshark\tshark.exe")
V194 = "bmw-194-vehicle-20261121-201005/raw/"
V185 = "bmw-185-vehicle-20261121-014552/raw/"
V200 = "bmw-200-vehicle-20261122-185321/raw/"
I14 = "iphone-auto-20261114/nov14/"
FILES = {key: value[0] for key, value in {**SOURCES, **EXTRA}.items()}
FILES.update(bt194=V194+"bluetooth/hci-37375.cfa", bt185=V185+"bluetooth/hci-242236.cfa",
             bt200=V200+"bluetooth/hci-306509.cfa", net194=V194+"wifi/baseline-pcap0",
             net185=V185+"wifi/wifi.pcap0", net200=V200+"wifi/baseline-pcap0",
             core14=I14+"corecapture-ethernet-derived.pcap",
             index14=I14+"corecapture-derived-index.json")
FILES["bt15auto"] = "iphone-20261115-vehicle/auto-logs/selected/logs/Bluetooth/bluetoothd-hci-latest.pklg"
FILES["original14"] = next((DOCS/I14/"wifi-packets").glob("*Datapath-001.pcapng")).relative_to(DOCS).as_posix()

# 每项是同一手机端 HCI 文件中的发起帧。结束点由指定远端和句柄的首个成功断开事件确定。
CASES = {
    "204_first": ("bt204",4919), "204_add": ("bt204",6875), "204_return": ("bt204",8310),
    "194_pair": ("bt194",39479), "194_add": ("bt194",39758),
    "185_pair": ("bt185",27105), "185_add": ("bt185",27392),
    "iphone14_return": ("bt14",3352), "iphone15_return": ("bt15auto",32302),
    "200_first": ("bt200",34781), "200_search": ("bt200",36322),
    "v15_first": ("a15",53412), "v15_search": ("a15",56267),
}
FIELDS = """frame.number frame.time_epoch bthci_cmd.opcode bthci_cmd.bd_addr bthci_cmd.connection_handle
 bthci_evt.code bthci_evt.bd_addr bthci_evt.connection_handle bthci_evt.status bthci_evt.link_type
 bthci_evt.reason bthci_acl.chandle btl2cap.cid btl2cap.connect_in btsdp.pdu btsdp.tid
 btsdp.data_element.value.uuid_16 btsdp.data_element.value.custom_uuid btrfcomm.frame_type
 btrfcomm.channel hci_h4.direction packetlogger.type""".split()
SELECT = ("bthci_evt.code in {3,4,5,54} || bthci_cmd.opcode in {0x0405,0x0406} || "
          "btsdp.pdu in {6,7} || btrfcomm.frame_type == 0x2f")


def source(key):
    return DOCS / FILES[key]


def digest(key):
    with source(key).open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def direction(row):
    if row["packetlogger.type"] in ("0x02","0x03"):
        return "car_to_phone" if row["packetlogger.type"] == "0x03" else "phone_to_car"
    return {"0x00":"phone_to_car", "0x01":"car_to_phone"}[row["hci_h4.direction"]]


def read_link(rows, source_key, dial):
    records = iter(r for r in rows if int(r["frame.number"]) >= dial)
    first = next(records)
    assert int(first["frame.number"]) == dial
    phone = first["bthci_cmd.opcode"] == "0x0405"
    assert phone or first["bthci_evt.code"] == "0x04"
    peer = first["bthci_cmd.bd_addr"] if phone else first["bthci_evt.bd_addr"]
    connected = next(r for r in records if r["bthci_evt.code"] == "0x03" and r["bthci_evt.bd_addr"] == peer
                     and r["bthci_evt.link_type"] == "0x01")
    assert connected["bthci_evt.status"] == "0x00"
    handle = connected["bthci_evt.connection_handle"]
    def at(r):
        return datetime.fromtimestamp(float(r["frame.time_epoch"]), timezone.utc).strftime("%H:%M:%S.%f")
    def millis(a,b):
        return round((float(b["frame.time_epoch"]) - float(a["frame.time_epoch"]))*1000,3)
    link = dict(source=source_key, dial_frame=dial, initiator="phone" if phone else "car",
                connected=int(connected["frame.number"]), connected_local=at(connected), handle=handle,
                pairing_complete=[], phone_disconnect=[], directed_cafe=[], car_rfcomm_open=[], sdp=[])
    for r in records:
        frame = int(r["frame.number"])
        if r["bthci_cmd.opcode"] == "0x0406" and r["bthci_cmd.connection_handle"] == handle:
            link["phone_disconnect"].append(frame)
            link["phone_disconnect_local"] = at(r)
        if r["bthci_evt.code"] == "0x36" and r["bthci_evt.bd_addr"] == peer and r["bthci_evt.status"] == "0x00":
            link["pairing_complete"].append(frame)
        if r["bthci_evt.code"] == "0x05" and r["bthci_evt.connection_handle"] == handle:
            link.update(disconnected=frame, disconnected_local=at(r), reason=r["bthci_evt.reason"],
                        acl_connected_ms=millis(connected,r))
            return link
        if r["bthci_acl.chandle"] != handle:
            continue
        goes = direction(r)
        if goes == "car_to_phone" and r["btrfcomm.frame_type"] == "0x2f" and int(r["btrfcomm.channel"] or 0):
            link["car_rfcomm_open"].append(dict(frame=frame,channel=int(r["btrfcomm.channel"])))
        if not r["btsdp.pdu"]:
            continue
        request = r["btsdp.pdu"] == "0x06"
        cafe = CAFE in r["btsdp.data_element.value.custom_uuid"].split(",")
        if cafe and request and goes == "car_to_phone":
            link["directed_cafe"].append(frame)
        rec = dict(frame=frame,pdu="request" if request else "response",direction=goes,cid=r["btl2cap.cid"],
                   channel_open=int(r["btl2cap.connect_in"]) if r["btl2cap.connect_in"] else None,
                   tid=int(r["btsdp.tid"],16),cafe=cafe,local=at(r))
        if request:
            rec["uuid16"] = list(filter(None,r["btsdp.data_element.value.uuid_16"].split(",")))
        link["sdp"].append(rec)
    raise ValueError(f"{source_key} 的起始帧 {dial} 在本文件没有找到链路结束记录")


def raw_layers(key, frames):
    select = "frame.number in {" + ",".join(map(str,frames)) + "}"
    cmd = [TSHARK,"-n","-r",str(source(key)),"-Y",select,"-T","jsonraw","-j","frame"]
    return [packet["_source"]["layers"] for packet in json.loads(subprocess.check_output(cmd))]


def read_pdu(key, events):
    packets = []
    for row, layers in zip(events, raw_layers(key,[e["frame"] for e in events]),strict=True):
        p = dict(frame=row["frame"],direction=row["direction"],hci_acl_hex=layers["bthci_acl_raw"][0],
                 l2cap_hex=layers["btl2cap_raw"][0],sdp_hex=layers["btsdp_raw"][0])
        acl, l2, sdp = (bytes.fromhex(p[k]) for k in ("hci_acl_hex","l2cap_hex","sdp_hex"))
        assert acl[4:] == l2 and l2[4:] == sdp and int.from_bytes(sdp[3:5],"big") == len(sdp)-5
        assert len(l2) == int.from_bytes(acl[2:4],"little") and len(sdp) == int.from_bytes(l2[:2],"little")
        if row["pdu"] == "request":
            assert sdp[0] == 6 and sdp[5:8] == b"\x35\x03\x19" and sdp[12:15] == b"\x35\x05\x0a"
            p["parameters"] = dict(uuid16=sdp[8:10].hex(),max_attribute_bytes=int.from_bytes(sdp[10:12],"big"),
                                   attribute_range=[sdp[15:17].hex(),sdp[17:19].hex()],
                                   continuation=sdp[20:].hex())
            assert len(sdp[20:]) == sdp[19]
        else:
            size = int.from_bytes(sdp[5:7],"big")
            assert sdp[0] == 7 and len(sdp[8+size:]) == sdp[7+size]
            p["parameters"] = dict(attribute_list_bytes=size,continuation=sdp[8+size:].hex())
        packets.append(p)
    return packets


def get_window(key, start, end, ports):
    a,b = (datetime.fromisoformat(clock+"+08:00").timestamp() for clock in (start,end))
    port_filter = ",".join(map(str,ports))
    selector = (f"frame.time_epoch >= {a} && frame.time_epoch < {b} && "
                f"(http.request.method == \"GET\" || "
                f"(tcp.dstport in {{{port_filter}}} && tcp.flags.syn == 1 && tcp.flags.ack == 0))")
    fields = "frame.number frame.time_epoch tcp.dstport http.request.method http.request.uri".split()
    rows = read_fields(TSHARK,source(key),selector,fields)
    return dict(source=key,start_local=start,end_local_exclusive=end,phone_ports=ports,
                get=[int(r["frame.number"]) for r in rows if r["http.request.uri"] == "/ctrl-int/1/connect"
                     and int(r["tcp.dstport"]) in ports and r["http.request.method"] == "GET"],
                syn=[dict(frame=int(r["frame.number"]),port=int(r["tcp.dstport"])) for r in rows
                     if not r["http.request.method"]])


def write_json(path, obj):
    path.write_text(json.dumps(obj,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")


def main():
    links = {}
    for key in dict.fromkeys(s for s,_ in CASES.values()):
        rows = read_fields(TSHARK, source(key), SELECT, FIELDS)
        for case,(source_key,frame) in CASES.items():
            if key == source_key:
                links[case] = read_link(rows,key,frame)
    raw_sets = {}
    for case in ("204_first","204_return","194_add","185_add"):
        link = links[case]
        ordinary = link["sdp"][:8]
        assert [r["pdu"] for r in ordinary] == ["request","response"]*4
        assert [r["direction"] for r in ordinary] == ["phone_to_car","car_to_phone"]*4
        for req,resp in zip(ordinary[::2],ordinary[1::2],strict=True):
            assert (req["tid"],req["channel_open"]) == (resp["tid"],resp["channel_open"])
        packets = read_pdu(link["source"],ordinary)
        raw_sets[case] = [p["sdp_hex"] for p in packets[::2]]
        link["ordinary_sdp"] = [dict(frame=p["frame"],bytes=len(p["sdp_hex"])//2,**p["parameters"]) for p in packets]
        later = next((r for r in link["sdp"] if r["frame"] in link["directed_cafe"]),None)
        last_query = ordinary[-2]
        next_time = later["local"] if later else link["phone_disconnect_local"]
        parse_time = lambda s: datetime.strptime(s,"%H:%M:%S.%f")
        link["after_last_ordinary_request"] = dict(
            from_frame=last_query["frame"],to_frame=later["frame"] if later else link["phone_disconnect"][0],
            event="directed_cafe" if later else "phone_disconnect_command",
            elapsed_ms=round((parse_time(next_time)-parse_time(last_query["local"])).total_seconds()*1000,3))
        if case == "204_return":
            base = LAB/"out"/"223"
            base.mkdir(parents=True,exist_ok=True)
            write_json(base/"204-return-sdp.json",dict(source=FILES["bt204"],sha256=digest("bt204"),packets=packets))

    ports = {
        "204_first": ("baseline","2026-11-22T20:09:52","2026-11-22T20:10:31",[43593]),
        "204_add": ("baseline","2026-11-22T20:10:31","2026-11-22T20:10:34.5",[43593]),
        "204_return": ("return","2026-11-22T20:12:17","2026-11-22T20:12:49.650",[43593,33697]),
        "194_add": ("net194","2026-11-21T20:06:20","2026-11-21T20:06:30",[40267]),
        "185_add": ("net185","2026-11-21T01:45:20","2026-11-21T01:45:30",[38765]),
        "200_first": ("net200","2026-11-22T18:50:09","2026-11-22T18:50:54",[40369,44679]),
        "200_search": ("net200","2026-11-22T18:50:54","2026-11-22T18:50:59.48",[40369,44679]),
        "iphone15_return": ("iauto","2026-11-15T13:46:40","2026-11-15T13:46:50",[64046,64289]),
        "iphone14_return": ("core14","2026-11-14T21:58:15","2026-11-14T21:58:28",[57669,57717]),
    }
    networks = {case:get_window(*args) for case,args in ports.items()}
    # 返回包的公开派生版仅保留部分以太网记录。回到原始 EPB 核对 SYN 的网络字节。
    net14 = networks["iphone14_return"]
    indexes = {r["derivedFrame"]:r for r in json.loads(source("index14").read_bytes())["mapping"]}
    with source("original14").open("rb") as original:
        for event, layer in zip(net14["syn"],raw_layers("core14",[s["frame"] for s in net14["syn"]]),strict=True):
            index = indexes[event["frame"]]
            original.seek(index["sourceBlockOffset"])
            header = original.read(28)
            assert struct.unpack_from("<I",header)[0] == 6
            data = original.read(struct.unpack_from("<I",header,20)[0])
            assert data[index["strippedBytes"]:] == bytes.fromhex(layer["frame_raw"][0])
            event["original_frame"] = index["sourceFrame"]
    assert net14["get"] == []
    net14["get"] = None
    net14["limit"] = "CoreCapture 原记录核对到 TCP SYN，现有派生视角没有完整的控制 GET 请求行。"
    with source("ios14").open("rb") as raw:
        for number,line in enumerate(raw,1):
            if number in (106509,107359):
                record = json.loads(line)
                expected = "HandleControlServerEvent command 'connect'" if number == 106509 else "CarPlay session started"
                assert expected in record["message"]
                net14.setdefault("ios_log",[]).append(dict(source="ios14",line=number,event=expected,utc=record["timestamp"]))
            if number == 107359:
                break
    app = phone_log(DOCS,"app15",FILES["app15"],16)
    for case,start,end in (("v15_first","01:05:27","01:06:35"),("v15_search","01:06:35","01:06:45")):
        windows = [e for e in app if start <= datetime.fromtimestamp(e["time_epoch"],SHANGHAI)
                   .strftime("%H:%M:%S.%f") < end]
        networks[case] = dict(source="app15",get=None,app_get_lines=[e["line"] for e in windows if e["kind"]=="app_get"],
                              limit="同轮没有 Wi-Fi PCAP。此处从 APP 解码收件记录取证。")
    for case in ("204_add","194_add","185_add","200_search","iphone15_return"):
        assert len(networks[case]["get"]) == 1
    assert networks["v15_search"]["app_get_lines"] and not networks["v15_first"]["app_get_lines"]
    assert [networks[c]["get"] for c in ("204_first","204_return","200_first")] == [[],[],[]]
    used = {s for s,_ in CASES.values()} | {r["source"] for r in networks.values()} | {"ios14","index14","original14"}
    normalized = {k:[s[:2]+s[6:] for s in sdps] for k,sdps in raw_sets.items()}
    directed = links["iphone15_return"]["directed_cafe"]
    assert directed == [32346]
    reference = bytes.fromhex(raw_layers("bt15auto",directed)[0]["btsdp_raw"][0])
    assert len(reference) == 38 and reference[0] == 6 and bytes.fromhex(CAFE) in reference
    checked = {}
    for case,link in links.items():
        if not link["directed_cafe"]:
            continue
        frame, = link["directed_cafe"]
        pdu = bytes.fromhex(raw_layers(link["source"],[frame])[0]["btsdp_raw"][0])
        checked[case] = dict(frame=frame,same_excluding_tid=pdu[:1]+pdu[3:] == reference[:1]+reference[3:])
    report = dict(sources={k:dict(file=FILES[k],sha256=digest(k)) for k in sorted(used)},links=links,
                  networks=networks,directed_cafe_reference=dict(source="bt15auto",frame=directed[0],
                  sdp_hex=reference.hex(),bytes=len(reference),checked=checked),request_equal_to_204_return_excluding_tid={
                      k:[a==b for a,b in zip(normalized["204_return"],v,strict=True)] for k,v in normalized.items()},
                  limits=["本报告读手机 HCI；连接请求方向只代表到达手机的请求或本机的寻呼命令。",
                          "车内目标设备、角色、待办和服务状态均不可见。等待与点已配对列表的合窗没有按键级时间戳。",
                          "194 与 185 的前一链配对完成并断开，后续普通 SDP 和宝马定向查询共用手机新建的服务链。",
                          "204 添加的定向查询在另一条宝马新建的 ACL。V15 搜索后恢复也属新链。",
                          "缺少同一 vivo、同一配对和车内初始状态，仅切换手机是否主动 SDP 的冷返回 A/B。"])
    write_json(LAB/"docs"/"223-空口观测.json",report)
    for case,link in links.items():
        print(case,link["initiator"],link["handle"],link["connected"],link["disconnected"],
              link["acl_connected_ms"],link["directed_cafe"],networks.get(case,{}).get("get"))


if __name__ == "__main__":
    main()
