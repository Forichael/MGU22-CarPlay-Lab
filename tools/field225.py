"""从原机归档与 215 提交重建会话收尾；不操作手机或车机。"""
import hashlib
import json
import re
import struct
import subprocess
from datetime import datetime

from compare_field_visits import field_report, read_fields
from field223 import DOCS, FIELDS, FILES, LAB, SELECT, SHANGHAI, TSHARK, get_window, raw_layers, read_link, source
from mgu_lab.captures import V17, V17_APP, V204
from trace222 import generate as replay204


def wall(epoch):
    return datetime.fromtimestamp(epoch, SHANGHAI).isoformat(timespec="microseconds")


def sha(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def disc_pairs(key, numbers):
    """给业务频道的 DISC 配同 ACL 同频道第一条反方向 UA；遇到重开或断链即停止。"""
    fields = ("frame.number frame.time_epoch bthci_acl.chandle btrfcomm.channel "
              "btrfcomm.frame_type bthci_evt.connection_handle bthci_evt.code "
              "hci_h4.direction packetlogger.type").split()
    select = "btrfcomm.frame_type in {0x2f,0x43,0x63} || bthci_evt.code == 5"
    rows = read_fields(TSHARK, source(key), select, fields)
    results = []
    for num in numbers:
        i = next(i for i, r in enumerate(rows) if int(r["frame.number"]) == num)
        disc = rows[i]
        handle = disc["bthci_acl.chandle"]
        channel = disc["btrfcomm.channel"]
        assert disc["btrfcomm.frame_type"] == "0x43" and int(channel) > 0
        def event(r):
            inbound = r["hci_h4.direction"] == "0x01" or r["packetlogger.type"] == "0x03"
            return dict(frame=int(r["frame.number"]), local=wall(float(r["frame.time_epoch"])-28800),
                        direction="car_to_phone" if inbound else "phone_to_car")
        pair = dict(source=key, handle=handle, channel=int(channel), disc=event(disc), ua=None)
        for r in rows[i+1:]:
            if r["bthci_evt.connection_handle"] == handle and r["bthci_evt.code"] == "0x05":
                break
            if (r["bthci_acl.chandle"], r["btrfcomm.channel"]) != (handle, channel):
                continue
            if r["btrfcomm.frame_type"] == "0x63" and event(r)["direction"] != pair["disc"]["direction"]:
                pair["ua"] = event(r)
            break
        results.append(pair)
    return results


IOS_RULES = {
    "car_borrow_screen": "Car Borrow screen", "car_unborrow_screen": "Car Unborrow screen",
    "car_take_screen": "Car Take screen", "car_borrow_audio": "Car Borrow mainAudio",
    "ios_resume_screen": "resuming screen stream", "ios_suspend_screen": "suspending screen stream",
    "ios_remove_main_screen": "Unregistering streamType MainScreen",
    "ios_register_main_screen": "Registering streamType MainScreen",
    "ios_received_connect": "HandleControlServerEvent command 'connect'",
    "ios_disable_call": "Disable bluetooth for endpoint", "ios_disable_send": "sending disableBluetooth command",
    "ios_receiver_disconnect": "Receiver disconnected", "ios_final_cleanup": "Final teardown - removing all streams",
    "ios_session_started": "CarPlay session started, disabling Driving",
    "ios_wifi_lost": "WiFi Network changed to: N/A", "ios_wifi_change": "IsCarPlay: Y",
}


def ios_session_log(key, day, windows):
    """只保留操作语义和定位。URL 能力列表中的 mobilephone: 不能算上下文命令。"""
    result = {name: [] for name in windows}
    with source(key).open("rb") as source_file:
        for n, raw in enumerate(source_file, 1):
            if not any(token in raw for token in (b"/airplayd", b"/audiomxd", b"/carkitd")):
                continue
            r = json.loads(raw)
            proc = r.get("process", "").split("/")[-1]
            if proc not in ("airplayd","audiomxd","carkitd"):
                continue
            clock = datetime.fromtimestamp(r["time"]/1e9, SHANGHAI)
            if clock.day != day:
                continue
            time = clock.strftime("%H:%M:%S.%f")
            window = next((k for k,(start,end) in windows.items() if start <= time < end), None)
            if not window:
                continue
            msg = r["message"]
            kinds = [k for k,v in IOS_RULES.items() if v in msg]
            if 'Unhandled command' in msg and 'changeUIContext' in msg and '"mobilephone:"' in msg:
                kinds.append("incoming_mobilephone_context")
            if "WiFi Network changed to:" not in msg and "ios_wifi_change" in kinds:
                kinds.remove("ios_wifi_change")
            if "Event message reply sent" in msg and "HTTP Status: 200" in msg and key=="ios14" and (
                    "21:56:18.500" <= time < "21:56:18.700" or "21:56:21.300" <= time < "21:56:21.320"):
                kinds.append("ios_event_reply_200_" + msg.split("ID ")[-1].strip())
            # 这个往返的请求类型在 iOS 日志中被隐去；不据时序补为 TEARDOWN。
            if key=="ios14" and n in (76189,76190):
                cache = re.search(r"CID (0x[A-Fa-f0-9]+)",msg)
                assert cache and cache[1].lower().endswith("009e")
                if n==76189:
                    assert "Request written:" in msg and "Type '<private>'" in msg
                    kinds.append("ios_request_method_private_after_screen_release")
                else:
                    assert "Response received:" in msg and "Status 200" in msg
                    kinds.append("ios_private_request_reply_200")
            for kind in kinds:
                result[window].append(dict(kind=kind,source=key,line=n,local=clock.isoformat(),process=proc))
    return result


def android_log(key, windows):
    rules = {"app_receipt": "CTRL-LEASE-v15: receive receipt=", "app_disable_request": "disableBluetooth request RTSP#",
             "app_disable_response": "disableBluetooth response generation=", "app_skip_teardown": "SESSION-CLOSE: 跳过 TEARDOWN",
             "app_graceful_teardown": "SESSION-CLOSE: TEARDOWN begin", "incoming_mobilephone_context": "scheme:mobilephone",
             "incoming_modes_accepted": "MODES: changeModes accepted=true", "eof": "对端 EOF",
             "app_resource_lifecycle_off": "SCREEN-LIFECYCLE: session enabled=false",
             "app_screen_only_teardown": "SCREEN-LIFECYCLE: screen-only TEARDOWN",
             "wifi_loss": "trusted Wi-Fi lost", "retire_listener": "standby retired network=",
             "app_first_video_write": "VIDEO: IDR TCP written", "app_event_end": "CORE: [ended] 事件通道关闭",
             "app_modes_feedback_200":"MODES: modesChanged feedback RTSP_status=200",
             "app_wait_no_invite":"invite=false last=CTRL_REGISTERED", "screen_gate_closed":"screen gate phone_owned=false",
             "screen_gate_open":"screen gate phone_owned=true"}
    out = {k: [] for k in windows}
    for n,line in enumerate(source(key).read_text(encoding="utf-8-sig").splitlines(),1):
        for window,(begin,end,minimum) in windows.items():
            if n < minimum or not begin <= line[:12] < end:
                continue
            for kind,token in rules.items():
                if token in line and (kind != "app_first_video_write" or " frame=1 " in line):
                    event=dict(kind=kind,line=n,clock=line[:12],source=key)
                    if kind=="incoming_modes_accepted":
                        event["states"]=re.search(r"screen=\d/\d audio=\d/\d",line).group()
                    out[window].append(event)
    return out


def ip14_net():
    """用同会话 iOS 端口绑定确认主屏的三次实例；核验派生字节来自指定原始 EPB。"""
    fields = "frame.number frame.time_epoch tcp.stream ip.src ip.dst tcp.srcport tcp.dstport tcp.flags".split()
    role_anchors = {38:("control",51466),39:("event",51573),40:("screen_6031",54722),
                    41:("screen_6032",54724),42:("main_screen_first",59933),
                    43:("main_screen_intermediate",75991),44:("main_screen_final",76495)}
    endpoints={}
    for n,b in enumerate(source("ios14").open("rb"),1):
        for stream,(_,line) in role_anchors.items():
            if n == line:
                r=json.loads(b)
                endpoints[stream]=re.search(r"to [\d.]+:(\d+) \(from [\d.]+:(\d+)\)",r["message"]).groups()
        if n==76495: break
    rows=read_fields(TSHARK,source("core14"),"tcp.stream >= 38 && tcp.stream <= 46 && "
                     "(tcp.flags.syn == 1 || tcp.flags.fin == 1 || tcp.flags.reset == 1)",fields)
    result=[]
    for stream,(role,line) in role_anchors.items():
        items=[r for r in rows if int(r["tcp.stream"])==stream]
        start,close=items[0],next(r for r in items if int(r["tcp.flags"],16)&5)
        assert int(start["tcp.flags"],16)&0x12==2
        car,port,local=start["ip.dst"],start["tcp.dstport"],start["tcp.srcport"]
        assert endpoints[stream]==(port,local)
        result.append(dict(role=role,source="core14",stream=stream,ios_binding_line=line,
                           car_port=int(port),phone_port=int(local),syn=int(start["frame.number"]),
                           first_close=int(close["frame.number"]),flags=close["tcp.flags"],
                           local=wall(float(close["frame.time_epoch"])),
                           sender="car" if close["ip.src"]==car else "phone"))
    controls = {name:get_window("core14",f"2026-11-14T{start}",f"2026-11-14T{end}",[57669,57717])
                for name,start,end in (("old","21:53:55","21:54:03"),("return","21:58:15","21:58:28"))}
    frames={n for r in result for n in (r["syn"],r["first_close"])}
    for c in controls.values():
        frames.update(s["frame"] for s in c["syn"])
        assert not c["get"]
        c["get"]=None
        c["scope"]="派生 CoreCapture 未保存完整 GET 请求行；对照当轮 iOS 收到 connect 日志。"
    indices={r["derivedFrame"]:r for r in json.loads(source("index14").read_bytes())["mapping"]}
    provenance={}
    frames=sorted(frames)
    with source("original14").open("rb") as original:
        for frame,packet in zip(frames,raw_layers("core14",frames),strict=True):
            idx=indices[frame]
            original.seek(idx["sourceBlockOffset"])
            header=original.read(28)
            assert struct.unpack_from("<I",header)[0]==6
            eth=original.read(struct.unpack_from("<I",header,20)[0])[idx["strippedBytes"]:]
            assert eth.hex()==packet["frame_raw"][0]
            provenance[frame]=idx["sourceFrame"]
    return dict(old_media=result,control=controls,derived_to_verified_original_frame=provenance)


CODE_FILES={
    "rust-core/src/airplay.rs":["disableBluetooth request RTSP#","if graceful && !control.is_closed()",'"changeUIContext" =>','"requestUI" =>'],
    "rust-core/src/screen_resource.rs":["let response = self.control.request(\"TEARDOWN\"","if state.negotiated && (!owned","if !owned {"],
    "rust-core/src/engine.rs":["airplay::finish_session(&close_control"],
    "app/src/main/java/io/github/hypercar/session/HyperCarRepo.kt":["graceful = userInitiated","runDisconnect(\"已知车机 Wi-Fi 已断开\")","runCatching { cleanupBluetooth?.invoke() }","reason = detail, expectedCoreSource = source"],
}


def code215():
    repo=LAB.parent/"HyperCarBridge-145A"
    commit=subprocess.check_output(["git","-C",str(repo),"rev-parse","c611146^{commit}"],text=True).strip()
    code={}
    for path,tokens in CODE_FILES.items():
        data=subprocess.check_output(["git","-C",str(repo),"show",f"{commit}:{path}"])
        lines=data.decode().splitlines()
        code[path]=dict(sha256=hashlib.sha256(data).hexdigest(),lines={
            token:next(i for i,line in enumerate(lines,1) if token in line) for token in tokens})
    return dict(commit=commit,files=code)


def apple_anchors():
    # 同方向、同次业务连接；链接断开与系统消费有栈延迟。仅用于归一化，不推定因果顺序。
    checks = {
        "ios14":[("bt14",2049,59584,"ACL disconnected:"),("bt14",3637,114152,"ACL disconnected:"),
                 ("core14",3425,76187,"Unregistering streamType MainScreen"),
                 ("core14",3480,76626,"Receiver disconnected"),
                 ("core14",575,51394,"command 'connect'"),("core14",3576,106509,"command 'connect'")],
        "ios15":[("ibt",31621,74846,"ACL disconnected:"),("ibt",32553,224617,"ACL disconnected:"),
                 ("iprev",515,65290,"command 'connect'"),("iauto",170,215428,"command 'connect'")],
    }
    out=[]
    for ios, anchors in checks.items():
        pending={n:(key,frame,token) for key,frame,n,token in anchors}
        with source(ios).open("rb") as handle:
            for n,b in enumerate(handle,1):
                if n not in pending: continue
                key,frame,token=pending.pop(n)
                msg=json.loads(b)
                assert token in msg["message"]
                is_bt=key in ("bt14","ibt")
                if is_bt:
                    assert "BMW" in msg["message"] and msg["process"].endswith("/bluetoothd")
                assert is_bt or msg["process"].endswith("/airplayd")
                row,=read_fields(TSHARK,source(key),f"frame.number == {frame}",["frame.time_epoch"])
                raw_epoch=float(row["frame.time_epoch"])
                epoch=raw_epoch-(28800 if is_bt else 0)
                out.append(dict(source=key,frame=frame,raw_epoch=raw_epoch,local=wall(epoch),
                                ios=ios,line=n,app_minus_packet_ms=round((msg["time"]/1e9-epoch)*1000,3),
                                pair="ACL complete → system log" if is_bt else {
                                    "Unregistering streamType MainScreen":"57708 stream FIN ↔ iOS unregister",
                                    "Receiver disconnected":"57709 stream FIN ↔ iOS receiver disconnected",
                                }.get(token,"control SYN → connect dispatch (includes TCP/application delay)"
                                      if key=="core14" else "GET → connect dispatch")))
                if not pending: break
        assert not pending
    return out


def verify_dual_capture(audits):
    """两个捕获文件量到同一包。相同时间、IP ID、完整 DNS 负载共同标定文件内帧号。"""
    fields="frame.number frame.time_epoch frame.cap_len frame.len ip.id udp.length udp.payload".split()
    batches={}
    for key,audit in audits.items():
        audit.update(source_file=FILES[key],visit="v204_return",
                     coverage_label="入口筛选抓包" if key=="entry" else "全载荷抓包")
        selection="frame.number in {"+",".join(map(str,audit["ptr_frames"]))+"}"
        batches[key]=read_fields(TSHARK,source(key),selection,fields)
    paired=[]
    for entry,full in zip(batches["entry"],batches["return"],strict=True):
        assert entry["frame.cap_len"]==entry["frame.len"] and entry["udp.payload"]
        assert all(entry[f]==full[f] for f in fields[1:])
        paired.append(dict(entry_frame=int(entry["frame.number"]),full_frame=int(full["frame.number"]),
                           local=wall(float(full["frame.time_epoch"])),ip_id=full["ip.id"],
                           udp_bytes=int(full["udp.length"]),equal_complete_dns_payload=True))
    assert len(paired)==5
    return paired


def main():
    FILES.update(a17=V17+"bt_hci_20261117_002503_d.complete.btsnoop",app17=V17_APP,
                 app156="bmw-156-vehicle-20261119-225037/raw/app/hypercar-session.log")
    base=field_report(DOCS,TSHARK)
    vivo=replay204(DOCS/V204,TSHARK)
    selected={k:dict(operation=w["operation"],reported_outcome=w["reported_outcome"],ending=w["previous_or_current_ending"],
                     local_window=w["local_window"],coverage=w["coverage"],counts=w["counts"],
                     events=[dict(e,local=wall(e["time_epoch"])) for e in w["events"] if e["kind"] in {
                         "car_acl_request","phone_acl_create","phone_disconnect_command","acl_connected","acl_disconnect",
                         "cafe","rfcomm_open","rfcomm_disc","get","ok_200","app_get","app_receipt","first_observed_tcp_close"}])
              for k,w in base["windows"].items()}
    pairs={key:disc_pairs(key,numbers) for key,numbers in {
        "bt204":[7539],"bt14":[2040,3626],"ibt":[31612,32544],
        "a15":[65176],"b15":[13669,27361],"a17":[62490],"b17":[12196]}.items()}
    assert all(p["ua"] for group in pairs.values() for p in group)
    andr={
        "app204": {"first_wait":("20:09:52","20:10:31",1000),"add_and_lock":("20:10:31","20:12:16",1000),
                   "return_wait":("20:12:16","20:12:51",1000)},
        "app17":{"manual":("00:56:42","00:58:04",200),"return_then_lock":("00:59:21","01:01:37",1100),
                 "cold_return":("01:01:37","01:03:21",1900)},
        "app15":{"manual1":("01:06:35","01:07:42",9400),"manual2":("01:08:29","01:09:42",10400),
                 "return_then_lock":("01:10:30","01:12:30",11500)},
        "app156":{"add_and_direct_lock":("22:43:35","22:44:55",1),"return":("22:46:45","22:47:46",800)}}
    apple={"ios14":ios_session_log("ios14",14,{"old":("21:53:55","21:58:15"),"return":("21:58:15","21:58:35")}),
           "ios15":ios_session_log("ios15",15,{"old":("13:43:00","13:46:40"),"return":("13:46:40","13:49:30")})}
    net=ip14_net()
    assert [r["first_close"] for r in net["old_media"]]==[3477,3489,3486,3482,2691,3425,3480]
    assert [selected[k]["counts"]["app_receipt"] for k in ("v204_first","v204_add","v204_return")]==[0,1,0]
    assert [selected[k]["counts"]["cafe"] for k in ("v204_first","v204_add","v204_return")]==[0,1,0]
    assert not any(e["kind"]=="incoming_mobilephone_context" for e in apple["ios14"]["old"])
    assert any(e["kind"]=="incoming_mobilephone_context" for e in apple["ios15"]["return"])
    # 建链窗口起始与控制请求并不同时发生，11/15 老会话的定向查询需回到同一 ACL 的开端。
    complete_links={}
    for key,numbers in {"ibt":(31376,32302),"bt14":(1790,3352),"bt204":(4919,6875,8310)}.items():
        bt=read_fields(TSHARK,source(key),SELECT,FIELDS)
        complete_links[key]=[{
            k:v for k,v in read_link(bt,key,frame).items()
            if k in {"source","dial_frame","initiator","connected","handle","phone_disconnect",
                     "directed_cafe","car_rfcomm_open","disconnected","reason","acl_connected_ms"}
        } for frame in numbers]
    copies=verify_dual_capture(vivo["return_packet_audits"])
    report=dict(sources=base["sources"]|{k:dict(file=FILES[k],sha256=sha(source(k))) for k in
                                       ("core14","original14","index14","a17","app156")},
                clock204=vivo["clock"], windows=selected, return204=vivo["return_packet_audits"],
                same_return204_ptr_in_two_files=copies,
                apple_clock_anchors=apple_anchors(),complete_links=complete_links,
                rfcomm=pairs,android={k:android_log(k,windows) for k,windows in andr.items()},
                ios=apple,iphone14_tcp=net,code215=code215(),
                limits=["11月14日旧会话直接锁车；11月15日旧会话如何结束未知。两轮 iOS 都记录处理 connect，APP 收据仅在 Android 计。",
                        "11月15日 iprev、iauto 仅覆盖建链，无法识别 13:45 结束时各流首 FIN 或全会话 TEARDOWN 报文。",
                        "11月14日 CoreCapture 只派生可识别的以太帧。首个可见 FIN 按流判断；首次和返车的相同服务端口必须配本轮四元组。",
                        "最终 teardown 日志为 iOS 本地清理；密文中没有可归属的明文全会话 TEARDOWN。收到借屏、还屏及 mobilephone 为车端发起。",
                        "RFCOMM DISC/UA 属发包侧协议栈，Android 可结束自己的业务 socket。Disconnect Complete 是控制器通知主机。没有车内 IPC 或角色等级。",
                        "204 首次失败发生在当轮成功/锁车之前，不能由随后的收尾解释。窗口内无 SYN 或收据不等同于车内从未尝试。"])
    out=LAB/"out/225/field.json"
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(f"{len(selected)} windows, {sum(map(len,pairs.values()))} DISC pairs, {len(net['old_media'])} iPhone TCP streams -> {out}")


if __name__=="__main__":
    main()
