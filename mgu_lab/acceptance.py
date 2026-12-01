"""验收要求只在轨迹生成后读取输出，不能用抓包或预期表驱动固件。"""
import json
import subprocess
from .control import RECEIVER_ID
from .scenarios import VERSIONS


def sdp_reference(docs, tshark):
    path = docs / "bmw-204-vehicle-20261122-201251/raw/bluetooth/hci-279268.cfa"
    output = subprocess.check_output([str(tshark), "-r", str(path), "-Y", "frame.number in {6947,6948}",
                                      "-T", "jsonraw", "-j", "btsdp"], timeout=45)
    request, response = [record["_source"]["layers"]["btsdp_raw"][0] for record in json.loads(output)]
    return {"source": "204 HCI 6947/6948", "request_hex": request, "response_hex": response}


def verify(report):
    phone = report.get("phone_component", {})
    claimed_id = 1 if phone.get("app_profile") == "mainline" else RECEIVER_ID
    passes_corrupt_proof = phone.get("mfi_trust_mode") == "compat_passthrough"
    # 次数对应 SDP 定向搜索和手机实际消费的邀请。电话/媒体连接不计作 CarPlay。
    expected = {
        "manual_auto": (1, 1), "manual_list": (1, 1),
        "lock_auto": (0, 0), "lock_list": (0, 0),
        "lock_auto_early": (0, 0), "lock_list_early": (0, 0),
        "lock_auto_idle": (1, 1), "lock_list_idle": (1, 1),
        "lock_auto_reload": (1, 1), "lock_list_reload": (1, 1),
        "missing_proxy": (0, 0), "no_sdp_service": (1, 0),
        "no_iap_ready": (1, int(passes_corrupt_proof)), "already_live_cap5": (0, 1),
        "wrong_bt_key": (1, 0), "no_advertisement": (1, 0),
        "wifi_independent": (0, 1), "old_new_port": (1, 1),
        "another_last_target": (0, 0), "stale_network_ticket": (1, 0),
    }
    for version in VERSIONS:
        rows = report["runs"][version]
        if set(expected) != set(rows):
            raise ValueError(f"{version} 验收场景清单不一致")
        for name, (cafe, receipts) in expected.items():
            row = rows[name]
            peer = row["phone"]
            observed = (row["bluetooth"]["cafe_queries"], peer["invitation_callbacks"], peer["mailbox_receipts"],
                        peer["claimed_receiver"], row["control"]["http_status"])
            want = (cafe, receipts, receipts, claimed_id if receipts else None, 200 if receipts else None)
            if observed != want:
                raise ValueError(f"{version}/{name} 收发不符 {observed} != {want}")
        a, b = rows["manual_auto"]["device_manager"], rows["lock_auto"]["device_manager"]
        if a["initial_record"] != b["initial_record"]:
            raise ValueError("两种结束方式必须共用相同初始条件")
        for kind in ("request_hex", "response_hex"):
            expected_pdu = bytes.fromhex(report["wire_reference"][kind])
            actual = bytes.fromhex(rows["manual_auto"]["bluetooth"][kind])
            if actual[:1] + actual[3:] != expected_pdu[:1] + expected_pdu[3:]:
                raise ValueError("台架 SDP 与 204 原帧除事务号外不符")
        corrupt_proof_counts = (1, 1, 1, 1) if passes_corrupt_proof else (1, 0, 0, 0)
        for case, counts in (("manual_auto", (1, 1, 1, 1)), ("no_iap_ready", corrupt_proof_counts)):
            session = rows[case]["iap2"]
            fields = ("identification_1d02", "authentication_aa05", "wifi_request_5702", "wifi_credentials_received")
            if tuple(session[key] for key in fields) != counts:
                raise ValueError("蓝牙会话与正确证明/错误证明的预期不符")
        search = report["search_exit"][version]
        if search["empty"]["idle_notification"] != {"event": 0, "role": 0, "device_id": 0} or any(
            search[key]["request"] != {"device_id": device, "role": role}
            for key, device, role in (("pending_carplay", 42, 2), ("pending_phone", 42, 9), ("other_device", 43, 2))
        ):
            raise ValueError("退出搜索误改了请求目标或角色")
        ports = rows["old_new_port"]["control"]["attempts"]
        if [p["result"] for p in ports] != ["connection_refused", "http_response"] or ports[0]["port"] == ports[1]["port"]:
            raise ValueError("旧端口拒绝和新端口邀请未按顺序发生")
        pair = report["automatic_then_first_click"][version]
        if (pair["lock"]["automatic"]["device_manager"]["outcome"],
            pair["lock"]["first_click"]["device_manager"]["outcome"],
            pair["no_proxy"]["first_click"]["device_manager"]["outcome"]) != (
                "auto-filtered", "already-confirmed", "sequence-active"):
            raise ValueError("同一条内存记录上的自动/列表轨迹不符")
        for key in ("manual", "lock_idle"):
            if pair[key]["first_click"] is not None or pair[key]["automatic"]["phone"]["mailbox_receipts"] != 1:
                raise ValueError("自动路径提交拨号后应由手机对端完成本轮判分")
    if not report["holdout"] or any(r["result"] == "mismatch" for r in report["holdout"]):
        raise ValueError("实包留出窗口与台架轨迹不符")
    return {"versions": len(VERSIONS), "visits_per_version": len(expected),
            "consecutive_pairs_per_version": 4, "passed": True}
