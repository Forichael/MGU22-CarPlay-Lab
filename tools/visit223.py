"""汇总独立固件进程的可观测接口，保留车内消息无法还原的边界。"""

import json
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
OUT = LAB / "out/223"


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def build(choice, ingress, carrier, field):
    versions = choice["versions"].keys()
    if set(versions) != set(ingress["versions"]) or set(versions) != set(carrier["versions"]):
        raise ValueError("固件版本不齐")
    report = {}
    captured = bytes.fromhex(field["directed_cafe_reference"]["sdp_hex"])
    for version in versions:
        native = bytes.fromhex(carrier["versions"][version]["ready"]["bluetooth"]["cafe_request_hex"])
        if len(native) != 38 or native[:1] + native[3:] != captured[:1] + captured[3:]:
            raise ValueError("台架定向查询和 iPhone 自动返车 PDU 除事务号外出现差异")
        cases = {}
        for name, arms in choice["versions"][version].items():
            rows = {}
            for arm, data in arms.items():
                if data["pre_air_dm_record"] != arms["passive"]["pre_air_dm_record"]:
                    raise ValueError("同组普通业务发生前的车内记录不同")
                stages = {}
                for phase in ("automatic", "first_click"):
                    dm = data[phase]
                    if dm is None:
                        stages[phase] = None
                        continue
                    calls = {}
                    for mode in (("pending", "failed", "ready") if dm["dial_requested"] else ("no_request",)):
                        link = carrier["versions"][version][mode]
                        bt, ctrl = link["bluetooth"], link["control"]
                        calls[mode] = {
                            "native_data_link_requests": len(bt["data_link_requests"]),
                            "cafe": int(bt["cafe_request_hex"] is not None),
                            "rfcomm_channel": bt["rfcomm_channel"],
                            "http": ctrl["http_status"],
                            "app_invitation_callbacks": ctrl["invitation_callbacks"],
                        }
                    stages[phase] = {
                        **{k: dm[k] for k in ("candidate_id", "target_id", "outcome", "dial_requested")},
                        "carrier_conditions": calls,
                    }
                rows[arm] = stages
            rows["same_observed_results"] = rows["passive"] == rows["ordinary"]
            cases[name] = rows
        report[version] = {"car_ingress": ingress["versions"][version]["metrics"], "paired_results": cases,
                           "matches_iphone_cafe_except_tid": True,
                           "independent_wifi_control": carrier["independent_wifi_control"][version]}
    return {"schema": 1, "versions": report,
            "scope": "在固定的车内候选/旧记录条件下把 DM 的拨号输出关联到相应的异步建链对照。"
                     "控制器完成回执、就绪的 SDP 通道、RFCOMM 后手机会话、跨进程投递均为显式台架条件。"
                     "普通设备通知是否改变整车候选是未观察到的中间状态。两组同结果不能消除这个未知量。"}


if __name__ == "__main__":
    result = build(*(read(OUT / name) for name in ("choice.json", "ingress.json", "carrier.json")),
                   read(LAB / "docs/223-空口观测.json"))
    path = LAB / "docs/223-双固件回放.json"
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(path)
