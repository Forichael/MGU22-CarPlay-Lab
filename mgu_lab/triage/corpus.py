"""Opt-in local archive checks. Only locations and expected observations live here."""

from pathlib import Path

from .analyzer import analyze
from .hci_reader import CAFE, CAFF


DEFAULT_V7 = Path.home() / (
    ".gemini/antigravity/brain/de754779-37fd-4c4a-aec1-7f664ba333ed/"
    "scratch/car-test-20261130-r3/bundle.zip"
)


def corpus_paths(root, v7_bundle=None):
    root = Path(root)
    return {
        "204": root / "bmw-204-vehicle-20261122-201251",
        "iphone": root / "iPhone抓包数据/captures/自动连接/bmw-auto-20261115-134621.pcapng",
        "191": root / "bmw-191-vehicle-20261121-141147/hypercar-diagnostics-20261121-141147.zip",
        "595": root / "bmw-single-app-sdp-20261120/original-595-vehicle.log",
        "141": root / "bmw-141-vehicle-20261118",
        "v7": Path(v7_bundle) if v7_bundle is not None else DEFAULT_V7,
    }


def _require(condition, message):
    if not condition:
        raise AssertionError(message)


def _window(report, name):
    return next(w for w in report["windows"] if w["id"] == name)


def _204(report):
    stages = _window(report, "return")
    ports = {(p["port"], p["role"], p["observed_syn_count"]) for p in stages["port_observations"]}
    _require({(43593, "previous", 0), (33697, "new", 0)} <= ports, "204 返车旧/新端口或零可见 SYN 不符")
    _require(stages["control_syn_count"] is None and report["first_divergence"]["status"] == "unknown",
             "204 把覆盖不足的窗口当成了确定缺发")
    _require(any("自动等待与首次点列表" in reason for reason in stages["reasons"]),
             "204 缺少标记歧义告警")
    initial = _window(report, "initial_session")
    syns = [event for event in report["timeline"] if event["kind"] == "tcp_syn" and event["control"]
            and event["dport"] == 43593]
    _require(initial["observed_syn_count"] == len(syns) == 1, "204 添加成功阶段 SYN 重复或缺失")
    _require(syns[0]["file"].endswith("baseline-pcap0") and any(
        ref["file"].endswith("entry.pcap0") and ref["frame"] == 1824 for ref in syns[0]["copies"]
    ), "204 缺少 entry f1824 与基准分卷同帧定位")


def _iphone(report):
    _require(report["mode"] == "iphone" and len(report["old_port_recoveries"]) == 1,
             "iPhone 适配或恢复轨迹失配")
    recovery = report["old_port_recoveries"][0]
    _require((recovery["status"], recovery["old_port"], recovery["new_port"]) == ("observed", 64046, 64289),
             "iPhone 旧口或新口不符")
    _require([recovery[k]["frame"] for k in ("old_syn", "rst_ack", "advertisement", "new_syn",
                                             "http_request", "http_200")] == [121, 124, 163, 168, 170, 174],
             "iPhone SYN/RST/公告/GET/200 帧号不符")
    _require(report["last_passed_stage"] == "control_http", "iPhone 阶段证据超出 PCAP")


def _191(report):
    sessions = [s for s in report["control_sessions"] if s["control"] and s["destination_port"] == 45367]
    facts = {(s["source_port"], s["first_observed_close"]["kind"], s["close_initiator"],
              s["http"][0]["request"]["frame"], s["http"][0]["status_code"],
              s["first_observed_close"]["frame"]) for s in sessions}
    _require(facts == {(57773, "tcp_fin", "car_to_phone", 70, 200, 76),
                       (36539, "tcp_fin", "car_to_phone", 170, 200, 177)},
             "191 两次控制连接的 GET、200 或 FIN 发起方向不符")
    _require(all(s["handshake_ack"] and s["first_observed_close"]["copies"] for s in sessions),
             "191 未关联完整 TCP 握手或入口分卷 FIN")
    _require(any(s["status"] == "observed" and s["flow"]["close_initiator"] == "car_to_phone"
                 and s["flow"]["first_observed_close"]["frame"] == 544
                 and any(e["line"] == 8451 for e in s["nearby_app_eofs"])
                 for s in report["airplay_sessions"]), "191 独立的 AirPlay f544 / App L8451 关联不符")


def _595(report):
    _require(all(report["coverage"][key]["status"] == "unknown" and not report["coverage"][key]["files"]
                 for key in ("pcap", "hci")), "595 缺少同轮 PCAP/HCI 的覆盖状态不符")
    _require(report["windows"][0]["observed_syn_count"] is None and report["first_divergence"]["status"] == "unknown",
             "595 日志样本推断了网络阴性结论")
    _require(any(e["kind"] == "wifi_iap2_aa03_ack" and e["line"] == 658 and e["message"]["line"] == 657
                 for e in report["timeline"]), "595 Wi-Fi iAP2 0xAA03 与 ACK 行号不符")


def _141(report):
    _require(len(report["coverage"]["app"]["files"]) == 4 and len(report["coverage"]["hci"]["files"]) == 3,
             "141 App 轮转或 HCI 结构不符")
    _require(not report["coverage"]["pcap"]["files"] and report["coverage"]["pcap"]["status"] == "unknown",
             "141 没有独立 WLAN PCAP")
    w = _window(report, "app_return_attempt")
    _require(w["end_evidence"]["line"] == 6587 and w["observed_syn_count"] is None
             and not any(w["unicast_directions"].values()), "141 首轮 App 窗口或单播覆盖不符")
    _require(w["stages"]["control_tcp"]["status"] == "unknown" and any(
        e["kind"] == "control_accept" and e["line"] == 6834 and e["epoch"] > w["end_epoch"]
        for e in report["timeline"]
    ), "141 失败窗口误用了后续轮次的 APP accept")


def _v7(report):
    fit = report["clock_alignment"]["hci_to_app"]["bluetooth/hci-387477.cfa"]
    _require(fit["status"] == "aligned" and abs(fit["offset_seconds"] + 28800) < 0.15
             and len(fit["anchors"]) >= 2, "v7 八小时钟差或语义锚点不符")
    response = next(e for e in report["timeline"] if e["kind"] == "sdp_response" and e.get("frame") == 34993)
    _require([(r["service_uuids"], r["rfcomm_channels"], r["rfcomm_status"]) for r in response["records"]]
             == [([CAFF], [], "absent_in_record"), ([CAFF], [4], "observed")],
             "v7 同一 CAFF UUID 双 SDP 记录未按各自属性区分")
    _require(any(e["kind"] == "sdp_query" and CAFE in e["uuids"] for e in report["timeline"]),
             "v7 未独立识别 CAFE 查询")
    facts = {(e["port"], e["tcp_event"]) for e in report["timeline"] if e["kind"] == "carlife_loopback"}
    _require({(8240, "tcp_rst"), (7240, "tcp_rst"), (7240, "tcp_fin"),
              (9340, "tcp_rst"), (9340, "tcp_fin")} <= facts, "v7 CarLife 回环 RST/FIN 不符")
    _require(any(e["kind"] == "bmw_fix" and e["line"] == 13681 for e in report["timeline"])
             and any(e["kind"] == "carlife_watchdog" and e["line"] == 15524 for e in report["timeline"])
             and _window(report, "initial_session")["observed_syn_count"] == 1,
             "v7 缺少 App 版本、看门狗或首轮控制证据")


CHECKS = {"204": _204, "iphone": _iphone, "191": _191, "595": _595, "141": _141, "v7": _v7}


def verify(root, v7_bundle=None):
    failed = 0
    for name, path in corpus_paths(root, v7_bundle).items():
        if not path.exists():
            print(f"SKIP {name} · 样本路径不存在")
            continue
        try:
            CHECKS[name](analyze(path))
        except (AssertionError, KeyError, IndexError, StopIteration, OSError, ValueError) as error:
            print(f"FAIL {name} · {error}")
            failed += 1
        else:
            print(f"PASS {name}")
    return int(bool(failed))
