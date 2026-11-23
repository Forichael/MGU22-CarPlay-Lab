"""用 200 的空口事务逐项核对不同车内来源。独立运行 tools/b229.py。"""

# ruff: noqa: E402
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))

from field223 import digest, raw_layers
from mgu_lab import idle226, producer226, proxy227
from mgu_lab.carrier223 import carrier
from mgu_lab.choice223 import teardown
from mgu_lab.control import PHONE_BT_KEY, RECEIVER_ID, exercise_control
from mgu_lab.firmware import DEFAULT_ROOT, DEVICE_ID, DIGESTS, _Machine, _attempt
from mgu_lab.phone import production_phone


def normalized_sdp(pdu):
    # SDP 的 TID 是本链路事务号，独立比较 PDU 类型、长度及所有参数。
    return pdu[:2] + "0000" + pdu[6:]


def field():
    path = LAB / "docs/226-实车搜索窗口.json"
    visits = json.loads(path.read_bytes())["visits"]
    result = {}
    for name, key in (("v15", "a15"), ("200", "bt200"), ("204", "bt204")):
        row = visits[name]
        fail, ok = row["windows"]
        assert digest(key) == row["sources"]["hci"]["sha256"]
        (frame,) = ok["directed_cafe"]
        (packet,) = raw_layers(key, [frame])
        query = packet["btsdp_raw"][0]
        assert not fail["directed_cafe"] and ok["car_sabm_nonzero"][0]["channel"] == 25
        result[name] = dict(
            operation=row["user_report"],
            previous_dial=fail["dial_frame"],
            previous_initiator=fail["hci_initiator"],
            previous_cafe=fail["directed_cafe"],
            success_dial=ok["dial_frame"],
            cafe_frame=frame,
            cafe_hex=query,
            channel25=ok["car_sabm_nonzero"][0]["frame"],
            wifi=ok["wifi"],
            app=ok["app"],
            source=row["sources"]["hci"],
            gap_acl_down_to_next_dial_seconds=row["gap_acl_down_to_next_dial_seconds"],
            hmi_timestamp_available=row["hmi_timestamp_available"],
        )
    old, reset, new, get, reply = result["200"]["wifi"]
    assert [x["kind"] for x in (old, reset, new, get, reply)] == [
        "syn",
        "reset",
        "syn",
        "get",
        "200",
    ]
    assert (
        old["stream"]
        == reset["stream"]
        != new["stream"]
        == get["stream"]
        == reply["stream"]
    )
    return result


def search_source(version, mode):
    m = producer226.Producer(DEFAULT_ROOT, version)
    previous = None
    if mode == "queued":
        previous = producer226.submit(m, DEVICE_ID, 2, "CarPlayConnection")
        assert previous["outcome"] == "enqueued" and m.count_queue() == 1
    producer226.open_search(m, 2)
    seen = producer226.found(m, DEVICE_ID, "BtDiscoveryPairableVisible", 0)
    assert seen["submitted_record_id"] == DEVICE_ID and seen["present_submitted"] == 1
    count = m.count_queue()
    exit_event = producer226.cancel(m)
    if mode == "queued":
        assert count == 1 and exit_event["request"] == {
            "device_id": DEVICE_ID,
            "role": 2,
        }
        return dict(
            source="queued",
            trigger="list",
            queued=count,
            request=exit_event["request"],
            before_search=previous,
            source_trace=m.steps,
        )
    assert count == 0 and exit_event["request"] is None
    idle = idle226.run_case(
        version,
        exit_event["idle_notification"],
        present=bool(seen["present_submitted"]),
        last_id=43,
        polled=mode == "new_candidate",
    )
    selected = (idle["lookup"] or {}).get("selected_id")
    assert selected == (DEVICE_ID if mode == "new_candidate" else None)
    if selected:
        assert any(
            x.get("role_at_insert") == 2 and x["next_id"] == selected
            for x in idle["phase_results"]
        )
    trigger = "auto" if selected else "list" if mode == "fresh_click" else None
    return dict(
        source=mode,
        trigger=trigger,
        queued=count,
        request=exit_event["request"],
        idle=idle["outcome"],
        selected=selected,
        source_trace=m.steps + idle["steps"],
    )


def project(version, phone, start, query):
    bt = carrier(DEFAULT_ROOT, version, "ready" if start else "no_request")
    if start:
        assert normalized_sdp(bt["cafe_request_hex"]) == normalized_sdp(query)
        assert bt["rfcomm_channel"] == 25
    iap = phone.bluetooth(True) if bt["rfcomm_channel"] else None
    port = phone.open()
    try:
        control = exercise_control(
            DEFAULT_ROOT,
            version,
            dial_requested=bool(iap and iap["wifi_credentials_received"]),
            fast_reconnect=True,
            phone_port=port,
            target_bt_key=PHONE_BT_KEY,
        )
    finally:
        seen = phone.finish()
    results = [row["result"] for row in control["attempts"]]
    expected = ["connection_refused", "http_response"] if start else []
    assert results == expected and control["http_status"] == (200 if start else None)
    if start:
        old, new = control["attempts"]
        assert new["port"] == port and old["port"] != port
        cmd = control["native"][-1]["command"]
        assert (cmd["method"], cmd["path"]) == ("GET", "/ctrl-int/1/connect")
        assert seen["claimed_receiver"] == RECEIVER_ID
    assert seen["mailbox_receipts"] == seen["invitation_callbacks"] == int(start)
    return dict(
        cafe_normalized=normalized_sdp(bt["cafe_request_hex"]) if start else None,
        rfcomm_channel=bt["rfcomm_channel"],
        old_and_current_tcp=results,
        method_and_path=[cmd["method"], cmd["path"]] if start else None,
        http=control["http_status"],
        receipts=seen["mailbox_receipts"],
        callbacks=seen["invitation_callbacks"],
    )


def trial(version, phone, mode, history, query):
    proxy = proxy227.Visit(version, _Machine(DEFAULT_ROOT, version))
    events = {
        "available_before_search": (("create", "up"), ()),
        "available_before_dial": ((), ("create", "up")),
        "missing": ((), ()),
        "created_offline": ((), ("create",)),
    }
    earlier, later = events[history]
    for step in earlier:
        proxy.step(step)
    route = search_source(version, mode)
    # 跨进程的搜索派发和服务上线分别作为输入；两者之间不假定因果关系。
    for step in later:
        proxy.step(step)
    machine = _Machine(DEFAULT_ROOT, version)
    record = teardown(machine, DEFAULT_ROOT, version, "clean")["initial"]
    machine.proxy_dial = lambda _: proxy227.dial(
        machine,
        {"proxy_table": proxy.proxies, "target_device_instance": proxy227.TARGET},
    )
    trigger = route["trigger"]
    decision = (
        _attempt(
            machine,
            {"initial_record": record, "proxy": True},
            trigger,
            len(machine.steps),
        )
        if trigger
        else None
    )
    want = (
        "no-target"
        if not trigger
        else {"missing": "missing-proxy", "created_offline": "proxy-unavailable"}.get(
            history, "dial-requested"
        )
    )
    actual = decision["outcome"] if decision else "no-target"
    assert want == actual, (actual, want)
    report = dict(
        source=route["source"],
        proxy_history=history,
        before_search=earlier,
        before_dial=later,
        proxy_events=[x["result"] for x in proxy.events],
        result=actual,
        phone=project(version, phone, actual == "dial-requested", query),
    )
    return route, report


def pending_dial(version, phone, query, case):
    """此前已经选定目标且提交给 CAPI；通过原请求的闭包重新进入 connect。"""
    proxy = proxy227.Visit(version, _Machine(DEFAULT_ROOT, version))
    if case != "initially_missing":
        proxy.step("create")
    machine = _Machine(DEFAULT_ROOT, version)
    record = teardown(machine, DEFAULT_ROOT, version, "clean")["initial"]

    def snapshot():
        return {"proxy_table": proxy.proxies, "target_device_instance": proxy227.TARGET}

    timer = {}

    def tick(elapsed, current):
        if case == "same_request_becomes_ready" and elapsed == 500:
            proxy.step("up")
        return snapshot()

    def dial(_):
        timer.update(proxy227.unavailable(machine, snapshot(), on_tick=tick))
        return timer["outcome"]

    machine.proxy_dial = dial
    decision = _attempt(
        machine, {"initial_record": record, "proxy": True}, "list", len(machine.steps)
    )
    expected, ticks = {
        "same_request_becomes_ready": ("dial-requested", 1),
        "remains_offline": ("proxy-unavailable-timeout", 10),
        "initially_missing": ("missing-proxy", 0),
    }[case]
    assert decision["outcome"] == expected and timer["scheduled_ms"] == [500] * ticks
    return dict(
        case=case,
        outcome=expected,
        timer=timer,
        phone=project(version, phone, decision["dial_requested"], query),
    )


def main():
    observed = field()
    query = observed["200"]["cafe_hex"]
    for visit in observed.values():
        assert normalized_sdp(visit["cafe_hex"]) == normalized_sdp(query)
    versions = {}
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (
        phone,
        manifest,
    ):
        for v in DIGESTS:
            sources, rows = {}, []
            for mode in ("new_candidate", "queued", "fresh_click", "no_target"):
                for history in (
                    "available_before_search",
                    "available_before_dial",
                    "missing",
                    "created_offline",
                ):
                    route, row = trial(v, phone, mode, history, query)
                    assert sources.setdefault(mode, route) == route
                    rows.append(row)
            positive = [r["phone"] for r in rows if r["result"] == "dial-requested"]
            assert len(positive) == 6 and all(r == positive[0] for r in positive)
            silent = [r["phone"] for r in rows if r["result"] != "dial-requested"]
            assert len(silent) == 10 and all(r == silent[0] for r in silent)
            pending = [
                pending_dial(v, phone, query, s)
                for s in (
                    "same_request_becomes_ready",
                    "remains_offline",
                    "initially_missing",
                )
            ]
            assert pending[0]["phone"] == positive[0] and all(
                r["phone"] == silent[0] for r in pending[1:]
            )
            versions[v] = dict(sources=sources, rows=rows, existing_dial=pending)
    a, b = versions.values()
    assert a["rows"] == b["rows"]
    result = dict(
        firmware=DIGESTS,
        class_sha256=manifest["class_sha256"],
        field=observed,
        versions=versions,
        tested_signature="定向 SDP（仅归一 TID）、频道25、旧端口遭拒、当前端口 GET/200、一次回调及收据",
        limits=[
            "车端取消、候选、派发和代理属于不同服务片段，按返回值桥接，不代表整车调度。",
            "旧请求在打开搜索前于非 Idle（夹具 CarPlayConnection）入队，过渡至搜索独立提供。搜索中没有再点。普通 Idle 下早期点击未证明会留下该排项。",
            "台架假定 25 可达、有效配件和 Wi-Fi 条件，并独立投递旧端口失败回调及刷新解析。",
            "回环拒绝是操作系统结果；实车 RST、SYN、间隔和目标端口以原始 Wi-Fi 抓包为准。",
            "V15 与 204 未在此对照重演 200 的旧端口重试，三者共同部分是定向 SDP、25 和邀请。",
            "16 项来源与代理交叉截至首次检查。另 3 项定时回放跟踪同一请求等待代理上线、持续离线或对象缺失的结果。",
        ],
    )
    dest = LAB / "out/229/b.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"{len(versions)} 个版本，各 {len(a['rows'])} 项来源与代理交叉、3 项已发起请求定时回调；{dest}"
    )


if __name__ == "__main__":
    main()
