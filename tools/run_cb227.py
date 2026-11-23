"""对同一个合成已配对设备连续执行自动尝试、网络及蓝牙回执、首次列表。"""

# ruff: noqa: E402
from dataclasses import dataclass, asdict
from pathlib import Path
import json
import sys

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab import carrier227, command227, exit227, gap227, proxy227, service227
from mgu_lab.choice223 import attempt, teardown
from mgu_lab.control import PHONE_BT_KEY, RECEIVER_ID, exercise_control
from mgu_lab.firmware import DEFAULT_ROOT, DIGESTS, SEQUENCER, _Machine
from mgu_lab.phone import production_phone

OUT = LAB / "out/227"
ONLINE = ("create", "up")


@dataclass(frozen=True)
class Case:
    name: str
    mode: str = "failed"
    initial: tuple = ONLINE
    before_click: tuple = ()
    # 现场不可见的车内条件单列。各项可以独立改变。
    marked: bool = False
    valid_gap_id: bool = True
    valid_command_id: bool = True
    bt_connecting: bool = True
    remaining_roles: bool = False
    fire_timer: bool = False
    retry_budget: int = 0
    gate: str = "clear"
    expected: str = "sequence-active"


CASES = [
    Case("自动成功对照", "ready", expected="auto"),
    Case("已申请尚无完成", "pending"),
    Case("控制器失败_回执门槛零"),
    Case("GAP超时_回执门槛零", "timeout"),
    Case("控制器失败_交付上层", marked=True, expected="dial-requested"),
    Case("GAP超时_交付上层", "timeout", marked=True, expected="dial-requested"),
    Case("不匹配GAP事务", marked=True, valid_gap_id=False),
    Case("CAPI回调号已失效", marked=True, valid_command_id=False),
    Case("蓝牙后端已离开连接态", marked=True, bt_connecting=False),
    Case("失败后固件选择继续重试", marked=True, retry_budget=1),
    Case("仍有角色待办_首次点击先到", marked=True, remaining_roles=True),
    Case(
        "仍有角色待办_已登记定时任务先到",
        marked=True,
        remaining_roles=True,
        fire_timer=True,
        expected="dial-requested",
    ),
    Case(
        "旧任务已结束_同名代理恢复后旧销毁到达",
        marked=True,
        before_click=("down", "up", "run-destroy"),
        expected="missing-proxy",
    ),
    Case(
        "旧任务已结束_销毁后重新建立同名代理",
        marked=True,
        before_click=("down", "run-destroy", "create", "up"),
        expected="dial-requested",
    ),
    Case(
        "旧任务已结束_代理已建远端未就绪",
        marked=True,
        before_click=("down", "run-destroy", "create"),
        expected="proxy-unavailable",
    ),
    Case("缺代理_回调处理后仍无代理", initial=(), expected="missing-proxy"),
    Case(
        "缺代理_回调处理后创建并上线",
        initial=(),
        before_click=ONLINE,
        expected="dial-requested",
    ),
    Case(
        "记录残留同名_枚举仍缺代理",
        initial=("old-record",),
        before_click=("create",),
        expected="missing-proxy",
    ),
    Case(
        "缺代理_恢复早于剩余任务结束",
        initial=(),
        before_click=ONLINE,
        remaining_roles=True,
    ),
    Case(
        "缺代理_剩余任务结束后且代理恢复",
        initial=(),
        before_click=ONLINE,
        remaining_roles=True,
        fire_timer=True,
        expected="dial-requested",
    ),
    Case("搜索仍进行_立即错误处理后首点", gate="discovery", expected="dial-requested"),
    Case(
        "在场查询仍进行_立即错误处理后首点", gate="presence", expected="dial-requested"
    ),
]


def phone_receipt(v, bt, phone):
    iap = phone.bluetooth(True) if bt and bt["rfcomm_channel"] else None
    port = phone.open()
    try:
        ctl = exercise_control(
            DEFAULT_ROOT,
            v,
            dial_requested=bool(iap and iap["wifi_credentials_received"]),
            target_bt_key=PHONE_BT_KEY,
            phone_port=port,
        )
    finally:
        receipt = phone.finish()
    ok = (
        ctl["http_status"] == 200
        and receipt["mailbox_receipts"] == 1
        and receipt["invitation_callbacks"] == 1
        and receipt["claimed_receiver"] == RECEIVER_ID
    )
    if ok != bool(iap) or (not ok and receipt["tcp_accepted"]):
        raise ValueError((v, ctl, receipt))
    return {
        "cafe": bool(bt and bt["cafe_request_hex"]),
        "http": ctl["http_status"],
        "receipts": receipt["mailbox_receipts"],
        "ok": ok,
    }


def replay(version, case, lower, gates, phone):
    m = _Machine(DEFAULT_ROOT, version)
    record = teardown(m, DEFAULT_ROOT, version, "clean")["initial"]
    p = proxy227.Visit(version, _Machine(DEFAULT_ROOT, version))

    def dial(_):
        return proxy227.dial(
            m, {"proxy_table": p.proxies, "target_device_instance": proxy227.TARGET}
        )

    m.proxy_dial = dial

    def request(trigger):
        start = attempt(m, trigger, record)
        return {
            **{
                key: start[key]
                for key in ("candidate_id", "target_id", "outcome", "dial_requested")
            },
            "active_id": m.read(SEQUENCER + 0xCA, 2),
        }

    for event in case.initial:
        p.step(event)
    auto = request("auto")
    if auto["target_id"] != 42:
        raise ValueError(("自动未选到固定候选", auto))
    saved = exit227.capture(m)
    code = source = gap = command = None
    bt = None
    if auto["outcome"] == "missing-proxy":
        code, source = 2, "missing-proxy"
    elif auto["dial_requested"]:
        error = gates[case.gate]["error"]
        if error is None:
            bt = lower[case.mode]
            message = bt["gap_bridge"]["gap_response"]
            if message:
                fields = message["fields"]
                gap = gap227.decode(
                    version,
                    fields["error"],
                    child=301 if case.valid_gap_id else 302,
                    fields=fields,
                    marked=case.marked,
                )
                error = gap["callback_error"]
        if error is not None:
            manager = command227.Pending(version)
            manager.seed(100)
            command = manager.complete(
                100 if case.valid_command_id else 99,
                error,
                retry_budget=case.retry_budget,
            )
            code, source = command["callback_result"], "backend"
    else:
        raise ValueError(auto)
    auto.update(phone_receipt(version, bt, phone))
    events = []
    if code is not None:
        events.append(
            exit227.apply(
                m,
                "iap-result",
                result=code,
                callback=saved["callback"],
                source=source,
                pending=case.remaining_roles,
                bt_connecting=case.bt_connecting,
            )
        )
    if case.fire_timer:
        if not events or events[-1]["outcome"] != "timer-armed":
            raise ValueError("定时器未由本次事件登记")
        events.append(exit227.apply(m, "timer-task"))
    for event in case.before_click:
        p.step(event)
    click = None
    if not auto["ok"]:
        click = request("list")
        # 首次点击后的蓝牙、控制端口和手机均取同一个阳性对照，隔离前序状态。
        click.update(
            phone_receipt(
                version, lower["ready"] if click["dial_requested"] else None, phone
            )
        )
    outcome = click["outcome"] if click else "auto"
    if outcome != case.expected or (
        click and click["ok"] != (outcome == "dial-requested")
    ):
        raise ValueError((case, auto, events, click))
    return {
        "input": asdict(case),
        "auto": auto,
        "low_level_requests": len(bt["data_link_requests"]) if bt else 0,
        "gap": gap,
        "command": command,
        "callbacks": [
            {k: x[k] for k in ("event", "active_before", "outcome", "active_after")}
            for x in events
        ],
        "active_before_click": events[-1]["active_after"]
        if events
        else auto["active_id"],
        "proxy_events": [x["result"] for x in p.events],
        "first_click": click,
    }


def duplicate_after_next_click(version, lower, proxy, phone):
    """原命令应答已被消费，下一轮再收同一旧应答。两轮在同一台设备上进行。"""
    m = _Machine(DEFAULT_ROOT, version)
    initial = teardown(m, DEFAULT_ROOT, version, "clean")["initial"]
    m.proxy_dial = lambda _: proxy227.dial(m, proxy)
    if not attempt(m, "auto", initial)["dial_requested"]:
        raise AssertionError("旧请求未发起")
    first = exit227.capture(m)
    fields = lower["failed"]["gap_bridge"]["gap_response"]["fields"]
    error = gap227.decode(version, fields["error"], fields=fields, marked=True)[
        "callback_error"
    ]
    pending = command227.Pending(version)
    pending.seed(77)
    old = pending.complete(77, error)
    cleared = exit227.apply(
        m,
        "iap-result",
        callback=first["callback"],
        result=old["callback_result"],
        source="backend",
    )
    if cleared["active_after"] or not attempt(m, "list", initial)["dial_requested"]:
        raise AssertionError("首次列表未建立新任务")
    exit227.capture(m)
    pending.seed(78)
    late = pending.complete(77, error)
    if (
        late["accepted_id"]
        or late["remaining"] != 1
        or m.read(SEQUENCER + 0xCA, 2) != 42
    ):
        raise AssertionError("迟到报文串入当前命令")
    current = pending.complete(78, 0)
    if not current["accepted_id"] or current["remaining"]:
        raise AssertionError("有效当前应答未被消费")
    return {
        "old": old,
        "late": late,
        "current": current,
        "active_after_late": m.read(SEQUENCER + 0xCA, 2),
        "current_link": phone_receipt(version, lower["ready"], phone),
    }


def delayed_proxy(version, lower, proxies, phone):
    results = {}
    for name, budgets, at_tick, before_click in (
        ("额度内恢复自动连接", 500, "target_available", "target_available"),
        ("等待额度耗尽后首点恢复", 500, "created_no_status", "target_available"),
        ("等待期间同名代理已销毁", 500, "destroyed", "destroyed"),
        ("无等待额度首点才恢复", 0, "created_no_status", "target_available"),
    ):
        dm = _Machine(DEFAULT_ROOT, version)
        record = teardown(dm, DEFAULT_ROOT, version, "clean")["initial"]
        dm.proxy_dial = lambda _: proxy227.dial(dm, proxies["created_no_status"])
        first = attempt(dm, "auto", record)
        if first["outcome"] != "proxy-unavailable":
            raise ValueError(first)
        saved = exit227.capture(dm)
        # 定时任务夹具使用独立的原生 CAPI 对象及分配器，通过同轮回调值交回
        # 上面的序列器；其活动设备号和闭包在两次用户操作间始终保留。
        api = _Machine(DEFAULT_ROOT, version)
        decision = proxy227.unavailable(
            api,
            proxies["created_no_status"],
            budgets,
            on_tick=lambda tick, previous: proxies[at_tick],
        )
        auto = phone_receipt(
            version,
            lower["ready"] if decision["outcome"] == "dial-requested" else None,
            phone,
        )
        click = None
        if not auto["ok"]:
            if decision["callback_result"] != 2:
                raise ValueError(decision)
            transition = exit227.apply(
                dm, "iap-result", callback=saved["callback"], result=2, source="backend"
            )
            if transition["active_after"] != 0:
                raise ValueError(transition)
            dm.proxy_dial = lambda _: proxy227.dial(dm, proxies[before_click])
            next_request = attempt(dm, "list", record)
            click = phone_receipt(
                version,
                lower["ready"] if next_request["dial_requested"] else None,
                phone,
            )
        if auto["ok"] != (at_tick == "target_available") or (
            click and click["ok"] != (before_click == "target_available")
        ):
            raise ValueError((name, auto, click))
        results[name] = {
            "scheduled_ms": decision["scheduled_ms"],
            "auto_outcome": decision["outcome"],
            "auto": auto,
            "first_click": click,
        }
    return results


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    versions = {}
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (
        phone,
        manifest,
    ):
        for v in DIGESTS:
            lower = carrier227.cases(DEFAULT_ROOT, v)
            gates = service227.cases(v)
            rows = [replay(v, c, lower, gates, phone) for c in CASES]
            proxies = proxy227.cases(v)
            positive = gap227.decode(v, "BSS_GAP_ERROR_NONE")
            if positive["callback_error"] != 0 or positive["service_status_writes"] != [
                "connected"
            ]:
                raise ValueError(("同一 Genivi 接收入口阳性对照失败", positive))
            versions[v] = {
                "visits": rows,
                "service_gate": gates,
                "callback_tokens": command227.cases(v),
                "gap_success_control": positive,
                "duplicate_after_next_click": duplicate_after_next_click(
                    v, lower, proxies["target_available"], phone
                ),
                "delayed_proxy": delayed_proxy(v, lower, proxies, phone),
                "proxy_cases": {k: t["dial_result"] for k, t in proxies.items()},
            }

    def comparable(value):
        return [
            {
                k: r[k]
                for k in (
                    "auto",
                    "callbacks",
                    "low_level_requests",
                    "proxy_events",
                    "first_click",
                    "command",
                )
            }
            | {"gap_outcome": r["gap"]["end"] if r["gap"] else None}
            for r in value["visits"]
        ]

    left, right = versions.values()
    if comparable(left) != comparable(right):
        raise ValueError("两版关键行为不同，请检查逐项结果")
    for key in (
        "callback_tokens",
        "duplicate_after_next_click",
        "proxy_cases",
        "delayed_proxy",
    ):
        if left[key] != right[key]:
            raise ValueError(("两版交付结果不同", key))
    out = {
        "firmware_sha256": DIGESTS,
        "phone_classes": manifest["class_sha256"],
        "versions": versions,
    }
    (OUT / "visits.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    summary = {
        "firmware_sha256": DIGESTS,
        "compared_equal": True,
        "scope": "固定已选中候选；实车记录无法读取设备管理器活动号与事务状态。",
        "versions": {},
    }
    for version, result in versions.items():
        summary["versions"][version] = {
            "visits": [
                {
                    "case": row["input"]["name"],
                    "auto": row["auto"]["ok"],
                    "link_requests": row["low_level_requests"],
                    "genivi_end": row["gap"]["end"] if row["gap"] else None,
                    "active_before_first_click": row["active_before_click"]
                    if row["first_click"]
                    else None,
                    "first_click": row["first_click"],
                }
                for row in result["visits"]
            ],
            "delayed_proxy": result["delayed_proxy"],
            "duplicate": result["duplicate_after_next_click"],
            "gap_success_control": result["gap_success_control"],
        }
    (OUT / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        "每版",
        len(CASES),
        "项主回放，另有 4 项代理延时、1 项跨轮重复应答；自动与首点分别核验",
    )


if __name__ == "__main__":
    main()
