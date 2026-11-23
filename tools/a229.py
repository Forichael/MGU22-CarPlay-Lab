"""用两版固件和原始手机记录检验结束回调的时点、身份和手动分支。"""

# ruff: noqa: E402
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))

from mgu_lab import lifecycle
from mgu_lab.choice223 import attempt
from mgu_lab.firmware import (
    DEFAULT_ROOT,
    DEVICE_ID,
    DIGESTS,
    RAM,
    RECORD,
    ROLE,
    SP,
    _Machine,
)
from mgu_lab.phone import production_phone
from mgu_lab.projection import session_report
from tools.replay_teardown_delivery import delivery, lookup
from tools.run_connections224 import deliver


def need(test, message):
    if not test:
        raise ValueError(message)


def manual_order(version, order, phone):
    """两个有效设备的报告经同一手动处理器，保留 lastID 和手动标志到返车。"""
    m = _Machine(DEFAULT_ROOT, version)
    lifecycle.connected_record(m)
    initial = lifecycle.snapshot(m)
    lifecycle.prepare_manual(m)
    m.cleanup(manual=True)
    lifecycle.clear_capability(m, 5, RECORD)
    original = m.read(lifecycle.HANDLER + 0x40, 2)
    need(original == DEVICE_ID, "手动目标不匹配")
    other = RAM + 0x11800
    m.put(other + 8, 43, 2)
    rows = []
    for ident in order:
        start = len(m.steps)
        args = session_report(DEFAULT_ROOT, version, ident, ident == original)[
            "proxy_arguments"
        ]
        need(args["id"] == ident and args["role"] == 2, "报告设备或角色不匹配")
        if ident == original:
            branch = lifecycle.finish_projection(m, "CarPlayConnection", args)
        else:
            # 第二设备已存在且其状态通知已获调度；仅执行经过同一手动消费入口的有效记录。
            # 普通收尾在另一设备上的后续副作用未建模，因此 43 只作为首条干扰通知。
            need(not rows, "只测另一设备首先抵达的干扰")
            m.put(ROLE + 8, args["role"], 1)
            route = delivery(m, False, ident, 0, 0)
            need(route == "direct" and lookup(m, ident, 43), "替代记录未命中")
            m.put(SP + 0x58, lifecycle.HANDLER)
            m.put(SP + 0x50, other)
            m.put(SP + 0x4F, 0, 1)
            valid = m.address(0x10EFEEC, 0x10C4B78)
            accept = m.address(0x10F0708, 0x10C5394)
            need(
                m.run(
                    "connStatusCarPlay.validIdAndCancel",
                    valid,
                    accept,
                    m.address(0x10F19E4, 0x10C675C),
                )
                == accept,
                "另一记录未通过有效性判断",
            )
            need(lifecycle.manual_done(m, other), "手动标志未消费")
            branch = "write-last-id"
        rows.append(
            dict(
                report=args,
                branch=branch,
                after=lifecycle.snapshot(m),
                manual_target=m.read(lifecycle.HANDLER + 0x40, 2),
                native=m.steps[start:],
            )
        )
    first = rows[0]["after"]
    need(
        first["last_id"] == order[0] and not first["manual_pending"],
        "没有按首个有效记录写入",
    )
    visits = []
    for trigger in ("auto", "list"):
        decision = attempt(m, trigger, initial)
        result = deliver(version, decision, "ready", phone)
        visits.append(dict(trigger=trigger, result=result))
        if result["ok"]:
            break
    need(
        visits[-1]["trigger"] == ("auto" if order[0] == original else "list")
        and visits[-1]["result"]["ok"],
        f"手动回调顺序对照失败 {order} {visits} {[(r['branch'], r['after']) for r in rows]}",
    )
    return dict(requested_id=original, reports=rows, visits=visits)


def direct_order(version, when, projection_id, phone):
    """隔离报告是否关联返车记录、与两次尝试的相对顺序。"""
    m = _Machine(DEFAULT_ROOT, version)
    lifecycle.connected_record(m)
    initial = lifecycle.snapshot(m)
    lifecycle.clear_capability(m, 5, RECORD)
    args = session_report(DEFAULT_ROOT, version, projection_id, False)[
        "proxy_arguments"
    ]
    need(args["result"] == 3, "普通结束报告非结果3")
    rows = []
    visits = []
    for step in {
        "before_auto": ("end", "auto", "list"),
        "before_click": ("auto", "end", "list"),
        "after_click": ("auto", "list", "end"),
    }[when]:
        if step == "end":
            if projection_id == DEVICE_ID:
                branch = lifecycle.finish_projection(m, "CarPlayConnection", args)
            else:
                # 单记录夹具：报告里的旧号已从表移除；与手动干扰例中仍存在的 43 不同。
                need(delivery(m, False, projection_id, 0, 0) == "direct", "结束未直达")
                need(not lookup(m, projection_id, DEVICE_ID), "旧号错误命中新记录")
                branch = "record-missing"
            rows.append(dict(report=args, branch=branch, after=lifecycle.snapshot(m)))
        elif not any(item["result"]["ok"] for item in visits):
            result = deliver(version, attempt(m, step, initial), "ready", phone)
            visits.append(dict(trigger=step, result=result))
    outcome = next((item["trigger"] for item in visits if item["result"]["ok"]), "none")
    expected = {"before_auto": "auto", "before_click": "list", "after_click": "none"}[
        when
    ]
    need(
        outcome == (expected if projection_id == DEVICE_ID else "none"),
        "到达时点或目标对照失败",
    )
    return dict(
        when=when,
        projection_id=projection_id,
        rows=rows,
        visits=visits,
        outcome=outcome,
    )


def read_field():
    field = json.loads((LAB / "out/225/field.json").read_text(encoding="utf-8"))
    raw_root = LAB.parent / "docs"
    specs = {
        "app15": [
            (9953, "对端 EOF"),
            (9968, "跳过 TEARDOWN"),
            (11120, "对端 EOF"),
            (11131, "跳过 TEARDOWN"),
            (12309, "对端 EOF"),
            (12321, "跳过 TEARDOWN"),
            (10722, "receive receipt="),
            (11912, "receive receipt="),
        ],
        "app204": [
            (1756, "disableBluetooth request"),
            (1761, "disableBluetooth response"),
            (1840, "对端 EOF"),
            (1858, "跳过 TEARDOWN"),
        ],
        "ios14": [
            (76187, "Unregistering streamType MainScreen"),
            (76486, "Registering streamType MainScreen"),
            (76626, "Receiver disconnected"),
            (76982, "Final teardown"),
            (106509, "command 'connect'"),
        ],
    }
    anchors = {}
    for source, checks in specs.items():
        marks = dict(checks)
        hits = []
        with (raw_root / field["sources"][source]["file"]).open("rb") as handle:
            for num, line in enumerate(handle, 1):
                if num in marks:
                    token = marks[num]
                    need(token.encode() in line, f"{source}:{num} 证据锚点发生变化")
                    timing = (
                        dict(time_ns=json.loads(line)["time"])
                        if source == "ios14"
                        else dict(local=line[:12].decode("ascii"))
                    )
                    hits.append(dict(line=num, token=token, **timing))
                    if len(hits) == len(marks):
                        break
        need(len(hits) == len(marks), "归档窗口不完整")
        anchors[source] = dict(file=field["sources"][source]["file"], anchors=hits)
    visit_names = (
        "v15_near_return",
        "v15_manual_return",
        "v15_lock",
        "v204_return",
        "iphone14_return",
    )
    windows = {
        key: {
            k: field["windows"][key][k]
            for k in ("operation", "ending", "reported_outcome", "counts")
        }
        for key in visit_names
    }
    return dict(
        raw=anchors,
        prior_packet_windows=windows,
        source_index="out/225/field.json",
        unobserved=[
            "车内结束通知接收时戳",
            "建立连接请求的车内16位设备号",
            "手动待办标志",
            "蓝牙实例到设备管理记录的映射",
        ],
    )


def main():
    field = read_field()
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (
        phone,
        manifest,
    ):
        versions = {}
        for version in DIGESTS:
            versions[version] = dict(
                direct=[
                    direct_order(version, when, ident, phone)
                    for ident in (42, 43)
                    for when in ("before_auto", "before_click", "after_click")
                ],
                manual=[
                    manual_order(version, order, phone) for order in ((42,), (43, 42))
                ],
            )
    output = LAB / "out/229/a.json"
    output.parent.mkdir(exist_ok=True, parents=True)
    result = dict(
        field=field,
        firmware=DIGESTS,
        phone=manifest,
        versions=versions,
        limits=[
            "设备号与两个独立会话的报告抵达顺序为夹具；未实测 204 的车内设备表。",
            "简化记录容器和底层回调，手动干扰从有效记录到手动标志的原生分支。"
            "未回放另一个设备全部连接流程或进程间队列。",
            "两组均先将42的能力5记断。直接结束独立改变普通结束报告的ID和到达时点。网络结果到215收到一次邀请。",
        ],
    )
    output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    for version, batch in versions.items():
        print(
            version,
            [r["outcome"] for r in batch["direct"]],
            [r["visits"][-1]["trigger"] for r in batch["manual"]],
        )


if __name__ == "__main__":
    main()
