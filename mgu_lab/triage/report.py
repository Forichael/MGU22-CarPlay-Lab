"""UTF-8 JSON and concise, evidence-linked Markdown rendering."""

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .analyzer import SOURCE_NAMES, STAGES


def json_text(report):
    return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def _refs(evidence, limit=6):
    listed = []
    for point in evidence[:limit]:
        index = f"f{point['frame']}" if "frame" in point else f"L{point['line']}"
        path = point["file"].replace("|", r"\|").replace("`", "'")
        listed.append(f"`{path}` {index}")
    if len(evidence) > limit:
        listed.append(f"另 {len(evidence) - limit} 处见 JSON")
    return "、".join(listed) or "—"


def _cell(value):
    return str(value).replace("|", r"\|").replace("\n", " ")


def _stage(value):
    return STAGES.get(value, "未知")


def _time(value):
    return (datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="milliseconds")
            if value is not None else "未知")


def markdown(report):
    diff = report["first_divergence"]
    lines = [
        "# CarPlay 协议质检",
        "",
        f"输入 `{_cell(report['target'])}`，分析窗口 `{report['focus_window']}`。",
        "",
        f"最后确认阶段 **{_stage(report['last_passed_stage'])}**。{diff['observation']}。",
        "",
        "## 第一分叉",
        "",
        "| 阶段 | 状态 | 可复核观测 | 原件 |",
        "| --- | --- | --- | --- |",
        f"| {_stage(diff['stage'])} | `{diff['status']}` | {_cell(diff['observation'])} | {_refs(diff['evidence'])} |",
    ]
    if diff.get("reason"):
        lines.extend(("", diff["reason"] + "。"))
    if baseline := report.get("baseline"):
        lines.extend(("", f"基准 `{_cell(baseline['source'])}` 的窗口 `{baseline['baseline_window']}` 最后确认到"
                      f" **{_stage(baseline['baseline_last_passed_stage'])}**。{baseline['baseline_observation']}。",
                      "", f"基准证据 {_refs(baseline['baseline_evidence'])}。"))
        delta = diff.get("baseline_difference", {})
        if "target_observed_syn_count" in delta:
            target = delta["target_observed_syn_count"]
            prior = delta["baseline_observed_syn_count"]
            lines.extend(("", f"控制 SYN 可见计数为本轮 {target if target is not None else '未知'}，"
                          f"基准 {prior if prior is not None else '未知'}。"))
    lines.extend(("", "## 采集覆盖", "", "| 路径 | 状态 | 文件数 | 告警 |", "| --- | --- | ---: | --- |"))
    for kind, item in report["coverage"].items():
        warnings = "、".join(item["warnings"][:3]) if item["warnings"] else "—"
        lines.append(f"| {SOURCE_NAMES[kind]} | `{item['status']}` | {len(item['files'])} | {_cell(warnings)} |")
    for kind in ("pcap", "hci"):
        item = report["coverage"][kind]
        if item["files"]:
            lines.extend(("", f"{SOURCE_NAMES[kind]} 跨文件重复 {item['duplicate_count']} 帧，"
                          f"相邻分卷首尾无帧区间 {len(item['gaps'])} 处。"))
    lines.extend(("", "## 操作窗口", "", "| 窗口 | 区间（UTC） | 公告端口 | 可见 SYN | 证据状态 |",
                  "| --- | --- | --- | ---: | --- |"))
    for window in report["windows"]:
        ports = "、".join(f"{port}（{label}）" for port, label in sorted({
            (item["port"], "本轮" if item["role"] == "new" else "旧口") for item in window["port_observations"]
        })) or "—"
        syn = window["observed_syn_count"]
        lines.append(f"| {window['id']} | {_time(window['start_epoch'])} → {_time(window['end_epoch'])} | "
                     f"{ports} | {syn if syn is not None else '未知'} | `{window['status']}` |")
        if window["boundary_reason"]:
            lines.append(f"| ↳ 边界 | {_cell(window['boundary_reason'])} | — | — | `unknown` |")
    hci = report["clock_alignment"]["hci_to_app"]
    if hci:
        lines.extend(("", "## HCI 校时", ""))
        for name, fit in hci.items():
            detail = (f"修正 {fit['offset_seconds']:+.6f} 秒，最大残差 {fit['residual_ms']:.3f} ms，"
                      f"{len(fit['anchors'])} 个锚点，可信度 `{fit['confidence']}`"
                      if fit["status"] == "aligned" else fit["reason"])
            lines.append(f"- `{_cell(name)}` · {detail}。")
    loopback = {}
    for event in report["timeline"]:
        if event["kind"] == "carlife_loopback":
            loopback.setdefault((event["port"], event["tcp_event"]), event)
    if loopback:
        lines.extend(("", "## CarLife 回环", ""))
        for port in sorted({key[0] for key in loopback}):
            locations = [e for (candidate, _), e in loopback.items() if candidate == port]
            flags = "、".join(sorted({e["tcp_event"].removeprefix("tcp_").upper() for e in locations}))
            lines.append(f"- `127.0.0.1:{port}` 可见 {flags}，{_refs(locations)}。")
    lines.extend(("", "## 待补证据", ""))
    if report["missing_evidence"]:
        lines.extend(f"- {reason}。" for reason in report["missing_evidence"])
        if any("单播" in reason or "截断" in reason for reason in report["missing_evidence"]):
            lines.extend(("", "复测时从操作前开始保留同一车载接口的双向单播，并分别标记自动等待和首次点列表。"))
    else:
        lines.append("本轮覆盖审计未发现待补项。")
    return "\n".join(lines) + "\n"


def write_report(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent,
                                     prefix=".triage-", delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(content)
            file.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
