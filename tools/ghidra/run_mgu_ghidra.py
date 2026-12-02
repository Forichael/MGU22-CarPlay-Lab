"""Import pinned MGU22 ELF files in headless Ghidra and compare the exports."""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from uuid import uuid4


TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parents[1]
TARGETS = TOOLS / "targets.json"
FIRMWARE_ROOT = ROOT.parent / "carplay-research/firmware-analysis/20261120-psdz-ivi"
OUT = ROOT / "out/ghidra"
PROJECTS = Path("/var/cache/ghidra-mgu22")
ANALYZE_HEADLESS = "/opt/ghidra/support/analyzeHeadless"
SCRIPT = "ExportProtocolDecomp.java"
MARKER = "EXPORT_PROTOCOL_DECOMP_OK"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def is_va(value):
    return isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]+", value) is not None


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def load_targets(path):
    profile = json.loads(path.read_text(encoding="utf-8"))
    require(profile.get("schema_version") == 1, f"{path} schema_version 必须为 1")
    versions = profile["versions"]
    require(isinstance(versions, list) and len(versions) == 2 and len(set(versions)) == 2
            and all(re.fullmatch(r"\d{3}_\d{3}_\d{3}", value) for value in versions),
            f"{path} 需要两版固件号")
    require(isinstance(profile["elfs"], dict) and profile["elfs"], f"{path} 缺少 ELF")
    for name, spec in profile["elfs"].items():
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name) is not None,
                f"非法 ELF 文件名 {name}")
        require(spec["directory"] in {"elf", "elf-net"}, f"{name} 的目录必须是 elf 或 elf-net")
        require(set(spec["sha256"]) == set(versions)
                and all(is_digest(digest) for digest in spec["sha256"].values()),
                f"{name} 缺少两版合法 SHA-256")
        ids = set()
        require(isinstance(spec["targets"], list) and spec["targets"], f"{name} 缺少目标")
        for target in spec["targets"]:
            key = target["id"]
            label = f"{name}/{key}"
            require(isinstance(key, str) and key and key not in ids, f"{label} 目标 ID 为空或重复")
            ids.add(key)
            require(target["stack"] in {"wifi", "mdns", "projection"}, f"{label} 未指定协议栈")
            anchors = target.get("anchors", {})
            require(isinstance(anchors, dict), f"{label} 的 anchors 必须是对象")
            for anchor, by_version in anchors.items():
                require(set(by_version) == set(versions), f"{label}/{anchor} 缺少对应版本地址")
                for version, site in by_version.items():
                    if isinstance(site, str):
                        require(is_va(site) and int(site, 16) % 4 == 0,
                                f"{label}/{anchor}/{version} 需要对齐的 AArch64 地址")
                        continue
                    require(all(is_va(site[field]) for field in ("va", "entry_va", "end_va")),
                            f"{label}/{anchor}/{version} 地址须为十六进制字符串")
                    start, va, end = (int(site[field], 16) for field in ("entry_va", "va", "end_va"))
                    require(start <= va < end and start % 4 == va % 4 == end % 4 == 0,
                            f"{label}/{anchor}/{version} 无法落在 AArch64 函数范围内")
            for field in ("symbols", "strings"):
                values = target.get(field, [])
                require(isinstance(values, list) and all(isinstance(value, str) and value.strip()
                        for value in values) and len(values) == len(set(values)),
                        f"{label}/{field} 需要非空且互异的子串")
            require(anchors or target.get("symbols") or target.get("strings"), f"{label} 缺少选择条件")
    return profile


def file_sha256(path):
    digest = sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verified_digest(path, expected):
    actual = file_sha256(path)
    require(actual == expected, f"{path} 的 SHA-256 为 {actual}，预期为 {expected}")
    return actual


def headless_command(projects, project, source, output, targets, version, log, scriptlog, *, mode):
    command = [ANALYZE_HEADLESS, str(projects), project]
    if mode == "process":
        command += ["-process", source.name, "-noanalysis", "-readOnly"]
    else:
        command += ["-import", str(source), "-analysisTimeoutPerFile", "180",
                    "-preScript", SCRIPT, "configure"]
    return command + [
        "-scriptPath", str(TOOLS), "-log", str(log), "-scriptlog", str(scriptlog),
        "-postScript", SCRIPT, "export", str(output), str(targets), version, source.name, mode,
    ]


def read_export(path, version, name, spec):
    export = json.loads(path.read_text(encoding="utf-8"))
    require(export["schema_version"] == 1 and export["version"] == version
            and export["elf"] == name and export["sha256"] == spec["sha256"][version],
            f"{path} 的导出版本、ELF 或 SHA-256 不匹配")
    require(re.fullmatch(r"12\.2(?:\.\d+)?", export["ghidra_version"]) is not None,
            f"{path} 来自 Ghidra {export['ghidra_version']}，预期为 12.2")
    require(is_va(export["ghidra_image_base"]) and is_va(export["elf_image_base"])
            and export["analysis_timed_out"] in (True, False, None)
            and type(export["function_count"]) is int and export["function_count"] >= 0,
            f"{path} 的地址基准或分析元数据无效")

    def validate_reference(ref, field):
        require(is_va(ref["from_va"]) and is_va(ref["to_va"]) and isinstance(ref["type"], str)
                and (ref["function_entry_va"] is None or is_va(ref["function_entry_va"])),
                f"{path}/{field} 的字符串交叉引用无效")

    def validate_literal(literal, field):
        require(is_va(literal["va"]) and isinstance(literal["value"], str)
                and literal["source"] in {"defined", "ascii_rodata"}
                and isinstance(literal["references"], list), f"{path}/{field} 的字符串记录无效")
        for ref in literal["references"]:
            validate_reference(ref, field)

    functions = export["functions"]
    require(isinstance(functions, list) and len(functions) <= export["function_count"],
            f"{path} 的函数数量不一致")
    entries = set()
    for function in functions:
        va = function["entry_va"]
        require(is_va(va) and va not in entries and isinstance(function["name"], str)
                and type(function["size"]) is int and function["size"] > 0
                and is_digest(function["body_sha256"]), f"{path}/{va} 的函数字段无效")
        entries.add(va)
        status, code = function["decompile_status"], function["decompiled_c"]
        require((status == "ok" and isinstance(code, str) and code.strip())
                or (status in {"timeout", "error"} and code is None),
                f"{path}/{va} 的伪 C 与反编译状态不一致")
        for field in ("callers", "callees"):
            require(isinstance(function[field], list), f"{path}/{va} 缺少 {field}")
            for call in function[field]:
                require((is_va(call["entry_va"]) or (field == "callees" and call["entry_va"] is None))
                        and (call["name"] is None or isinstance(call["name"], str))
                        and isinstance(call["call_sites"], list) and call["call_sites"]
                        and all(is_va(site) for site in call["call_sites"]),
                        f"{path}/{va} 的 {field} 记录无效")
        require(isinstance(function["strings"], list), f"{path}/{va} 缺少字符串列表")
        for literal in function["strings"]:
            validate_literal(literal, va)

    configured = {target["id"]: target for target in spec["targets"]}
    targets = export["targets"]
    require(isinstance(targets, list) and len(targets) == len(configured)
            and {target["id"] for target in targets} == set(configured), f"{path} 缺少目标结果")
    for target in targets:
        key = target["id"]
        config = configured[key]
        matches = target["function_entries"]
        require(target["stack"] == config["stack"] and isinstance(matches, list)
                and set(matches) <= entries, f"{path}/{key} 的函数命中无效")
        anchors = config.get("anchors", {})
        require(set(target["anchors"]) == set(anchors), f"{path}/{key} 缺少显式地址结果")
        for anchor_id, hit in target["anchors"].items():
            expected = anchors[anchor_id][version]
            expected_va = expected if isinstance(expected, str) else expected["va"]
            expected_entry = None if isinstance(expected, str) else expected["entry_va"]
            entry = hit["entry_va"]
            require(hit["va"] == expected_va and hit["expected_entry_va"] == expected_entry
                    and (entry is None or entry in matches)
                    and (hit["instruction"] is None or isinstance(hit["instruction"], str)),
                    f"{path}/{key}/{anchor_id} 的地址结果无效")
        require(set(target["symbols"]) == set(config.get("symbols", []))
                and set(target["strings"]) == set(config.get("strings", [])),
                f"{path}/{key} 缺少符号或字符串查询结果")
        for hits in target["symbols"].values():
            require(isinstance(hits, list), f"{path}/{key} 的符号命中必须是列表")
            for hit in hits:
                require(hit["entry_va"] in matches and isinstance(hit["matched_names"], list)
                        and hit["matched_names"] and all(isinstance(n, str) for n in hit["matched_names"]),
                        f"{path}/{key} 的符号记录无效")
        for definitions in target["strings"].values():
            require(isinstance(definitions, list), f"{path}/{key} 的字符串命中必须是列表")
            for literal in definitions:
                validate_literal(literal, key)
                require(all(r["function_entry_va"] is None or r["function_entry_va"] in matches
                            for r in literal["references"]), f"{path}/{key} 遗漏了字符串引用函数")
    return export


def export_issues(export):
    decompiled = {fn["entry_va"] for fn in export["functions"] if fn["decompile_status"] == "ok"}
    issues = []
    failures = len(export["functions"]) - len(decompiled)
    if failures:
        issues.append(f"{failures} 个命中函数反编译失败或超时，见导出的 decompile_status 与脚本日志")
    for target in export["targets"]:
        key = target["id"]
        if not decompiled.intersection(target["function_entries"]):
            issues.append(f"{key} 无伪 C")
        for anchor_id, hit in target["anchors"].items():
            if hit["expected_entry_va"] is not None and hit["entry_va"] != hit["expected_entry_va"]:
                issues.append(f"{key}/{anchor_id} {hit['va']} 所属函数为 {hit['entry_va']}，"
                              f"预期入口 {hit['expected_entry_va']}")
            elif hit["entry_va"] not in decompiled or not hit["instruction"]:
                issues.append(f"{key}/{anchor_id} {hit['va']} 缺少指令或伪 C")
    return issues


def run_elf(projects, out, targets, run_id, version, source, spec, digest):
    project = f"mgu22-{version}-{source.name}-{digest[:16]}"
    logs = out / version / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    final = logs.parent / f"{source.name}.json"
    staging = logs / f"{source.name}.{run_id}.export.json"
    mode = "process" if (projects / f"{project}.gpr").is_file() else "import"
    row = {"version": version, "elf": source.name, "source": str(source), "sha256": digest,
           "function_count": None, "selected_function_count": None, "decompiled_function_count": None,
           "export": None, "status": "error", "attempts": []}

    def launch(current_mode):
        prefix = f"{source.name}.{run_id}.{current_mode}"
        log, scriptlog = logs / f"{prefix}.log", logs / f"{prefix}.script.log"
        command = headless_command(projects, project, source, staging, targets, version, log, scriptlog,
                                   mode=current_mode)
        print(f"[{version}] {source.name}: {current_mode}", flush=True)
        console_path = logs / f"{prefix}.console.log"
        attempt = {"mode": current_mode, "exit_code": None, "log": str(log.relative_to(out)),
                   "scriptlog": str(scriptlog.relative_to(out)), "console": str(console_path.relative_to(out))}
        row["attempts"].append(attempt)
        with console_path.open("wb") as console:
            process = subprocess.run(command, stdout=console, stderr=subprocess.STDOUT, check=False)
        attempt["exit_code"] = process.returncode
        return process, log, scriptlog

    try:
        process, log, scriptlog = launch(mode)
        missing = f"Requested project program file(s) not found: {source.name}"
        if mode == "process" and log.is_file() and missing in log.read_text(encoding="utf-8", errors="replace"):
            process, log, scriptlog = launch("import")
        require(process.returncode == 0, f"analyzeHeadless 退出码 {process.returncode}，见 {log}")
        require(scriptlog.is_file() and MARKER in scriptlog.read_text(encoding="utf-8", errors="replace"),
                f"缺少 {MARKER}，见 {scriptlog} 与 {log}")
        export = read_export(staging, version, source.name, spec)
        output_hash = file_sha256(staging)
        staging.replace(final)
        status = export_issues(export)
        row.update(status="partial" if status else "ok", issues=status,
                   export=str(final.relative_to(out)), export_sha256=output_hash,
                   ghidra_version=export["ghidra_version"], analysis_timed_out=export["analysis_timed_out"],
                   function_count=export["function_count"], selected_function_count=len(export["functions"]),
                   decompiled_function_count=sum(f["decompile_status"] == "ok" for f in export["functions"]))
        return row, export
    except (OSError, ValueError, KeyError, TypeError) as error:
        row["issues"] = [str(error)]
        return row, None


def compare_exports(old, new):
    funcs = [{f["entry_va"]: f for f in export["functions"]} for export in (old, new)]
    old_targets = {t["id"]: t for t in old["targets"]}
    targets = {}
    for target in new["targets"]:
        previous = old_targets[target["id"]]
        pair = (previous, target)
        anchors = {}
        for key, hit in target["anchors"].items():
            hits = (previous["anchors"][key], hit)
            functions = [index.get(anchor["entry_va"]) for index, anchor in zip(funcs, hits)]
            comparable = all(fn and anchor["expected_entry_va"] in (None, anchor["entry_va"])
                             and anchor["instruction"] for fn, anchor in zip(functions, hits))
            code_comparable = comparable and all(fn["decompile_status"] == "ok" for fn in functions)
            anchors[key] = {
                "va": [anchor["va"] for anchor in hits],
                "entry_va": [anchor["entry_va"] for anchor in hits],
                "body_sha256_equal": functions[0]["body_sha256"] == functions[1]["body_sha256"]
                if comparable else None,
                "decompiled_c_equal": functions[0]["decompiled_c"] == functions[1]["decompiled_c"]
                if code_comparable else None,
            }
        targets[target["id"]] = {
            "stack": target["stack"], "selected_counts": [len(t["function_entries"]) for t in pair],
            "decompiled_counts": [sum(index[va]["decompile_status"] == "ok" for va in t["function_entries"])
                                  for index, t in zip(funcs, pair)],
            "symbol_hit_counts": {q: [len(t["symbols"][q]) for t in pair] for q in target["symbols"]},
            "string_hit_counts": {q: [len(t["strings"][q]) for t in pair] for q in target["strings"]},
            "anchors": anchors,
        }
    return {"identical_input_sha256": old["sha256"] == new["sha256"],
            "function_count_delta": new["function_count"] - old["function_count"], "targets": targets}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firmware-root", type=Path, default=FIRMWARE_ROOT)
    parser.add_argument("--targets", type=Path, default=TARGETS)
    parser.add_argument("--elf", action="append", help="只运行指定 ELF 的两版，可重复传入")
    args = parser.parse_args(argv)
    target_path = args.targets.resolve()
    try:
        profile = load_targets(target_path)
        require(not args.elf or set(args.elf) <= set(profile["elfs"]), "--elf 中存在未知文件名")
        jobs = [
            (version, args.firmware_root.resolve() / version / spec["directory"] / name, spec)
            for name, spec in profile["elfs"].items() if not args.elf or name in args.elf
            for version in profile["versions"]
        ]
        verified = [verified_digest(source, spec["sha256"][version]) for version, source, spec in jobs]
        require(os.access(ANALYZE_HEADLESS, os.X_OK), f"需在 WSL2 中运行 {ANALYZE_HEADLESS}")
        PROJECTS.mkdir(parents=True, exist_ok=True)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"{error}\n")

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    rows, exports = [], {}
    for (version, source, spec), digest in zip(jobs, verified):
        row, export = run_elf(PROJECTS, OUT, target_path, run_id, version, source, spec, digest)
        rows.append(row)
        if export is not None:
            exports[version, source.name] = export
        print(f"[{version}] {source.name}: {row['status']}，伪 C {row['decompiled_function_count']}",
              flush=True)
        for issue in row["issues"]:
            print(f"  {issue}", file=sys.stderr, flush=True)

    old, new = profile["versions"]
    differences = {}
    for name in dict.fromkeys(row["elf"] for row in rows):
        if (old, name) in exports and (new, name) in exports:
            differences[name] = compare_exports(exports[old, name], exports[new, name])
    summary = {"schema_version": 1, "run_id": run_id, "versions": [old, new],
               "targets_sha256": file_sha256(target_path), "elfs": rows, "differences": differences}
    temporary_summary = OUT / f".summary.{run_id}.tmp"
    temporary_summary.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary_summary.replace(OUT / "summary.json")
    print(OUT / "summary.json")
    return int(any(row["status"] != "ok" for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
