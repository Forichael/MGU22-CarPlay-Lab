"""生成 215 APP 与台架源级控制流位点、执行证据索引和双端协议对照。"""
import argparse
from collections import Counter
from hashlib import sha256
from importlib import import_module, metadata
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from tree_sitter import Language, Parser


ROOT = Path(__file__).resolve().parents[1]
APP_REPO = ROOT.parent / "AnyCar"
REV = "c6111466ecd3728e3f3ef630d85fb6b55a1ad253"
SUFFIX = {".kt": "kotlin", ".rs": "rust", ".java": "java", ".py": "python", ".sh": "bash"}
LABEL = {"paired": "已有两端组件对应验证", "partial": "有实现，缺完整直接验证",
         "missing": "有源码可定位的能力缺口", "vehicle_only": "车内独占的判断或写入"}
OUTCOMES = {}
for names, routes in [
    ("if elif_clause if_clause guard match_guard", ["条件成立", "条件不成立"]),
    ("when match switch case_statement", ["选择匹配项", "走其余项或默认语义"]),
    ("when.arm match_arm case_clause case_item switch_label", ["匹配此项", "继续选择或退出"]),
    ("when.else else_clause", ["进入备选路径"]),
    ("for while do_while enhanced_for_statement c_style_for_statement for_in_clause", ["进入或继续循环", "结束循环"]),
    ("loop", ["进入或重复循环；显式跳出另列"]),
    ("catch except_clause", ["处理匹配异常", "其他异常继续传播"]),
    ("?.", ["接收者非空，继续访问", "空，跳过访问"]),
    ("?:", ["沿用非空左值", "求右侧备选值"]),
    ("as?", ["类型匹配", "返回空值"]),
    ("&& and", ["左侧满足，求右侧", "左侧不满足，短路"]),
    ("|| or", ["左侧满足，短路", "左侧不满足，求右侧"]),
    ("try_expression", ["取得成功值", "传播剩余值或错误"]),
    ("ternary_expression conditional_expression", ["选择真值分支", "选择假值分支"]),
    ("return break continue throw raise_statement yield_statement", ["显式控制转移，见所在条件"]),
    ("macro_dispatch", ["宏决定模式或并发就绪臂，展开后未知"]),
    ("macro_arm", ["此宏 token 树中的候选分隔符；确切语义取决于宏展开"]),
]:
    OUTCOMES.update(dict.fromkeys(names.split(), routes))

NODES = {
    "if_statement": "if", "if_expression": "if", "while_expression": "while", "while_statement": "while",
    "do_statement": "do_while", "loop_expression": "loop", "for_statement": "for", "for_expression": "for",
    "match_expression": "match", "match_statement": "match", "switch_expression": "switch",
    "catch_clause": "catch", "break_expression": "break", "continue_expression": "continue",
    "return_expression": "return", "break_statement": "break", "continue_statement": "continue",
    "return_statement": "return", "throw_statement": "throw",
    **{k: k for k in ("elif_clause", "if_clause", "guard", "match_arm", "case_clause", "case_statement",
                       "case_item", "switch_label", "else_clause", "enhanced_for_statement", "for_in_clause",
                       "c_style_for_statement", "except_clause", "try_expression", "ternary_expression",
                       "conditional_expression", "raise_statement", "yield_statement")},
}
OWNERS = set("function_item function_definition function_declaration method_declaration constructor_declaration "
             "class_declaration class_definition impl_item mod_item enum_declaration struct_item".split())


def json_file(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def summarize(data):
    s = " ".join(data.split())
    s = re.sub(r"(?i)\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b", "<地址>", s)
    s = re.sub(r"(?i)\b[0-9a-f]{32,}\b", "<长十六进制值>", s)
    return s if len(s) <= 160 else s[:159] + "…"


def app_sources(repo):
    # 摘要对应 Git 对象原文，不受 Windows 工作树换行配置影响。
    blob = subprocess.check_output(["git", "-C", str(repo), "-c", "core.autocrlf=false", "archive", REV,
                                    "--", "app/src", "rust-core/src", "rust-core/host-tests/src"])
    files = {}
    with tarfile.open(fileobj=BytesIO(blob)) as archive:
        for member in archive:
            if member.isfile() and Path(member.name).suffix in SUFFIX:
                files[member.name] = archive.extractfile(member).read()
    return files


def lab_sources():
    return {p.relative_to(ROOT).as_posix(): p.read_bytes() for folder in ("mgu_lab", "peer", "tools", "tests")
            for p in (ROOT / folder).rglob("*") if p.is_file() and p.suffix in SUFFIX}


def excluded_paths(repo, cmd, parsed, side):
    listed = subprocess.check_output(["git", "-C", str(repo), *cmd]).decode("utf-8").split("\0")
    paths = sorted({p for p in listed if p and p not in parsed and (side == "app" or (repo / p).is_file())})
    extensions = Counter(Path(p).suffix.lower() or "(无扩展名)" for p in paths)
    examples = {k: sum(extensions[x] for x in suffixes) for k, suffixes in {
        "C/C++": (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"), "JS/TS": (".js", ".mjs", ".jsx", ".ts", ".tsx"),
        "Gradle Kotlin DSL": (".kts",), "Android XML 清单": (), "AIDL": (".aidl",),
        "HTML（含可能内嵌的 JS）": (".html", ".htm"),
    }.items()}
    examples["Android XML 清单"] = sum(Path(p).name == "AndroidManifest.xml" for p in paths)
    return {"count": len(paths), "by_extension": dict(extensions), "checked_categories": examples, "paths": paths}


def scope(side, path):
    if side == "lab":
        return {"tests": "test", "tools": "lab_tool", "peer": "lab_peer", "mgu_lab": "lab_runtime"}[path.split("/")[0]]
    if "/test/" in path or "/host-tests/" in path or path.endswith("_tests.rs"):
        return "test"
    return "production"


def kotlin_sites(inputs, gradle_lib, java):
    with TemporaryDirectory(prefix="mgu-inventory-") as tmp:
        root = Path(tmp)
        for path, data in inputs.items():
            if path.endswith(".kt"):
                dest = root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
        output = subprocess.check_output([java, "-Dfile.encoding=UTF-8", "--class-path", str(gradle_lib / "*"),
                                          str(ROOT / "tools/KotlinInventory.java"), tmp], encoding="utf-8")
    result = {}
    for row in output.splitlines():
        parts = row.split("\t", 5)
        path, line, col, kind, owner = parts[:5]
        if kind == "FILE":
            result[path] = ([], [])
            continue
        branches, diagnostics = result[path]
        site = dict(line=int(line), column=int(col), kind=kind, owner=owner, snippet=summarize(parts[5]))
        (diagnostics if kind == "PARSE_ERROR" else branches).append(site)
    if set(result) != {p for p in inputs if p.endswith(".kt")}:
        raise ValueError("Kotlin 文件清单与 PSI 实际解析清单不同")
    return result


def value(node):
    return node.text.decode("utf-8", errors="replace")


def parse_tree(parser, data, lang, default_scope):
    data = data.removeprefix(b"\xef\xbb\xbf")
    root = parser.parse(data).root_node
    stack = [(root, "<file>", default_scope, False)]
    branches, diagnostics = [], []
    while stack:
        n, owner, block_scope, in_macro = stack.pop()
        typ = n.type
        if lang == "rust" and n.is_named:
            prev = n.prev_named_sibling
            while prev and prev.type == "attribute_item":
                if re.search(rb"#\s*\[\s*(?:(?:tokio::)?test\s*(?:\(|\])|cfg\s*\(\s*test\s*\)\s*\])", prev.text):
                    block_scope = "test"
                prev = prev.prev_named_sibling
        if typ in OWNERS:
            name = n.child_by_field_name("name") or n.child_by_field_name("type")
            if name:
                owner = ("" if owner == "<file>" else owner + ".") + value(name)
        kind = NODES.get(typ)
        if typ in ("&&", "||", "and", "or") and n.parent.type in ("binary_expression", "boolean_operator", "list", "test_command"):
            kind = typ
        if lang == "rust" and typ == "macro_invocation":
            macro = n.child_by_field_name("macro")
            in_macro = bool(macro and value(macro).split("::")[-1] in {"select", "matches"})
            if in_macro:
                kind = "macro_dispatch"
        if in_macro and typ == "=>":
            kind = "macro_arm"
        if lang == "rust" and typ == "if" and n.parent.type == "match_pattern":
            kind = "match_guard"
        if n.is_error or n.is_missing:
            diagnostics.append(dict(line=n.start_point.row + 1, end_line=n.end_point.row + 1, kind=typ,
                                    error="missing" if n.is_missing else "syntax"))
        if kind:
            shown = n.child_by_field_name("condition") or n.child_by_field_name("pattern") or n
            if not n.is_named and n.parent:
                shown = n.parent
            # Positions for tree-sitter languages use UTF-8 byte columns.
            excerpt = summarize(value(shown))
            site = dict(line=n.start_point.row + 1, column=n.start_point.column + 1, kind=kind,
                        owner=owner, snippet=excerpt)
            if default_scope != block_scope:
                site["scope"] = block_scope
            branches.append(site)
        stack.extend((child, owner, block_scope, in_macro) for child in reversed(n.children))
    return branches, diagnostics


def archive_ref(ref, archives):
    if not ref:
        return None
    key, *steps = ref.split("/")
    path, obj = archives[key]
    for step in steps:
        if step.startswith("@"):
            obj, = [x for x in obj if x["case"] == step[1:]]
        else:
            obj = obj[step]
    return {"file": path, "selector": "/".join(steps), "value": obj}


def protocol_matrix(inputs):
    by_name = {}
    for side, files in inputs.items():
        for path, data in files.items():
            by_name.setdefault(Path(path).name, []).append((side, path, data))
    archives = {}
    for key in ("219", "220"):
        path, = (ROOT / "docs").glob(f"{key}-*.json")
        archives[key] = (path.relative_to(ROOT).as_posix(), json_file(path))
    rows = json_file(ROOT / "tools/protocol_matrix.json")
    for r in rows:
        r["gap_owner"] = {"os_pair": "lab", "wifi_unsupported": "app"}.get(r["id"],
            {"partial": "evidence", "vehicle_only": "vehicle"}.get(r["status"]))
        anchors = []
        for raw in r["anchors"]:
            file, label = raw.split("#", 1)
            matches = [(side, path, i) for side, path, data in by_name[file]
                       for i, ln in enumerate(data.decode("utf-8-sig").splitlines(), 1) if label in ln]
            if len(matches) != 1:
                raise ValueError(f"锚点需要唯一命中: {raw} {matches}")
            side, path, line = matches[0]
            anchors.append(dict(side=side, path=path, line=line, label=label))
        r["anchors"] = anchors
        r["archive"] = archive_ref(r["archive"], archives)
    ids = {r["id"] for r in rows}
    if len(ids) != len(rows) or any(set(r["next"]) - ids for r in rows):
        raise ValueError("重复或无法解析的流程节点")
    return rows


def find_kotlin_lib():
    cache = Path(os.environ.get("GRADLE_USER_HOME", Path.home() / ".gradle"))
    hits = sorted((cache / "wrapper/dists").glob("gradle-8.10.2-*/*/gradle-8.10.2/lib/kotlin-compiler-embeddable-*.jar"))
    return hits[0].parent if hits else None


def native_observations(path):
    raw = json_file(path)
    result = {"sha256": sha256(path.read_bytes()).hexdigest(), "scope": raw["scope"], "versions": {}}
    for version, runs in raw["versions"].items():
        stages = {}
        scenarios = []
        for run in runs:
            scenarios.append({"scenario": run["scenario"], "elf_sha256": run["elf_sha256"],
                              "automatic": run["automatic"], "first_click": run["first_click"],
                              "events": [[e["input"], e["branch"]] for e in run["events"]]})
            for event in run["events"]:
                for step in event["steps"] + event.get("sender", {}).get("steps", []):
                    if step.get("source") not in ("firmware", "carplay"):
                        continue
                    key = (step["source"], step["stage"], step["pc"], step["end_pc"])
                    stages.setdefault(key, set()).add(run["scenario"])
        result["versions"][version] = {"scenarios": scenarios, "slices": [
            {"source": k[0], "stage": k[1], "pc": k[2], "end_pc": k[3], "scenarios": sorted(v)}
            for k, v in sorted(stages.items())]}
    return result


def build(args):
    inputs = {"app": app_sources(args.app), "lab": lab_sources()}
    parsers = {name: Parser(Language(import_module(f"tree_sitter_{name}").language()))
               for name in set(SUFFIX.values()) - {"kotlin"}}
    if not args.gradle_lib or not (args.gradle_lib / "kotlin-compiler-embeddable-1.9.24.jar").is_file():
        raise ValueError("请用 --gradle-lib 指定 Gradle 8.10.2 的 lib 目录")
    kotlin = kotlin_sites(inputs["app"], args.gradle_lib, args.java)
    coverage = json_file(args.jvm_coverage) if args.jvm_coverage else None
    if coverage and (coverage["app_head"] != REV or coverage["line_format"] != ["covered", "missed"]):
        raise ValueError("JaCoCo 版本或行计数格式不同")
    files = []
    for side, entries in inputs.items():
        for path, data in sorted(entries.items()):
            lang = SUFFIX[Path(path).suffix]
            role = scope(side, path)
            branches, diagnostics = kotlin[path] if lang == "kotlin" else parse_tree(parsers[lang], data, lang, role)
            lines = {}
            if coverage and side == "app" and role == "production" and "/java/" in path:
                lines = coverage["by_source_line"].get(path.split("/java/", 1)[1], {})
            for b in branches:
                if str(b["line"]) in lines:
                    b["jvm_line"] = lines[str(b["line"])]
            files.append(dict(side=side, path=path, language=lang, scope=role, sha256=sha256(data).hexdigest(),
                              branches=branches, diagnostics=diagnostics))
    defs = {b["kind"] for f in files for b in f["branches"]}
    if defs - OUTCOMES.keys():
        raise ValueError(f"位点结果词表缺失: {defs - OUTCOMES.keys()}")
    summary = {s: {"files": sum(f["side"] == s for f in files),
                   "sites": sum(len(f["branches"]) for f in files if f["side"] == s)}
               for s in inputs}
    info = {"schema": 1, "app_revision": REV, "lab_revision": subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
        "lab_source": "工作树（含未提交文件），逐文件 SHA-256 为准",
        "methods": {"kotlin": "Gradle 8.10.2 Kotlin 1.9.24 PSI；列按 UTF-16 单元",
                    **{n: "tree-sitter-" + n + " " + metadata.version("tree-sitter-" + n) for n in parsers}},
        "summary": summary, "kind_outcomes": OUTCOMES, "files": files, "matrix": protocol_matrix(inputs),
        "excluded": {
            "app": excluded_paths(args.app, ["ls-tree", "-r", "-z", "--name-only", REV], inputs["app"], "app"),
            "lab": excluded_paths(ROOT, ["ls-files", "-co", "--exclude-standard", "-z"], inputs["lab"], "lab")}}
    if coverage:
        info["jvm_coverage"] = {k: v for k, v in coverage.items() if k != "by_source_line"}
        info["jvm_coverage"]["report_sha256"] = sha256(args.jvm_coverage.read_bytes()).hexdigest()
        for r in info["matrix"]:
            if r["id"] in ("ident", "auth", "invite"):
                field = "app" if r["id"] == "invite" else "iap2"
                r["jvm_probe"] = {case: result[field] for case, result in coverage["loopback"].items()}
    if args.lifecycle:
        info["native_observations"] = native_observations(args.lifecycle)
    return info


def markdown(info):
    lines = ["# 215 APP 与 MGU22 台架分支对照", "",
             f"APP 基线为 Git 对象 \x60{REV}\x60。台架读取工作树。每个源文件的 SHA-256、包含零位点的文件、逐位点坐标、所在函数和条件片段均在 [inventory.json](inventory.json)。",
             "", "| 侧别 | 解析源文件 | 显式控制流位点 |", "|---|---:|---:|"]
    for side, summary in info["summary"].items():
        lines.append(f"| {side} | {summary['files']} | {summary['sites']} |")
    lines += ["", "## 清点范围", "",
        "APP 清点固定 Git 树的 app/src、rust-core/src、rust-core/host-tests/src 中受支持的 Kotlin、Java、Rust、Shell 源文件，涵盖 api37、界面、诊断等外围模块。台架清点 mgu_lab、peer、tools、tests 中支持的 Python、Java 等源码。测试按 scope 标注；Rust 同文件内可识别的 cfg(test) 模块及测试函数另在位点标为 test。工具、采集解析器和测试位点包含在表中，总数不能当成生产协议分支数。",
        "", "逐语法树提取条件、分派项、循环、短路、异常处理及显式退出。Kotlin 用 PSI，其他语言用 tree-sitter。kind_outcomes 定义每种结构的语言级结果；branch.snippet 是该条件的局部摘要。选项标签、循环与显式退出会分别计数，位点数不等于独立路径数。Rust 常见 select!/matches! 标出宏入口，宏展开、库内隐式分支、调度、编译器合成决策及 Android 框架未穷举。Kotlin stdlib 高阶函数的内部判断也在此边界外。",
        "", "AIDL 接口、XML 资源、Gradle、构建产物、APP 仓库 tools 下的离线夹具、第三方库和固件二进制不归入 APP 源码计数。固件侧只标有归档或源锚的切片及边界。没有全车固件流程覆盖率或全部路径的动态覆盖率。",
    ]
    diagnostics = [(f["path"], d) for f in info["files"] for d in f["diagnostics"]]
    lines += ["", "APP 对照清单以完整 Git 树为分母，台架以 Git 跟踪文件及未忽略的工作树文件为分母。台架的 .git、.venv、out 等忽略目录不遍历。所有排除路径及扩展名计数见 inventory.json 的 excluded。", "",
              "| 侧别 | 排除路径数 | 重点类型的排除文件数 |", "|---|---:|---|"]
    for side, diff in info["excluded"].items():
        detail = "、".join(f"{k} {v}" for k, v in diff["checked_categories"].items())
        lines.append(f"| {side} | {diff['count']} | {detail} |")
    lines += ["", "## 解析与已执行证据", ""]
    if diagnostics:
        lines += [f"解析器报告 {len(diagnostics)} 个诊断，受影响区域只作部分清点。", ""]
        lines += [f"- \x60{p}:{d['line']}\x60 {d['kind']}" for p, d in diagnostics]
    else:
        lines.append("本次该范围内所有文件的语法树均未报告错误或缺失节点。")
    if "jvm_coverage" in info:
        c = info["jvm_coverage"]["counter"]
        lines += ["", f"本次关联的 JVM 报告共命中 {c['covered']} 条、未命中 {c['missed']} 条字节码分支。仅生产文件同路径、同行的源码位点附 jvm_line=[命中,未命中]。同一行可出现多个源码位点，也有编译器合成跳转；这些计数不能分派给特定源码臂或逐位点相加。无 jvm_line 表示没有对应行计数。"]
    if "native_observations" in info:
        lines += ["", "本轮返车生命周期实际执行的固件切片另列在 native_observations。每条记录提供阶段、入口 PC、退出 PC 和见证场景。它们是切片边界；切片内部各指令跳转未插桩。纯 HCI 标记与模拟媒体事件没有设备管理器指令。",
                  "", "| 软件件 | 已运行场景数 | 不同的阶段/起止 PC 组合 |", "|---|---:|---:|"]
        for version, obs in info["native_observations"]["versions"].items():
            lines.append(f"| {version} | {len(obs['scenarios'])} | {len(obs['slices'])} |")
    lines += ["", "## 协议阶段", "", "图中箭头表明有条件的可能衔接。实验入口、跨进程边界和未覆盖项详见后表。", "",
              "\x60\x60\x60mermaid", "flowchart TD"]
    for r in info["matrix"]:
        lines.append(f'  {r["id"]}["{r["stage"]}"]')
    for r in info["matrix"]:
        lines.extend(f'  {r["id"]} --> {dst}' for dst in r["next"])
    lines += ["\x60\x60\x60", "", "| 阶段 / 状态 | 车机与台架 | 215 APP | 归档执行与边界 | 源码及测试锚点 |",
              "|---|---|---|---|---|"]
    for r in info["matrix"]:
        anchors = "<br>".join(f"\x60{a['side']}:{a['path']}:{a['line']}\x60" for a in r["anchors"])
        ref = "" if not r["archive"] else f"<br>\x60{r['archive']['file']} › {r['archive']['selector']}\x60"
        label = {"lab": "台架缺实现", "app": "APP 缺实现"}.get(r["gap_owner"], LABEL[r["status"]])
        jvm = "<br>本轮 JVM 实际输入与输出见此节点 jvm_probe。" if "jvm_probe" in r else ""
        lines.append(f"| {r['stage']}<br>{label} | {r['vehicle']} | {r['app']} | {r['evidence']} {r['limit']}{ref}{jvm} | {anchors} |")
    lines += ["", "归档是已记录的执行；源码或测试锚点仅指向实现和断言定义。219 媒体运行使用 204 Rust。220 的 215 楼上证据与 204 真车材料分列。车辆运行的软件件是否等同于 007 或 006 仍未建立。"]
    return "\n".join(lines) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--app", type=Path, default=APP_REPO)
    p.add_argument("--out-dir", type=Path, default=ROOT / "out/221/inventory")
    p.add_argument("--gradle-lib", type=Path, default=find_kotlin_lib())
    java = Path.home() / ".local/lib/jdk-17/bin" / ("java.exe" if os.name == "nt" else "java")
    p.add_argument("--java", default=str(java) if java.is_file() else shutil.which("java") or "java")
    p.add_argument("--jvm-coverage", type=Path)
    p.add_argument("--lifecycle", type=Path, help="可选，本轮生命周期驱动实际导出的 JSON")
    args = p.parse_args()
    info = build(args)
    args.out_dir.mkdir(exist_ok=True, parents=True)
    (args.out_dir / "inventory.json").write_text(json.dumps(info, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    (args.out_dir / "comparison.md").write_text(markdown(info), encoding="utf-8")
    print(json.dumps(info["summary"], ensure_ascii=False))


if __name__ == "__main__":
    main()
