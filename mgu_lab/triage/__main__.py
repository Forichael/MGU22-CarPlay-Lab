"""Command-line entry for protocol triage."""

import argparse
import json
import sys
from pathlib import Path
from zipfile import BadZipFile

from .analyzer import analyze, compare
from .report import json_text, markdown, write_report


def _check_outputs(paths, inputs):
    destinations = [p.resolve() for p in paths if p]
    if len(set(destinations)) != len(destinations):
        raise ValueError("JSON 与 Markdown 必须使用不同输出文件")
    for destination in destinations:
        for original in (p.resolve() for p in inputs if p):
            if destination == original or (original.is_dir() and destination.is_relative_to(original)):
                raise ValueError("报告须写到输入原件或目录之外")
            if destination.exists() and original.is_file() and destination.samefile(original):
                raise ValueError("报告输出指向输入原件")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="triage", description="CarPlay 协议自动质检")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("analyze", help="分析 ZIP、解包目录、独立 PCAP 或 App 日志")
    run.add_argument("target", type=Path)
    run.add_argument("--mode", choices=("auto", "iphone", "hypercar"), default="auto")
    run.add_argument("--baseline", type=Path, help="基准原件路径或本工具生成的 JSON")
    run.add_argument("--out-json", type=Path)
    run.add_argument("--out-md", type=Path)
    corpus = commands.add_parser("verify-corpus", help="校验本机历史样本")
    corpus.add_argument("--docs-root", type=Path, default=Path(r"K:\code\docs"))
    corpus.add_argument("--v7-bundle", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "verify-corpus":
            from .corpus import verify
            return verify(args.docs_root, args.v7_bundle)
        _check_outputs((args.out_json, args.out_md), (args.target, args.baseline))
        report = analyze(args.target, args.mode)
        if args.baseline:
            baseline = (json.loads(args.baseline.read_text(encoding="utf-8-sig"))
                        if args.baseline.is_file() and args.baseline.suffix.lower() == ".json"
                        else analyze(args.baseline))
            compare(report, baseline)
        if args.out_json:
            write_report(args.out_json, json_text(report))
        if args.out_md:
            write_report(args.out_md, markdown(report))
        if not (args.out_json or args.out_md):
            print(markdown(report), end="")
        return 0
    except (OSError, BadZipFile, ValueError) as error:
        print(f"triage: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
