"""WSL：独立运行已有 215 隔离媒体对端，只把本次报告写至台架的 out。"""
import argparse
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import tempfile
from pathlib import Path

ARTIFACTS = {
    "run.py": "30311169996cdf9f992d3a7b5733b62f352e2c94b64822ab0da7f03259785b9b",
    "lab_peer.rs": "412174f2cd52578af2b5d592baa75a99f7b111405f3305ce7fcf875bd51dbaa8",
    "Lab215.java": "f157120297477e8ec637d8fc9117fa8cff910ae8f97c0b6a09bd03d076c8d94f",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    base = Path(__file__).resolve().parents[2]
    parser.add_argument("--source", type=Path, default=base / "docs/bmw-215-active-lab")
    parser.add_argument("--app", type=Path, default=base / "HyperCarBridge-145A")
    parser.add_argument("--firmware", type=Path, default=base / "carplay-research/firmware-analysis/20261120-psdz-ivi")
    parser.add_argument("--out", type=Path, default=base / "MGU22-CarPlay-Lab/out/media.json")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mgu-media-") as temp:
        work = Path(temp)
        for name, digest in ARTIFACTS.items():
            source = args.source / name
            if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
                raise ValueError(f"历史测试组件摘要不符：{name}")
            shutil.copyfile(source, work / name)
        run = runpy.run_path(str(work / "run.py"))["main"]
        original_peer = run.__globals__["peer"]
        project = Path(__file__).resolve().parents[1]
        windows_path = lambda path: subprocess.check_output(["wslpath", "-w", str(path.resolve())], text=True).strip()
        python = project / ".venv/Scripts/python.exe"
        gate = windows_path(project / "tools/media_gate.py")
        firmware, app = windows_path(args.firmware), windows_path(args.app)
        no_invite = subprocess.check_output([python, gate, "missing", firmware, app], text=True).strip()
        if no_invite != "NO_INVITATION":
            raise ValueError("缺结束回调的未邀请对照意外获准启动媒体")
        os.environ.update(MGU_GATE_PYTHON=str(python), MGU_GATE_SCRIPT=gate,
                          MGU_GATE_FIRMWARE=firmware, MGU_GATE_APP=app)

        def gated_peer(source):
            original = original_peer(source)
            before = "TcpStream::connect(address).await.unwrap()"
            after = """
            let token = std::process::Command::new(std::env::var_os("MGU_GATE_PYTHON").unwrap())
                .arg(std::env::var_os("MGU_GATE_SCRIPT").unwrap()).arg("idle")
                .arg(std::env::var_os("MGU_GATE_FIRMWARE").unwrap())
                .arg(std::env::var_os("MGU_GATE_APP").unwrap()).output().unwrap();
            assert!(token.status.success(), "receipt bridge failed: {}",String::from_utf8_lossy(&token.stderr));
            let receipt = String::from_utf8(token.stdout).unwrap();
            let (host, id) = receipt.trim().split_once(' ').expect("active invitation required");
            assert_eq!(id, "2199023255553");
            let target: std::net::SocketAddr = address.parse().unwrap();
            assert_eq!(host, target.ip().to_string());
            eprintln!("LAB215 firmware_sendconnect=1 app_receipt_claimed=1 peer_host_matched=1");
            TcpStream::connect(target).await.unwrap()"""
            return run.__globals__["replace"](original, before, after)

        # The existing harness compiles a pinned git archive and generates all peer keys in temp.
        run.__globals__.update(REPO=args.app.resolve(), peer=gated_peer, CASES=[
            ("cold-return-acl", "allow"), ("cold-return-acl", "reject-record"), ("cold-return-acl", "shipping-root")])
        run()
        result = json.loads((work / "results.json").read_text())
        if len(result["cases"]) != 3 or not all(any("app_receipt_claimed=1" in line for line in case["events"])
                                                for case in result["cases"]):
            raise ValueError("未完成三组独立的媒体组件试验")
        result["missing_callback_gate"] = no_invite
        result["media_glue"] = "台架在本轮 APP 领取收据后把同一回环主机交给 Rust；测试对端与生产认证/媒体发送器共用 TCP。"
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
