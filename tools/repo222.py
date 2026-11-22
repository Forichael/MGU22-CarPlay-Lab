"""在隔离 JVM 中执行 215 的 Repo、网络回调、DNS 发布器和 TCP 监听。"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from return_dns222 import PCAP, frames


LAB = Path(__file__).resolve().parents[1]
REVISION = "c6111466ecd3728e3f3ef630d85fb6b55a1ad253"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, default=LAB.parent / "HyperCarBridge-145A")
    parser.add_argument("--out-dir", type=Path, default=LAB / "out/222")
    args = parser.parse_args()
    app = args.app.resolve()
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    head = subprocess.check_output(["git", "-C", app, "rev-parse", "HEAD"], text=True).strip()
    if head != REVISION:
        raise ValueError(f"期望 215 源码提交 {REVISION}，实际为 {head}")
    compiled = app / "tools/bmw-offline-replay/compiled"
    cp = (compiled / "classpath.txt").read_text(encoding="utf-8-sig").splitlines()
    classes = app / "app/build/tmp/kotlin-classes/debug"
    if Path(cp[1]).resolve() != classes or Path(cp[0]).resolve() != compiled:
        raise ValueError("生产字节码或回放目录属于其他工程")
    sources = sorted((LAB / "peer/repo222").rglob("*.java")) + [LAB / "peer/Repo222.java"]
    jdk = Path(os.environ.get("LAB_JDK", Path.home() / ".local/lib/jdk-17")) / "bin"
    archive = LAB / "docs/222-返车输入.json"
    trace = json.loads(archive.read_text(encoding="utf8"))
    if hashlib.sha256(PCAP.read_bytes()).hexdigest() != trace["sources"]["return"]["sha256"]:
        raise ValueError("归档输入与返回抓包摘要不符")
    events = [row for row in trace["events"] if row["phase"] == "return_combined" and
              row["kind"] in {"app_listener", "app_reuse", "app_acl_down", "ctrl_ptr", "app_attempt_wait"}]
    numbers = [row["frame"] for row in events if row["kind"] == "ctrl_ptr"]
    packets = frames(PCAP, "frame.number in {" + ",".join(map(str, numbers)) + "}",
                     ["frame.number", "udp.srcport", "udp.payload"])
    if len(numbers) != 5 or [int(r[0]) for r in packets] != numbers or any(r[1] != "5353" for r in packets):
        raise ValueError("五条原始 mDNS 查询不匹配")
    payloads = {int(row[0]): row[2] for row in packets}
    jacoco = LAB / "out/221/jacoco/org.jacoco.agent-0.8.12-runtime.jar"
    if hashlib.sha256(jacoco.read_bytes()).hexdigest() != "115e8e6e6593ca3a9892dfef695df4d487c706e59e71e64dc0ab95716ee02622":
        raise ValueError("JaCoCo agent 摘要不符")
    with tempfile.TemporaryDirectory(prefix="repo222-") as folder:
        inputs = Path(folder) / "timeline.tsv"
        inputs.write_text("".join(f'{row["kind"]}\t{row["rel_ms"]}\t{row.get("frame", row.get("line"))}\t'
                                  f'{payloads.get(row.get("frame"), "-")}\n' for row in events), encoding="ascii")
        classpath = os.pathsep.join([folder, *cp])
        subprocess.run([jdk / "javac", "-encoding", "UTF-8", "-cp", classpath, "-d", folder,
                        *sources], check=True, timeout=60)
        option = f"-javaagent:{jacoco}=destfile={out / 'repo222.exec'},append=false,includes=io.github.hypercar.*"
        run = subprocess.run([jdk / "java", option, "-Dfile.encoding=UTF-8", f"-Djava.io.tmpdir={folder}",
                              "-cp", classpath, "Repo222", str(inputs)],
                             capture_output=True, encoding="utf8", timeout=60)
    (out / "repo222.log").write_text(run.stdout + run.stderr, encoding="utf8")
    if run.returncode:
        raise RuntimeError((run.stdout + run.stderr)[-4000:])
    observations = {}
    for line in run.stdout.splitlines():
        if line.startswith("MEASURE "):
            _, name, value = line.split(maxsplit=2)
            observations[name] = json.loads(value)
    checkpoints = [json.loads(line.removeprefix("CHECKPOINT ")) for line in run.stdout.splitlines() if line.startswith("CHECKPOINT ")]
    if len(checkpoints) != len(events):
        raise ValueError("未执行所有原件检查点")
    if observations.get("passed") is not True:
        raise ValueError("缺少探针完成标志")
    selected = {
        "session/HyperCarRepo": {"controlEntry", "watchSessionNetwork", "publishBmwSavedWifi",
                                 "reconcileBmwIdleControl", "init$lambda$20$lambda$18"},
        "net/CarPlayCtrlAdvertiser": {"startBmwPublisher", "acceptLoop"},
        "net/BmwCtrlPublisher": {"publish"},
    }
    cli = jacoco.with_name("org.jacoco.cli-0.8.12-nodeps.jar")
    if hashlib.sha256(cli.read_bytes()).hexdigest() != "594c01125b84864a7fc5a9efab19b71b7de36b27346863f6d7cd0cd45400ceb0":
        raise ValueError("JaCoCo CLI 摘要不符")
    xml = out / "repo222-selected.xml"
    class_args = [arg for name in selected for arg in ["--classfiles", classes / "io/github/hypercar" / (name + ".class")]]
    report = subprocess.run([jdk / "java", "-jar", cli, "report", out / "repo222.exec", *class_args, "--xml", xml],
                            capture_output=True, encoding="utf8", check=True, timeout=30)
    if "does not match" in (report.stdout + report.stderr):
        raise ValueError("JaCoCo 与编译类不匹配")
    covered = {}
    for cls in ET.parse(xml).findall(".//class"):
        name = cls.get("name").removeprefix("io/github/hypercar/")
        for fn in cls.findall("method"):
            if fn.get("name") in selected[name]:
                counter = fn.find("counter[@type='INSTRUCTION']")
                covered[f'{name}.{fn.get("name")}'] = {k: int(counter.get(k)) for k in ["covered", "missed"]}
    if len(covered) != sum(map(len, selected.values())) or any(row["covered"] == 0 for row in covered.values()):
        raise ValueError(f"关键生产入口未命中：{covered}")
    hashes = {}
    for name in ["session/HyperCarRepo", "net/CarPlayCtrlAdvertiser", "net/BmwCtrlPublisher",
                 "net/BmwCtrlDnsRecords", "net/CtrlInvitationMailbox"]:
        for file in sorted((classes / "io/github/hypercar" / name).parent.glob(Path(name).name + "*.class")):
            hashes[str(file.relative_to(classes)).replace(os.sep, "/")] = hashlib.sha256(file.read_bytes()).hexdigest()
    result = dict(source_head=head, class_sha256=hashes, observations=observations, checkpoints=checkpoints,
                  instruction_coverage=covered,
                  archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), pcap_sha256=trace["sources"]["return"]["sha256"],
                  network="Android services supplied by lab, JVM multicast mapped to loopback UDP; production TCP listener",
                  entry="HyperCarRepo.controlEntry, publishBmwSavedWifi, watchSessionNetwork, reconcileBmwIdleControl, ACL-down handler body",
                  limits="Android services, stored identity and two Rust JNI observations supplied. Attempt activation seeded; no real Android callback scheduler, radio, native trust or media.")
    (out / "repo222.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(json.dumps(observations, ensure_ascii=False))


if __name__ == "__main__":
    main()
