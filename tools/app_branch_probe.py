"""在实验目录测量 215 已编译 Kotlin 类的返车定向分支覆盖。"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab.firmware import DEFAULT_ROOT
from mgu_lab.phone import _jar, production_phone
from mgu_lab.scenarios import Visit, run_visit

TOOLS = {
    "agent": ("runtime", "115e8e6e6593ca3a9892dfef695df4d487c706e59e71e64dc0ab95716ee02622"),
    "cli": ("nodeps", "594c01125b84864a7fc5a9efab19b71b7de36b27346863f6d7cd0cd45400ceb0"),
}
TESTS = [
    "session.BmwStandbyNetworkTest", "autowake.BmwReturnVisitTest", "autowake.BmwReturnScanTest",
    "net.CtrlInvitationMailboxTest", "net.BmwCtrlDnsRecordsTest",
]


def tool(directory, name):
    classifier, digest = TOOLS[name]
    artifact = f"org.jacoco.{name}"
    filename = f"{artifact}-0.8.12-{classifier}.jar"
    path = directory / filename
    if path.exists():
        data = path.read_bytes()
    else:
        url = f"https://repo.maven.apache.org/maven2/org/jacoco/{artifact}/0.8.12/{filename}"
        with urllib.request.urlopen(url, timeout=25) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"实验工具摘要不符：{filename}")
    if not path.exists():
        path.write_bytes(data)
    return path


def checked(command):
    result = subprocess.run(command, capture_output=True, timeout=120)
    log = (result.stdout + result.stderr).decode("utf8", errors="replace")
    if result.returncode or "does not match" in log:
        raise RuntimeError(log[-6000:])
    return log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, default=LAB.parent / "HyperCarBridge-145A")
    parser.add_argument("--out-dir", type=Path, default=LAB / "out/221/jacoco")
    args = parser.parse_args()
    out, app = args.out_dir.resolve(), args.app.resolve()
    out.mkdir(parents=True, exist_ok=True)
    agent, cli = (tool(out, name) for name in TOOLS)
    jdk = Path(os.getenv("LAB_JDK", Path.home() / ".local/lib/jdk-17")) / "bin/java"
    cache = Path(os.getenv("GRADLE_USER_HOME", Path.home() / ".gradle")) / "caches/modules-2/files-2.1"
    compiled = app / "tools/bmw-offline-replay/compiled"
    cp = (compiled / "classpath.txt").read_text(encoding="utf-8-sig").splitlines()
    classes = app / "app/build/tmp/kotlin-classes/debug"
    if Path(cp[1]).resolve() != classes.resolve():
        raise ValueError("编译类路径不属于待测工作树")
    cp += [str(classes.parent / "debugUnitTest"), str(_jar(cache, "junit", "junit", "4.13.2")),
           str(_jar(cache, "org.hamcrest", "hamcrest-core", "1.3"))]
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        data = Path(tmp) / "probe.exec"
        option = f"-javaagent:{agent}=destfile={data},append=true,includes=io.github.hypercar.*"
        junit = checked([jdk, option, "-cp", os.pathsep.join(cp), "org.junit.runner.JUnitCore",
                         *["io.github.hypercar." + name for name in TESTS]])
        summary_line = re.search(r"OK \((\d+) tests\)", junit)
        if not summary_line:
            raise RuntimeError(f"JUnit 未给出本次通过的测试数：{junit[-1000:]}")
        count = int(summary_line.group(1))
        paths = {}
        with production_phone(app, check_samples=False, jvm_options=[option]) as (phone, manifest):
            for name, case in [
                ("FRESH", Visit("manual", "list")),
                ("STALE", Visit("manual", "list", stale_ticket=True)),
                ("BAD_PROOF", Visit("manual", "list", iap_ready=False)),
            ]:
                visit = run_visit(DEFAULT_ROOT, "007_022_010", case, phone)
                paths[name] = {"iap2": visit["iap2"], "http_status": visit["control"]["http_status"],
                               "app": visit["phone"]}
        if not (paths["FRESH"]["http_status"] == 200 and paths["FRESH"]["app"]["invitation_callbacks"] == 1
                and paths["STALE"]["app"]["invitation_callbacks"] == 0 and not paths["BAD_PROOF"]["iap2"]["authentication_aa05"]):
            raise RuntimeError(f"三组 APP 协议回环实测结果异常：{paths}")
        checked([jdk, "-jar", cli, "report", data, "--classfiles", classes,
                 "--sourcefiles", app / "app/src/main/java", "--xml", out / "report.xml",
                 "--html", out / "html", "--encoding", "UTF-8"])
    report = ET.parse(out / "report.xml")
    sources = {}
    for package in report.findall("package"):
        for source in package.findall("sourcefile"):
            lines = {row.get("nr"): [int(row.get("cb")), int(row.get("mb"))]
                     for row in source.findall("line") if int(row.get("mb")) + int(row.get("cb"))}
            if lines:
                sources[package.get("name") + "/" + source.get("name")] = lines
    counts = report.find("counter[@type='BRANCH']")
    summary = {"app_head": checked(["git", "-C", app, "rev-parse", "HEAD"]).strip(),
               "compiled_sha256": manifest["class_sha256"], "junit_count": count,
               "junit_classes": TESTS, "loopback": paths, "counter": counts.attrib,
               "line_format": ["covered", "missed"], "by_source_line": sources}
    (out / "app-branches.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf8")
    print(count, "JUnit,", len(paths), "loopbacks,", counts.attrib, "report:", out / "html/index.html")


if __name__ == "__main__":
    main()
