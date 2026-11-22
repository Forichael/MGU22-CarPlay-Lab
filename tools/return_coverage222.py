"""合计两个隔离 JVM 中实际进入的 215 返车协调代码。"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from xml.etree import ElementTree

LAB = Path(__file__).resolve().parents[1]
APP = LAB.parent / "HyperCarBridge-145A"
OUT = LAB / "out/222"
SOURCES = {"HyperCarRepo": "session", "BmwReturnRecovery": "autowake"}


def main():
    jdk = Path(os.getenv("LAB_JDK", Path.home() / ".local/lib/jdk-17")) / "bin"
    cli = LAB / "out/221/jacoco/org.jacoco.cli-0.8.12-nodeps.jar"
    if hashlib.sha256(cli.read_bytes()).hexdigest() != "594c01125b84864a7fc5a9efab19b71b7de36b27346863f6d7cd0cd45400ceb0":
        raise ValueError("JaCoCo CLI 摘要不符")
    base = APP / "app/build/tmp/kotlin-classes/debug/io/github/hypercar"
    with tempfile.TemporaryDirectory() as folder:
        for name, package in SOURCES.items():
            for path in (base / package).glob(name + "*.class"):
                shutil.copyfile(path, Path(folder) / path.name)
        proc = subprocess.run([jdk / "java", "-jar", cli, "report", OUT / "recovery.exec",
                               OUT / "repo222.exec", "--classfiles", folder, "--xml", OUT / "coordinators.xml"],
                              capture_output=True, text=True, check=True)
        if "does not match" in proc.stdout + proc.stderr:
            raise ValueError("原版类和测量类摘要不一致")
    xml = ElementTree.parse(OUT / "coordinators.xml")
    report = {}
    for name, package in SOURCES.items():
        p = xml.find(f".//package[@name='io/github/hypercar/{package}']")
        source = p.find(f"sourcefile[@name='{name}.kt']")
        counts = source.find("counter[@type='BRANCH']")
        methods = sorted({node.get("name") + node.get("desc") for cls in p.findall("class")
                          if cls.get("name").endswith("/" + name) for node in cls.findall("method")
                          if int(node.find("counter[@type='INSTRUCTION']").get("covered")) > 0})
        report[name] = dict(covered=int(counts.get("covered")), missed=int(counts.get("missed")),
                            main_class_entered_methods=methods)
        if report[name]["covered"] == 0 or not methods:
            raise ValueError(f"{name} 没有测到真实执行")
    (OUT / "coordinators.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
    print({k: (v["covered"], v["covered"] + v["missed"]) for k, v in report.items()})


if __name__ == "__main__":
    main()
