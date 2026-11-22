"""用 204 实车原日志参数驱动 215 原版返车组件，在 JVM 平台调用边界计数。"""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

LAB = Path(__file__).resolve().parents[1]
APP215 = "c6111466ecd3728e3f3ef630d85fb6b55a1ad253"
APP204 = "cf62cdb"


def execute(command):
    run = subprocess.run(command, capture_output=True, timeout=90)
    stdout = run.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
    stderr = run.stderr.decode("utf-8", errors="replace")
    if run.returncode or "Exception in thread" in stderr:
        raise RuntimeError(f"{command[0]} failed\n{stdout[-1500:]}\n{stderr[-5000:]}")
    return stdout


def field_inputs(path):
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    inputs = {}

    def get(key, pattern):
        matches = [(n, line, re.search(pattern, line)) for n, line in enumerate(lines, 1)]
        hits = [(n, line, match) for n, line, match in matches if match]
        if len(hits) != 1:
            raise ValueError(f"204 原始测量 {key} 匹配 {len(hits)} 次")
        n, line, match = hits[0]
        inputs[key] = {"line": n, "text": line}
        return match

    target = get("selected", r"^19:57:.*configure sdk=36 target=(\S+)")[1]
    get("standby", r"^19:57:.*standby enabled sdk=36")
    get("listener_before_loss", r"^20:11:04\..*foreground=true ListenerStatus\(.*primary=true.*marker=true")
    old = get("old_listener", r"^20:11:10.*standby retired network=(\d+)")
    lost = get("lost", r"^(20:11:\S+) .*trusted Wi-Fi lost acl=false")
    scan = get("scan", r"^(20:12:\S+) .*scan match=BSSID ssid=(.*?) bssid=(\S+) source=broadcast sampleMs=(\d+) deliveryMs=(\d+)")
    new = get("new_listener", r"^20:12:18.*listener requested attempt=0 network=(\d+)")
    get("sdp_204", r"^20:12:18.*visit=1 .*sdpSubmitted=true")
    get("auto", r"^20:12:20.*ACL-TRACE.*auto=true")
    get("proactive_off", r"^20:12:20.*begin attempt=2 .*proactiveWifi=false")
    away = datetime.strptime(scan[1], "%H:%M:%S.%f") - datetime.strptime(lost[1], "%H:%M:%S.%f")
    return [target, scan[2], scan[3], old[1], new[1], str(round(away.total_seconds() * 1000)),
            str(int(scan[5]) - int(scan[4]))], inputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, default=LAB.parent / "HyperCarBridge-145A")
    parser.add_argument("--field", type=Path, default=LAB.parent / "docs/bmw-204-vehicle-20261122-201251/raw/app/hypercar-session.log")
    parser.add_argument("--out", type=Path, default=LAB / "out/222")
    parser.add_argument("--timeline", type=Path, default=LAB / "docs/222-返车输入.json")
    parser.add_argument("--jacoco-agent", type=Path, help="可选，生成 recovery.exec")
    args = parser.parse_args()
    app, out = args.app.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    head = execute(["git", "-C", app, "rev-parse", "HEAD"]).strip()
    if head != APP215:
        raise ValueError(f"当前 APP 不是 215 {head}")
    old_head = execute(["git", "-C", app, "rev-parse", APP204]).strip()
    classes = app / "app/build/tmp/kotlin-classes/debug"
    cp = (app / "tools/bmw-offline-replay/compiled/classpath.txt").read_text(encoding="utf-8-sig").splitlines()
    if Path(cp[1]).resolve() != classes.resolve():
        raise ValueError("APK 编译类与目标工作树不符")
    cache = Path(os.getenv("GRADLE_USER_HOME", Path.home() / ".gradle")) / "caches/modules-2/files-2.1"
    test_jar, = (cache / "org.jetbrains.kotlinx/kotlinx-coroutines-test-jvm/1.8.1").glob("*/*.jar")
    jdk = Path(os.getenv("LAB_JDK", Path.home() / ".local/lib/jdk-17")) / "bin"
    parameters, inputs = field_inputs(args.field)
    events = json.loads(args.timeline.read_text(encoding="utf-8-sig"))["events"]
    app_events = {event["line"]: event for event in events if event["source"] == "app204"}
    times = {}
    for key, kind, n in [("lost", "wifi_lost", inputs["lost"]["line"]),
            ("scan", "scan_match_bssid", inputs["scan"]["line"]), ("listener", "app_listener", 1879),
            ("acl_up", "app_acl_up", 1886), ("acl_down", "app_acl_down", 1954),
            ("expected_only", "app_sdp_submitted", inputs["sdp_204"]["line"])]:
        event = app_events[n]
        if event["kind"] != kind:
            raise ValueError(f"204 时序表与原始日志在第 {n} 行不一致")
        times[key] = event["rel_ms"]
    if int(parameters[5]) != round(times["scan"] - times["lost"]):
        raise ValueError("输入事件的离车时长不符")
    delays = [str(round(times[key] - times["scan"])) for key in ("listener", "acl_up", "acl_down")]
    stubs = (LAB / "peer/Recovery222Boundaries.java.in").read_text(encoding="utf-8")
    packages = re.split(r"(?m)^package ", stubs)[1:]
    with tempfile.TemporaryDirectory(prefix="recovery222-") as tmp:
        sources = []
        for source in packages:
            package = source.split(";", 1)[0]
            name = re.search(r"public (?:final |abstract )?class (\w+)", source)[1]
            file = Path(tmp, *package.split("."), name + ".java")
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("package " + source, encoding="utf-8")
            sources.append(file)
        classpath = os.pathsep.join(map(str, [tmp, classes, app / "app/build/api37/classes", *cp[2:], test_jar]))
        execute([jdk / "javac", "-encoding", "UTF-8", "-cp", classpath, "-d", tmp,
                 *sources, LAB / "peer/Recovery222.java"])
        options = []
        if args.jacoco_agent:
            options.append(f"-javaagent:{args.jacoco_agent.resolve()}=destfile={out / 'recovery.exec'},append=false,includes=io.github.hypercar.autowake.BmwReturn*:io.github.hypercar.bluetooth.BmwSystemProfiles")
        output = execute([jdk / "java", *options, "-Dfile.encoding=UTF-8", "-cp", classpath, "Recovery222", *parameters, *delays])
    results = {}
    for line in output.splitlines():
        values = line.split("\t")
        if values[0] == "RESULT":
            _, case, sdk, sdp, profiles, before, checks, receiver, callback, first = values
            results[case] = dict(sdk=int(sdk), sdp_calls=int(sdp), profile_calls=int(profiles),
                before_duplicate_calls=int(before), validated_network_checks=int(checks),
                receiver_registered=receiver == "true", scan_callback_registered=callback == "true",
                first_sdp_after_scan_ms=int(first) if int(first) >= 0 else None, traces=[])
        elif values[0] == "TRACE":
            results[values[1]]["traces"].append(values[2])
    if len(results) != 21:
        raise RuntimeError(f"实测场景缺失 {len(results)}/21")
    names = ["BmwReturnRecovery", "BmwReturnScan", "BmwReturnVisit"]
    source_dir = "app/src/main/java/io/github/hypercar/autowake/"
    paths = [source_dir + stem + ".kt" for stem in names]
    if execute(["git", "-C", app, "diff", "--name-only", old_head, APP215, "--", *paths]).strip():
        raise ValueError("204 和 215 的恢复组件存在源代码差异")
    if execute(["git", "-C", app, "diff", "--name-only", "HEAD", "--", *paths]).strip():
        raise ValueError("恢复组件源码存在本地修改")
    class_files = sorted((classes / "io/github/hypercar/autowake").glob("BmwReturn*.class"))
    hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in class_files}
    report = {"app_head_215": head, "field_head_204": old_head, "identical_source_paths": paths,
        "field_log_sha256": hashlib.sha256(args.field.read_bytes()).hexdigest(), "field_inputs": inputs,
        "timeline_sha256": hashlib.sha256(args.timeline.read_bytes()).hexdigest(), "timeline_relative_ms": times,
        "field_sdp_after_scan_ms": round(times["expected_only"] - times["scan"]),
        "fixture_sdp_after_scan_ms": results["sdk36_field"]["first_sdp_after_scan_ms"],
        "inputs": dict(zip(("mac", "ssid", "bssid", "old_network", "new_network", "away_ms", "scan_age_ms"), parameters)),
        "compiled_sha256": hashes, "results": results,
        "boundaries": ["BmwReturnRecovery, BmwReturnVisit, BmwReturnScanKt and BmwSystemProfiles are production bytecode.",
            "Actual configure/scan receiver/scan callback/network/lost/acl/peer/stop and scheduled coroutine bodies run on a virtual monotonic clock.",
            "Context, SettingsStore, platform association/bond, selected target, listener status, inbound and trusted-network predicates are fixtures. Saved Wi-Fi restore returns null.",
            "Field baseline feeds scan, trusted network handle at first listener observation, and ACL up/down at app timestamps. Actual network callback time is unobserved. Historical submission time is a comparison output only. Duplicate scan/ACL callbacks are supplementary synthetic events.",
            "auto_off supplies null at the selected callback. No service process is created. The coordinator has no isRunning argument. AutoStart.handler and Android FGS lifecycle are outside this result.",
            "sdp_calls and profile_calls count platform API invocations only. No controller, car discovery or HMI is executed."]}
    (out / "recovery.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out / "recovery-trace.tsv").write_text(output, encoding="utf-8")
    print(f"{len(results)} scenarios passed; {out / 'recovery.json'}")


if __name__ == "__main__":
    main()
