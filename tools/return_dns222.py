"""204 返车的五条原始 PTR 输入 215 生产类，并与当轮响应及另轮 215 端口阳性对照。"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

LAB = Path(__file__).resolve().parents[1]
DOCS = LAB.parent / "docs"
APP = LAB.parent / "HyperCarBridge-145A"
PCAP = DOCS / "bmw-204-vehicle-20261122-201251/raw/wifi/wifi.pcap0"
PHYSICAL = DOCS / "bmw-215-listener-lab/ship-215-physical-wlan0.pcap"
TSHARK = os.getenv("MGU_TSHARK", r"D:\Program Files\Wireshark\tshark.exe")


def frames(path, expression, fields):
    command = [TSHARK, "-nr", str(path), "-Y", expression, "-T", "fields"]
    for field in fields:
        command.extend(["-e", field])
    output = subprocess.check_output(command, encoding="utf8")
    return [line.split("\t") for line in output.splitlines()]


def main():
    data = frames(PCAP, 'ip.src == 172.16.222.97 && dns.flags.response == 0 && '
                  'dns.qry.name == "_carplay-ctrl._tcp.local" && dns.qry.type == 12 && '
                  'frame.time_epoch >= 1795349536 && frame.time_epoch < 1795349570',
                  ["frame.number", "frame.time_epoch", "udp.srcport", "udp.payload"])
    numbers = [int(r[0]) for r in data]
    if numbers != [5679, 5684, 5692, 5697, 5702] or any(r[2] != "5353" for r in data):
        raise ValueError(f"返车五条标准 mDNS 查询不匹配 {numbers}")
    jdk = Path(os.getenv("LAB_JDK", Path.home() / ".local/lib/jdk-17")) / "bin"
    entries = (APP / "tools/bmw-offline-replay/compiled/classpath.txt").read_text(encoding="utf-8-sig").splitlines()
    classes = APP / "app/build/tmp/kotlin-classes/debug"
    if Path(entries[1]).resolve() != classes.resolve():
        raise ValueError("编译类不属于当前 APP")
    with tempfile.TemporaryDirectory() as tmp:
        cp = os.pathsep.join([tmp, str(classes), *entries])
        subprocess.run([jdk / "javac", "-cp", cp, "-d", tmp, LAB / "peer/ReturnDns222.java"], check=True)
        outputs = subprocess.check_output([jdk / "java", "-cp", cp, "ReturnDns222",
                                           *[r[3] for r in data]], encoding="utf8").splitlines()
    replies = []
    for row, line in zip(data, outputs, strict=True):
        ttl, count, unicast, port = line.split()
        replies.append(dict(frame=int(row[0]), epoch=row[1], known_ttl=int(ttl), count=int(count),
                            unicast=unicast == "true", port=int(port),
                            payload_sha256=hashlib.sha256(bytes.fromhex(row[3])).hexdigest()))
    if [r["count"] for r in replies] != [0, 1, 0, 0, 0] or not replies[1]["unicast"] or replies[1]["port"] != 33697:
        raise ValueError(replies)
    actual = frames(PCAP, "frame.number==5688", ["frame.time_epoch", "ip.dst", "dns.srv.port"])
    positive = frames(PHYSICAL, "frame.number in {73,80}", ["frame.number", "tcp.srcport", "tcp.flags.reset", "http.response.code"])
    if actual[0][2] != "33697" or positive != [["73", "43133", "True", ""], ["80", "39363", "False", "200"]]:
        raise ValueError((actual, positive))
    report = dict(replies=replies, observed_reply=actual, independent_215_physical=positive,
                  class_sha256=hashlib.sha256((classes / "io/github/hypercar/net/BmwCtrlDnsRecords.class").read_bytes()).hexdigest(),
                  capture_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in [PCAP, PHYSICAL]})
    dest = LAB / "out/222/dns.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf8")
    print(numbers, [r["count"] for r in replies], positive)


if __name__ == "__main__":
    main()
