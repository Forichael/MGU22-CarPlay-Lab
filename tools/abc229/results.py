"""核对私有总线两端日志，将真实客户端输出与上层固件回放匹配。"""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re

work = Path(__file__).resolve().parents[2] / "out/229"
a, b, upper = [
    json.loads((work / name).read_bytes())
    for name in ("a.json", "b.json", "cupper.json")
]
summary = {}
for version, expected_hash in b["firmware"].items():
    stages = upper[version]
    assert expected_hash == stages["firmware_sha256"] == a["firmware"][version]
    target = [stages["input_status"], stages["input_error"]]
    transport = {}
    for mode, expected in {
        "accept": [0, 0],
        "reject": [0, 13],
        "silent": target,
        "late": target,
    }.items():
        folder = work / f"{version}-{mode}"
        client = (folder / "client.log").read_text()
        peer = (folder / "peer.log").read_text()
        [(status, error, elapsed)] = [
            tuple(map(int, match))
            for match in re.findall(r"^REPLY (\d+) (\d+) (\d+)$", client, re.M)
        ]
        assert (
            peer.splitlines().count(
                "METHOD org.bluez.bluez.Service.v3_0 /lab/returntest Connect"
            )
            == 1
        )
        assert re.findall(r"^FINAL (\d+) (\d+)$", client, re.M) == [(str(status), "1")]
        assert [status, error] == expected
        assert ("LATE_SENT" in peer.splitlines()) == (mode == "late")
        if mode in ("late", "silent"):
            assert expected == [4, 0] and 9900 <= elapsed < 11000
        transport[mode] = dict(
            status=status, error=error, elapsed_ms=elapsed, callbacks=1
        )
    ar = a["versions"][version]
    br = b["versions"][version]
    summary[version] = dict(
        device_manager_sha256=expected_hash,
        service_proxy_sha256=sha256(
            (work / f"lib/proxy-{version}.so").read_bytes()
        ).hexdigest(),
        direct=[
            {k: r[k] for k in ("when", "projection_id", "outcome")}
            for r in ar["direct"]
        ],
        manual=[r["visits"][-1] for r in ar["manual"]],
        search_combinations=Counter(r["result"] for r in br["rows"]),
        pending=[{k: r[k] for k in ("case", "outcome")} for r in br["existing_dial"]],
        ipc=transport,
        commands={r["case"]: r["branch"] for r in stages["callback_cases"]},
        visits={
            k: dict(
                active_after_callback=v["after_callback"],
                list_dial=v["first_list"]["dial"],
            )
            for k, v in stages["visits"].items()
        },
    )
dest = work / "summary.json"
dest.write_text(
    json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
)
print(dest)
