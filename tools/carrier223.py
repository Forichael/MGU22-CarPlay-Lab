"""两版相同的普通 ACL 退场后，独立验证新链路完成与控制邀请。"""

import argparse
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab.carrier223 import carrier, invitation
from mgu_lab.firmware import DEFAULT_ROOT
from mgu_lab.phone import production_phone
from mgu_lab.scenarios import VERSIONS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=LAB / "out/223/carrier.json")
    args = parser.parse_args()
    result = {"versions": {}, "independent_wifi_control": {}}
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (phone, manifest):
        result["phone"] = manifest
        for version in VERSIONS:
            rows = result["versions"][version] = {}
            for completion in ("no_request", "pending", "failed", "ready"):
                bt = carrier(DEFAULT_ROOT, version, completion)
                delivery = invitation(DEFAULT_ROOT, version, bt, phone)
                requested = completion != "no_request"
                ready = completion == "ready"
                checks = (len(bt["data_link_requests"]) == int(requested),
                          bool(bt["cafe_request_hex"]) == ready,
                          bt["rfcomm_channel"] == (25 if ready else None),
                          delivery["http_attempts"] == int(ready),
                          delivery["http_status"] == (200 if ready else None),
                          delivery["invitation_callbacks"] == int(ready))
                if not all(checks):
                    raise ValueError((version, bt, delivery))
                rows[completion] = {"bluetooth": bt, "control": delivery}
            direct = invitation(DEFAULT_ROOT, version, rows["no_request"]["bluetooth"], phone,
                                independent_wifi_request=True)
            if direct["http_status"] != 200 or direct["invitation_callbacks"] != 1 or direct["iap2"]:
                raise ValueError("独立 Wi-Fi 邀请阳性对照失败")
            result["independent_wifi_control"][version] = direct
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"两版 × 四种链路结果均符合断言，详见 {args.out}")


if __name__ == "__main__":
    main()
