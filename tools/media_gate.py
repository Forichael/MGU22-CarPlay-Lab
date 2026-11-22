"""媒体对端进程就绪后运行。只在本轮固件发 GET、APP 领取到同一身份的真实收据时放行。"""
import argparse
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from mgu_lab.control import RECEIVER_ID
from mgu_lab.phone import production_phone
from mgu_lab.scenarios import Visit, run_visit


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("callback", choices=("idle", "missing"))
    p.add_argument("firmware_root", type=Path)
    p.add_argument("app", type=Path)
    args = p.parse_args()
    with production_phone(args.app, check_samples=False) as (phone, _):
        result = run_visit(args.firmware_root, "007_022_010", Visit("lock", "auto", callback=args.callback), phone)
    receipt = result["phone"]
    if not receipt["mailbox_receipts"]:
        print("NO_INVITATION")
        return
    if receipt["claimed_receiver"] != RECEIVER_ID or result["control"]["http_status"] != 200:
        raise ValueError("媒体对端身份与已领取的邀请不符")
    print(f"127.0.0.1 {receipt['claimed_receiver']}")


if __name__ == "__main__":
    main()
