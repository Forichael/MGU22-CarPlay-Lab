from dataclasses import asdict, dataclass, replace
from itertools import product
from pathlib import Path

from . import firmware
from .btservice import exercise_btservice
from .control import PHONE_BT_KEY, exercise_control
from .target import select_target

VERSIONS = ("007_022_010", "006_012_003")


@dataclass(frozen=True)
class Visit:
    end: str
    trigger: str
    callback: str = "missing"
    reload_record: bool = False
    proxy: bool = True
    cap5_connected: bool = False
    service: bool = True
    advertised: bool = True
    key_matches: bool = True
    endpoint_rotated: bool = False
    stale_ticket: bool = False
    # Cross-process inputs: a channel number alone does not complete iAP identification.
    iap_ready: bool = True
    independent_wifi_request: bool = False
    last_id: int = 42


def run_visit(root: Path, version: str, case: Visit, phone=None):
    candidate = select_target(root, version, last_id=case.last_id) if case.trigger == "auto" else None
    dm = None
    if candidate is None or candidate["selected_id"] == firmware.DEVICE_ID:
        dm = firmware.evaluate(root, version, exit_mode=case.end, trigger=case.trigger,
                               callback=case.callback, reload_record=case.reload_record,
                               proxy=case.proxy, cap5_connected=case.cap5_connected)
    return _exchange(root, version, case, dm, candidate, phone)


def _exchange(root, version, case, dm, candidate, phone):
    if case.stale_ticket and phone is None:
        raise ValueError("过期网络代次需要真实 APP 邮箱")
    bt = exercise_btservice(root, version, dial_requested=dm is not None and dm["dial_requested"],
                            channel=25 if case.service else None)
    # A local-success return for capability 5 can reuse an *existing* iAP path.
    usable_bt = bt["channel"] is not None or (dm is not None and dm["outcome"] == "cap5-connected")
    iap = phone.bluetooth(case.iap_ready) if (bt["rfcomm_requested"] and phone) else None
    via_bt = bool(iap["wifi_credentials_received"]) if iap is not None else usable_bt and case.iap_ready
    establish = via_bt or case.independent_wifi_request
    port = phone.open(stale=case.stale_ticket) if phone else None
    try:
        control = exercise_control(root, version, dial_requested=establish, advertised=case.advertised,
                                   target_bt_key=PHONE_BT_KEY,
                                   advertised_bt_key=PHONE_BT_KEY if case.key_matches else "02:00:00:00:00:2B",
                                   fast_reconnect=case.endpoint_rotated,
                                   phone_port=port)
    finally:
        receipt = phone.finish() if phone else None
    if receipt and receipt["invitation_callbacks"] != int(control["invitation_accepted"]):
        raise RuntimeError("控制端应答与手机实际邀请回调数量不一致")
    return {"version": version, "input": asdict(case), "auto_candidate": candidate, "device_manager": dm, "bluetooth": bt,
            "iap2": iap,
            "establish_request_source": ("independent-wifi-event" if case.independent_wifi_request
                                         else "adapter-after-app-credentials" if via_bt and iap
                                         else "fixture-iap-ready" if via_bt else None),
            "carplay_lookup": next(iter(control["lookups"]), None), "control": control, "phone": receipt}


def scenarios():
    for end, trigger in product(("manual", "lock"), ("auto", "list")):
        yield f"{end}_{trigger}", Visit(end, trigger)
    for trigger in ("auto", "list"):
        for callback in ("early", "idle"):
            yield f"lock_{trigger}_{callback}", Visit("lock", trigger, callback=callback)
        yield f"lock_{trigger}_reload", Visit("lock", trigger, reload_record=True)
    yield "missing_proxy", Visit("manual", "list", proxy=False)
    yield "no_sdp_service", Visit("manual", "list", service=False)
    yield "no_iap_ready", Visit("manual", "list", iap_ready=False)
    yield "already_live_cap5", Visit("manual", "list", cap5_connected=True)
    yield "wrong_bt_key", Visit("manual", "list", key_matches=False)
    yield "no_advertisement", Visit("manual", "list", advertised=False)
    yield "wifi_independent", Visit("lock", "auto", independent_wifi_request=True)
    yield "old_new_port", Visit("manual", "auto", endpoint_rotated=True)
    yield "stale_network_ticket", Visit("manual", "list", stale_ticket=True)
    yield "another_last_target", Visit("manual", "auto", last_id=43)


def matrix(root, phone):
    rows = {}
    for version in VERSIONS:
        rows[version] = {key: run_visit(root, version, case, phone) for key, case in scenarios()}
    return rows


def consecutive(root, version, case, phone):
    candidate = select_target(root, version)
    if candidate["selected_id"] != firmware.DEVICE_ID:
        raise RuntimeError("该对照需要一条已被选中的记录")
    result = firmware.evaluate_pair(root, version, exit_mode=case.end, callback=case.callback,
                                    reload_record=case.reload_record, proxy=case.proxy)
    return {
        "automatic": _exchange(root, version, replace(case, trigger="auto"), result["auto"], candidate, phone),
        "first_click": (_exchange(root, version, replace(case, trigger="list"), result["list"], None, phone)
                        if result["list"] is not None else None),
        "skipped_reason": result["skipped_reason"],
    }


def compare_holdout(rows, observations):
    """V17 两个独立窗口只评分手机可见量；自动等待和点击的车内状态不参加判分。"""
    result = []
    for version, trials in rows.items():
        for case, window in (("manual_list", "v17_manual_return"), ("lock_list", "v17_lock_return")):
            observed = observations["windows"][window]
            if not observed["holdout"]:
                raise ValueError("该窗口没有预留标记")
            trial = trials[case]
            got_invite = trial["phone"]["invitation_callbacks"] == 1
            quantities = [("cafe", trial["bluetooth"]["cafe_queries"] > 0),
                          ("get", got_invite), ("ok_200", trial["control"]["http_status"] == 200)]
            if "app_get" in observed:
                quantities.append(("app_get", got_invite))
            for key, expected in quantities:
                count = observed[key]
                result.append({"version": version, "scenario": case, "window": window, "quantity": key,
                               "predicted": expected, "observed": count,
                               "result": "unobserved" if count is None else "match" if (count > 0) == expected else "mismatch"})
    return result
