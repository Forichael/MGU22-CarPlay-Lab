"""Replay DM delivery/lookup/Idle cleanup against the two local firmware images."""
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab.firmware import (
    _attempt, _begin_visit, DEFAULT_ROOT, DIGESTS, RAM, RECORD, RESULT, ROLE,
    SEQUENCER, SP, STRINGS,
)


def delivery(m, idle, incoming, active, alternate):
    base = m.address(0x11D3EBC, 0x11A888C)
    m.put(SP + 0x38, SEQUENCER)
    m.put(SP + 0x36, incoming, 2)
    m.put(SEQUENCER + 0xCA, active, 2)
    m.put(SEQUENCER + m.address(0x30A, 0x2D2), alternate, 2)
    # Incoming register pair supplies the state-object equality test at the ABI.
    m.reg(0, 1)
    m.reg(21, 1 if idle else 2)
    m.reg(19, 0)
    m.reg(20, 0)
    queue, direct = base + 0x114, base + 0x230
    pc = m.run("GlobalSequencer.connectionStatus.schedule", base + 0xA0, queue, direct)
    if pc == queue:
        m.run("queueCommand.copyDeviceId", base + 0x1B4, base + 0x1B8)
        m.run("queueCommand.arguments", base + 0x1E0, base + 0x200)
        assert (m.reg(4), m.reg(5)) == (incoming, 12)
        # Start after a same-ID queue item is found. Read its type and execute
        # the real classifier and branch used by removeQueueRequests(deviceId).
        remove = m.address(0x11B6A48, 0x118B528)
        for kind, matched in ((12, False), (2, True)):
            m.reg(0, kind)
            m.put(SP + 8, SEQUENCER)
            pc = m.run(f"removeQueueRequests.sameId.type{kind}", remove + 0xE4,
                       remove + 0x110, remove + 0x1DC)
            assert (pc == remove + 0x110) == matched
        return "queued"
    return "direct"


def lookup(m, incoming, known_id):
    base = m.address(0x11D3EBC, 0x11A888C)
    m.put(SP + 0x28, ROLE)
    m.put(SP + 0x36, incoming, 2)
    def container_lookup():
        assert m.reg(1) == incoming
        m.put(m.reg(8) + 8, known_id if incoming == known_id else 0, 2)
    stop = m.run("connectionStatus.role2.lookup", base + 0x33C, base + 0x3A4,
                 base + 0x4BC, base + 0x518, stubs={base + 0x34C: container_lookup})
    assert stop != base + 0x3A4, "role 2 unexpectedly entered old-ID mapping"
    return stop == base + 0x518


def idle_loss(m, result):
    handler = RAM + 0xC000
    m.put(SP + 0x58, handler)
    m.put(SP + 0x50, RECORD)
    m.put(SP + 0x4F, 0, 1)
    begin = m.address(0x10EFEEC, 0x10C4B78)
    end = m.address(0x10F19E4, 0x10C675C)
    pc = m.run("connStatusCarPlay.refreshedIdAndCancel", begin,
               m.address(0x10F0708, 0x10C5394), end)
    if pc == end:
        return
    gate = m.address(0x10F0C0C, 0x10C5898)
    check = m.address(0x10F0750, 0x10C53DC)
    assert m.run("connStatusCarPlay.manualFlag", check, check + 0x10, gate) == gate
    compare = m.address(0x10F0CB4, 0x10C5940)
    follow = m.address(0x10F0CEC, 0x10C5978)
    m.put(RESULT + 8, result, 1)
    m.put(SP + 0x40, RESULT)
    gate_hit = m.run("connStatusCarPlay.result", gate, gate + 0x50, gate + 0xBC)
    assert gate_hit == gate + 0x50
    m.string(SP + 0xB8, STRINGS, "Idle")
    m.run("connStatusCarPlay.compareIdle", compare - 0x10, compare + 0x18,
          stubs={compare: lambda: m._fixture_compare(True)})
    assert m.run("connStatusCarPlay.lossBranch", follow, follow + 8,
                 m.address(0x10F0F38, 0x10C5BC4)) == follow + 8
    # Common tail, reached by both limbs of the optional Idle-side notification.
    call = m.address(0x10F0E4C, 0x10C5AD8)
    m.put(SP + 0x50, RECORD)
    m.put(SP + 0x58, handler)
    m.run("connStatusCarPlay.disconnectCarPlayRoles.args", call, call + 0x1C,
          stubs={call + 8: lambda: m.put(m.reg(0) + 8, m.reg(1), 1)})
    assert (m.reg(1), m.read(m.reg(2)+8, 1)) == (RECORD, 1)
    m.cleanup(manual=False)


def run(version, spec):
    name, mode, action, result, cap6, valid = spec
    m, conditions = _begin_visit(DEFAULT_ROOT, version, mode, "missing", False, True, False, 3, cap6)
    m.put(RECORD + 0xD2, valid, 1)
    events = []
    def send(idle=True, incoming=42, active=0, alternate=0, process=True):
        schedule = delivery(m, idle, incoming, active, alternate)
        found = lookup(m, incoming, 42) if schedule == "direct" else None
        if process and idle and found:
            idle_loss(m, result)
        events.append(dict(idle=idle, incoming=incoming, active=active, alternate=alternate,
                           schedule=schedule, lookup=found, snapshot=m.snapshot()))
    if action == "missing-id":
        send(incoming=43)
    elif action == "repeat-pending-cancel":
        m.put(RAM + 0xC000 + 0x3D, 1, 1)
        send()
    elif action.startswith("queued"):
        send(False, active=43)
        if action == "queued-and-delivered":
            send()
    elif action == "direct":
        send()
    elif action == "direct-with-active-target":
        send(active=42)
    pre = m.snapshot()
    auto = _attempt(m, conditions, "auto", len(m.steps))
    if action == "after-auto":
        send()
    before_click = m.snapshot() if not auto["dial_requested"] else None
    first = None if auto["dial_requested"] else _attempt(m, conditions, "list", len(m.steps))["outcome"]
    return dict(case=name, mode=mode, action=action, result=result, starting_cap6=cap6,
                valid_bt=valid, events=events, before_auto=pre, before_click=before_click,
                automatic=auto["outcome"], first_click=first, trace=m.steps)


def last_active(version, manual, initial, phase=1):
    m, _ = _begin_visit(DEFAULT_ROOT, version, "manual" if manual else "lock",
                        "missing", False, True, False, 3, True)
    p = m.address
    handler, device_list, reconnect = RAM + 0xC000, RAM + 0xD000, RAM + 0xE000
    m.put(device_list + 0x1C, initial, 2)
    if manual:
        m.put(SP + 0x18, handler)
        m.put(SP + 0x10, RECORD)
        block = p(0x10EE800, 0x10C3400)
        m.run("disconnectCarPlay.setPendingAndId", block, block + 0x30,
              stubs={block + 0x18: None})  # std::function assignment, outside the fields under test
        assert m.read(handler + 0x3C, 1) == 1 and m.read(handler + 0x40, 2) == 42
    m.put(SP + 0x58, handler)
    m.put(SP + 0x50, RECORD)
    gate = p(0x10F0750, 0x10C53DC)
    generic_loss = p(0x10F0C0C, 0x10C5898)
    arm = m.run("connStatusCarPlay.manualOrOther", gate, gate + 0x18, generic_loss)
    if arm != generic_loss:
        assert manual and m.read(handler + 0x3C, 1) == 0
        write = p(0x10F07F8, 0x10C5484)
        m.reg(19, device_list)
        m.run("connStatusCarPlay.setLastCarplayActiveID", write, write + 0x18,
              stubs={p(0x1132498, 0x1106C30): None})
    # Same GlobalDeviceList in the same VM. The candidate and phase are inputs.
    read = p(0x13F9760, 0x13C3224)
    m.reg(0, device_list)
    m.run("reconnectSequence.getLastCarplayActiveID", read, read + 12,
          stubs={p(0x1132458, 0x1106BF0): None})
    saved = m.read(SP + 0x36, 2)
    assert saved == (42 if manual else initial)
    m.put(SP + 0x18, reconnect)
    m.put(SP + 0x31, 1, 1)
    m.put(reconnect + 0x58, 42, 2)
    m.put(reconnect + 0x12C, phase, 4)
    guard = p(0x13F97C4, 0x13C3288)
    skip = m.run("reconnectSequence.lastConnectedFilter", guard, guard + 0x3C,
                 guard + 0xEC) == guard + 0x3C
    assert skip == (saved not in (0, 42) and phase == 1)
    return dict(manual_pending=manual, before=initial, after=saved, candidate=42,
                phase=phase, skip_candidate_here=skip, trace=m.steps)


def idle_link_lost_marker(version, result, enabled):
    """Trace the conditional role-2 link-lost registration before the common cleanup."""
    m, _ = _begin_visit(DEFAULT_ROOT, version, "lock", "missing", False, True, False, 3, True)
    p = m.address
    m.put(SP + 0x40, RESULT)
    m.put(RESULT + 8, result, 1)
    m.put(SP + 0x50, RECORD)
    m.put(SEQUENCER + p(0x2E7, 0x2AF), enabled, 1)
    start = p(0x10F0D20, 0x10C59AC)
    mark = p(0x10F0D5C, 0x10C59E8)
    skip = p(0x10F0DC8, 0x10C5A54)
    common = p(0x10F0E4C, 0x10C5AD8)
    m.reg(0, SEQUENCER)
    end = m.run("Idle.linkLostFlagAndResult", start, mark, skip, common,
                stubs={start + 0xC: None})
    if end == mark:
        method = p(0x112FF68, 0x1104700)
        m.run("Idle.addLinkLostFunction.arguments", mark, method,
              stubs={mark+8: lambda: m.put(m.reg(0)+8, m.reg(1), 1)})
        assert m.reg(0) == RECORD and m.read(m.reg(1) + 8, 1) == 2
    assert (end == mark) == (result == 3 and enabled)
    return dict(result=result, enabled=enabled, add_role2_to_link_lost=end == mark, trace=m.steps)


def main():
    cases = [
        ("manual", "manual", "none", None, True, True),
        ("lock-only", "lock", "none", None, True, True),
        ("finalize-in-idle", "lock", "direct", 3, True, True),
        ("disconnect-in-idle", "lock", "direct", 5, True, True),
        ("expired-id", "lock", "missing-id", 3, True, True),
        ("busy-other-before-delivery", "lock", "queued", 3, True, True),
        ("busy-other-delivery-in-idle", "lock", "queued-and-delivered", 3, True, True),
        ("delivered-between-auto-and-click", "lock", "after-auto", 3, True, True),
        ("inconsistent-cap6", "lock", "direct", 3, False, True),
        ("invalid-bt-subrecord", "lock", "direct", 3, True, False),
        ("idle-repeat-while-bt-cancel-pending", "lock", "repeat-pending-cancel", 3, True, True),
        ("cleaned-but-sequence-active", "lock", "direct-with-active-target", 3, True, True),
    ]
    results = {}
    for version in DIGESTS:
        rows = [run(version, spec) for spec in cases]
        for row in rows:
            success = row["case"] in {"manual", "finalize-in-idle", "disconnect-in-idle", "busy-other-delivery-in-idle"}
            if row["case"] == "cleaned-but-sequence-active":
                assert row["before_auto"]["role2_grade"] == 1
                assert row["automatic"] == row["first_click"] == "sequence-active"
                continue
            assert row["automatic"] == ("dial-requested" if success else "auto-filtered"), row["case"]
            if row["case"] == "delivered-between-auto-and-click":
                assert row["first_click"] == "dial-requested"
            elif not success:
                assert row["first_click"] == "already-confirmed", row["first_click"]
        priorities = [last_active(version, manual, previous)
                      for previous in (43, 42, 0) for manual in (False, True)]
        priorities.append(last_active(version, False, 43, phase=2))
        markers = [idle_link_lost_marker(version, result, enabled)
                   for result in (3, 5) for enabled in (False, True)]
        results[version] = {"sha256": DIGESTS[version], "cases": rows,
                            "priority": priorities, "idle_link_lost": markers}
    output = LAB / "out" / "220" / "delivery-order.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, indent=2), encoding="utf8")
    print("OK", len(cases), "delivery, 7 last-active and 4 link-lost cases on each of",
          len(results), "images")


if __name__ == "__main__":
    main()
