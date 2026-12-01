"""按同义事件估计固定偏移，保留匹配歧义和每个锚点的误差。"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from statistics import median


def ref(event):
    return {key: event[key] for key in ("file", "frame", "line", "raw_time", "epoch")
            if key in event}


def unknown_alignment(reason):
    return {"status": "unknown", "offset_seconds": None, "residual_ms": None,
            "anchors": [], "confidence": "none", "reason": reason}


def align(origin, reference, tolerance=0.22):
    # Generic ACL events require repeated support. A single keyed sequence match
    # may provisionally align an isolated capture.
    lookup = defaultdict(list)
    for index, event in enumerate(reference):
        if event.get("epoch") is not None and "anchor_key" in event:
            lookup[event["kind"], event["anchor_key"]].append((event["epoch"], index))
    for matches in lookup.values():
        matches.sort()
    pairs = []
    for left, event in enumerate(origin):
        if event.get("epoch") is None or "anchor_key" not in event:
            continue
        matches = lookup[event["kind"], event["anchor_key"]]
        for time, right in matches:
            pairs.append((time - event["epoch"], left, right))
    if not pairs:
        return unknown_alignment("缺少同义事件或可比较的时间戳")
    pairs.sort()
    shifts = [pair[0] for pair in pairs]
    # Score clusters on one-to-one matches and give identity-bearing anchors priority.
    candidates = {}
    bucket = None
    for shift in shifts:
        step = round(shift / (tolerance / 4))
        if step == bucket:
            continue
        bucket = step
        start = bisect_left(shifts, shift - tolerance)
        stop = bisect_right(shifts, shift + tolerance)
        group = pairs[start:stop]
        by_left, by_right = defaultdict(list), defaultdict(list)
        for candidate in group:
            by_left[candidate[1]].append(candidate)
            by_right[candidate[2]].append(candidate)
        unique = tuple(p for p in group if len(by_left[p[1]]) == len(by_right[p[2]]) == 1)
        if not unique:
            continue
        strong = sum(origin[left]["anchor_key"] is not None for _, left, _ in unique)
        estimate = median(p[0] for p in unique)
        if max(abs(p[0] - estimate) for p in unique) <= tolerance:
            candidates[unique] = (len(unique) + 2 * strong, estimate, strong)
    if not candidates:
        return unknown_alignment("同义事件配对不唯一")
    best, (score, shift, strong) = max(candidates.items(), key=lambda item: item[1][0])
    if len(best) == 1 and not strong:
        return unknown_alignment("仅有一个无标识的同义事件")
    if any(other_score >= score and abs(other_shift - shift) > tolerance
           for other_score, other_shift, _ in candidates.values()):
        return unknown_alignment("同义事件支持多个不同偏移")
    if len(best) >= 2 and max(origin[left]["epoch"] for _, left, _ in best) - min(
        origin[left]["epoch"] for _, left, _ in best
    ) < 0.5:
        confidence = "low"
    else:
        confidence = "high" if strong and len(best) >= 2 else "medium" if len(best) >= 2 else "low"
    anchors = [
        {"event": origin[left]["kind"], "key": origin[left]["anchor_key"],
         "source": ref(origin[left]), "reference": ref(reference[right]),
         "residual_ms": round((offset - shift) * 1000, 3)}
        for offset, left, right in sorted(best, key=lambda p: origin[p[1]]["epoch"])
    ]
    return {"status": "aligned", "offset_seconds": round(shift, 6),
            "residual_ms": max(abs(anchor["residual_ms"]) for anchor in anchors),
            "anchors": anchors, "confidence": confidence}
