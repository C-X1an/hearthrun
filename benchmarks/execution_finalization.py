"""Bounded final reports; raw attempts and existing populations are preserved."""
import json

MAX_FINAL_BYTES = 16 * 1024 * 1024
MAX_LINE_BYTES = 16 * 1024


def bounded_json(value, maximum=MAX_FINAL_BYTES):
    result = bytearray()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)
    for chunk in encoder.iterencode(value):
        raw = chunk.encode()
        if len(result) + len(raw) + 1 > maximum:
            raise ValueError("final JSON output exceeds explicit byte bound")
        result.extend(raw)
    result.extend(b"\n")
    return bytes(result)


def bounded_rows(rows):
    result = bytearray()
    for row in rows:
        raw = bounded_json(row, MAX_LINE_BYTES)
        if len(result) + len(raw) > MAX_FINAL_BYTES:
            raise ValueError("derived rows exceed explicit byte bound; raw source samples retained")
        result.extend(raw)
    return bytes(result)


def check_budget(campaign, base, payloads=(), extra_inodes=0):
    """Conservative pre-write plan plus actual post-write checks on the same work."""
    campaign.account()
    observed = base.capacity(campaign.work)
    unit = base.os.statvfs(campaign.work).f_frsize
    base.n.require(type(unit) is int and 0 < unit <= 1024 * 1024, "unsupported evidence allocation unit")
    payloads = tuple(payloads)
    base.n.require(all(type(raw) is bytes and len(raw) <= MAX_FINAL_BYTES for raw in payloads), "unbounded final payload")
    count = len(payloads) + extra_inodes
    # Round each file's data and allow one allocation unit for its directory
    # entry. Extra directories also receive an allocation unit. No quota change.
    charge = sum(((len(raw) + unit - 1) // unit + 1) * unit for raw in payloads) + extra_inodes * unit
    base.n.require(campaign.allocated + charge <= base.MAX_EVIDENCE_BYTES,
                   "final outputs would exceed existing 2GB retained evidence bound")
    base.n.require(campaign.retained_inodes + count <= observed["hard_inodes"]
                   and observed["available_inodes"] >= base.SHARD_HEADROOM_INODES + count,
                   "final outputs lack existing inode headroom/hard capacity")
    base.n.require(observed["available_bytes"] >= base.SHARD_HEADROOM_BYTES + charge,
                   "final outputs lack existing byte headroom")
    return {"retained_accounted_bytes": campaign.allocated, "retained_inodes": campaign.retained_inodes,
            "available_bytes": observed["available_bytes"], "available_inodes": observed["available_inodes"],
            "hard_bytes": observed["hard_bytes"], "hard_inodes": observed["hard_inodes"]}


def write_outputs(campaign, base, outputs):
    outputs = tuple(outputs)
    check_budget(campaign, base, (raw for _, raw in outputs))
    try:
        for path, raw in outputs:
            base.n.write_synthetic(path, raw)
            check_budget(campaign, base)
    finally:
        # Even partial writes, errors and failed reports remain charged.
        campaign.account()


def finalize_campaign(campaign, base, analyze, interrupted):
    error = None
    analysis = None
    try:
        summary = bounded_json(campaign.summary_data(interrupted))
        write_outputs(campaign, base, [(campaign.work / "summary.json", summary)])
        analysis = analyze(campaign.work)
        rows, report = bounded_rows(analysis["raw_rows"]), bounded_json(analysis)
        write_outputs(campaign, base, [(campaign.work / "execution-samples.jsonl", rows),
                                       (campaign.work / "execution-analysis.json", report)])
    except BaseException as failure:
        error = failure
    try:
        campaign.finalization_accounting = {"status": "PASS", **check_budget(campaign, base)}
    except Exception as failure:
        campaign.finalization_accounting = {"status": "FAIL", "retained_accounted_bytes": campaign.allocated,
                                            "retained_inodes": campaign.retained_inodes, "error": str(failure)[:1024]}
        if error is not None:
            raise ValueError(f"finalization failed: {error}; final accounting failed: {failure}") from error
        raise
    if error is not None:
        raise error
    return analysis
