"""Retained source/build proof for the explicitly instrumented B-02 population.

The fingerprint format matches scripts/capture.py. Inventories bind every
source entry; the four named source bodies are retained for direct inspection.
This is integrity provenance for trusted captures, not a signature or an oracle
for a malicious operator who can replace the complete evidence population.
"""
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import stat

from execution_telemetry import require, unique_object

FORMAT = "hearthrun-source-evidence-v1"
DIRECTORY = "execution-provenance"
MAX_ENTRIES = 4096
MAX_SOURCE_FILE = 64 * 1024 * 1024
MAX_SOURCE_TOTAL = 128 * 1024 * 1024
MAX_SOURCE_EVIDENCE = 8 * 1024 * 1024
MAX_CAPTURE = 256 * 1024
MAX_BUILD = 64 * 1024
MAX_LOG = 2 * 1024 * 1024
EXCLUDED = {".git", ".work", "target", "verification", "__pycache__"}
SOURCES = {"observer_source_sha256": "crates/supervisor/src/execution_observer.rs",
           "driver_source_sha256": "benchmarks/execution_campaign.py",
           "cgroup_source_sha256": "crates/launcher/src/cgroup.rs",
           "lifecycle_source_sha256": "crates/supervisor/src/lifecycle.rs"}


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def parse_document(raw):
    def finite(text):
        number = float(text)
        require(math.isfinite(number), "nonfinite capture number")
        return number
    value = json.loads(raw, object_pairs_hook=unique_object, parse_float=finite,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite provenance JSON")))
    require(type(value) is dict, "provenance document must be an object")
    return value


def hex_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def source_fingerprint(entries):
    require(type(entries) is list and 0 < len(entries) <= MAX_ENTRIES, "invalid source inventory count")
    indexed, children = {}, {}
    total = 0
    for entry in entries:
        require(type(entry) is dict, "source entry is not an object")
        name = entry.get("path")
        require(isinstance(name, str) and name and len(name.encode()) <= 4096 and "\\" not in name
                and all(part and part not in {".", ".."} | EXCLUDED for part in name.split("/"))
                and not name.startswith("/") and name not in indexed, "invalid/duplicate source path")
        require(type(entry.get("mode")) is int and 0 <= entry["mode"] <= 0o7777, "invalid source mode")
        kind = entry.get("kind")
        fields = {"path", "kind", "mode"}
        if kind == "file":
            require(set(entry) == fields | {"size", "sha256"} and hex_digest(entry["sha256"])
                    and type(entry["size"]) is int and 0 <= entry["size"] <= MAX_SOURCE_FILE, "invalid source file")
            total += entry["size"]
        elif kind == "symlink":
            require(set(entry) == fields | {"target"} and isinstance(entry["target"], str)
                    and 0 < len(entry["target"].encode()) <= 4096, "invalid source symlink")
        else:
            require(kind == "directory" and set(entry) == fields, "invalid source kind")
        indexed[name] = entry
        parent = name.rpartition("/")[0]
        children.setdefault(parent, []).append(name)
    require(total <= MAX_SOURCE_TOTAL, "source inventory byte bound exceeded")
    for name in indexed:
        parent = name.rpartition("/")[0]
        require(not parent or parent in indexed and indexed[parent]["kind"] == "directory", "missing source parent")
    result = hashlib.sha256(b"hearthrun-source-v2\0")

    def field(raw):
        result.update(len(raw).to_bytes(8, "big"))
        result.update(raw)

    def visit(parent):
        for name in sorted(children.get(parent, []), key=lambda item: item.rsplit("/", 1)[-1]):
            entry = indexed[name]
            field(name.encode())
            field(str(entry["mode"]).encode())
            field(entry["kind"].encode())
            if entry["kind"] == "directory":
                visit(name)
            elif entry["kind"] == "file":
                field(bytes.fromhex(entry["sha256"]))
            else:
                field(entry["target"].encode())
    visit("")
    return result.hexdigest()


def validate_source(document):
    require(type(document) is dict and set(document) == {"format", "source_sha256", "entries", "bodies"}
            and document["format"] == FORMAT, "unknown source evidence format")
    observed = source_fingerprint(document["entries"])
    require(observed == document["source_sha256"], "source inventory fingerprint differs")
    indexed = {entry["path"]: entry for entry in document["entries"]}
    bodies = document["bodies"]
    require(type(bodies) is dict and set(bodies) == set(SOURCES.values()), "missing named source bodies")
    declared = {}
    for field, path in SOURCES.items():
        text = bodies[path]
        require(isinstance(text, str) and len(text) <= 2 * MAX_SOURCE_FILE, "source body exceeds bound")
        raw = bytes.fromhex(text)
        entry = indexed.get(path, {})
        require(entry.get("kind") == "file" and len(raw) == entry["size"]
                and digest(raw) == entry["sha256"], "retained source body differs from inventory")
        declared[field] = digest(raw)
    return observed, declared


def collect_source(root, capture):
    """Linux read-only owned-descriptor walk; never follows source symlinks."""
    before = capture.source_digest(root)
    entries, bodies = [], {}
    total = 0

    def visit(directory, prefix):
        nonlocal total
        with os.scandir(directory) as scanned:
            names = sorted(entry.name for entry in scanned if entry.name not in EXCLUDED)
        require(len(names) <= MAX_ENTRIES, "source directory count exceeded")
        for name in names:
            require(name and "/" not in name and "\\" not in name and name not in {".", ".."}, "unsupported source name")
            rel = prefix + name
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            row = {"path": rel, "mode": stat.S_IMODE(info.st_mode)}
            if stat.S_ISLNK(info.st_mode):
                row.update(kind="symlink", target=os.readlink(name, dir_fd=directory))
                entries.append(row)
            elif stat.S_ISDIR(info.st_mode):
                row["kind"] = "directory"
                entries.append(row)
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
                try:
                    opened = os.fstat(fd)
                    require((opened.st_dev, opened.st_ino, opened.st_mode) == (info.st_dev, info.st_ino, info.st_mode),
                            "source directory changed during snapshot")
                    visit(fd, rel + "/")
                finally:
                    os.close(fd)
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_SOURCE_FILE, "unsupported/oversize source entry")
                total += info.st_size
                require(total <= MAX_SOURCE_TOTAL, "source snapshot exceeds byte bound")
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
                try:
                    opened = os.fstat(fd)
                    require((opened.st_dev, opened.st_ino, opened.st_mode) == (info.st_dev, info.st_ino, info.st_mode),
                            "source file changed before snapshot")
                    hashed, retained, count = hashlib.sha256(), bytearray(), 0
                    while chunk := os.read(fd, 65536):
                        count += len(chunk)
                        require(count <= MAX_SOURCE_FILE, "source grew during snapshot")
                        hashed.update(chunk)
                        if rel in SOURCES.values():
                            retained.extend(chunk)
                    after = os.fstat(fd)
                    require(count == opened.st_size == after.st_size
                            and opened.st_mtime_ns == after.st_mtime_ns, "source changed during snapshot")
                    row.update(kind="file", size=count, sha256=hashed.hexdigest())
                    entries.append(row)
                    if rel in SOURCES.values():
                        bodies[rel] = bytes(retained).hex()
                finally:
                    os.close(fd)
            require(len(entries) <= MAX_ENTRIES, "source inventory count exceeded")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        visit(fd, "")
    finally:
        os.close(fd)
    document = {"format": FORMAT, "source_sha256": before, "entries": entries, "bodies": bodies}
    observed, _ = validate_source(document)
    require(observed == capture.source_digest(root), "source changed while retaining build evidence")
    return document


def validate_provenance(environment, proof, read):
    """Bind declarations to retained capture, complete raw logs and source data."""
    source_raw, build_raw, capture_raw = (read(DIRECTORY + "/" + name) for name in
                                          ("source.json", "build-record.json", "build-capture.json"))
    require(len(source_raw) <= MAX_SOURCE_EVIDENCE and len(build_raw) <= MAX_BUILD
            and len(capture_raw) <= MAX_CAPTURE, "retained provenance exceeds bound")
    require(digest(source_raw) == proof.get("source_evidence_sha256")
            and digest(build_raw) == proof.get("build_record_sha256"), "retained provenance file identity differs")
    source, build, captured = parse_document(source_raw), parse_document(build_raw), parse_document(capture_raw)
    fingerprint, sources = validate_source(source)
    require(all(proof.get(key) == value for key, value in sources.items()), "declared source hash differs from retained source")
    fingerprinted = {key: value for key, value in environment.items() if key != "environment_id"}
    require(digest(encode(fingerprinted)) == environment.get("environment_id"), "environment fingerprint differs")
    require(build == environment.get("build") and build.get("source_sha256") == fingerprint
            and environment.get("source_sha256") == fingerprint and proof.get("public_source_sha256") == fingerprint,
            "build/environment/retained source identity differs")
    require(digest(capture_raw) == build.get("capture_manifest_sha256") == proof.get("build_capture_manifest_sha256")
            and captured.get("schema_version") == 1 and captured.get("status") == "PASS"
            and type(captured.get("exit_code")) is int and captured["exit_code"] == 0
            and captured.get("timed_out") is False and captured.get("log_errors") == []
            and captured.get("source_sha256_before") == captured.get("source_sha256_after") == fingerprint
            and captured.get("command") == build.get("build_command"), "captured build/source provenance differs")
    require(type(captured.get("logs")) is dict and set(captured["logs"]) == {"stdout", "stderr"}, "missing captured build logs")
    for label in ("stdout", "stderr"):
        raw = read(DIRECTORY + "/build-" + label + ".bin")
        item = captured["logs"][label]
        require(len(raw) <= MAX_LOG and item.get("truncated") is False and item.get("eof_observed") is True
                and type(item.get("retained_bytes")) is int and type(item.get("total_bytes")) is int
                and item["retained_bytes"] == item["total_bytes"] == len(raw)
                and digest(raw) == item.get("sha256") == item.get("full_stream_sha256"), "retained build log differs/incomplete")
    return sources


def retain_provenance(campaign, base, environment):
    """Copy a trusted capture and exact source evidence into this NEW population."""
    from execution_finalization import bounded_json, check_budget, write_outputs
    capture_path = base.n.absolute(campaign.args.build_capture)
    capture_raw = base.n.read_file(capture_path, MAX_CAPTURE)
    captured = parse_document(capture_raw)
    build_raw = base.n.read_file(base.n.absolute(campaign.args.build_record), MAX_BUILD)
    source = collect_source(base.ROOT, base.c)
    source_raw = bounded_json(source, MAX_SOURCE_EVIDENCE)
    payloads = {"source.json": source_raw, "build-record.json": build_raw, "build-capture.json": capture_raw}
    for label in ("stdout", "stderr"):
        rel = captured["logs"][label]["path"]
        require(isinstance(rel, str) and rel and "\\" not in rel and not PurePosixPath(rel).is_absolute()
                and all(part not in {"", ".", ".."} for part in rel.split("/")), "invalid capture log path")
        payloads["build-" + label + ".bin"] = base.n.read_file(capture_path.parent / rel, MAX_LOG)
    _, sources = validate_source(source)
    proof = {**sources, "source_evidence_sha256": digest(source_raw), "build_record_sha256": digest(build_raw),
             "public_source_sha256": source["source_sha256"], "build_capture_manifest_sha256": digest(capture_raw)}
    validate_provenance(environment, proof, lambda rel: payloads[rel.split("/", 1)[1]])
    directory = campaign.work / DIRECTORY
    check_budget(campaign, base, payloads.values(), extra_inodes=1)
    base.n.new_private(directory)
    write_outputs(campaign, base, [(directory / name, raw) for name, raw in payloads.items()])
    return proof
