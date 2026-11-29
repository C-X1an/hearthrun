"""Pure consumer checks: actual preflight method/decoders, no host preflight.

The superclass, retained-source writer and file reads are bounded test models.
No process, socket, cgroup, runtime clock or native workload is invoked.
"""
import ast
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmarks"))
from execution_provenance import parse_document
from execution_telemetry import FEATURE

fixture = ROOT / "tests/fixtures/b02-environment-finite.json"


def strict_decoder():
    tree = ast.parse((ROOT / "tests/e2e/native.py").read_text(encoding="utf-8"))
    nodes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Failure"
             or isinstance(node, ast.FunctionDef) and node.name in {"require", "duplicate_checked", "strict_json"}
             or isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "MAX_CAPTURE"
                                                    for target in node.targets)]
    namespace = {"json": json, "Any": Any}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "actual-native-json-decoder", "exec"), namespace)
    return namespace


NATIVE = strict_decoder()


class EnvironmentReached(Exception):
    def __init__(self, environment):
        self.environment = environment


def consume(raw, build_raw=None):
    """Run the exact method until immediately after internal environment decode."""
    build = {"verification_features": [FEATURE], "build_command": ["cargo", "build", "--features", FEATURE]}
    if build_raw is None:
        build_raw = json.dumps(build).encode()
    reads, superclass = [], []

    def read_file(path, maximum):
        reads.append((str(path), maximum))
        value = raw if Path(path).name == "environment.json" else build_raw
        NATIVE["require"](len(value) <= maximum, "observed file exceeds its byte bound")
        return value

    class Parent:
        def preflight(self):
            superclass.append(True)

    def retained(_self, _base, environment):
        # The observer is reached only after the actual reader succeeds. Stop
        # here: source retention, filesystem writes and native setup are unrun.
        raise EnvironmentReached(environment)

    parsed = ast.parse((ROOT / "benchmarks/execution_campaign.py").read_text(encoding="utf-8"))
    owner = next(node for node in parsed.body if isinstance(node, ast.ClassDef) and node.name == "ExecutionCampaign")
    method = next(node for node in owner.body if isinstance(node, ast.FunctionDef) and node.name == "preflight")
    cls = ast.ClassDef(name="ActualConsumer", bases=[ast.Name(id="Parent", ctx=ast.Load())], keywords=[],
                       body=[method], decorator_list=[])
    analyzer = ast.parse((ROOT / "benchmarks/analyze_execution.py").read_text(encoding="utf-8"))
    feature = next(node for node in analyzer.body if isinstance(node, ast.FunctionDef) and node.name == "feature_command")
    base = SimpleNamespace(n=SimpleNamespace(strict_json=NATIVE["strict_json"], read_file=read_file,
                                            absolute=Path, require=NATIVE["require"]))
    namespace = {"Parent": Parent, "base": base, "FEATURE": FEATURE, "require": NATIVE["require"],
                 "retain_provenance": retained, "parse_document": parse_document}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[feature, cls], type_ignores=[])),
                 "actual-b02-preflight-method", "exec"), namespace)
    namespace["analyze_execution"] = SimpleNamespace(feature_command=namespace["feature_command"])
    consumer = namespace["ActualConsumer"]()
    consumer.args, consumer.work = SimpleNamespace(build_record="/synthetic/build.json"), Path("/synthetic/work")
    try:
        consumer.preflight()
    except EnvironmentReached as observed:
        return observed.environment, reads, superclass
    raise AssertionError("preflight did not reach the internal document boundary")


class EnvironmentReader(unittest.TestCase):
    def test_actual_producer_shape_retains_fractional_loads(self):
        raw = fixture.read_bytes()
        try:
            environment, reads, superclass = consume(raw)
        except Exception as error:
            self.fail(f"finite internally generated environment was refused: {error}")
        expected = json.loads(raw)
        self.assertEqual(environment, expected)
        self.assertEqual(environment["background_load_start"], [2.7822265625, 2.72216796875, 2.41796875])
        self.assertTrue(all(type(value) is float for value in environment["background_load_start"]))
        self.assertEqual(reads, [("/synthetic/build.json", 64 * 1024), ("/synthetic/work/environment.json", 128 * 1024)])
        self.assertEqual(superclass, [True])

    def test_duplicate_root_or_nested_keys_are_rejected(self):
        for raw in (b'{"boot_id":"x","boot_id":"y"}', b'{"nested":{"load":1.0,"load":2.0}}'):
            with self.subTest(raw=raw), self.assertRaises((ValueError, NATIVE["Failure"])):
                consume(raw)

    def test_nonfinite_constants_and_overflow_are_rejected(self):
        for number in (b"NaN", b"Infinity", b"-Infinity", b"1e999"):
            with self.subTest(number=number), self.assertRaises((ValueError, NATIVE["Failure"])):
                consume(b'{"background_load_start":[' + number + b",1.0,2.0]}")

    def test_environment_remains_a_bounded_object(self):
        for raw in (b"[]", b"null", b'{"padding":"' + b"x" * (128 * 1024) + b'"}'):
            with self.subTest(length=len(raw)), self.assertRaises((ValueError, NATIVE["Failure"], TypeError)):
                consume(raw)

    def test_build_record_keeps_actual_strict_decoder(self):
        build = {"verification_features": [FEATURE], "build_command": ["cargo", "build", "--features", FEATURE],
                 "not_an_integer": 0.5}
        with self.assertRaisesRegex(NATIVE["Failure"], "floating-point JSON number"):
            consume(fixture.read_bytes(), json.dumps(build).encode())

    def test_ipc_observation_decoder_still_rejects_floats_and_duplicate_keys(self):
        for raw in (b'{"v":1,"value":0.5}', b'{"v":1,"v":1}'):
            with self.subTest(raw=raw), self.assertRaises(NATIVE["Failure"]):
                NATIVE["strict_json"](raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
