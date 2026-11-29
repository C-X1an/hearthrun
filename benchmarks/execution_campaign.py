#!/usr/bin/env python3
"""Separate instrumented Rust B-02 population. No builds or host provisioning."""
import argparse
import json
import os
from pathlib import Path
import signal

import campaign as base
import analyze_execution
from execution_telemetry import FEATURE, POPULATION
from execution_provenance import parse_document, retain_provenance
from execution_finalization import bounded_json, finalize_campaign, write_outputs


class ExecutionShard(base.Shard):
    def start(self):
        self.environment.update(HEARTHRUN_EXECUTION_ENABLE="1",
                                HEARTHRUN_EXECUTION_RUN_ID=self.args_run_id,
                                HEARTHRUN_EXECUTION_SHARD=self.work.name,
                                HEARTHRUN_EXECUTION_TRACE=str(self.work / "execution-telemetry.jsonl"))
        super().start()

    def __init__(self, args):
        super().__init__(args)
        self.args_run_id = args.execution_run_id

    def cleanup(self):
        errors = super().cleanup()
        if self.created_work and self.server is not None:
            try:
                base.json_file(self.work / "execution-owner.json", {
                    "run_id": self.args_run_id, "shard": self.work.name,
                    "pid": self.server.proc.pid, "exit_code": self.server.proc.poll(),
                    "instance_id": self.instance})
            except Exception as error:
                errors.append(f"exact observer supervisor exit retention failed: {error}")
        return errors


class ExecutionCampaign(base.Campaign):
    shard_type = ExecutionShard

    def __init__(self, args):
        super().__init__(args)
        args.execution_run_id = self.run_id

    def account(self):
        super().account()
        # The base walk counts root's inode but omits root's directory bytes.
        # The separate telemetry population charges those bytes as well.
        info = self.work.lstat()
        self.allocated += max(info.st_size, info.st_blocks * 512)

    def preflight(self):
        build = base.n.strict_json(base.n.read_file(base.n.absolute(self.args.build_record), 64 * 1024))
        base.n.require(build.get("verification_features") == [FEATURE], "requires exact separate telemetry artifact")
        analyze_execution.feature_command(build.get("build_command"))
        super().preflight()
        environment = parse_document(base.n.read_file(self.work / "environment.json", 128 * 1024))
        retained = retain_provenance(self, base, environment)
        proof = {
            "population": POPULATION, "feature": FEATURE, "run_id": self.run_id,
            "environment_id": self.environment_id, **retained,
            "supervisor_sha256": build["binary_sha256"]["hearthrun-supervisor"],
            "clock_identity": {"clock": "CLOCK_MONOTONIC", "boot_id": environment["boot_id"],
                               "time_namespace": os.readlink("/proc/self/ns/time")}}
        write_outputs(self, base, [(self.work / "execution-population.json", bounded_json(proof))])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bin-dir", "doctor", "fixture", "cgroup-root", "work", "build-record", "build-capture", "host-record", "aggregate-fixture"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--mode", choices=("smoke", "full"), required=True)
    parser.add_argument("--seed", type=int, default=21080)
    args = parser.parse_args()
    args.workload = "B-02"
    campaign = ExecutionCampaign(args)
    error, code = None, 1

    def terminate(_signum, _frame):
        raise base.n.Failure("instrumented B-02 campaign termination requested")

    signal.signal(signal.SIGTERM, terminate)
    try:
        campaign.preflight()
        campaign.hold_smoke()
        for seed in range(1 if args.mode == "smoke" else 5):
            for size in base.SIZES:
                for concurrency in campaign.transform_concurrency:
                    campaign.run_group("B-02", seed, seed, size, concurrency)
        code = 1 if campaign.failed else 0
    except base.n.Blocked as failure:
        error, code = str(failure), 78
    except BaseException as failure:
        error = f"{type(failure).__name__}: {failure}"[:2048]
    finally:
        try:
            campaign.release_reserve()
        except Exception as failure:
            error = f"{error}; reserve finalization: {type(failure).__name__}: {failure}"[:4096]
            code = 1
        if campaign.active is not None:
            try:
                errors = campaign.active.cleanup()
                base.n.require(not errors, f"active shard teardown failed: {errors}")
            except Exception as failure:
                error = f"{error}; active teardown: {type(failure).__name__}: {failure}"[:4096]
                code = 1
        if campaign.work.exists() and campaign.environment_id:
            try:
                analysis = finalize_campaign(campaign, base, analyze_execution.analyze, error)
                if analysis["status"] != "PASS":
                    code = 1
            except Exception as failure:
                error = f"{error}; telemetry finalization: {type(failure).__name__}: {failure}"[:4096]
                code = 1
        print(json.dumps({"case": "execution_telemetry_campaign", "population": POPULATION,
                          "status": "PASS" if code == 0 else "BLOCKED" if code == 78 else "FAIL",
                          "completed_samples": len(campaign.rows), "error": error,
                          "finalization_accounting": getattr(campaign, "finalization_accounting", None)}), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
