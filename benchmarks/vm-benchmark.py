#!/usr/bin/env python3
"""Measure paired JVM, direct JNI, and integer VM execution."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
from statistics import median
import sys

from compare import Runner, checked, digest, java_tool
from workload_output import require


FIXTURES = {
    "branch-loop": "VmIntFixture#branchLoop(II)I",
    "switch": "VmSwitchFixture#switches(II)I",
    "mixed-long": "VmLongFixture#mixedLong(JJI)J",
}
CANDIDATE_MODES = ("register", "dual")
VM_SEED = 42
INPUT_SEED = "6a09e667f3bcc909"
PROBE_ITERATIONS = 4096
FULL = {"forks": 12, "warmups": 5, "trials": 7, "iterations": 262144}
SMOKE = {"forks": 1, "warmups": 1, "trials": 2, "iterations": 4096}
JAVA_FLAGS = ("-Xms128m", "-Xmx128m", "--enable-native-access=ALL-UNNAMED")
BUILD_FLAGS = (
    "--profile", "compatibility", "--analysis-resistance", "off", "--padding-count", "0",
    "--max-jvm-bridge-instructions", "0", "--unsupported", "fail",
    "--native-optimization", "speed", "--native-jobs", "1",
)


def executable(name):
    found = shutil.which(name)
    require(found, f"Executable not found: {name}")
    return Path(found).absolute()


def distribution(runner, java, source, snapshot, revision):
    libs = source / "lib"
    require((libs / "native-obfuscator.jar").is_file(), f"No installed CLI JAR under {libs}")
    snapshot.mkdir(parents=True)
    jars = [Path(shutil.copyfile(jar, snapshot / jar.name)) for jar in sorted(libs.glob("*.jar"))]
    command = [java, "-cp", os.pathsep.join(map(str, jars)), "dev.nativeobfuscator.Main"]
    _, version, _ = checked(runner.run([*command, "--version"], snapshot / "version"))
    return command, {"path": str(source), "snapshot": str(snapshot), "revision": revision,
                     "version": version.strip(), "jarSha256": {jar.name: digest(jar) for jar in jars}}


def build_artifact(runner, command, source, directory, selector, vm_seed, zig, vm_mode=None):
    artifact = directory / "protected.jar"
    build = [*command, "harden", "--input", source, "--output", artifact, "--include", selector, *BUILD_FLAGS]
    if vm_seed is not None:
        build.extend(("--native-vm-seed", str(vm_seed)))
    if vm_mode is not None:
        build.extend(("--native-vm-mode", vm_mode))
    if zig:
        build.extend(("--zig", zig))
    execution, stdout, _ = checked(runner.run(build, directory / "harden"))
    *decisions, final = [json.loads(line) for line in stdout.splitlines()]
    selected = {row["method"] for row in decisions if row.get("result") == "selected"}
    virtualized = {row["method"] for row in decisions if row.get("result") == "native-vm-selected"}
    require(selected == {selector} and virtualized == ({selector} if vm_seed is not None else set()),
            f"Unexpected native or VM selection for {selector}. See {directory / 'harden'}.*")
    if vm_mode is not None:
        mode_reasons = {f"{label} virtual machine ({vm_mode})" for label in ("integer", "numeric")}
        require(any(row.get("result") == "native-vm-selected" and row.get("method") == selector
                    and row.get("reason") in mode_reasons for row in decisions),
                f"Build did not select {vm_mode} for {selector}. See {directory / 'harden'}.*")
    verification = final.get("verification", {})
    artifact_hash = digest(artifact)
    require(final.get("status") == "staged" and verification.get("structurallyValid") is True
            and verification.get("verifiedMethods") == [selector]
            and verification.get("originalSha256") == digest(source)
            and verification.get("stagedSha256") == artifact_hash,
            f"Unexpected staged verification result. See {directory / 'harden'}.*")
    metadata = {"jarSha256": artifact_hash, "jarBytes": artifact.stat().st_size,
                "hardenMs": execution["elapsedMs"], "virtualized": sorted(virtualized)}
    if vm_mode is not None:
        metadata["vmMode"] = vm_mode
    return artifact, metadata


def run_java(runner, java, jar, fixture, phase, arguments, log):
    verification = ("-Xverify:all", "-Xcheck:jni") if phase == "probe" else ()
    execution, stdout, stderr = checked(runner.run(
        [java, *JAVA_FLAGS, *verification, "-jar", jar, fixture, phase, INPUT_SEED, *arguments], log))
    require("WARNING in native method" not in stdout + stderr, f"JNI check warning. See {log}.*")
    return execution, stdout


def probe(runner, java, jar, fixture, log):
    _, stdout = run_java(runner, java, jar, fixture, "probe", [PROBE_ITERATIONS], log)
    match = re.fullmatch(r"probe ([0-9a-f]{16})\n?", stdout.replace("\r\n", "\n"))
    require(match, f"Invalid probe output. See {log}.*")
    return match[1]


def measure(runner, java, jar, fixture, sampling, log):
    warmups, trials, iterations = (sampling[key] for key in ("warmups", "trials", "iterations"))
    execution, stdout = run_java(runner, java, jar, fixture, "measure", [iterations, warmups, trials], log)
    rows = stdout.splitlines()
    require(len(rows) == warmups + trials, f"Incorrect sample count. See {log}.*")
    checksums = []
    for i, row in enumerate(rows[:warmups]):
        match = re.fullmatch(rf"warmup {i} ([0-9a-f]{{16}})", row)
        require(match, f"Invalid warmup output. See {log}.*")
        checksums.append(match[1])
    samples = []
    for i, row in enumerate(rows[warmups:]):
        match = re.fullmatch(rf"trial {i} ([1-9][0-9]*) ([0-9a-f]{{16}})", row)
        require(match, f"Invalid trial output. See {log}.*")
        samples.append({"elapsedNs": int(match[1]), "checksum": match[2]})
    return {"processMs": execution["elapsedMs"], "warmupChecksums": checksums, "trials": samples,
            "medianNsPerCall": median(sample["elapsedNs"] for sample in samples) / iterations}


def fork_order(modes, fork):
    # Rotations balance run position, and reversal changes which mode runs immediately before each mode.
    cycle, offset = divmod(fork, len(modes))
    order = modes if cycle % 2 == 0 else modes[::-1]
    return order[offset:] + order[:offset]


def sample_fixture(runner, java, fixture, directory, artifacts, sampling):
    probes = {mode: probe(runner, java, jar, fixture, directory / mode / "probe")
              for mode, jar in artifacts.items()}
    require(len(set(probes.values())) == 1, f"Probe checksum mismatch for {fixture}: {probes}")
    modes = list(artifacts)
    forks = []
    expected = None
    for fork in range(sampling["forks"]):
        order = fork_order(modes, fork)
        measurements = {}
        for mode in order:
            log = directory / mode / f"fork-{fork + 1:02d}"
            sample = measure(runner, java, artifacts[mode], fixture, sampling, log)
            checksums = (sample["warmupChecksums"], [trial["checksum"] for trial in sample["trials"]])
            if expected is None:
                expected = checksums  # The first mode in the first fork is the original JVM.
            require(checksums == expected, f"Sample checksum mismatch for {fixture}/{mode}. See {log}.*")
            measurements[mode] = sample
        forks.append({"number": fork + 1, "order": order, "modes": measurements})

    medians = {mode: [fork["modes"][mode]["medianNsPerCall"] for fork in forks] for mode in modes}
    ratios = [("direct-jni", "jvm"), ("new-vm", "direct-jni")]
    if "old-vm" in modes:
        ratios.extend((("old-vm", "direct-jni"), ("new-vm", "old-vm")))
    for mode in CANDIDATE_MODES:
        variant = f"{mode}-vm"
        if variant in modes:
            ratios.extend((variant, baseline) for baseline in ("jvm", "direct-jni", "new-vm", "old-vm")
                          if baseline in modes)
            matched = f"old-{mode}-vm"
            if matched in modes:
                ratios.append((variant, matched))
    if "dual-vm" in modes and "register-vm" in modes:
        ratios.append(("dual-vm", "register-vm"))
    paired = {}
    for numerator, denominator in ratios:
        values = [lhs / rhs for lhs, rhs in zip(medians[numerator], medians[denominator])]
        paired[f"{numerator}/{denominator}"] = {"median": median(values), "byFork": values}
    return {"probeChecksums": probes, "forks": forks, "pairedRatios": paired,
            "medianNsPerCall": {mode: median(values) for mode, values in medians.items()}}


def run_benchmark(args, output, report):
    env = os.environ.copy()
    for variable in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVAC_OPTIONS",
                     "NATIVE_OBFUSCATOR_ZIG"):
        env.pop(variable, None)
    compiler = executable(str(args.zig) if args.zig else args.cc or env.get("CC", "cc"))
    env["CC"] = str(compiler)
    runner = Runner(env, args.timeout, None)
    java, javac, jar_tool = (executable(java_tool(tool)) for tool in ("java", "javac", "jar"))
    _, out, err = checked(runner.run([java, "-version"], output / "java-version"))
    report["settings"]["java"] = {"path": str(java), "version": (out + err).strip()}
    _, out, err = checked(runner.run([compiler, "version" if args.zig else "--version"], output / "compiler-version"))
    report["settings"]["compiler"] = {"path": str(compiler), "version": (out + err).strip(),
                                       "sha256": digest(compiler), "zig": args.zig is not None}
    baseline = None
    if args.baseline is not None:
        baseline, report["tools"]["baseline"] = distribution(
            runner, java, args.baseline.resolve(), output / "tools" / "baseline", args.baseline_revision)
    candidate, report["tools"]["candidate"] = distribution(
        runner, java, args.candidate.resolve(), output / "tools" / "candidate", args.candidate_revision)

    classes = output / "classes"
    classes.mkdir()
    sources = sorted(Path(__file__).resolve().with_name("vm").glob("*.java"))
    checked(runner.run([javac, "--release", "21", "-d", classes, *sources], output / "javac"))
    source = output / "input.jar"
    checked(runner.run([jar_tool, "--create", "--file", source, "--main-class", "VmBenchmark",
                        "--date=2020-01-01T00:00:00Z", "-C", classes, "."], output / "jar"))
    report["input"] = {"jarSha256": digest(source), "jarBytes": source.stat().st_size,
                       "sourcesSha256": {path.name: digest(path) for path in sources}}

    for fixture in args.fixture or ["branch-loop"]:
        directory = output / fixture
        selector = FIXTURES[fixture]
        builds = {"direct-jni": (candidate, None, None)}
        if baseline is not None and (fixture == "branch-loop" or args.match_baseline_modes):
            builds["old-vm"] = baseline, VM_SEED, None
        builds["new-vm"] = candidate, VM_SEED, None
        for mode in args.candidate_mode or ():
            builds[f"{mode}-vm"] = candidate, VM_SEED, mode
            if args.match_baseline_modes:
                builds[f"old-{mode}-vm"] = baseline, VM_SEED, mode
        (directory / "jvm").mkdir(parents=True)
        artifacts = {"jvm": source}
        metadata = {}
        report["fixtures"][fixture] = {"selector": selector, "builds": metadata}
        print(f"Running {fixture} ({', '.join(['jvm', *builds])})", flush=True)
        for mode, (command, seed, vm_mode) in builds.items():
            mode_dir = directory / mode
            mode_dir.mkdir()
            artifacts[mode], metadata[mode] = build_artifact(
                runner, command, source, mode_dir, selector, seed, compiler if args.zig else None, vm_mode)
        report["fixtures"][fixture].update(
            sample_fixture(runner, java, fixture, directory, artifacts, report["settings"]["sampling"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="Optional installed old distribution directory for branch-loop")
    parser.add_argument("--match-baseline-modes", action="store_true",
                        help="Measure both distributions on every selected fixture and backend")
    parser.add_argument("--candidate", required=True, type=Path, help="Installed new distribution directory")
    parser.add_argument("--baseline-revision", help="Record the source revision of the old distribution")
    parser.add_argument("--candidate-revision", help="Record the source revision of the new distribution")
    parser.add_argument("--output", required=True, type=Path, help="New directory for artifacts and summary.json")
    parser.add_argument("--fixture", choices=FIXTURES, action="append",
                        help="Repeat to select multiple fixtures. Defaults to branch-loop.")
    parser.add_argument("--candidate-mode", choices=CANDIDATE_MODES, action="append",
                        help="Add a candidate VM backend to the default stack comparison. Repeat to add both.")
    parser.add_argument("--smoke", action="store_true", help="Use one short fork per mode for validation")
    parser.add_argument("--timeout", type=int, default=300, help="Timeout per command in seconds")
    compilers = parser.add_mutually_exclusive_group()
    compilers.add_argument("--cc", help="C executable to use for all builds (default: CC or cc)")
    compilers.add_argument("--zig", type=Path, help="Zig executable to use for all builds")
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    if args.fixture and len(args.fixture) != len(set(args.fixture)):
        parser.error("Each fixture may be selected once")
    if args.candidate_mode and len(args.candidate_mode) != len(set(args.candidate_mode)):
        parser.error("Each candidate VM mode may be selected once")
    if args.baseline is None and args.baseline_revision is not None:
        parser.error("--baseline-revision requires --baseline")
    if args.match_baseline_modes and args.baseline is None:
        parser.error("--match-baseline-modes requires --baseline")
    output = args.output.resolve()
    try:
        output.mkdir(parents=True, exist_ok=False)
    except OSError as error:
        parser.error(str(error))
    settings = {"samplingMode": "smoke" if args.smoke else "full", "sampling": SMOKE if args.smoke else FULL,
                "probeIterations": PROBE_ITERATIONS, "inputSeedHex": INPUT_SEED, "vmSeed": VM_SEED,
                "javaFlags": JAVA_FLAGS, "buildFlags": BUILD_FLAGS, "timeoutSeconds": args.timeout}
    if args.candidate_mode:
        settings["candidateModes"] = args.candidate_mode
    if args.match_baseline_modes:
        settings["matchedBaselineModes"] = True
    report = {"schema": 1, "argv": sys.argv, "host": {"platform": platform.platform(), "machine": platform.machine()},
              "settings": settings, "runnerSha256": digest(Path(__file__)), "tools": {}, "fixtures": {}}
    report_file = output / "summary.json"
    try:
        run_benchmark(args, output, report)
        report["status"] = "passed"
    except (OSError, ValueError) as error:
        report.update(status="failed", error=str(error))
        print(f"{error}", file=sys.stderr)
    finally:
        report_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Report written to {report_file}")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
