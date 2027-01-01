#!/usr/bin/env python3
"""Run common Java-to-native and C/LLVM comparison workloads."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shutil
import stat
from statistics import median
import subprocess
from time import perf_counter_ns
import zipfile

from tool_environment import tool_environment
from workload_output import BATCH_SWEEP_SIZES, BATCH_SWEEP_WORKLOADS, WORKLOADS, read_samples, require


HERE = Path(__file__).resolve().parent
OWNER = "AnalysisWorkload$Kernel"
WORKLOAD_METHODS = {"step": "step(I)I", "per_call": "mix(II)I",
                    **{f"batched_{size}": "batch(III)I" for size in BATCH_SWEEP_SIZES}}
TIMED_METHODS = tuple(WORKLOAD_METHODS[name] for name in WORKLOADS)
METHODS = (
    *TIMED_METHODS, "conditional(I)I", "accumulate(I)I", "arrayUpdate([III)I", "retainedWithMonitor([II)I",
)
WORKLOAD_SYMBOLS = {"step": "workload_step", "per_call": "workload_mix", "batched_32": "workload_batch"}
KERNEL_SYMBOLS = tuple(WORKLOAD_SYMBOLS.values())
MACH_O_MAGICS = {
    bytes.fromhex(magic) for magic in (
        "feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "bebafeca", "cafebabf", "bfbafeca",
    )
}
BATCH = 32
LIMITS = {
    "maxBuildMs", "minBuildSuccessPercent", "minNativeCoveragePercent", "minTimedNativeCoveragePercent",
    "maxArtifactGrowthPercent",
    "maxStartupIncreaseMs", "maxRuntimeOverheadPercent", "maxPeakRssOverheadPercent",
    "maxStepOverheadNs", "maxPerCallOverheadPercent", "maxBatchOverheadPercent",
}
WINDOWS = os.name == "nt"
SUFFIX = ".exe" if WINDOWS else ""


def java_tool(name):
    home = os.environ.get("JAVA_HOME")
    return str(Path(home).resolve() / "bin" / (name + SUFFIX)) if home else name


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_limits(name, limits):
    require(isinstance(limits, dict) and limits.keys() <= LIMITS, f"Unknown budget for {name}")
    for key, value in limits.items():
        require(type(value) in (int, float) and 0 <= value < math.inf
                and (not key.startswith("min") or value <= 100), f"Invalid budget {name}.{key}")


def load_adapters(path):
    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"Duplicate JSON field {key}")
            result[key] = value
        return result

    adapters = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    require(isinstance(adapters, list), "The adapter file must contain a JSON array")
    names = {"java-original", "native-obfuscator", "c-original"}
    for adapter in adapters:
        require(isinstance(adapter, dict) and adapter.keys() <= {
            "name", "lane", "build", "version", "relativeTo", "limits",
        }, "Unknown adapter fields")
        name, lane = adapter.get("name"), adapter.get("lane")
        require(isinstance(name, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", name),
                "Adapter name must contain only letters, digits, hyphens or underscores")
        require(name.casefold() not in names, f"Duplicate or reserved adapter name {name}")
        require(lane in ("java", "c"), f"Invalid lane for {name}")
        names.add(name.casefold())
        for key in ("build", "version"):
            argv = adapter.get(key)
            require(isinstance(argv, list) and argv and all(isinstance(item, str) and item for item in argv),
                    f"{name}.{key} must contain a nonempty argument array")
        require("{input}" in adapter["build"] and "{output}" in adapter["build"],
                f"{name}.build must contain separate {{input}} and {{output}} arguments")
        require(adapter.get("relativeTo", "") != name, f"{name} cannot compare against itself")
        limits = adapter.get("limits", {})
        validate_limits(name, limits)
        require(lane == "java" or not limits.keys() & {"minNativeCoveragePercent", "minTimedNativeCoveragePercent"},
                f"Native JVM coverage is unavailable in the C lane ({name})")
    scopes = {"java-original": "java", "native-obfuscator": "java", "c-original": "c"}
    scopes.update((adapter["name"], adapter["lane"]) for adapter in adapters)
    for adapter in adapters:
        reference = adapter.get("relativeTo", f"{adapter['lane']}-original")
        require(isinstance(reference, str) and scopes.get(reference) == adapter["lane"],
                f"Invalid same-lane reference for {adapter['name']}")
    return adapters


class Runner:
    def __init__(self, env, timeout, time_executable):
        self.env = tool_environment(env)
        self.timeout = timeout
        self.time_executable = time_executable

    def run(self, argv, log, *, cwd=None, rss=False):
        command = [str(arg) for arg in argv]
        log.with_suffix(".argv.json").write_text(json.dumps(command) + "\n", encoding="utf-8")
        memory = log.with_suffix(".rss")
        wrapped = rss and self.time_executable is not None
        if wrapped:
            command = [self.time_executable, "-f", "%M", "-o", str(memory), "--", *command]
        started = perf_counter_ns()
        try:
            result = subprocess.run(command, cwd=cwd, env=self.env, capture_output=True, timeout=self.timeout)
            out, err, status = result.stdout, result.stderr, result.returncode
        except subprocess.TimeoutExpired as error:
            out, err, status = error.stdout or b"", error.stderr or b"", None
            err += f"\nTimed out after {self.timeout} seconds\n".encode()
        except OSError as error:
            out, err, status = b"", str(error).encode(), None
        elapsed = (perf_counter_ns() - started) / 1e6
        log.with_suffix(".stdout").write_bytes(out)
        log.with_suffix(".stderr").write_bytes(err)
        peak_rss = None
        if wrapped and status == 0 and memory.is_file():
            value = memory.read_text(encoding="ascii").strip()
            if value.isdecimal() and int(value) > 0:
                peak_rss = int(value)
        return {
            "returnCode": status, "elapsedMs": elapsed, "peakRssKiB": peak_rss,
            "log": str(log),
        }, out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")


def checked(result):
    execution, out, err = result
    require(execution["returnCode"] == 0, f"Command failed. See {execution['log']}.*")
    return execution, out, err


def workload_methods(inspected, workloads):
    status = {None: "unavailable", False: "retained", True: "native"}
    report = {}
    for workload in workloads:
        method = WORKLOAD_METHODS[workload]
        report[workload] = {"method": method, "status": status[inspected.get(method)]}
    return report


def coverage(runner, artifact, log, workloads):
    result, out, _ = runner.run([java_tool("javap"), "-p", "-s", "-classpath", artifact, OWNER], log)
    if result["returnCode"] != 0:
        return {"status": "unavailable", "reason": f"Could not inspect the selected JVM owner. See {log}.*",
                "workloads": workload_methods({}, workloads)}
    inspected = {}
    declaration = None
    for line in out.splitlines():
        if line.strip().startswith("descriptor:") and declaration is not None:
            name, is_native = declaration
            inspected[name + line.split(":", 1)[1].strip()] = is_native
            declaration = None
        elif match := re.search(r"^\s*(.*?)\b(\w+)\([^)]*\)(?:\s+throws [^;]+)?;\s*$", line):
            declaration = match[2], "native" in match[1].split()
    report = {"workloads": workload_methods(inspected, workloads)}
    if all(method in inspected for method in TIMED_METHODS):
        report["timedPercent"] = 100 * sum(inspected[method] for method in TIMED_METHODS) / len(TIMED_METHODS)
    missing = set(METHODS) - inspected.keys()
    if missing:
        return {**report, "status": "unavailable", "reason": "Selected fixture names or descriptors changed",
                "missingMethods": sorted(missing)}
    native = [method for method in METHODS if inspected[method]]
    return {**report, "status": "measured", "requestedMethods": len(METHODS), "nativeMethods": native,
            "percent": 100 * len(native) / len(METHODS)}


def bridge_footprint(build_output):
    """Read the translator's static report for the requested fixture methods."""
    selected = {f"{OWNER}#{method}" for method in METHODS}
    methods = {}
    for line in build_output.splitlines():
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or row.get("result") != "selected":
            continue
        signature = row.get("method")
        if not isinstance(signature, str) or signature not in selected:
            continue
        footprint = row.get("jvmBridges")
        if not isinstance(footprint, dict):
            continue
        counts = footprint.get("operations")
        if not isinstance(counts, dict) or any(type(v) is not int or v < 0 for v in counts.values()):
            continue
        bridged, instructions = footprint.get("methods"), footprint.get("instructions")
        if type(bridged) is not int or bridged < 0 or type(instructions) is not int or instructions < 0:
            continue
        methods[signature] = {"methods": bridged, "instructions": instructions, "operations": counts}
    if not methods:
        return None
    return {"reportedMethods": len(methods), "requestedMethods": len(selected),
            "methodsWithBridges": sum(footprint["methods"] > 0 for footprint in methods.values()),
            "methods": methods}


def build_coverage(runner, artifact, outputs, build_metrics, directory, workloads):
    reports = {}
    for saved, attempts in outputs.items():
        log = directory / ("javap" if saved == artifact else f"build-{attempts[0]['number']}-javap")
        reports[saved] = coverage(runner, saved, log, workloads)
        for attempt in attempts:
            attempt["coverage"] = reports[saved]
    for metric, key in (("minimumNativeCoveragePercent", "percent"),
                        ("minimumTimedNativeCoveragePercent", "timedPercent")):
        values = [report.get(key) for report in reports.values()]
        build_metrics[metric] = min(values, default=None) if all(value is not None for value in values) else None
    return reports.get(artifact)


def kernel_encodings(disassembly):
    words = {}
    active = None
    for line in disassembly.splitlines():
        if label := re.fullmatch(r"\s*[0-9a-fA-F]+ <([^>]+)>:\s*", line):
            active = label[1].removeprefix("_")
        if active not in KERNEL_SYMBOLS:
            continue
        # LLVM objdump prints one 32-bit word on AArch64 and individual bytes on x86-64.
        raw = line.split("\t", 1)[0]
        if match := re.fullmatch(r"\s*[0-9a-fA-F]+:\s+([0-9a-fA-F]+(?: +[0-9a-fA-F]{2})*)\s*", raw):
            items = match[1].split()
            if all(len(item) in (2, 8) for item in items):
                words.setdefault(active, []).append(bytes.fromhex("".join(items)))
    return {
        name: {"instructions": len(encoded), "encodedBytes": sum(map(len, encoded)),
               "encodingSha256": hashlib.sha256(b"".join(encoded)).hexdigest()}
        for name, encoded in words.items()
    }


def artifact_metrics(runner, artifact, lane, directory, objdump=None):
    report = {"bytes": artifact.stat().st_size, "sha256": digest(artifact)}
    if lane == "java":
        with zipfile.ZipFile(artifact) as archive:
            payload = [
                {"entry": entry.filename, "bytes": entry.file_size, "compressedBytes": entry.compress_size}
                for entry in archive.infolist() if entry.filename.endswith((".so", ".dll", ".dylib"))
            ]
        report.update(nativePayload=payload, nativePayloadBytes=sum(item["bytes"] for item in payload))
    elif objdump:
        with artifact.open("rb") as stream:
            symbol_prefix = "_" if stream.read(4) in MACH_O_MAGICS else ""
        execution, disassembly, _ = runner.run(
            [objdump, "--disassemble", "--disassemble-zeroes",
             "--disassemble-symbols=" + ",".join(symbol_prefix + symbol for symbol in KERNEL_SYMBOLS),
             artifact], directory / "objdump")
        symbols = kernel_encodings(disassembly) if execution["returnCode"] == 0 else {}
        missing = sorted(set(KERNEL_SYMBOLS) - symbols.keys())
        report["linkedKernel"] = {"status": "measured" if not missing else "incomplete",
                                  "symbols": symbols, "missingSymbols": missing, "log": execution["log"]}
    return report


def compile_case(case, source, selection, root, runner, attempts):
    directory = root / case["name"]
    directory.mkdir()
    artifact = directory / ("artifact.jar" if case["lane"] == "java" else "artifact" + SUFFIX)
    output = artifact.with_stem("output")
    paths = {"{input}": source, "{output}": output, "{work}": directory, "{selection}": selection}
    argv = [paths.get(arg, arg) for arg in case["build"]]
    ver, out, err = runner.run(case["version"], directory / "version", cwd=directory)
    case["toolVersion"] = {"completed": ver["returnCode"] == 0, "output": (out + err).strip(), "log": ver["log"]}
    results = []
    snapshots = {}
    latest = None
    for number in range(1, attempts + 1):
        result, build_out, _ = runner.run(argv, directory / f"build-{number}", cwd=directory, rss=True)
        result["number"] = number
        result["success"] = result["returnCode"] == 0 and output.is_file() and output.stat().st_size > 0
        if result["success"]:
            if case["lane"] == "java" and (footprint := bridge_footprint(build_out)) is not None:
                result["jvmBridgeFootprint"] = footprint
            result["sha256"] = digest(output)
            # Permissions can affect whether identical bytes are runnable.
            identity = (result["sha256"], stat.S_IMODE(output.stat().st_mode))
            if identity not in snapshots:
                saved = artifact.with_stem(f"artifact-build-{number}")
                shutil.copy2(output, saved)
                snapshots[identity] = saved, []
            snapshots[identity][1].append(result)
            latest = identity
        else:
            result["failure"] = ("command failed" if result["returnCode"] != 0
                                 else "command did not create a nonempty artifact")
        if output.is_file() or output.is_symlink():
            output.unlink()
        results.append(result)
    passed = [item for item in results if item["success"]]
    same = len({item["sha256"] for item in passed}) == 1
    case["buildMetrics"] = {
        "attempts": results, "successPercent": 100 * len(passed) / len(results),
        "medianMs": median(item["elapsedMs"] for item in passed) if passed else None,
        "reproducibleBytes": same if len(passed) > 1 else None,
    }
    if latest is None:
        return None, {}
    case["buildMetrics"]["artifactAttempt"] = passed[-1]["number"]
    # The last successful output keeps the canonical path used by the timing runs.
    saved, matching_attempts = snapshots[latest]
    saved.replace(artifact)
    snapshots[latest] = artifact, matching_attempts
    outputs = dict(snapshots.values())
    for saved, matching_attempts in outputs.items():
        for attempt in matching_attempts:
            attempt["artifact"] = str(saved)
    return artifact, outputs


def run_sample(lane, artifact, phase, seed, args, runner, log, *, measure=False):
    argv = [str(artifact)]
    workloads = WORKLOADS
    if lane == "java":
        argv = [java_tool("java"), "--enable-native-access=ALL-UNNAMED"]
        if phase == "probe":
            argv += ["-Xverify:all", "-Xcheck:jni"]
        argv += ["-jar", str(artifact)]
    argv += [phase, seed]
    if phase == "steady":
        argv += [args.iterations, args.warmups, args.trials]
        if lane == "java" and args.batch_sweep:
            argv += BATCH_SWEEP_SIZES
            workloads = BATCH_SWEEP_WORKLOADS
    result, out, err = checked(runner.run(argv, log, rss=measure))
    checksums, times = read_samples(out, err, phase, args.trials, log, lane=lane, workloads=workloads)
    return checksums, {
        "processMs": result["elapsedMs"], "peakRssKiB": result["peakRssKiB"], "samplesNs": times,
    }


def median_and_mad(samples):
    center = median(samples)
    return center, median(abs(sample - center) for sample in samples)


def summarize_timings(startup, steady, iterations):
    process_median, process_mad = median_and_mad([sample["processMs"] for sample in startup])
    workload_timings = {
        workload: median_and_mad([median(sample["samplesNs"][workload]) for sample in steady])
        for workload in steady[0]["samplesNs"]
    }
    rss = [sample["peakRssKiB"] for sample in steady]
    return {
        "startup": {
            "medianProcessMs": process_median,
            "madProcessMs": process_mad,
            "medianFirstCallMs": median(sample["samplesNs"]["startup"][0] for sample in startup) / 1e6,
            "samples": startup,
        },
        "steady": {
            "medianNsPerUpdate": {workload: center / iterations
                                  for workload, (center, _) in workload_timings.items()},
            "madNsPerUpdate": {workload: mad / iterations
                               for workload, (_, mad) in workload_timings.items()},
            "medianPeakRssKiB": median(rss) if all(sample is not None for sample in rss) else None,
            "forks": steady,
        },
    }


def run_lane(lane, artifacts, outputs, root, runner, args, errors):
    rng = random.Random(0)
    jobs = [(name, saved, attempts) for name in artifacts for saved, attempts in outputs[name].items()]
    checks = {saved: {} for _, saved, _ in jobs}
    timings = {name: {"startup": [], "steady": []} for name in artifacts}
    failures = {}
    probes = [("probe", seed, 1) for seed in args.seed]
    seed = args.seed[0]
    final_jobs = [job for job in jobs if job[1] == artifacts[job[0]]]
    earlier_jobs = [job for job in jobs if job[1] != artifacts[job[0]]]
    # Earlier outputs get the same correctness checks after the timed runs are complete.
    schedules = (
        (final_jobs, [*probes, ("startup", seed, args.startup_runs), ("steady", seed, args.forks)]),
        (earlier_jobs, [*probes, ("startup", seed, 1), ("steady", seed, 1)]),
    )
    for scheduled, sweeps in schedules:
        for phase, seed, repeats in sweeps:
            for number in range(1, repeats + 1):
                order = scheduled.copy()
                rng.shuffle(order)
                for name, saved, attempts in order:
                    if saved in failures:
                        continue
                    run = f"{phase}-{seed}-{number}"
                    current = saved == artifacts[name]
                    log = root / name / (run if current else f"build-{attempts[0]['number']}-{run}")
                    measure = current and phase != "probe"
                    try:
                        checks[saved][run], sample = run_sample(
                            lane, saved, phase, seed, args, runner, log, measure=measure)
                        if measure:
                            timings[name][phase].append(sample)
                    except ValueError as error:
                        failures[saved] = str(error)

    baseline = artifacts.get(f"{lane}-original")
    baseline_checks = checks.get(baseline) if baseline not in failures else None
    matches = {name: [] for name in artifacts}
    for name, saved, attempts in jobs:
        failure = failures.get(saved)
        if failure is None and baseline_checks is not None:
            different = [run for run, values in checks[saved].items() if baseline_checks.get(run) != values]
            if different:
                failure = f"checksum mismatch for {', '.join(different)}"
        match = False if failure else (True if baseline_checks is not None else None)
        matches[name].append(match)
        for attempt in attempts:
            attempt["semanticMatch"] = match
            if failure:
                attempt["semanticFailure"] = failure
        if failure:
            label = ", ".join(f"build-{attempt['number']}" for attempt in attempts)
            errors.append(f"{name} {label}: {failure}" if label else f"{name}: {failure}")

    reports = {}
    for name, saved in artifacts.items():
        match = False if False in matches[name] else matches[name][0]
        reports[name] = {"semanticMatch": match, "checksums": checks[saved]}
        if not match:
            continue
        reports[name].update(summarize_timings(timings[name]["startup"], timings[name]["steady"], args.iterations))
    return reports


def compare(case, reference):
    result = {}
    stats = case.get("artifact", {})
    base = reference.get("artifact", {})

    def overhead(value, denominator):
        return (value / denominator - 1) * 100 if value is not None and denominator else None

    result["artifactGrowthPercent"] = overhead(stats.get("bytes"), base.get("bytes"))
    before_symbols = base.get("linkedKernel", {}).get("symbols", {})
    after_symbols = stats.get("linkedKernel", {}).get("symbols", {})
    if case.get("lane") == "c" or before_symbols or after_symbols:
        changed = {
            symbol: (before_symbols[symbol]["encodingSha256"] != after_symbols[symbol]["encodingSha256"]
                     if symbol in before_symbols and symbol in after_symbols else None)
            for symbol in KERNEL_SYMBOLS
        }
        if before_symbols or after_symbols:
            result["linkedKernelEncodingChanged"] = changed
        status = {None: "unavailable", False: "unchanged", True: "changed"}
        result["workloadKernelEncodingStatus"] = {
            workload: status[changed[symbol]]
            for workload, symbol in WORKLOAD_SYMBOLS.items()
        }
    if case.get("semanticMatch") and reference.get("semanticMatch"):
        result["startupIncreaseMs"] = case["startup"]["medianProcessMs"] - reference["startup"]["medianProcessMs"]
        measured, standard = case["steady"], reference["steady"]
        measured_ns, standard_ns = measured["medianNsPerUpdate"], standard["medianNsPerUpdate"]
        result["runtimeOverheadPercent"] = {
            workload: overhead(value, standard_ns[workload]) for workload, value in measured_ns.items()
        }
        result["runtimeIncreaseNsPerUpdate"] = {
            workload: value - standard_ns[workload] for workload, value in measured_ns.items()
        }
        result["peakRssOverheadPercent"] = overhead(measured["medianPeakRssKiB"], standard["medianPeakRssKiB"])
    return result


def budget_errors(case, comparison):
    build = case.get("buildMetrics", {})
    runtime_percent = comparison.get("runtimeOverheadPercent", {})
    runtime_ns = comparison.get("runtimeIncreaseNsPerUpdate", {})
    measured = {
        "maxBuildMs": build.get("medianMs"), "minBuildSuccessPercent": build.get("successPercent"),
        "minNativeCoveragePercent": build.get("minimumNativeCoveragePercent"),
        "minTimedNativeCoveragePercent": build.get("minimumTimedNativeCoveragePercent"),
        "maxArtifactGrowthPercent": comparison.get("artifactGrowthPercent"),
        "maxStartupIncreaseMs": comparison.get("startupIncreaseMs"),
        "maxRuntimeOverheadPercent": comparison.get("runtimeOverheadPercent"),
        "maxStepOverheadNs": runtime_ns.get("step"),
        "maxPerCallOverheadPercent": runtime_percent.get("per_call"),
        "maxBatchOverheadPercent": runtime_percent.get("batched_32"),
        "maxPeakRssOverheadPercent": comparison.get("peakRssOverheadPercent"),
    }
    violations = []
    for limit, threshold in case.get("limits", {}).items():
        value = measured[limit]
        readings = value.items() if isinstance(value, dict) else [(limit, value)]
        for metric, reading in readings:
            if reading is None:
                violations.append(f"{case['name']} {metric}: required measurement unavailable")
            elif (reading < threshold and limit.startswith("min")
                  or reading > threshold and limit.startswith("max")):
                violations.append(f"{case['name']} {metric}: {reading:.3f} violates {limit}={threshold:g}")
    return violations


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new directory for report and logs")
    parser.add_argument("--adapters", type=Path, help="JSON comparison adapters")
    parser.add_argument("--native-limit", action="append", default=[], metavar="METRIC=VALUE",
                        help="budget for the built-in native-obfuscator case; repeatable")
    parser.add_argument("--distribution", type=Path, default=HERE.parent / "build/install/native-obfuscator")
    parser.add_argument("--zig", type=Path)
    parser.add_argument("--include-c", action="store_true", help="also compile and run the C baseline")
    parser.add_argument("--batch-sweep", action="store_true",
                        help="measure Java batches of 1, 2, 4, 8, 16, 32, 64, and 128 updates per call")
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    parser.add_argument("--gnu-time", help="GNU time executable for peak RSS (autodetected on Linux)")
    parser.add_argument("--llvm-objdump", help="LLVM disassembler for optional linked C kernel measurements")
    parser.add_argument("--seed", type=int, action="append", help="repeatable; defaults to 637 and 2309737967")
    parser.add_argument("--build-runs", type=int, default=3)
    parser.add_argument("--startup-runs", type=int, default=7)
    parser.add_argument("--forks", type=int, default=3)
    parser.add_argument("--warmups", type=int, default=5)
    parser.add_argument("--trials", type=int, default=9)
    parser.add_argument("--iterations", type=int, default=524288)
    parser.add_argument("--timeout", type=int, default=180, help="seconds per command")
    args = parser.parse_args()
    counts = (args.build_runs, args.startup_runs, args.forks, args.warmups, args.trials, args.timeout)
    if any(not 0 < count < 1 << 31 for count in counts):
        parser.error("measurement counts and timeout must be positive signed 32-bit integers")
    batch_multiple = BATCH_SWEEP_SIZES[-1] if args.batch_sweep else BATCH
    if not batch_multiple <= args.iterations < 1 << 31 or args.iterations % batch_multiple:
        parser.error(f"iterations must be positive, signed 32-bit and divisible by {batch_multiple}")
    args.seed = list(dict.fromkeys(args.seed or [637, 2309737967]))
    if any(not 0 <= seed < 1 << 32 for seed in args.seed):
        parser.error("seeds must be unsigned 32-bit integers")
    limits = {}
    for rule in args.native_limit:
        key, _, value = rule.partition("=")
        try:
            require(key not in limits, f"Repeated budget {key}")
            limits[key] = float(value)
            validate_limits("native-obfuscator", limits)
        except ValueError as error:
            parser.error(f"Invalid --native-limit {rule}: {error}")
    args.native_limit = limits
    return args


def main(args):
    external = load_adapters(args.adapters) if args.adapters else []
    root = args.output.resolve()
    root.mkdir(parents=True)
    cc = shutil.which(args.cc)
    if cc:
        args.cc = str(Path(cc).absolute())
    env = {**os.environ, "LC_ALL": "C", "CC": args.cc}
    time_executable = args.gnu_time or ("/usr/bin/time" if platform.system() == "Linux"
                                        and Path("/usr/bin/time").is_file() else None)
    runner = Runner(env, args.timeout, time_executable)
    if time_executable:
        _, version, _ = checked(runner.run([time_executable, "--version"], root / "gnu-time"))
        require("gnu time" in version.lower(), f"{time_executable} is not GNU time")
    objdump_info = None
    if args.llvm_objdump:
        resolved = shutil.which(args.llvm_objdump) or args.llvm_objdump
        args.llvm_objdump = str(Path(resolved).resolve())
        _, out, err = checked(runner.run([args.llvm_objdump, "--version"], root / "llvm-objdump"))
        objdump_info = (out + err).strip()
    java_root = root / "java-original"
    java_root.mkdir()
    classes = java_root / "classes"
    classes.mkdir()
    source = HERE / "analysis-workload.java"
    artifact = java_root / "artifact.jar"
    javac, _, _ = checked(runner.run([java_tool("javac"), "--release", "21", "-encoding", "UTF-8",
                                     "-d", classes, source], java_root / "javac"))
    jar, _, _ = checked(runner.run([java_tool("jar"), "--create", "--date=2020-01-01T00:00:00Z", "--file",
                                   artifact, "--main-class", "AnalysisWorkload", "-C", classes, "."], java_root / "jar"))
    _, jdk_out, jdk_err = checked(runner.run([java_tool("java"), "-version"], java_root / "jdk"))
    selection = root / "selected-methods.txt"
    selection.write_text("".join(f"{OWNER}#{method}\n" for method in METHODS), encoding="utf-8")
    libs = args.distribution.resolve() / "lib"
    tool = [java_tool("java"), "-cp", str(libs / "*"), "dev.nativeobfuscator.Main"]
    command = [*tool, "protect", "--input", "{input}", "--output", "{output}",
               "--unsupported", "retain", "--padding", "off"]
    for method in METHODS:
        command += ["--include", f"{OWNER}#{method}"]
    if args.zig:
        command += ["--zig", str(args.zig.resolve())]
    compiler = [str(args.zig.resolve()), "version"] if args.zig else [args.cc, "--version"]
    _, compiler_out, compiler_err = checked(runner.run(compiler, root / "native-compiler"))
    c_source = HERE / "comparison-workload.c"
    cases = [
        {"name": "native-obfuscator", "lane": "java", "build": command, "version": [*tool, "--version"],
         "limits": args.native_limit},
    ]
    if args.include_c or any(case["lane"] == "c" for case in external):
        cases.append({"name": "c-original", "lane": "c",
                      "build": [args.cc, "-std=c11", "-O2", "{input}", "-o", "{output}"],
                      "version": [args.cc, "--version"]})
    cases.extend(external)
    sources = {"java": artifact, "c": c_source}
    java_workloads = BATCH_SWEEP_WORKLOADS if args.batch_sweep else WORKLOADS
    runtimes = {"java": {"java-original": artifact}, "c": {}}
    outputs = {"java-original": {artifact: []}}
    report_cases = {"java-original": {
        "name": "java-original", "lane": "java", "fixtureBuildMs": javac["elapsedMs"] + jar["elapsedMs"],
        "artifact": {**artifact_metrics(runner, artifact, "java", java_root),
                     "coverage": coverage(runner, artifact, java_root / "javap", java_workloads)},
    }}
    report_cases.update((case["name"], case) for case in cases)
    errors = []
    for case in cases:
        name, lane = case["name"], case["lane"]
        directory = root / name
        package, outputs[name] = compile_case(case, sources[lane], selection, root, runner, args.build_runs)
        if lane == "java":
            native_coverage = build_coverage(runner, package, outputs[name], case["buildMetrics"], directory,
                                             java_workloads)
        if not case["toolVersion"]["completed"]:
            errors.append(f"{name}: tool version command failed. See {case['toolVersion']['log']}.*")
        if case["buildMetrics"]["successPercent"] < 100 and "minBuildSuccessPercent" not in case.get("limits", {}):
            errors.append(f"{name}: at least one build failed. See {root / name}/build-*")
        if package is None:
            errors.append(f"{name}: no runnable artifact")
            continue
        runtimes[lane][name] = package
        try:
            case["artifact"] = artifact_metrics(runner, package, lane, directory, args.llvm_objdump)
            if lane == "java":
                case["artifact"]["coverage"] = native_coverage
                attempt = case["buildMetrics"]["attempts"][case["buildMetrics"]["artifactAttempt"] - 1]
                if "jvmBridgeFootprint" in attempt:
                    case["artifact"]["jvmBridgeFootprint"] = attempt["jvmBridgeFootprint"]
        except (OSError, zipfile.BadZipFile) as error:
            errors.append(f"{name}: invalid build artifact: {error}")
    for lane, packages in runtimes.items():
        for name, result in run_lane(lane, packages, outputs, root, runner, args, errors).items():
            report_cases[name].update(result)
        if packages and f"{lane}-original" not in packages:
            errors.append(f"{lane}: original executable unavailable for semantic comparison")
    c_baseline = report_cases.get("c-original", {})
    java_baseline = report_cases["java-original"]
    common_checksums = {}
    if c_baseline.get("semanticMatch") and java_baseline.get("semanticMatch"):
        common_checksums = c_baseline["checksums"]
        if any(java_baseline["checksums"][run].get(name) != checksum
               for run, values in common_checksums.items() for name, checksum in values.items()):
            errors.append("C and Java baselines disagree on a common workload checksum")
    violations = []
    for case in cases:
        reference = case.get("relativeTo", f"{case['lane']}-original")
        case["relativeTo"] = reference
        if reference != case["name"]:
            case["comparison"] = compare(case, report_cases[reference])
        violations += budget_errors(case, case.get("comparison", {}))
    report = {
        "schema": 1, "status": "failed" if errors or violations else "passed",
        "host": {"platform": platform.platform(), "architecture": platform.machine(),
                 "pythonVersion": platform.python_version(), "javaVersion": (jdk_out + jdk_err).strip(),
                 "nativeCompiler": (compiler_out + compiler_err).strip()},
        "sourcesSha256": {path.name: digest(path)
                          for path in (source, c_source, Path(__file__), HERE / "workload_output.py")},
        "distributionJarSha256": digest(libs / "native-obfuscator.jar") if (libs / "native-obfuscator.jar").is_file() else None,
        "settings": {"seeds": args.seed, "buildRuns": args.build_runs, "startupRuns": args.startup_runs,
                     "steadyForks": args.forks, "warmups": args.warmups, "trials": args.trials,
                     "javaBatchSizes": BATCH_SWEEP_SIZES if args.batch_sweep else (BATCH,),
                     "updatesPerTrial": args.iterations, "gnuTime": time_executable, "llvmObjdump": objdump_info},
        "errors": errors, "budgetViolations": violations, "commonLaneChecksums": common_checksums,
        "cases": report_cases,
    }
    summary = root / "summary.json"
    summary.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(f"Benchmark {report['status']}. Report at {summary}")
    return 1 if errors or violations else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(arguments()))
    except (ValueError, OSError) as error:
        raise SystemExit(str(error)) from error
