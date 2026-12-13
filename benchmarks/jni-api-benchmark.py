#!/usr/bin/env python3
"""Compare JNI builds on bit permutation and Java reference identity."""

import argparse
import json
import os
from pathlib import Path
import platform
import random
from statistics import median

from compare import Runner, artifact_metrics, checked, digest, java_tool
from workload_output import read_samples, require

WORKLOADS = ("int_sparse", "int_dense", "long_sparse", "long_dense", "same_handle", "null_handle", "distinct_handles")
SELECTORS = ("permuteInt(III)I", "permuteLong(JJI)I", "identity(IILjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Z)I")
WARMUPS = 7
TRIALS = 9


def build(runner, original, distribution, work):
    work.mkdir()
    libraries = distribution.resolve() / "lib"
    protected = work / "protected.jar"
    selectors = [f"JniApiWorkload$Kernel#{signature}" for signature in SELECTORS]
    command = [java_tool("java"), "-cp", str(libraries / "*"), "dev.nativeobfuscator.Main", "harden",
               "--input", original, "--output", protected, "--padding", "off"]
    for selector in selectors:
        command += ["--include", selector]
    timing, out, _ = checked(runner.run(command, work / "harden"))
    verification = json.loads(out.splitlines()[-1])["verification"]
    require(verification["structurallyValid"] and set(verification["verifiedMethods"]) == set(selectors),
            f"Unexpected staged method selection. See {work}/harden.*")
    artifact = artifact_metrics(runner, protected, "java", work)
    return protected, {"distributionJarSha256": digest(libraries / "native-obfuscator.jar"),
                       "verifiedMethods": verification["verifiedMethods"], "stagedBuildMs": timing["elapsedMs"],
                       "artifact": artifact}


def sample(runner, artifact, iterations, seed, log, *, probe=False):
    options = ["-Xverify:all", "-Xcheck:jni"] if probe else []
    warmups, trials = (1, 1) if probe else (WARMUPS, TRIALS)
    _, out, err = checked(runner.run([java_tool("java"), "--enable-native-access=ALL-UNNAMED", *options, "-jar",
                                     artifact, iterations, warmups, trials, seed], log))
    checksums, times = read_samples(out, err, "steady", trials, log, lane="java", workloads=WORKLOADS)
    return {"checksums": checksums, "samplesNs": times,
            "nsPerUpdate": {key: median(values) / iterations for key, values in times.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--forks", type=int, default=9)
    parser.add_argument("--iterations", type=int, default=262144)
    args = parser.parse_args()
    if args.forks < 1 or args.iterations < 1:
        parser.error("Forks and iterations must be positive")
    root = args.output.resolve()
    root.mkdir(parents=True)
    runner = Runner({**os.environ, "LC_ALL": "C"}, 180, None)
    _, out, err = checked(runner.run([java_tool("java"), "-version"], root / "java"))
    source = Path(__file__).with_name("JniApiWorkload.java").resolve()
    classes = root / "classes"
    classes.mkdir()
    original = root / "original.jar"
    checked(runner.run([java_tool("javac"), "--release", "21", "-d", classes, source], root / "javac"))
    checked(runner.run([java_tool("jar"), "--create", "--date=2020-01-01T00:00:00Z", "--file", original,
                        "--main-class", "JniApiWorkload", "-C", classes, "."], root / "jar"))

    artifacts = {"jvm": original}
    builds = {}
    for name, distribution in (("baseline", args.baseline), ("candidate", args.candidate)):
        artifacts[name], builds[name] = build(runner, original, distribution, root / name)
    probes = {}
    for seed in (0, 2147483681):
        probes[seed] = sample(runner, original, 2048, seed, root / f"probe-jvm-{seed}", probe=True)["checksums"]
        for name in builds:
            measured = sample(runner, artifacts[name], 2048, seed, root / f"probe-{name}-{seed}", probe=True)
            require(measured["checksums"] == probes[seed], f"Probe checksum mismatch for {name}, seed {seed}")

    rng = random.Random(42)
    forks = []
    for index in range(args.forks):
        order = list(artifacts)
        rng.shuffle(order)
        samples = {name: sample(runner, artifacts[name], args.iterations, 637, root / f"fork-{index:02d}-{name}")
                   for name in order}
        require(all(item["checksums"] == samples["jvm"]["checksums"] for item in samples.values()),
                f"Timed checksum mismatch in fork {index}")
        forks.append({"order": order, "samples": samples})
    medians = {name: {key: median(fork["samples"][name]["nsPerUpdate"][key] for fork in forks) for key in WORKLOADS}
               for name in artifacts}
    ratios = {key: median(fork["samples"]["candidate"]["nsPerUpdate"][key]
                          / fork["samples"]["baseline"]["nsPerUpdate"][key] for fork in forks) for key in WORKLOADS}
    summary = {"host": platform.platform(), "javaVersion": (out + err).strip(),
               "cpuAffinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
               "runnerSha256": digest(Path(__file__)), "sourceSha256": digest(source),
               "originalJarSha256": digest(original), "builds": builds, "probes": probes,
               "iterationsPerTrial": args.iterations, "warmups": WARMUPS, "trials": TRIALS,
               "medianNsPerUpdate": medians, "medianPairedCandidateOverBaseline": ratios, "forks": forks}
    report = root / "summary.json"
    report.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
