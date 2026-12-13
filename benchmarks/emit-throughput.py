#!/usr/bin/env python3
"""Compare generated C size, wall time, and peak RSS on a large paired fixture."""

import argparse
import json
import os
from pathlib import Path
import platform
from statistics import median

from compare import Runner, checked, digest, java_tool
from workload_output import require


def fixture(output, runner):
    root = output / "fixture"
    root.mkdir()
    classes = root / "classes"
    classes.mkdir()
    sources = []
    for owner in range(48):
        source = root / f"Kernel{owner}.java"
        methods = []
        for method in range(48):
            salt = owner * 48 + method + 1
            statements = []
            for step in range(12):
                statements.append(f"x = ((x ^ {salt * 17 + step}) * 1664525) + (y >>> {step + 1});")
            methods.append(f"static int run{method}(int x, int y) {{ {' '.join(statements)} return x; }}")
        source.write_text(f"package emission; public class Kernel{owner} {{\n" + "\n".join(methods) + "\n}\n",
                          encoding="utf-8")
        sources.append(source)
    checked(runner.run([java_tool("javac"), "--release", "21", "-d", classes, *sources], root / "javac"))
    jar = root / "input.jar"
    checked(runner.run([java_tool("jar"), "--create", "--date=2020-01-01T00:00:00Z", "--file", jar,
                        "-C", classes, "."], root / "jar"))
    return jar


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--pairs", default=9, type=int)
    args = parser.parse_args()
    if args.pairs < 3:
        parser.error("At least three measured pairs are required")
    root = args.output.resolve()
    root.mkdir(parents=True)
    runner = Runner({**os.environ, "LC_ALL": "C"}, 180, "/usr/bin/time" if Path("/usr/bin/time").is_file() else None)
    _, java_out, java_err = checked(runner.run([java_tool("java"), "-version"], root / "java"))
    source = fixture(root, runner)
    cases = {}
    for name, installation in (("baseline", args.baseline), ("candidate", args.candidate)):
        libraries = installation.resolve() / "lib"
        tool = libraries / "native-obfuscator.jar"
        require(tool.is_file(), f"Missing installed distribution JAR under {libraries}")
        cases[name] = {"distribution": libraries, "sha256": digest(tool)}

    pairs = []
    for pair in range(args.pairs + 1):
        order = ("baseline", "candidate") if pair % 2 == 0 else ("candidate", "baseline")
        samples = {}
        for name in order:
            directory = root / f"pair-{pair:02d}-{name}"
            directory.mkdir()
            generated = directory / "translated.c"
            command = [java_tool("java"), "-cp", str(cases[name]["distribution"] / "*"), "dev.nativeobfuscator.Main",
                       "protect", "--input", source, "--output", generated, "--emit-c",
                       "--include", "emission/Kernel*#run*"]
            result, out, _ = checked(runner.run(command, directory / "emit", rss=True))
            selected = sum(json.loads(line).get("result") == "selected" for line in out.splitlines())
            require(selected == 48 * 48, f"{name} selected {selected} methods")
            samples[name] = {"wallMs": result["elapsedMs"], "peakRssKiB": result["peakRssKiB"],
                             "sourceBytes": generated.stat().st_size, "sourceSha256": digest(generated)}
            generated.unlink()
        pairs.append({"order": order, "samples": samples})
    for name in cases:
        require(len({pair["samples"][name]["sourceSha256"] for pair in pairs}) == 1,
                f"{name} generated different C during repeated runs")

    measured = pairs[1:]
    medians = {}
    for name, case in cases.items():
        medians[name] = {"distributionJarSha256": case["sha256"], "sourceBytes": measured[0]["samples"][name]["sourceBytes"],
                         "sourceSha256": measured[0]["samples"][name]["sourceSha256"]}
        for field in ("wallMs", "peakRssKiB"):
            values = [pair["samples"][name][field] for pair in measured]
            medians[name][field] = None if None in values else median(values)
    ratio = median(pair["samples"]["candidate"]["wallMs"] / pair["samples"]["baseline"]["wallMs"] for pair in measured)
    report = {"host": platform.platform(), "architecture": platform.machine(),
              "cpuAffinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
              "javaVersion": (java_out + java_err).strip(), "fixtureJarSha256": digest(source),
              "runnerSha256": digest(Path(__file__)), "classes": 48, "methods": 48 * 48,
              "warmupPairs": 1, "medianPairedWallRatio": ratio, "medians": medians, "pairs": pairs}
    result = root / "summary.json"
    result.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(result)


if __name__ == "__main__":
    main()
