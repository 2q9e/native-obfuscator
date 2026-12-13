#!/usr/bin/env python3
"""Compare staged build cost with code-only and resource-heavy dependency JARs."""

import argparse
import json
import os
from pathlib import Path
import platform
import random
from statistics import median
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from compare import Runner, checked, digest, java_tool
from workload_output import require


def fixture(root, runner):
    source = root / "App.java"
    source.write_text("""
interface Parent { int value(); }
final class Dependency implements Parent {
    public int value() { return 42; }
}
public final class App {
    static Parent convert(Dependency input) { return input; }
    public static void main(String[] args) { System.out.println(convert(new Dependency()).value()); }
}
""", encoding="utf-8")
    classes = root / "classes"
    classes.mkdir()
    checked(runner.run([java_tool("javac"), "--release", "21", "-d", classes, source], root / "javac"))
    app = root / "app.jar"
    checked(runner.run([java_tool("jar"), "--create", "--date=2020-01-01T00:00:00Z", "--file", app,
                        "--main-class", "App", "-C", classes, "App.class"], root / "jar"))
    chunk = random.Random(42).randbytes(1024 * 1024)
    libraries = {}
    for name, count in (("codeOnly", 0), ("resources", 8)):
        jar = root / f"{name}.jar"
        with ZipFile(jar, "w") as archive:
            for path in ("Dependency.class", "Parent.class"):
                archive.writestr(ZipInfo(path), (classes / path).read_bytes())
            for index in range(count):
                entry = ZipInfo(f"assets/{index}.bin")
                entry.compress_type = ZIP_DEFLATED
                # Independently deflated blocks exercise archive validation without keeping the payload in the benchmark process.
                with archive.open(entry, "w") as target:
                    for _ in range(12):
                        target.write(chunk)
        libraries[name] = jar, count * 12 * len(chunk)
    return app, libraries


def compare(runner, work, app, library, distributions, pairs):
    work.mkdir()
    samples = []
    for index in range(pairs + 1):
        order = ("baseline", "candidate") if index % 2 == 0 else ("candidate", "baseline")
        pair = {}
        for name in order:
            artifact = work / f"{index}-{name}.jar"
            log = work / f"{index}-{name}"
            command = [java_tool("java"), "-cp", str(distributions[name] / "lib" / "*"), "dev.nativeobfuscator.Main",
                       "harden", "--input", app, "--hierarchy-jar", library, "--include", "App#convert*",
                       "--padding", "off", "--output", artifact]
            metrics, out, _ = checked(runner.run(command, log, rss=True))
            result = json.loads(out.splitlines()[-1])
            require(result["verification"]["structurallyValid"] and len(result["verification"]["verifiedMethods"]) == 1,
                    f"Unexpected staged verification. See {log}.*")
            pair[name] = {"wallMs": metrics["elapsedMs"], "peakRssKiB": metrics["peakRssKiB"],
                          "artifactSha256": digest(artifact)}
            if index == 0:
                classpath = os.pathsep.join(map(str, (artifact, library)))
                _, output, errors = checked(runner.run([java_tool("java"), "-Xcheck:jni",
                    "--enable-native-access=ALL-UNNAMED", "-cp", classpath, "App"], work / f"runtime-{name}"))
                require(output.strip() == "42" and not errors, f"Unexpected runtime result for {name}")
        samples.append(pair)
    require(len({sample["artifactSha256"] for pair in samples for sample in pair.values()}) == 1,
            f"Staged artifacts differed in {work}")
    measured = samples[1:]
    medians = {}
    for name in distributions:
        medians[name] = {}
        for field in ("wallMs", "peakRssKiB"):
            values = [pair[name][field] for pair in measured]
            medians[name][field] = median(values) if None not in values else None
    return {"dependencySha256": digest(library), "medians": medians,
            "pairedWallRatio": median(p["candidate"]["wallMs"] / p["baseline"]["wallMs"] for p in measured),
            "samples": samples}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--pairs", type=int, default=9)
    args = parser.parse_args()
    if args.pairs < 3:
        parser.error("At least three measured pairs are required")
    root = args.output.resolve()
    root.mkdir(parents=True)
    runner = Runner({**os.environ, "LC_ALL": "C"}, 180, "/usr/bin/time" if Path("/usr/bin/time").is_file() else None)
    _, out, err = checked(runner.run([java_tool("java"), "-version"], root / "java"))
    _, cc_out, cc_err = checked(runner.run([os.environ.get("CC", "cc"), "--version"], root / "cc"))
    distributions = {"baseline": args.baseline.resolve(), "candidate": args.candidate.resolve()}
    app, libraries = fixture(root, runner)
    lanes = {}
    for name, (library, bytes_) in libraries.items():
        lanes[name] = compare(runner, root / name, app, library, distributions, args.pairs)
        lanes[name]["expandedResourceBytes"] = bytes_
    report = {"host": platform.platform(), "javaVersion": (out + err).strip(),
              "compiler": (cc_out + cc_err).strip(),
              "cpuAffinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
              "inputSha256": digest(app), "runnerSha256": digest(Path(__file__)),
              "distributionSha256": {key: digest(value / "lib" / "native-obfuscator.jar")
                                     for key, value in distributions.items()},
              "warmupPairs": 1, "lanes": lanes}
    path = root / "summary.json"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(path)


if __name__ == "__main__":
    main()
