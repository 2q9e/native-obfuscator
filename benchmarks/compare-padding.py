#!/usr/bin/env python3
"""Compare generated utility classes in two Native Obfuscator distributions."""

import argparse
from collections import Counter
from itertools import product
import json
import os
from pathlib import Path
import shutil
from statistics import median

from compare import Runner, checked, digest, java_tool
from workload_output import require


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCORER = ROOT / "src/test/padding/ArchiveCheck.java"
FIXTURES = {
    "arithmetic": ("Arithmetic",),
    "mixed": ("Arithmetic", "SwitchRun"),
}
SOURCES = {
    "Arithmetic": ROOT / "src/test/fixtures/Arithmetic.java",
    "SwitchRun": ROOT / "src/test/native-build/SwitchRun.java",
}
METHODS = {
    "Arithmetic": ("Arithmetic#calcInt(III)I", "Arithmetic#calcLong(JJI)J"),
    "SwitchRun": ("SwitchRun#dense(II)I", "SwitchRun#sparse(II)I"),
}
CLASS_METRICS = ("bytes", "methods", "fields", "nativeMethods", "javaMethods")


def classpath(paths):
    return os.pathsep.join(map(str, paths))


def distribution(path, snapshot, runner, log):
    libs = sorted((path / "lib").glob("*.jar"))
    require((path / "lib/native-obfuscator.jar").is_file(), f"No installed CLI JAR under {path / 'lib'}")
    snapshot.mkdir(parents=True)
    for jar in libs:
        shutil.copyfile(jar, snapshot / jar.name)
    libs = [snapshot / jar.name for jar in libs]
    command = [java_tool("java"), "-cp", classpath(libs), "dev.nativeobfuscator.Main"]
    _, version, _ = checked(runner.run([*command, "--version"], log))
    return libs, command, {"path": str(path), "version": version.strip(),
                           "snapshot": str(snapshot),
                           "jarSha256": {jar.name: digest(jar) for jar in libs}}


def run_fixture(runner, jar, main, log):
    checked(runner.run([java_tool("java"), "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
                        "-cp", jar, main], log))
    return log.with_suffix(".stdout").read_bytes()


def prepare_fixture(runner, name, directory):
    directory.mkdir()
    classes = directory / "classes"
    classes.mkdir()
    mains = FIXTURES[name]
    sources = [SOURCES[main] for main in mains]
    checked(runner.run([java_tool("javac"), "--release", 21, "-g", "-parameters", "-d", classes, *sources],
                       directory / "javac"))
    jar = directory / "input.jar"
    checked(runner.run([java_tool("jar"), "--create", "--file", jar, "--date=2020-01-01T00:00:00Z",
                        "-C", classes, "."], directory / "jar"))
    expected = {main: run_fixture(runner, jar, main, directory / f"original-{main}") for main in mains}
    methods = [method for main in mains for method in METHODS[main]]
    return jar, expected, {
        "inputSha256": digest(jar), "inputBytes": jar.stat().st_size,
        "sourcesSha256": {source.name: digest(source) for source in sources},
        "originalStdoutSha256": {main: digest(directory / f"original-{main}.stdout") for main in mains},
        "selectors": methods,
    }


def summarize_classes(classes):
    result = {"count": len(classes)}
    for key in CLASS_METRICS:
        values = sorted(row[key] for row in classes)
        last = len(values) - 1
        result[key] = None if not values else {
            "min": values[0], "p10": values[last // 10], "median": values[last // 2],
            "p90": values[last * 9 // 10], "max": values[last], "mean": sum(values) / len(values),
        }
    shapes = Counter(row["shape"] for row in classes)
    result["shapeCounts"] = dict(sorted(shapes.items()))
    for key in ("bodies", "skeletons"):
        groups = Counter(body for row in classes for body in set(row[key]))
        result[key] = {
            "distinct": len(groups), "groupsSharedByMultipleClasses": sum(count > 1 for count in groups.values()),
            "largestGroup": max(groups.values(), default=0),
        }
    return result


def harden_report(stdout, input_sha256, output, count, methods):
    lines = stdout.splitlines()
    final = json.loads(lines[-1]) if lines else {}
    report = final.get("verification", {})
    require(final.get("status") == "staged" and report.get("structurallyValid") is True,
            f"No successful harden verification for {output}")
    require(report.get("originalSha256") == input_sha256 and report.get("stagedSha256") == digest(output),
            f"Verification hashes do not match the files for {output}")
    inventory = report.get("expectedGeneratedClasses")
    require(isinstance(inventory, list)
            and all(isinstance(entry, str) and entry.endswith(".class") for entry in inventory)
            and len(inventory) == len(set(inventory)) == count,
            f"Expected {count} unique verified generated class entries for {output}")
    require(set(methods) <= set(report.get("verifiedMethods", [])), f"Missing selected fixture methods for {output}")
    return inventory, report["stagedSha256"]


def build_and_score(runner, command, scorer, input_jar, fixture, expected, directory, count, seed, zig):
    directory.mkdir(parents=True)
    output = directory / "protected.jar"
    build = [*command, "harden", "--input", input_jar, "--output", output,
             "--profile", "compatibility", "--analysis-resistance", "off",
             "--padding-count", count, "--padding-seed", seed]
    for method in fixture["selectors"]:
        build.extend(("--include", method))
    if zig:
        build.extend(("--zig", zig))
    execution, stdout, _ = checked(runner.run(build, directory / "harden"))
    inventory, sha256 = harden_report(stdout, fixture["inputSha256"], output, count, fixture["selectors"])
    inventory_path = directory / "inventory.txt"
    inventory_path.write_text("".join(f"{entry}\n" for entry in inventory), encoding="utf-8")
    _, stdout, _ = checked(runner.run([*scorer, output, inventory_path], directory / "archive-check"))
    score = json.loads(stdout)
    evaluation = score["evaluation"]
    require(evaluation["generated"] == count and not evaluation["inventoryNotInArchive"],
            f"ArchiveCheck inventory mismatch for {output}")
    generated_names = {entry.removesuffix(".class") for entry in inventory}
    classes = score["blind"]["classes"]
    generated = [row for row in classes if row["name"] in generated_names]
    other = [row for row in classes if row["name"] not in generated_names]
    matches = {main: run_fixture(runner, output, main, directory / f"protected-{main}") == original
               for main, original in expected.items()}
    return {
        "hardenMs": execution["elapsedMs"], "jarBytes": output.stat().st_size, "jarSha256": sha256,
        "growthFromInputBytes": output.stat().st_size - fixture["inputBytes"],
        "stdoutMatches": matches, "generatedClasses": summarize_classes(generated),
        "otherClasses": summarize_classes(other), "evaluation": evaluation,
        "flagReasons": score["blind"]["reasons"], "inventory": str(inventory_path),
        "archiveCheck": str(directory / "archive-check.stdout"),
    }


def summarize_attempts(attempts):
    successes = [attempt for attempt in attempts if "error" not in attempt]
    return {
        "attempts": attempts,
        "medianHardenMs": median(attempt["hardenMs"] for attempt in successes) if successes else None,
        "reproducibleBytes": (len({attempt["jarSha256"] for attempt in successes}) == 1
                              if len(successes) == len(attempts) > 1 else None),
    }


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path, help="Installed baseline distribution directory")
    parser.add_argument("--candidate", required=True, type=Path, help="Installed candidate distribution directory")
    parser.add_argument("--output", required=True, type=Path, help="New directory for artifacts and reports")
    parser.add_argument("--fixture", action="append", choices=FIXTURES, help="Repeatable; defaults to both fixtures")
    parser.add_argument("--count", action="append", type=int, help="Repeatable; defaults to 12")
    parser.add_argument("--seed", action="append", type=int, help="Repeatable signed 64-bit padding seed; defaults to 42")
    parser.add_argument("--repeats", type=int, default=1, help="Builds per tool per fixture/count/seed")
    parser.add_argument("--timeout", type=int, default=300, help="Timeout per command in seconds")
    parser.add_argument("--zig", type=Path, help="Use the same Zig executable for both distributions")
    args = parser.parse_args()
    args.fixture = list(dict.fromkeys(args.fixture or FIXTURES))
    args.count = list(dict.fromkeys(args.count if args.count is not None else [12]))
    args.seed = list(dict.fromkeys(args.seed or [42]))
    if any(not 0 <= count <= 1000 for count in args.count):
        parser.error("--count must be between 0 and 1000")
    if any(not -(1 << 63) <= seed < (1 << 63) for seed in args.seed):
        parser.error("--seed must fit in a signed 64-bit integer")
    if args.repeats < 1 or args.timeout < 1:
        parser.error("--repeats and --timeout must be positive")
    return args


def main(args):
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    runner = Runner(os.environ.copy(), args.timeout, None)
    _, java_out, java_err = checked(runner.run([java_tool("java"), "-version"], root / "java-version"))
    baseline_libs, baseline, baseline_info = distribution(
        args.baseline.resolve(), root / "tools" / "baseline", runner, root / "baseline-version")
    _, candidate, candidate_info = distribution(
        args.candidate.resolve(), root / "tools" / "candidate", runner, root / "candidate-version")
    scorer_classes = root / "scorer"
    scorer_classes.mkdir()
    checked(runner.run([java_tool("javac"), "--release", 21, "-cp", classpath(baseline_libs),
                        "-d", scorer_classes, SCORER], root / "scorer-javac"))
    scorer = [java_tool("java"), "-cp", classpath([scorer_classes, *baseline_libs]), "ArchiveCheck"]
    checked(runner.run([*scorer, "--self-test"], root / "scorer-self-test"))
    zig = args.zig.resolve() if args.zig else None
    compiler = zig or shutil.which(os.environ.get("CC", "cc"))
    require(compiler is not None, "Could not locate the native compiler. Set CC or supply --zig")
    compiler = Path(compiler).resolve()
    # Zig 0.15.2 uses the top-level `version` command and rejects `--version`; ordinary C compilers want
    # `--version`. Mirror vm-benchmark.py so the probe works for both (issue #24).
    _, compiler_out, compiler_err = checked(
        runner.run([compiler, "version" if zig else "--version"], root / "compiler-version"))
    settings = {
        "counts": args.count, "seeds": args.seed, "repeats": args.repeats,
        "profile": "compatibility", "analysisResistance": "off", "timeoutSeconds": args.timeout,
        "javaVersion": (java_out + java_err).strip(),
        "nativeCompiler": {"path": str(compiler), "sha256": digest(compiler),
                           "version": (compiler_out + compiler_err).strip(), "zig": zig is not None},
    }
    report = {
        "schema": 1, "settings": settings, "tools": {"baseline": baseline_info, "candidate": candidate_info},
        "scorerSourceSha256": digest(SCORER), "runnerSourceSha256": digest(Path(__file__)),
        "fixtures": {}, "cases": [],
    }
    failed = False
    for name in args.fixture:
        fixture_dir = root / name
        jar, expected, fixture = prepare_fixture(runner, name, fixture_dir)
        report["fixtures"][name] = fixture
        for count, seed in product(args.count, args.seed):
            measured = {"baseline": [], "candidate": []}
            pair = [("baseline", baseline), ("candidate", candidate)]
            for repeat in range(1, args.repeats + 1):
                order = reversed(pair) if (len(report["cases"]) + repeat) % 2 == 0 else pair
                for label, command in order:
                    directory = fixture_dir / f"count-{count}-seed-{seed}-run-{repeat}-{label}"
                    try:
                        attempt = build_and_score(runner, command, scorer, jar, fixture, expected, directory,
                                                  count, seed, zig)
                        failed |= not all(attempt["stdoutMatches"].values())
                    except (OSError, ValueError) as error:
                        attempt = {"error": str(error), "directory": str(directory)}
                        failed = True
                    measured[label].append(attempt)
            report["cases"].append({"fixture": name, "count": count, "seed": seed,
                                    **{label: summarize_attempts(attempts) for label, attempts in measured.items()}})
    report["status"] = "failed" if failed else "passed"
    summary = root / "summary.json"
    summary.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(f"Padding comparison {report['status']}. Report at {summary}")
    return int(failed)


if __name__ == "__main__":
    try:
        raise SystemExit(main(arguments()))
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
