#!/usr/bin/env python3
"""Check grouped and flat options through the CLI and staged release workflow."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

tool = Path(sys.argv[1]).resolve()
java_home = os.environ.get("JAVA_HOME")


def java_tool(name):
    return Path(java_home) / "bin" / name if java_home else name


def run(*args, expected=0):
    result = subprocess.run(args, text=True, capture_output=True, timeout=90)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result


def records(result):
    return [json.loads(line) for line in result.stdout.splitlines()]


with tempfile.TemporaryDirectory(prefix="native-obfuscator-config-") as directory:
    work = Path(directory)
    source = work / "Fixture.java"
    source.write_text("""\
public final class Fixture {
    static int first(int value) { return value + 2; }
    static int second(int value) { return value - 3; }
    public static void main(String[] args) { System.out.println(first(40) + second(4)); }
}
""", encoding="utf-8")
    run(java_tool("javac"), "--release", "21", "-d", work, source)
    original = work / "original.jar"
    run(java_tool("jar"), "--create", "--file", original, "--main-class", "Fixture", "-C", work, "Fixture.class")

    config = work / "shared.json"
    config.write_text(json.dumps({
        "files": {"input": str(original)},
        "selection": {"include": ["Fixture#first(I)I"], "unsupported": "fail"},
        "native": {"layout": "bundle", "jobs": 1},
        "padding": {"count": 0},
        "metadata": {"watermark": "configuration-fixture"},
    }), encoding="utf-8")
    direct = ["--input", original, "--include", "Fixture#first(I)I", "--unsupported", "fail",
              "--native-layout", "bundle", "--native-jobs", "1", "--padding-count", "0",
              "--watermark", "configuration-fixture"]
    assert records(run(tool, "analyze", "--config", config)) == records(run(tool, "analyze", *direct))
    override = records(run(tool, "analyze", "--include", "Fixture#second(I)I", "--config", config))
    assert [item["method"] for item in override if item["result"] == "eligible"] == ["Fixture#second(I)I"], override

    overridden = work / "override.json"
    override_settings = json.loads(config.read_text(encoding="utf-8"))
    override_settings["files"]["input"] = "missing.jar"
    overridden.write_text(json.dumps(override_settings), encoding="utf-8")
    assert records(run(tool, "analyze", "--config", overridden, "--input", original)) == records(
        run(tool, "analyze", *direct))

    dry_output = work / "dry.jar"
    dry = records(run(tool, "harden", "--config", config, "--output", dry_output, "--dry-run"))[-1]
    assert dry["status"] == "dry-run-complete" and not dry_output.exists(), dry
    stage = work / "stage.jar"
    assert records(run(tool, "harden", "--config", config, "--output", stage))[-1]["status"] == "staged"
    assert records(run(tool, "verify", "--config", config, "--staged", stage))[-1]["status"] == "verified"
    flat = work / "flat.json"
    flat.write_text(json.dumps({
        "input": str(original), "output": str(work / "flat.jar"),
        "include": ["Fixture#first(I)I"], "nativeLayout": "bundle", "native-jobs": 1,
        "paddingCount": 0, "watermark": "configuration-fixture",
    }), encoding="utf-8")
    run(tool, "protect", "--config", flat)
    assert (work / "flat.jar").read_bytes() == stage.read_bytes()

    release, state = work / "release.jar", work / "state"
    run(tool, "apply", "--config", config, "--staged", stage, "--output", release, "--state-dir", state)
    result = run(java_tool("java"), "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar", release)
    assert result.stdout.strip() == "43" and "WARNING in native method" not in result.stderr
    run(tool, "restore", "--output", release, "--state-dir", state)
    assert not release.exists()

    cleanup = work / "cleanup.json"
    cleanup.write_text(json.dumps({"files": {"input": str(original)}, "cleanup": {"strictPaths": True}}),
                       encoding="utf-8")
    run(tool, "strip-metadata", "--config", cleanup, "--output", work / "clean.jar")
    help_text = run(tool, "--help-config", "strip-metadata").stdout
    assert "cleanup.strictPaths" in help_text and "native.layout" not in help_text

    bad = work / "bad.json"
    for contents, diagnostic in [
        ('{"padding":{"count":0},"paddingCount":1}', "Repeated option --padding-count"),
        ('{"padding-count":0,"paddingCount":1}', "Repeated option --padding-count"),
    ]:
        bad.write_text(contents, encoding="utf-8")
        failure = run(tool, "harden", "--config", bad, expected=2)
        assert diagnostic in failure.stderr, failure.stderr
    for contents, diagnostic in [
        ('{"selection":{"include":["Fixture#first(I)I"],"include":[]}}', "Duplicate config field selection.include"),
        ('{"padding":0,"padding":1}', "Duplicate config field padding"),
        ('{"native":{"typo":0}}', "Unknown config field native.typo"),
        ('{"selection":{"include":"Fixture#first(I)I"}}', "selection.include must be an array"),
        ('{"workflow":{"dryRun":"false"}}', "workflow.dryRun must be a boolean"),
        ('{"padding":{"count":0}} {}', "Invalid config"),
    ]:
        bad.write_text(contents, encoding="utf-8")
        failure = run(tool, "harden", "--config", bad, expected=1)
        assert diagnostic in failure.stderr, failure.stderr
    failure = run(tool, "verify", "--config", flat, "--staged", stage, expected=2)
    assert "Unknown option --output for verify" in failure.stderr, failure.stderr
    failure = run(tool, "harden", "--config", config, "--config", config, expected=2)
    assert "Repeated option --config" in failure.stderr, failure.stderr

print("Grouped and flat configuration, CLI overrides, and the staged release workflow passed.")
