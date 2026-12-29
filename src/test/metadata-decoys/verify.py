#!/usr/bin/env python3
"""Exercise seeded metadata through the JVM, native build, and staging commands."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


def run(*args, expected=0):
    result = subprocess.run(args, check=False, capture_output=True, text=True, timeout=90)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result.stdout


def java_tool(name):
    home = os.environ.get("JAVA_HOME")
    return Path(home) / "bin" / name if home else name


def entries(path):
    with zipfile.ZipFile(path) as jar:
        return {name: jar.read(name) for name in jar.namelist()}


def write_jar(path, files):
    with zipfile.ZipFile(path, "w") as jar:
        for name, data in files.items():
            jar.writestr(name, data)


def fixture(work):
    sources = work / "sources"
    classes = work / "classes"
    sources.mkdir()
    classes.mkdir()
    main = sources / "Fixture.java"
    main.write_text("""\
public final class Fixture {
    public static void main(String[] args) {
        long result = 0;
        for (int value = -40; value <= 40; value++) {
            result = result * 31 + fixture.Kernel.mix(value, value ^ 5);
        }
        System.out.println(Long.toUnsignedString(result));
    }
}
""", encoding="utf-8")
    kernel = sources / "Kernel.java"
    kernel.write_text("""\
package fixture;

public final class Kernel {
    public static int mix(int left, int right) {
        return ((left + right) * (right - left)) ^ left;
    }
}
""", encoding="utf-8")
    run(java_tool("javac"), "--release", "21", "-g", "-d", classes, main, kernel)
    descriptor = {"schemaVersion": 1, "id": "metadata_fixture", "version": "1.0.0",
                  "entrypoints": {"main": ["Fixture"]}}
    (classes / "fabric.mod.json").write_text(json.dumps(descriptor), encoding="utf-8")
    jar = work / "original.jar"
    run(java_tool("jar"), "--create", "--file", jar, "--main-class", "Fixture", "-C", classes, ".")
    return jar


def checks(tool, work):
    tests = Path(__file__).resolve().parent
    unit_classes = work / "unit-classes"
    libs = tool.parent.parent / "lib" / "*"
    unit_tests = ("MetadataDecoysTest", "DecoyResourcesTest")
    run(java_tool("javac"), "--release", "21", "-Xlint:all", "-Werror", "-cp", libs, "-d", unit_classes,
        *(tests / f"{name}.java" for name in unit_tests))
    for name in unit_tests:
        run(java_tool("java"), "-Xverify:all", "-cp", f"{unit_classes}{os.pathsep}{libs}", f"dev.nativeobfuscator.{name}")

    original = fixture(work)
    jvm = (java_tool("java"), "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar")
    baseline = run(*jvm, original)

    mapping = work / "aliases.map"
    plan = run(tool, "generate-class-map", "--input", original, "--application-profile", "minecraft", "--include", "fixture/Kernel",
               "--seed", "42", "--style", "absurd")
    mapping.write_text(plan, encoding="utf-8")
    owner, alias = plan.strip().split("=")
    assert owner == "fixture/Kernel" and alias.startswith("fixture/") and alias != owner, plan
    common = ("--input", original, "--application-profile", "minecraft", "--class-map", mapping, "--jvm-layout-seed", "11",
              "--metadata-decoy-seed", "42")
    decorated = work / "decorated.jar"
    report = json.loads(run(tool, "protect-jvm", *common, "--output", decorated))
    assert report["transformations"]["metadataDecoyResources"] == 128, report
    assert report["transformations"]["metadataDecoyClasses"] >= 1, report
    original_files, decorated_files = entries(original), entries(decorated)
    rules = work / "path-rules.txt"
    rules.write_text("Kernel.java\nfixture/Kernel\nprivate-build/\n", encoding="utf-8")
    audit_input = work / "path-audit-input.jar"
    write_jar(audit_input, original_files | {"private-build/unused.bin": b"binary", "private-build/empty/": b""})
    assert json.loads(run(tool, "audit-release", "--input", audit_input, "--rules", rules))["status"] == "clean"
    path_audit = json.loads(run(tool, "audit-release", "--input", audit_input, "--rules", rules,
                                "--scan-paths", expected=1))
    findings = path_audit["audit"]["findings"]
    assert {finding["ruleLine"] for finding in findings} == {1, 2, 3}, findings
    private_entries = [finding["entry"] for finding in findings if finding["ruleLine"] == 3]
    assert len(private_entries) == 2 and all("name withheld" in entry for entry in private_entries), findings
    assert "fixture/Kernel" not in json.dumps(path_audit), path_audit
    assert json.loads(run(tool, "audit-release", "--input", decorated, "--rules", rules,
                          "--scan-paths"))["status"] == "clean"
    alias_entry = alias + ".class"
    assert alias_entry in decorated_files and owner + ".class" not in decorated_files
    assert b"Kernel.java" not in decorated_files[alias_entry]
    assert b"SourceFile" in decorated_files[alias_entry]
    assert b"dev.nativeobfuscator.Layout" in decorated_files[alias_entry]
    assert b"SourceFile" not in decorated_files["Fixture.class"]
    assert decorated_files["fabric.mod.json"] == original_files["fabric.mod.json"]
    verbose = run(java_tool("javap"), "-v", "-classpath", decorated, alias.replace("/", "."))
    source = re.search(r'^SourceFile: "((?:[A-Z][a-z]+){3}[0-9a-f]{12}\.java)"$',
                       verbose, re.MULTILINE)
    assert source, verbose
    assert 20 <= len(source[1]) <= 224, source[1]
    assert "Synthetic" not in source[1] and "Decoy" not in source[1], source[1]
    resources = sorted(decorated_files.keys() - original_files.keys() - {alias_entry})
    assert len(resources) == 128, resources
    # Old greppable family: META-INF/<word>-<word>.<10 hex>.<ext>. No decoy may match it any more.
    legacy = re.compile(
        r"META-INF/[a-z]+-[a-z]+\.[0-9a-f]{10}(?:-[0-9a-z]+)?\.(?:properties|cfg|json|index|bin|dat|list|meta)")
    families = set()
    for path in resources:
        tail = path.removeprefix("META-INF/")
        assert path.startswith("META-INF/") and not path.startswith("META-INF/Runtime"), path
        assert not legacy.fullmatch(path), f"decoy still matches the old shape: {path}"
        assert "synthetic" not in path and "decoy" not in path, path
        assert ".." not in path and not path.endswith("/"), path
        assert 15 <= len(tail) <= 192, path
        if tail.startswith(("services/", "maven/", "native-image/", "spring/")):
            families.add(tail.split("/", 1)[0])
        else:
            families.add(tail.rsplit(".", 1)[-1].rstrip("0123456789_"))
    # A realistic archive carries many resource shapes, not one. Require real variety.
    assert len(families) >= 5, f"decoys are not diverse enough: {sorted(families)}"
    assert all(0 < len(decorated_files[path]) <= 512 for path in resources)
    assert run(*jvm, decorated) == baseline
    run(tool, "verify-jvm", *common, "--staged", decorated)
    repeat = work / "repeat.jar"
    run(tool, "protect-jvm", *common, "--output", repeat)
    assert repeat.read_bytes() == decorated.read_bytes()

    crowded = work / "crowded.jar"
    run(tool, "protect-jvm", *common, "--metadata-decoy-count", "1000", "--output", crowded)
    assert len(entries(crowded).keys() - original_files.keys() - {alias_entry}) == 1000
    labels_only = work / "labels-only.jar"
    run(tool, "protect-jvm", *common, "--metadata-decoy-count", "0", "--output", labels_only)
    labels_files = entries(labels_only)
    assert labels_files.keys() - original_files.keys() == {alias_entry}
    assert labels_files[alias_entry] == decorated_files[alias_entry]
    run(tool, "protect-jvm", "--input", original, "--metadata-decoy-count", "3", "--output", repeat, expected=2)

    native = work / "native.jar"
    tagged = (*common, "--include", alias + "#mix(II)I", "--padding", "off", "--metadata-decoy-count", "160")
    run(tool, "harden", *tagged, "--output", native)
    assert run(*jvm, native) == baseline
    verify = work / "verify.json"
    verify.write_text(json.dumps({"input": str(original), "staged": str(native), "classMap": str(mapping),
                                 "applicationProfile": "minecraft",
                                 "include": [alias + "#mix(II)I"], "padding": "off", "jvmLayoutSeed": 11,
                                 "metadataDecoySeed": 42, "metadataDecoyCount": 160}), encoding="utf-8")
    run(tool, "verify", "--config", verify)
    release = work / "release.jar"
    run(tool, "apply", *tagged, "--staged", native, "--output", release, "--state-dir", work / "state")
    assert release.read_bytes() == native.read_bytes()

    altered = work / "altered.jar"
    native_files = entries(native)
    native_decoys = sorted(name for name in native_files.keys() - original_files.keys()
                           if name.startswith("META-INF/") and not name.startswith("META-INF/Runtime"))
    assert len(native_decoys) == 160, native_decoys
    native_files[native_decoys[0]] = b"changed"
    write_jar(altered, native_files)
    failure = run(tool, "verify", *tagged, "--staged", altered, expected=1)
    assert "Missing or unexpected metadata decoy resource" in failure, failure

    native_files = entries(native)
    source_name = source[1].encode("ascii")
    assert source_name in native_files[alias_entry]
    native_files[alias_entry] = native_files[alias_entry].replace(source_name, b"X" * len(source_name))
    write_jar(altered, native_files)
    failure = run(tool, "verify", *tagged, "--staged", altered, expected=1)
    assert "Selected class does not match trusted build inputs" in failure, failure
    run(tool, "verify-jvm", *common, "--metadata-decoy-count", "0", "--staged", decorated, expected=1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path, help="launcher from an installed distribution")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="native-obfuscator-decoys-") as work:
        checks(args.tool.resolve(), Path(work))
    print("Metadata aliases, class decoys, resource counts, reproducibility, and staged tamper checks passed.")


if __name__ == "__main__":
    main()
