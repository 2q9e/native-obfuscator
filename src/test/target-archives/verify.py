#!/usr/bin/env python3
"""Exercise per-target delivery through the normal CLI and native runtime."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile


LIBRARY = re.compile(r"META-INF/native-obfuscator/Runtime[0-9a-f]{32}/([^/]+)/(libprotected\.(?:so|dylib)|protected\.dll)")
BUNDLE = re.compile(r"META-INF/native-obfuscator/Runtime[0-9a-f]{32}/libraries\.zip")


def run(*args, expected=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=180)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result


def host_target():
    machine = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}[platform.machine().lower()]
    system = {"Linux": "linux", "Windows": "windows", "Darwin": "macos"}[platform.system()]
    return f"{machine}-{system}"


def read(path):
    with ZipFile(path) as archive:
        return {entry.filename: archive.read(entry) for entry in archive.infolist()}


def write_change(source, destination, changes):
    with ZipFile(source) as original, ZipFile(destination, "w") as altered:
        for item in original.infolist():
            data = changes.get(item.filename, original.read(item))
            if data is not None:
                altered.writestr(item, data)
        for name, data in changes.items():
            if name not in original.namelist() and data is not None:
                altered.writestr(name, data)


def native_contents(archive, layout):
    bundle_paths = [name for name in archive if BUNDLE.fullmatch(name)]
    if layout == "separate":
        assert not bundle_paths, bundle_paths
        return {LIBRARY.fullmatch(name)[1]: (name, contents) for name, contents in archive.items()
                if LIBRARY.fullmatch(name)}
    bundle, = bundle_paths
    assert not any(LIBRARY.fullmatch(name) for name in archive)
    root = bundle.removesuffix("libraries.zip")
    with ZipFile(io.BytesIO(archive[bundle])) as members:
        return {entry.filename.split("/", 1)[0]: (root + entry.filename, members.read(entry))
                for entry in members.infolist()}


def check_variant(combined, split, target, layout):
    original = read(combined)
    result = read(split)
    source_members = native_contents(original, layout)
    assert native_contents(result, layout) == {target: source_members[target]}

    payload_paths = {name for name in original if BUNDLE.fullmatch(name)}
    for path, _ in source_members.values():
        payload_paths.update((path, path + ".sha256"))
    for name, contents in original.items():
        if name not in payload_paths:
            assert result[name] == contents, name
    path, library = source_members[target]
    assert result[path + ".sha256"] == hashlib.sha256(library).hexdigest().encode("ascii")
    assert {name for name in result if name.endswith(".sha256")} == {path + ".sha256"}
    with ZipFile(split) as archive:
        assert archive.getinfo("deps/nested.jar").compress_type == ZIP_STORED
        assert archive.getinfo("deps/compressed.jar").compress_type == ZIP_DEFLATED


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("--zig", type=Path, help="also build and split all six platform binaries")
    args = parser.parse_args()
    tool = args.tool.resolve()
    jdk = Path(os.environ["JAVA_HOME"]) / "bin"
    java = jdk / "java"
    host = host_target()
    targets = {host} if args.zig is None else {
        f"{machine}-{system}" for machine in ("x86_64", "aarch64") for system in ("linux", "windows", "macos")
    }

    with tempfile.TemporaryDirectory(prefix="native-target-archives-") as temporary:
        work = Path(temporary)
        source = work / "SplitFixture.java"
        source.write_text("""\
final class SplitFixture {
    private static String payload(int input) { return input == 16 ? "split fixture value" : "unexpected"; }
    public static void main(String[] args) { System.out.println(payload(16)); }
}
""", encoding="utf-8")
        run(jdk / "javac", "--release", "21", "-d", work, source)
        nested = io.BytesIO()
        with ZipFile(nested, "w") as archive:
            archive.writestr("child.txt", b"nested resource")
        original = work / "original.jar"
        with ZipFile(original, "w") as archive:
            archive.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMain-Class: SplitFixture\r\n\r\n")
            archive.write(work / "SplitFixture.class", "SplitFixture.class")
            archive.writestr("deps/nested.jar", nested.getvalue(), compress_type=ZIP_STORED)
            archive.writestr("deps/compressed.jar", nested.getvalue(), compress_type=ZIP_DEFLATED)
            archive.writestr("optional/native-cache.so", b"unrelated library-shaped resource")

        def split(source, dest, expected=0):
            return run(tool, "split-native", "--input", source, "--output-directory", dest, expected=expected)

        def reject(source, changes, diagnostic):
            altered, destination = work / "altered.jar", work / "rejected"
            write_change(source, altered, changes)
            result = split(altered, destination, expected=1)
            assert diagnostic in result.stderr, result.stderr
            assert not destination.exists() and not list(work.glob(".native-obfuscator-targets-*"))

        for layout in ("separate", "bundle"):
            combined = work / f"combined-{layout}.jar"
            common = ["--input", original, "--include", "SplitFixture#payload*", "--padding", "off",
                      "--native-string-seed", "42", "--native-layout", layout]
            build = [tool, "protect", *common, "--output", combined]
            if args.zig is not None:
                build += ["--target", "all", "--zig", args.zig.resolve()]
            run(*build)
            before = combined.read_bytes()
            destination, repeat = work / f"split-{layout}", work / f"repeat-{layout}"
            report = json.loads(split(combined, destination).stdout)
            assert report == {"status": "split", "targets": {target: str(destination / f"{target}.jar") for target in targets}}
            split(combined, repeat)
            assert {entry.name for entry in destination.iterdir()} == {f"{target}.jar" for target in targets}
            for target in targets:
                output = destination / f"{target}.jar"
                check_variant(combined, output, target, layout)
                assert output.read_bytes() == (repeat / output.name).read_bytes()
                verified = run(tool, "verify", *common, "--target", target, "--staged", output)
                assert json.loads(verified.stdout.splitlines()[-1])["verification"]["structurallyValid"], verified.stdout
            assert run(java, "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
                       "-jar", destination / f"{host}.jar").stdout == "split fixture value\n"
            assert "already exists" in split(combined, destination, expected=1).stderr
            assert combined.read_bytes() == before
            if layout == "separate":
                concurrent = work / "concurrent"
                command = (tool, "split-native", "--input", combined, "--output-directory", concurrent)
                with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first, \
                        subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as second:
                    results = [(process, process.communicate(timeout=30)) for process in (first, second)]
                assert sorted(process.returncode for process, _ in results) == [0, 1], results
                assert {entry.name for entry in concurrent.iterdir()} == {f"{target}.jar" for target in targets}
                assert not list(work.glob(".native-obfuscator-targets-*"))

            all_payloads = native_contents(read(combined), layout)
            path, library = all_payloads[host]
            reject(combined, {path + ".sha256": b"0" * 64}, "checksum mismatch")
            reject(combined, {path + ".sha256": None}, "SHA-256 sidecar is missing")
            reject(combined, {"META-INF/TRUSTED.SF": b"signature"}, "Signed input JAR")
            root = path.rsplit("/", 2)[0] + "/"
            reject(combined, {root + "analysis/manifest.bin": b"bound analysis manifest"}, "Incomplete analysis resources")
            if layout == "bundle":
                reject(combined, {path: library}, "combines bundled and separate")
            else:
                damaged = bytes([library[0] ^ 1]) + library[1:]
                reject(combined, {path: damaged, path + ".sha256": hashlib.sha256(damaged).hexdigest().encode("ascii")},
                       "Invalid split input library")

        analysis = work / "combined-analysis.jar"
        analysis_options = ["--input", original, "--include", "SplitFixture#payload*", "--padding", "off",
                            "--native-layout", "bundle", "--analysis-resistance", "balanced",
                            "--analysis-helper-methods", "0", "--analysis-helpers-per-method", "0"]
        if platform.system() == "Windows" and args.zig is not None:
            analysis_options += ["--zig", args.zig.resolve()]
        run(tool, "protect", *analysis_options, "--output", analysis)
        analysis_destination = work / "split-analysis"
        split(analysis, analysis_destination)
        host_analysis = analysis_destination / f"{host}.jar"
        check_variant(analysis, host_analysis, host, "bundle")
        verified = run(tool, "verify", *analysis_options, "--target", host, "--staged", host_analysis)
        assert json.loads(verified.stdout.splitlines()[-1])["verification"]["analysis"]["resourcesVerified"]
        assert run(java, "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
                   "-jar", host_analysis).stdout == "split fixture value\n"
        manifest_entries = read(analysis)
        resource = next(name for name in manifest_entries if "/analysis/" in name and not name.endswith("/manifest.bin"))
        registration = next(name for name in manifest_entries if "/registration/" in name)
        for name, diagnostic in ((resource, "Analysis resource checksum mismatch"),
                                 (registration, "Invalid native registration digest table")):
            data = manifest_entries[name]
            reject(analysis, {name: data[:-1] + bytes([data[-1] ^ 1])}, diagnostic)

        assert "no generated native runtime" in split(original, work / "empty", expected=1).stderr
        assert not (work / "empty").exists()
    print(f"Target archive verification passed on {host} for {len(targets)} selected targets")


if __name__ == "__main__":
    main()
