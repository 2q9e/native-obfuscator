#!/usr/bin/env python3
"""Exercise per-target delivery, native extraction, and repacking through the normal CLI."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime_layout import generated_loader, jni_export


LIBRARY = re.compile(r"META-INF/Runtime[0-9a-f]{32}/([^/]+)/(libprotected\.(?:so|dylib)|protected\.dll)")
BUNDLE = re.compile(r"META-INF/Runtime[0-9a-f]{32}/libraries\.zip")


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


def check_repacked(combined, output, replacements, layout):
    original, repacked = read(combined), read(output)
    both = native_contents(original, layout)
    assert set(original) == set(repacked)
    excluded = {name for name in original if BUNDLE.fullmatch(name)}
    for target, binary in replacements.items():
        path, _ = both[target]
        both[target] = path, binary
        excluded.update((path, path + ".sha256"))
        assert repacked[path + ".sha256"] == hashlib.sha256(binary).hexdigest().encode("ascii")
    assert native_contents(repacked, layout) == both
    assert all(repacked[name] == contents for name, contents in original.items() if name not in excluded)
    with ZipFile(output) as archive:
        assert archive.getinfo("deps/nested.jar").compress_type == ZIP_STORED
        assert archive.getinfo("deps/compressed.jar").compress_type == ZIP_DEFLATED


def repack_checks(tool, java, combined, original_options, work, host, layout):
    before = combined.read_bytes()
    contents = read(combined)
    target, library = native_contents(contents, layout)[host]
    runtime = target.split("/")[1]
    replacement = work / "instrumented-native.bin"
    # ELF ignores appended bytes. Keep bytes unchanged here on platforms whose loaders may reject an overlay.
    added = library + b"external-tool-fixture" if platform.system() == "Linux" else library
    replacement.write_bytes(added)
    output = work / f"repacked-{layout}.jar"

    def repack(source, dest, binary=replacement, platform_key=host, expected=0):
        return run(tool, "repack-native", "--input", source, "--output", dest,
                   "--library", f"{platform_key}={binary}", expected=expected)

    repack(combined, output)
    check_repacked(combined, output, {host: added}, layout)
    assert before == combined.read_bytes()
    common_targets = native_contents(contents, layout)
    target_args = [arg for key in common_targets for arg in ("--target", key)]
    verified = run(tool, "verify", *original_options, *target_args, "--staged", output)
    assert json.loads(verified.stdout.splitlines()[-1])["verification"]["structurallyValid"], verified.stdout
    assert run(java, "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
               "-jar", output).stdout == "split fixture value\n"

    # Repacking even one library must never replace an existing output or the input archive.
    previous = output.read_bytes()
    assert "already exists" in repack(combined, output, expected=1).stderr
    assert "must differ" in repack(combined, combined, expected=1).stderr
    assert previous == output.read_bytes() and before == combined.read_bytes()

    rejected = work / "rejected-repack.jar"
    raw = work / "broken-native.bin"
    raw.write_bytes(b"invalid binary")
    assert "Invalid replacement library for" in repack(combined, rejected, raw, expected=1).stderr
    export = jni_export(contents, runtime, "register0")
    assert library.count(export) == 1, "Expected one JNI registration export"
    raw.write_bytes(library.replace(export, export[:-1] + b"9"))
    assert "export" in repack(combined, rejected, raw, expected=1).stderr
    share = jni_export(contents, runtime, "installStringShare0")
    assert library.count(share) == 1, "Expected one JNI string share export"
    raw.write_bytes(library.replace(share, share[:-1] + b"9"))
    assert "export" in repack(combined, rejected, raw, expected=1).stderr
    other_target = next((key for key in common_targets if key != host), None)
    if other_target is not None:
        raw.write_bytes(common_targets[other_target][1])
        assert "Invalid replacement library for" in repack(combined, rejected, raw, expected=1).stderr
        other_library = common_targets[other_target][1] + b"second-external-tool-fixture"
        raw.write_bytes(other_library)
        multiple = work / f"repacked-multiple-{layout}.jar"
        run(tool, "repack-native", "--input", combined, "--output", multiple,
            "--library", f"{host}={replacement}", "--library", f"{other_target}={raw}")
        check_repacked(combined, multiple, {host: added, other_target: other_library}, layout)
    else:
        absent = "x86_64-linux" if host != "x86_64-linux" else "aarch64-linux"
        assert "does not contain target" in repack(combined, rejected, platform_key=absent, expected=1).stderr
    signed = work / "repack-signed.jar"
    write_change(combined, signed, {"META-INF/TRUSTED.SF": b"signature"})
    assert "Signed input JAR" in repack(signed, rejected, expected=1).stderr
    assert not rejected.exists() and not list(work.glob(".native-obfuscator-repack-*"))
    if layout == "separate":
        concurrent = work / "repacked-concurrent.jar"
        command = (tool, "repack-native", "--input", combined, "--output", concurrent, "--library", f"{host}={replacement}")
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first, \
                subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as second:
            results = [(process, process.communicate(timeout=30)) for process in (first, second)]
        assert sorted(process.returncode for process, _ in results) == [0, 1], results
        assert concurrent.read_bytes() == output.read_bytes()
        assert not list(work.glob(".native-obfuscator-repack-*"))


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
        similar = "Runtime" + "0" * 32
        unrelated = work / f"{similar}.java"
        unrelated.write_text(f"package demo; public class {similar} {{}}", encoding="utf-8")
        run(jdk / "javac", "--release", "21", "-d", work, source, unrelated)
        extra = f"demo/{similar}.class"
        nested = io.BytesIO()
        with ZipFile(nested, "w") as archive:
            archive.writestr("child.txt", b"nested resource")
        original = work / "original.jar"
        with ZipFile(original, "w") as archive:
            archive.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMain-Class: SplitFixture\r\n\r\n")
            archive.write(work / "SplitFixture.class", "SplitFixture.class")
            archive.write(work / extra, extra)
            archive.writestr("deps/nested.jar", nested.getvalue(), compress_type=ZIP_STORED)
            archive.writestr("deps/compressed.jar", nested.getvalue(), compress_type=ZIP_DEFLATED)
            archive.writestr("optional/native-cache.so", b"unrelated library-shaped resource")

        def split(source, dest, expected=0):
            return run(tool, "split-native", "--input", source, "--output-directory", dest, expected=expected)

        def extract(source, dest, expected=0):
            return run(tool, "extract-native", "--input", source, "--output-directory", dest, expected=expected)

        def reject(source, changes, diagnostic):
            altered, destination = work / "altered.jar", work / "rejected"
            write_change(source, altered, changes)
            for command in (split, extract):
                result = command(altered, destination, expected=1)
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
            all_payloads = native_contents(read(combined), layout)
            extraction = work / f"extracted-{layout}"
            expected_paths = {target: extraction / target / Path(path).name for target, (path, _) in all_payloads.items()}
            extracted = json.loads(extract(combined, extraction).stdout)
            assert extracted == {"status": "extracted", "targets": {k: str(v) for k, v in expected_paths.items()}}
            assert {path for path in extraction.rglob("*") if path.is_file()} == set(expected_paths.values())
            assert all(path.read_bytes() == all_payloads[target][1] for target, path in expected_paths.items())
            assert "already exists" in extract(combined, extraction, expected=1).stderr
            assert combined.read_bytes() == before
            repack_checks(tool, java, combined, common, work, host, layout)
            if layout == "separate":
                concurrent = work / "concurrent"
                command = (tool, "split-native", "--input", combined, "--output-directory", concurrent)
                with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first, \
                        subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as second:
                    results = [(process, process.communicate(timeout=30)) for process in (first, second)]
                assert sorted(process.returncode for process, _ in results) == [0, 1], results
                assert {entry.name for entry in concurrent.iterdir()} == {f"{target}.jar" for target in targets}
                assert not list(work.glob(".native-obfuscator-targets-*"))

            path, library = all_payloads[host]
            reject(combined, {path + ".sha256": b"0" * 64}, "checksum mismatch")
            reject(combined, {path + ".sha256": None}, "SHA-256 sidecar is missing")
            reject(combined, {"META-INF/TRUSTED.SF": b"signature"}, "Signed input JAR")
            root = path.rsplit("/", 2)[0] + "/"
            combined_entries = read(combined)
            assert extra in combined_entries
            loader = generated_loader(combined_entries, root.split("/")[1]) + ".class"
            reject(combined, {loader: None}, "no generated native runtime")
            reordered = work / f"reordered-{layout}.jar"
            with ZipFile(reordered, "w") as archive:
                for name, data in reversed(list(combined_entries.items())):
                    archive.writestr(name, data)
            split(reordered, work / f"reordered-{layout}")
            reject(combined, {root + "analysis/manifest.bin": b"bound analysis manifest"}, "Incomplete analysis resources")
            if layout == "bundle":
                reject(combined, {path: library}, "combines bundled and separate")
            else:
                damaged = bytes([library[0] ^ 1]) + library[1:]
                reject(combined, {path: damaged, path + ".sha256": hashlib.sha256(damaged).hexdigest().encode("ascii")},
                       "Invalid input library")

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
        registration = next(name for name in manifest_entries if re.search(r"/[0-9a-f]{16}/0\.bin$", name))
        for name, diagnostic in ((resource, "Analysis resource checksum mismatch"),
                                 (registration, "Invalid native registration digest table")):
            data = manifest_entries[name]
            reject(analysis, {name: data[:-1] + bytes([data[-1] ^ 1])}, diagnostic)

        bound_library = native_contents(manifest_entries, "bundle")[host][1]
        local_transform = work / "analysis-native.bin"
        transformed = bound_library + b"external-tool-analysis" if platform.system() == "Linux" else bound_library
        local_transform.write_bytes(transformed)
        analysis_repacked = work / "repacked-analysis.jar"
        run(tool, "repack-native", "--input", analysis, "--output", analysis_repacked,
            "--library", f"{host}={local_transform}")
        check_repacked(analysis, analysis_repacked, {host: transformed}, "bundle")
        verified_repacked = run(tool, "verify", *analysis_options, "--target", host, "--staged", analysis_repacked)
        assert json.loads(verified_repacked.stdout.splitlines()[-1])["verification"]["analysis"]["resourcesVerified"]
        assert run(java, "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
                   "-jar", analysis_repacked).stdout == "split fixture value\n"

        registration_digest = hashlib.sha256(manifest_entries[registration]).digest()
        registration_count = sum(1 for name in manifest_entries if re.search(r"/[0-9a-f]{16}/\d+\.bin$", name))
        anchor = b"NOAR\x01" + registration_count.to_bytes(4, "big") + registration_digest
        assert anchor in bound_library
        local_transform.write_bytes(bound_library.replace(anchor, anchor[:-1] + bytes([anchor[-1] ^ 1])))
        rejected_analysis = work / "rejected-analysis-repack.jar"
        failure = run(tool, "repack-native", "--input", analysis, "--output", rejected_analysis,
                      "--library", f"{host}={local_transform}", expected=1)
        assert "Invalid native registration digest table" in failure.stderr and not rejected_analysis.exists()

        assert "no generated native runtime" in split(original, work / "empty", expected=1).stderr
        assert not (work / "empty").exists()
    print(f"Target archive verification passed on {host} for {len(targets)} selected targets")


if __name__ == "__main__":
    main()
