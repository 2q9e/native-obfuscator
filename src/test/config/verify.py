#!/usr/bin/env python3
"""Check grouped and flat options through the CLI and staged release workflow."""

import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

tool = Path(sys.argv[1]).resolve()
java_home = os.environ.get("JAVA_HOME")


def java_tool(name):
    return Path(java_home) / "bin" / name if java_home else name


def run(*args, expected=0, env=None):
    result = subprocess.run(args, text=True, capture_output=True, timeout=90, env=env)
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
    static String bridged(int value) { return Integer.toString(value); }
    public static void main(String[] args) { System.out.println(first(40) + second(4)); }
}
""", encoding="utf-8")
    run(java_tool("javac"), "--release", "21", "-d", work, source)
    original = work / "original.jar"
    run(java_tool("jar"), "--create", "--file", original, "--main-class", "Fixture", "-C", work, "Fixture.class")

    config = work / "shared.json"
    config.write_text(json.dumps({
        "files": {"input": str(original)},
        "selection": {"include": ["Fixture#first(I)I"], "unsupported": "fail", "maxJvmBridgeInstructions": 0},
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
    blocked = work / "blocked.jar"
    rejected = records(run(tool, "harden", "--config", config, "--output", blocked,
                           "--include", "Fixture#bridged*", expected=1))
    assert len(rejected) == 1 and rejected[0]["result"] == "rejected" and not blocked.exists(), rejected
    assert rejected[0]["jvmBridges"]["operations"] == {"methodCalls": 1}, rejected
    retained = records(run(tool, "analyze", "--config", config, "--include", "Fixture#bridged*",
                           "--unsupported", "retain"))
    assert len(retained) == 1 and retained[0]["result"] == "retained", retained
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

    keys = work / "AttestationKeys.java"
    keys.write_text("""\
import java.nio.file.*;
import java.security.*;
import java.util.Base64;

class AttestationKeys {
    static void pem(Path path, String label, byte[] encoded) throws Exception {
        Files.writeString(path, "-----BEGIN " + label + "-----\\n"
            + Base64.getEncoder().encodeToString(encoded) + "\\n-----END " + label + "-----\\n");
    }

    public static void main(String[] args) throws Exception {
        Path work = Path.of(args[0]);
        var generator = KeyPairGenerator.getInstance("Ed25519");
        var pair = generator.generateKeyPair();
        pem(work.resolve("private.pem"), "PRIVATE KEY", pair.getPrivate().getEncoded());
        pem(work.resolve("public.pem"), "PUBLIC KEY", pair.getPublic().getEncoded());
        pem(work.resolve("other.pem"), "PUBLIC KEY", generator.generateKeyPair().getPublic().getEncoded());
    }
}
""", encoding="utf-8")
    run(java_tool("java"), keys, work)
    signature = work / "stage.attestation.json"
    run(tool, "attest", "--input", stage, "--output", signature, "--private-key", work / "private.pem")
    release, state = work / "release.jar", work / "state"
    apply = (tool, "apply", "--config", config, "--staged", stage, "--output", release, "--state-dir", state)
    run(*apply, "--attestation", signature, expected=2)
    failure = run(*apply, "--attestation", signature, "--public-key", work / "other.pem", expected=1)
    assert "does not match the trusted public key" in failure.stderr and not release.exists() and not state.exists()
    changed = work / "changed-stage.jar"
    changed.write_bytes(stage.read_bytes())
    with ZipFile(changed, "a") as jar:
        jar.comment = b"changed after signing"
    failure = run(tool, "apply", "--config", config, "--staged", changed, "--output", release, "--state-dir", state,
                  "--attestation", signature, "--public-key", work / "public.pem", expected=1)
    assert "does not match its attestation" in failure.stderr and not release.exists() and not state.exists()
    published = records(run(*apply, "--attestation", signature, "--public-key", work / "public.pem"))[-1]
    assert published["attestation"]["sha256"] == published["verification"]["stagedSha256"], published
    result = run(java_tool("java"), "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar", release)
    assert result.stdout.strip() == "43" and "WARNING in native method" not in result.stderr

    def launch_options(jar, sidecar=signature, key=work / "public.pem"):
        return (tool, "launch-verified", "--input", jar, "--attestation", sidecar, "--public-key", key)

    pin = published["attestation"]["sha256"]
    verify_pin = (tool, "verify-attestation", "--input", release, "--attestation", signature,
                  "--public-key", work / "public.pem", "--expected-sha256")
    assert records(run(*verify_pin, pin))[-1]["artifact"]["sha256"] == pin
    assert "does not match the pinned release" in run(*verify_pin, "0" * 64, expected=1).stderr
    result = run(*launch_options(release), "--expected-sha256", pin, env={
        **os.environ, "JAVA_TOOL_OPTIONS": "-javaagent:/nonexistent/launch-agent.jar",
        "JDK_JAVA_OPTIONS": "--invalid-jdk-launch-option", "_JAVA_OPTIONS": "-XX:InvalidLaunchOption",
        "NATIVE_OBFUSCATOR_OPTS": "--invalid-tool-launch-option",
    })
    assert result.stdout.strip() == "43" and "Verified launch SHA-256" in result.stderr
    wrong = run(*launch_options(release, key=work / "other.pem"), expected=1)
    assert not wrong.stdout and "does not match the trusted public key" in wrong.stderr
    wrong = run(*launch_options(release), "--expected-sha256", "0" * 64, expected=1)
    assert not wrong.stdout and "does not match the pinned release" in wrong.stderr

    repaired = work / "edited-native-with-updated-digest.jar"
    with ZipFile(release) as source_zip, ZipFile(repaired, "w") as edited:
        bundle, = [name for name in source_zip.namelist() if name.endswith("/libraries.zip")]
        rebuilt = BytesIO()
        with ZipFile(BytesIO(source_zip.read(bundle))) as bundled, ZipFile(rebuilt, "w") as updated_bundle:
            library, = bundled.namelist()
            data = bundled.read(library)
            data = data[:-1] + bytes([data[-1] ^ 1])
            updated_bundle.writestr(library, data)
        sidecar = bundle.removesuffix("libraries.zip") + library + ".sha256"
        assert sidecar in source_zip.namelist()
        updates = {bundle: rebuilt.getvalue(), sidecar: hashlib.sha256(data).hexdigest().encode("ascii")}
        for name in source_zip.namelist():
            edited.writestr(name, updates.get(name, source_zip.read(name)))
    tampered = run(*launch_options(repaired), expected=1)
    assert not tampered.stdout and "does not match its attestation" in tampered.stderr
    duplicate = work / "duplicate-attestation.json"
    statement = signature.read_text()
    duplicate.write_text(statement.replace("{", '{"bytes":0,', 1), encoding="utf-8")
    ambiguous = run(*launch_options(release, duplicate), expected=1)
    assert not ambiguous.stdout and "duplicate attestation field" in ambiguous.stderr

    def attest(jar, path):
        return records(run(tool, "attest", "--input", jar, "--output", path,
                           "--private-key", work / "private.pem"))[-1]["artifact"]["sha256"]

    external = work / "external-classpath.jar"
    with ZipFile(release) as source_zip, ZipFile(external, "w") as edited:
        for name in source_zip.namelist():
            data = source_zip.read(name)
            if name == "META-INF/MANIFEST.MF":
                first, data = data.split(b"\n", 1)
                data = first + b"\nClass-Path: other.jar\r\n" + data
            edited.writestr(name, data)
    external_signature = work / "external.json"
    attest(external, external_signature)
    old_release = run(*launch_options(external, external_signature), "--expected-sha256", pin, expected=1)
    assert not old_release.stdout and "does not match the pinned release" in old_release.stderr
    bad_scope = run(*launch_options(external, external_signature), expected=1)
    assert not bad_scope.stdout and "rejects manifest attribute Class-Path" in bad_scope.stderr

    probe = work / "SnapshotProbe.java"
    probe.write_text("""\
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.HexFormat;

public class SnapshotProbe {
    public static void main(String[] args) throws Exception {
        Path input = Path.of(args[0]);
        Path launched = Path.of(SnapshotProbe.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        if (Files.isSameFile(input, launched)) throw new AssertionError("Started the replaceable input path");
        Files.writeString(input, "source path changed after launch");
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(launched));
        if (!HexFormat.of().formatHex(digest).equals(args[1])) throw new AssertionError("Wrong executable bytes");
        System.out.println(args[2] + " " + args[3]);
        System.err.println(launched);
        System.exit(37);
    }
}
""", encoding="utf-8")
    run(java_tool("javac"), "--release", "21", "-d", work, probe)
    probe_jar, probe_signature = work / "probe.jar", work / "probe.json"
    run(java_tool("jar"), "--create", "--file", probe_jar, "--main-class", "SnapshotProbe",
        "-C", work, "SnapshotProbe.class")
    probe_hash = attest(probe_jar, probe_signature)
    result = run(*launch_options(probe_jar, probe_signature), "--", probe_jar, probe_hash,
                 "@verbatim", "with spaces", expected=37)
    assert result.stdout.strip() == "@verbatim with spaces", result.stdout
    assert probe_jar.read_text() == "source path changed after launch"
    assert not Path(result.stderr.splitlines()[-1]).exists(), result.stderr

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
