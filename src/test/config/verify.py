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
    public static void main(String[] args) throws Exception {
        System.out.println(first(40) + second(4));
        if (args.length == 1) {
            var directory = java.nio.file.Path.of(System.getProperty("nativeobfuscator.integrity.directory"));
            try (var files = java.nio.file.Files.walk(directory)) {
                if (files.noneMatch(java.nio.file.Files::isRegularFile))
                    throw new AssertionError("No extracted library in the verified workspace");
            }
            var outside = java.nio.file.Path.of(args[0]);
            java.nio.file.Files.createSymbolicLink(directory.resolve("outside"), outside);
            java.nio.file.Files.writeString(directory.getParent().resolve("unexpected.jar"), "unexpected");
            System.out.println(directory);
            Thread.sleep(20000);
        }
    }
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
    methods = records(run(tool, "analyze", "--config", config, "--include", "Fixture#first(I)I",
                          "--include", "Fixture#second(I)I", "--compare-native-vm", "--native-vm-seed", "42",
                          "--native-vm-backend", "register=Fixture#first(I)I", "--native-vm-dual-ratio", "100"))
    assert {item["method"]: item["requestedVmMode"] for item in methods[:-1]} == {
        "Fixture#first(I)I": "register", "Fixture#second(I)I": "dual",
    }, methods
    assert methods[-1]["bothEligible"] == 2, methods

    overridden = work / "override.json"
    override_settings = json.loads(config.read_text(encoding="utf-8"))
    override_settings["files"]["input"] = "missing.jar"
    overridden.write_text(json.dumps(override_settings), encoding="utf-8")
    assert records(run(tool, "analyze", "--config", overridden, "--input", original)) == records(
        run(tool, "analyze", *direct))

    base = work / "base-layer.json"
    base.write_text(json.dumps({
        "files": {"input": str(original)},
        "selection": {"include": ["Fixture#first*"], "exclude": ["Fixture#second*"],
                      "allowCustomInvokedynamic": True},
        "padding": {"count": 0},
    }), encoding="utf-8")
    overlay = work / "overlay-layer.json"
    overlay.write_text(json.dumps({
        "selection": {"include": ["Fixture#second*"], "exclude": [], "allowCustomInvokedynamic": False},
        "native": {"target": ["host"], "jobs": "auto"},
    }), encoding="utf-8")
    layered = ["--config", base, "--config", overlay]
    equivalent = ["--input", original, "--include", "Fixture#second*", "--padding-count", "0"]
    assert records(run(tool, "analyze", *layered)) == records(run(tool, "analyze", *equivalent))
    assert records(run(tool, "analyze", "--include", "Fixture#first*", *layered)) == records(
        run(tool, "analyze", *equivalent[:2], "--include", "Fixture#first*", *equivalent[4:]))
    layered_jar, equivalent_jar = work / "layered.jar", work / "equivalent.jar"
    run(tool, "harden", *layered, "--output", layered_jar)
    run(tool, "harden", *equivalent, "--output", equivalent_jar)
    assert layered_jar.read_bytes() == equivalent_jar.read_bytes()
    run(tool, "verify", *layered, "--staged", layered_jar)

    # Both loaded files are inputs, including when the output is selected by an overlay.
    jvm_base, jvm_overlay = work / "jvm-base.json", work / "jvm-overlay.json"
    jvm_base.write_text(json.dumps({"input": str(original), "watermark": "fixture"}), encoding="utf-8")
    jvm_overlay.write_text(json.dumps({"output": str(jvm_base)}), encoding="utf-8")
    jvm = [tool, "protect-jvm", "--config", jvm_base, "--config", jvm_overlay]
    saved = jvm_base.read_bytes(), jvm_overlay.read_bytes()
    collisions = [[], ["--output", jvm_overlay], ["--output", work / "classes" / ".." / jvm_base.name]]
    if Path.cwd().drive.casefold() == jvm_base.resolve().drive.casefold():
        collisions.append(["--output", os.path.relpath(jvm_base)])
    for args in collisions:
        assert "configuration file" in run(*jvm, *args, expected=2).stderr
        assert (jvm_base.read_bytes(), jvm_overlay.read_bytes()) == saved
    alias = work / "alias.json"
    try:
        os.link(jvm_base, alias)
    except OSError:
        pass  # Hard links are optional on the test filesystem.
    else:
        assert "configuration file" in run(*jvm, "--output", alias, expected=2).stderr
        assert alias.read_bytes() == saved[0]
    distinct = work / "jvm-distinct.jar"
    run(*jvm, "--output", distinct)
    assert json.loads(run(tool, "read-watermark", "--input", distinct).stdout) == {"watermark": "fixture"}
    for zone in ("UTC", "America/New_York"):
        zoned = work / (zone.replace("/", "-") + ".jar")
        run(java_tool("java"), f"-Duser.timezone={zone}", "-cp", str(tool.parent.parent / "lib" / "*"),
            "dev.nativeobfuscator.Main", *jvm[1:], "--output", zoned)
        assert zoned.read_bytes() == distinct.read_bytes()
        with ZipFile(zoned) as jar:
            assert all(entry.date_time == (1980, 1, 2, 0, 0, 0) for entry in jar.infolist())
    assert (jvm_base.read_bytes(), jvm_overlay.read_bytes()) == saved
    before = base.read_bytes(), overlay.read_bytes()
    for command in ("protect", "harden", "apply", "restore", "strip-metadata"):
        # Use valid file-only settings for commands that have no selection fields.
        settings = ["--config", jvm_overlay] if command in ("restore", "strip-metadata") else layered
        destination = jvm_overlay if command in ("restore", "strip-metadata") else base
        assert "configuration file" in run(tool, command, *settings, "--output", destination, expected=2).stderr
    assert (base.read_bytes(), overlay.read_bytes()) == before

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
        var other = generator.generateKeyPair();
        pem(work.resolve("other.pem"), "PUBLIC KEY", other.getPublic().getEncoded());
        pem(work.resolve("other-private.pem"), "PRIVATE KEY", other.getPrivate().getEncoded());
    }
}
""", encoding="utf-8")
    run(java_tool("java"), keys, work)
    signature = work / "stage.attestation.json"
    run(tool, "attest", "--input", stage, "--output", signature, "--private-key", work / "private.pem")
    release, state = work / "release.jar", work / "state"
    apply = (tool, "apply", "--config", config, "--staged", stage, "--output", release, "--state-dir", state)
    preview, clear_preview = work / "preview.json", work / "clear-preview.json"
    preview.write_text('{"workflow":{"dryRun":true}}', encoding="utf-8")
    clear_preview.write_text('{"workflow":{"dryRun":false}}', encoding="utf-8")
    previews = (("--dry-run",), ("--config", preview))
    for flags in previews:
        failure = run(*apply, *flags, expected=2)
        assert "--dry-run" in failure.stderr and not release.exists() and not state.exists()
    for command in ("apply", "restore", "verify"):
        assert "--dry-run" not in run(tool, "--help-config", command).stdout
    assert "--dry-run" in run(tool, "--help-config", "harden").stdout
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
    published = records(run(*apply, "--config", preview, "--config", clear_preview,
                            "--attestation", signature, "--public-key", work / "public.pem"))[-1]
    assert published["attestation"]["sha256"] == published["verification"]["stagedSha256"], published

    def promotion_snapshot():
        return release.read_bytes(), {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in state.iterdir()}

    active = promotion_snapshot()
    for flags in previews:
        assert "--dry-run" in run(*apply, "--confirm-overwrite", *flags, expected=2).stderr
        assert "--dry-run" in run(tool, "restore", "--output", release, "--state-dir", state,
                                  *flags, expected=2).stderr
        assert promotion_snapshot() == active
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
    if os.name == "posix":
        outside = work / "outside"
        outside.mkdir()
        untouched = outside / "keep"
        untouched.write_text("keep", encoding="utf-8")
        aborted = run(*launch_options(release), "--integrity-interval-seconds", "1", "--", outside, expected=1)
        value, extraction = aborted.stdout.splitlines()
        assert value == "43" and not Path(extraction).parent.exists(), aborted.stderr
        assert untouched.read_text(encoding="utf-8") == "keep" and "Unexpected private snapshot entry" in aborted.stderr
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

    def attest(artifact, path, key=work / "private.pem"):
        return records(run(tool, "attest", "--input", artifact, "--output", path,
                           "--private-key", key))[-1]["artifact"]["sha256"]

    signed_jar = work / "signed-native.jar"
    signing_store = work / "publisher.p12"
    pin_certificate = work / "publisher.der"
    run(java_tool("keytool"), "-genkeypair", "-alias", "publisher", "-dname", "CN=Release Fixture",
        "-keyalg", "EC", "-ext", "EKU=codeSigning", "-validity", "2", "-keystore", signing_store,
        "-storepass", "fixture-password")
    run(java_tool("keytool"), "-exportcert", "-alias", "publisher", "-keystore", signing_store,
        "-storepass", "fixture-password", "-file", pin_certificate)
    certificate_hash = hashlib.sha256(pin_certificate.read_bytes()).hexdigest()
    run(java_tool("jarsigner"), "-keystore", signing_store, "-storepass", "fixture-password",
        "-signedjar", signed_jar, release, "publisher")
    signed_sidecar = work / "signed-native.json"
    attest(signed_jar, signed_sidecar)
    publication = (*launch_options(signed_jar, signed_sidecar), "--jar-publisher-sha256", certificate_hash)
    assert run(*publication).stdout.strip() == "43"
    for jar, sidecar, fingerprint in ((release, signature, certificate_hash), (signed_jar, signed_sidecar, "0" * 64)):
        failure = run(*launch_options(jar, sidecar), "--jar-publisher-sha256", fingerprint,
                      "--integrity-report", "json", expected=1)
        report = json.loads(failure.stderr)
        assert not failure.stdout and report["phase"] == "startup" and report["check"] == "jar-publisher", report
    for name, change in (("unsigned-resource", "META-INF/services/fixture"), ("modified-native", bundle)):
        altered = work / f"{name}.jar"
        with ZipFile(signed_jar) as signed_archive, ZipFile(altered, "w") as edited:
            for entry in signed_archive.namelist():
                data = signed_archive.read(entry)
                edited.writestr(entry, data + b"modified" if entry == change else data)
            if change not in signed_archive.namelist():
                edited.writestr(change, b"unsigned service configuration")
        altered_sidecar = work / f"{name}.json"
        attest(altered, altered_sidecar)
        assert not run(*launch_options(altered, altered_sidecar), "--jar-publisher-sha256", certificate_hash,
                       expected=1).stdout

    kernel_tool = os.environ.get("NATIVE_OBFUSCATOR_KERNEL_TEST_TOOL")
    if kernel_tool:
        kernel_directory = Path(os.environ["NATIVE_OBFUSCATOR_KERNEL_TEST_DIRECTORY"])
        snapshots = set(kernel_directory.iterdir())
        result = run(*publication, "--kernel-integrity-tool", kernel_tool, "--snapshot-directory", kernel_directory)
        assert result.stdout.strip() == "43" and set(kernel_directory.iterdir()) == snapshots, result.stderr
        failure = run(*publication, "--kernel-integrity-tool", sys.executable,
                      "--snapshot-directory", kernel_directory, "--integrity-report", "json", expected=1)
        assert not failure.stdout and json.loads(failure.stderr)["check"] == "snapshot-protection", failure.stderr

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

    bundle_dir = work / "launch-bundle"
    bundle_dir.mkdir()
    app, bridge, leaf = (bundle_dir / name for name in ("app.jar", "bridge.jar", "leaf.jar"))
    app_source, bridge_source, leaf_source = (work / f"{name}.java" for name in (
        "BundleApp", "BundleBridge", "BundleLeaf"))
    app_source.write_text("""\
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

public class BundleApp {
    public static void main(String[] args) throws Exception {
        Files.writeString(Path.of(args[0]), "started");
        if (args.length > 2 && args[2].equals("--runtime-probe")) {
            runtimeProbe(args[3], Path.of(args[4]), Path.of(args[5]), Path.of(args[6]));
            return;
        }
        if (args.length > 2) {
            Files.move(Path.of(args[2]), Path.of(args[3]), StandardCopyOption.REPLACE_EXISTING);
        }
        Object message = Class.forName("BundleBridge").getMethod("message").invoke(null);
        System.out.println(message + " " + args[1]);
    }

    private static void runtimeProbe(String mode, Path shutdown, Path source, Path replacement) throws Exception {
        Path leaf = Path.of(Class.forName("BundleLeaf").getProtectionDomain().getCodeSource().getLocation().toURI());
        Path snapshot = mode.equals("final") ? inventorySnapshot(leaf.getParent(), source) : leaf;
        if (Files.isSameFile(source, snapshot)) throw new AssertionError("Expected a private copy");
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                Files.createFile(shutdown);
            } catch (IOException failure) {
                throw new UncheckedIOException(failure);
            }
        }));
        System.out.println(snapshot);
        System.out.println(ProcessHandle.current().pid());
        if (mode.equals("kernel-write")) {
            var permissions = Files.getPosixFilePermissions(snapshot);
            Files.setPosixFilePermissions(snapshot, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            try {
                Files.writeString(snapshot, "write must be blocked by the kernel");
                throw new AssertionError("Kernel permitted writing to a protected snapshot");
            } catch (IOException denied) {
                System.out.println("kernel blocked write");
            } finally {
                Files.setPosixFilePermissions(snapshot, permissions);
            }
        } else if (mode.equals("extra")) {
            Files.writeString(snapshot.resolveSibling("unexpected.jar"), "not staged");
        } else if (mode.equals("missing")) {
            Files.delete(snapshot);
        } else if (mode.equals("permissions")) {
            Files.setPosixFilePermissions(snapshot, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        } else if (!mode.equals("healthy")) {
            byte[] bytes = Files.readAllBytes(replacement);
            if (bytes.length != Files.size(snapshot)) throw new AssertionError("Replacement changed the file size");
            Path prepared = Files.createTempFile(snapshot.getParent().getParent(), "integrity-replacement-", ".tmp");
            Files.write(prepared, bytes);
            Files.setPosixFilePermissions(prepared, Files.getPosixFilePermissions(snapshot));
            Files.setLastModifiedTime(prepared, Files.getLastModifiedTime(snapshot));
            Files.move(prepared, snapshot, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        }
        // The timeout lets the shutdown hook run if the launcher misses the live change.
        if (mode.equals("periodic")) Thread.sleep(20_000);
        System.exit(37);
    }

    private static Path inventorySnapshot(Path workspace, Path source) throws IOException {
        try (var files = Files.newDirectoryStream(workspace)) {
            for (Path candidate : files) {
                if (Files.isRegularFile(candidate) && Files.mismatch(source, candidate) == -1) return candidate;
            }
        }
        throw new IOException("Could not find the private inventory copy");
    }
}
""", encoding="utf-8")
    bridge_source.write_text("""\
public class BundleBridge {
    public static String message() { return BundleLeaf.message(); }
}
""", encoding="utf-8")
    leaf_code = """\
public class BundleLeaf {
    public static String message() { return "original"; }
}
"""
    leaf_source.write_text(leaf_code, encoding="utf-8")
    run(java_tool("javac"), "--release", "21", "-d", work, app_source, bridge_source, leaf_source)

    def package_bundle_jar(path, class_name, *attributes):
        jar_manifest = work / "bundle.mf"
        jar_manifest.write_bytes("\n".join(("Manifest-Version: 1.0", *attributes, "", "")).encode("utf-8"))
        run(java_tool("jar"), "--create", "--file", path, "--no-compress", "--manifest", jar_manifest,
            "-C", work, f"{class_name}.class")

    def sign_inventory(name, *artifacts, sequence=None):
        inventory, sidecar = work / f"{name}.json", work / f"{name}.attestation.json"
        options = [arg for artifact in artifacts for arg in ("--artifact", artifact)]
        if sequence is not None:
            options += ["--sequence", str(sequence)]
        inventory.write_bytes(run(tool, "manifest-release", *options).stdout.encode("utf-8"))
        return inventory, sidecar, attest(inventory, sidecar)

    marker = work / "bundle-started"
    verified_inventory = "Verified launch inventory SHA-256 "

    def launch_bundle(inventory, sidecar, *options, expected=0, app_args=()):
        return run(*launch_options(app, sidecar), "--manifest", inventory, *options,
                   "--", marker, "with spaces", *app_args, expected=expected)

    def reject_bundle(case, inventory, sidecar, *options):
        failure = launch_bundle(inventory, sidecar, *options, expected=1)
        assert not failure.stdout and not marker.exists() and verified_inventory not in failure.stderr, (
            case, failure.stdout, failure.stderr)

    package_bundle_jar(app, "BundleApp", "Main-Class: BundleApp", f"Class-Path: {bridge.name}")
    package_bundle_jar(bridge, "BundleBridge", f"Class-Path: {leaf.name}")
    package_bundle_jar(leaf, "BundleLeaf")
    inventory, inventory_signature, inventory_pin = sign_inventory("bundle", app, bridge, leaf)
    for options in ((), ("--expected-sha256", inventory_pin)):
        result = launch_bundle(inventory, inventory_signature, *options)
        assert result.stdout.strip() == "original with spaces", result.stdout
        assert result.stderr.startswith(verified_inventory + inventory_pin + "\n"), result.stderr
        assert marker.read_text(encoding="utf-8") == "started"
        marker.unlink()

    versioned, first_approval, _ = sign_inventory("sequence-17", app, bridge, leaf, sequence=17)
    second_approval = work / "second-approval.json"
    attest(versioned, second_approval, work / "other-private.pem")
    threshold = ("--public-key", work / "other.pem", "--signature-threshold", "2", "--minimum-sequence", "17")
    result = launch_bundle(versioned, first_approval, *threshold, "--attestation", second_approval)
    assert result.stdout.strip() == "original with spaces"
    marker.unlink()
    copied_approval = work / "copied-approval.json"
    copied_approval.write_bytes(first_approval.read_bytes())
    reject_bundle("one key cannot satisfy a two key threshold", versioned, first_approval, *threshold,
                  "--attestation", copied_approval)
    duplicate_key = work / "duplicate-key.pem"
    duplicate_key.write_bytes((work / "public.pem").read_bytes())
    reject_bundle("duplicate key material", versioned, first_approval, "--public-key", duplicate_key,
                  "--signature-threshold", "2", "--attestation", second_approval)
    rotated = run(*launch_options(app, second_approval, work / "other.pem"), "--manifest", versioned,
                  "--minimum-sequence", "17", "--", marker, "rotated")
    assert rotated.stdout.strip() == "original rotated"
    marker.unlink()
    revoked = run(*launch_options(app, first_approval, work / "other.pem"), "--manifest", versioned, expected=1)
    assert "does not match the trusted public key" in revoked.stderr and not marker.exists()
    reject_bundle("old sequence despite valid signatures", versioned, first_approval, "--minimum-sequence", "18")
    reject_bundle("unversioned release under a sequence policy", inventory, inventory_signature, "--minimum-sequence", "1")
    rollback = launch_bundle(versioned, first_approval, "--minimum-sequence", "18", "--integrity-report", "json", expected=1)
    assert json.loads(rollback.stderr)["check"] == "release-sequence"

    sequence_state = work / "sequence-state"
    sequence_state.mkdir(mode=0o700)
    state_options = ("--release-state-directory", sequence_state, "--integrity-report", "json")
    v18, approval18, digest18 = sign_inventory("sequence-18", app, bridge, leaf, sequence=18)
    for current, sidecar in ((versioned, first_approval), (v18, approval18), (v18, approval18)):
        assert launch_bundle(current, sidecar, *state_options).stdout.strip() == "original with spaces"
        marker.unlink()
    state_file = sequence_state / "sequence"
    assert state_file.read_text(encoding="ascii").splitlines()[1:] == ["18", digest18]
    conflict = work / "same-sequence-different-inventory.json"
    conflict.write_bytes(v18.read_bytes() + b" ")
    conflicting_approval = work / "conflicting-approval.json"
    attest(conflict, conflicting_approval)
    v19, approval19, _ = sign_inventory("incomplete-19", app, bridge, sequence=19)
    for content, sidecar, check, message in (
        (versioned, first_approval, "release-sequence-state", "below the last accepted sequence"),
        (conflict, conflicting_approval, "release-sequence-state", "different inventory"),
        (inventory, inventory_signature, "release-sequence", "requires a signed release sequence"),
        (v19, approval19, "release-authentication", "leaf.jar"),
    ):
        denied = launch_bundle(content, sidecar, *state_options, expected=1)
        report = json.loads(denied.stderr)
        assert not marker.exists() and not denied.stdout and report["check"] == check and message in report["reason"], report
        assert state_file.read_text(encoding="ascii").splitlines()[1:] == ["18", digest18]
    state_file.unlink()
    missing_state = launch_bundle(v18, approval18, *state_options, expected=1)
    assert "Previously initialized release sequence state is missing" in json.loads(missing_state.stderr)["reason"]
    assert not marker.exists()

    concurrent_state = work / "concurrent-state"
    concurrent_state.mkdir(mode=0o700)
    concurrent_options = ("--release-state-directory", concurrent_state, "--integrity-report", "json")
    with subprocess.Popen(
        (*launch_options(app, first_approval), "--manifest", versioned, *concurrent_options,
         "--", work / "older-process", "older"), text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as older:
        newer = launch_bundle(v18, approval18, *concurrent_options)
        old_stdout, old_stderr = older.communicate(timeout=30)
        if older.returncode == 1:
            assert not old_stdout and json.loads(old_stderr)["check"] == "release-sequence-state", old_stderr
        else:
            assert older.returncode == 0 and old_stdout.strip() == "original older", old_stderr
        assert newer.stdout.strip() == "original with spaces"
    marker.unlink()
    assert (concurrent_state / "sequence").read_text(encoding="ascii").splitlines()[1:] == ["18", digest18]

    root_pin = hashlib.sha256(app.read_bytes()).hexdigest()
    reject_bundle("root JAR digest as inventory pin", inventory, inventory_signature, "--expected-sha256", root_pin)

    original_leaf = leaf.read_bytes()
    leaf_source.write_text(leaf_code.replace('"original"', '"modified"'), encoding="utf-8")
    run(java_tool("javac"), "--release", "21", "-d", work, leaf_source)
    package_bundle_jar(leaf, "BundleLeaf")
    rebuilt_leaf = leaf.read_bytes()
    assert len(rebuilt_leaf) == len(original_leaf) and rebuilt_leaf != original_leaf
    reject_bundle("same-size rebuilt transitive dependency", inventory, inventory_signature)
    leaf.unlink()
    reject_bundle("missing transitive dependency", inventory, inventory_signature)
    leaf.write_bytes(original_leaf)

    replacement = bundle_dir / "replacement.jar"
    replacement.write_bytes(rebuilt_leaf)
    result = launch_bundle(inventory, inventory_signature, app_args=(replacement, leaf))
    assert result.stdout.strip() == "original with spaces", result.stdout
    assert leaf.read_bytes() == rebuilt_leaf
    marker.unlink()
    leaf.write_bytes(original_leaf)

    for interval in ((), ("0",), ("3601",), ("1.5",), ("not-an-integer",)):
        invalid = launch_bundle(inventory, inventory_signature, "--integrity-interval-seconds", *interval, expected=2)
        assert not marker.exists() and "--integrity-interval-seconds" in invalid.stderr, invalid.stderr

    shutdown = work / "bundle-shutdown"
    runtime_replacement = work / "rebuilt-leaf.jar"
    runtime_replacement.write_bytes(rebuilt_leaf)
    changed_inventory = work / "changed-inventory.json"
    inventory_bytes = inventory.read_bytes()
    assert inventory_bytes.endswith(b"\n")
    changed_inventory.write_bytes(inventory_bytes[:-1] + b" ")

    def check_runtime(mode, interval, source, changed, expected):
        before = source.read_bytes()
        result = launch_bundle(inventory, inventory_signature, "--integrity-interval-seconds", str(interval),
                               expected=expected, app_args=("--runtime-probe", mode, shutdown, source, changed))
        snapshot_name, pid = result.stdout.splitlines()
        snapshot = Path(snapshot_name)
        assert snapshot != source and not snapshot.parent.exists(), (mode, snapshot, result.stderr)
        assert source.read_bytes() == before, (mode, source)
        assert shutdown.exists() == (mode != "periodic"), (mode, result.stderr)
        if sys.platform.startswith("linux"):
            assert not Path(f"/proc/{int(pid)}").exists(), (mode, pid)
        diagnostics = [line for line in result.stderr.splitlines() if "Runtime integrity check failed" in line]
        if expected == 1:
            assert any(snapshot.name in line for line in diagnostics), (mode, snapshot, result.stderr)
            if mode == "periodic":
                assert any(snapshot.name in line and "SHA-256" in line and "does not match" in line
                           for line in diagnostics), result.stderr
        else:
            assert not diagnostics, result.stderr
        marker.unlink()
        shutdown.unlink(missing_ok=True)

    check_runtime("periodic", 1, leaf, runtime_replacement, expected=1)
    check_runtime("healthy", 3600, leaf, runtime_replacement, expected=37)
    check_runtime("final", 3600, inventory, changed_inventory, expected=1)

    if kernel_tool:
        result = launch_bundle(inventory, inventory_signature, "--kernel-integrity-tool", kernel_tool,
                               "--snapshot-directory", kernel_directory, "--integrity-interval-seconds", "3600",
                               expected=37, app_args=("--runtime-probe", "kernel-write", shutdown, leaf, runtime_replacement))
        snapshot, _, message = result.stdout.splitlines()
        assert message == "kernel blocked write" and not Path(snapshot).parent.exists()
        marker.unlink()
        shutdown.unlink()

    for mode, check in (("extra", "directory"), ("missing", "directory"), ("permissions", "snapshot")):
        result = launch_bundle(inventory, inventory_signature, "--integrity-report", "json", expected=1,
                               app_args=("--runtime-probe", mode, shutdown, leaf, runtime_replacement))
        report = json.loads(result.stderr.splitlines()[-1])
        assert report["phase"] == "runtime" and report["check"] == check, report
        assert not Path(result.stdout.splitlines()[0]).parent.exists()
        marker.unlink()
        shutdown.unlink()

    unlisted, unlisted_signature, _ = sign_inventory("unlisted-leaf", app, bridge)
    reject_bundle("present transitive dependency omitted from inventory", unlisted, unlisted_signature)

    extra = bundle_dir / "extra.jar"
    extra.write_bytes(original_leaf)
    unreachable, unreachable_signature, _ = sign_inventory("unreachable-extra", app, bridge, leaf, extra)
    reject_bundle("unreachable signed artifact", unreachable, unreachable_signature)
    extra.unlink()

    outside_leaf = work / leaf.name
    outside_leaf.write_bytes(original_leaf)
    for name, reference in (("traversal", f"../{leaf.name}"), ("file-url", outside_leaf.as_uri())):
        # Keep the signed local leaf reachable even if the unsafe entry is ignored.
        package_bundle_jar(bridge, "BundleBridge", f"Class-Path: {reference} {leaf.name}")
        outside, outside_signature, _ = sign_inventory(name, app, bridge, leaf)
        reject_bundle(f"signed dependency Class-Path with {name}", outside, outside_signature)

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
    failure = run(tool, "harden", "--config", config, "--config", expected=2)
    assert "Missing value for --config" in failure.stderr, failure.stderr

print("Grouped and flat configuration, CLI overrides, and the staged release workflow passed.")
