#!/usr/bin/env python3
"""Exercise Java-first selection and explicit Minecraft loader compatibility."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"


def run(*args, expected=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=90)
    assert result.returncode == expected, result
    return result


def report(*args):
    return json.loads(run(*args).stdout.splitlines()[-1])


def launch(archive):
    return run(jdk / "java", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar", archive).stdout.strip()


with tempfile.TemporaryDirectory(prefix="native-app-profile-") as directory:
    work = Path(directory)
    sources = {
        "demo/App.java": """package demo;
            public final class App {
                static final class Loader extends ClassLoader {
                    Class<?> loadPayload(byte[] bytes) { return defineClass(null, bytes, 0, bytes.length); }
                }
                public static void main(String[] args) throws Exception {
                    try (var data = App.class.getResourceAsStream("/assets/embedded.class")) {
                        Class<?> type = new Loader().loadPayload(data.readAllBytes());
                        System.out.println(Entrypoint.text() + ":" + Worker.calc(40) + ":" +
                            type.getMethod("message").invoke(null));
                    }
                }
            }""",
        "demo/Worker.java": "package demo; public class Worker { static int calc(int x) { return x + 2; } }",
        "demo/Entrypoint.java": 'package demo; public class Entrypoint { static String text() { return "entry"; } }',
        "demo/Payload.java": 'package demo; public class Payload { public static String message() { return "payload"; } }',
        "demo/LegacyMod.java": 'package demo; @net.minecraftforge.fml.common.Mod public class LegacyMod { static int marker() { return 8; } }',
        "net/minecraftforge/fml/common/Mod.java": "package net.minecraftforge.fml.common; public @interface Mod {}",
    }
    paths = []
    for name, contents in sources.items():
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
        paths.append(path)
    classes = work / "classes"
    run(jdk / "javac", "--release", "21", "-d", classes, *paths)
    payload = (classes / "demo/Payload.class").read_bytes()
    spare = (classes / "demo/Worker.class").read_bytes()
    manifest = "Manifest-Version: 1.0\r\nMain-Class: demo.App\r\n\r\n"
    app, mod = work / "app.jar", work / "mod.jar"
    for archive, metadata in ((app, b"unrelated resource"), (mod, b'{"entrypoints":{"main":["demo.Entrypoint"]}}')):
        with ZipFile(archive, "w") as output:
            output.writestr("META-INF/MANIFEST.MF", manifest)
            output.writestr("fabric.mod.json", metadata)
            output.writestr("assets/embedded.class", payload)
            output.writestr("assets/spare.class", spare)
            for cls in sorted(classes.rglob("*.class")):
                if cls.name != "Payload.class":
                    output.write(cls, cls.relative_to(classes).as_posix())
    expected = "entry:42:payload"
    assert launch(app) == expected
    inspection = report(tool, "inspect-jar", "--input", app)
    assert inspection["classResources"] == 2 and inspection["minecraftNativeKeeps"] == {}, inspection
    minecraft = ("--application-profile", "minecraft")
    assert "Invalid Fabric metadata" in run(tool, "inspect-jar", "--input", app, *minecraft, expected=1).stderr

    selectors = ("--include", "demo/Worker#calc*", "--include", "demo/Entrypoint#text*", "--include", "demo/LegacyMod#marker*")
    options = (*selectors, "--padding-count", "1", "--native-string-seed", "42", "--jvm-all-seed", "42")
    native = work / "app-native.jar"
    result = report(tool, "harden", "--input", app, *options, "--output", native)
    assert set(result["verification"]["verifiedMethods"]) >= {
        "demo/Worker#calc(I)I", "demo/Entrypoint#text()Ljava/lang/String;", "demo/LegacyMod#marker()I"
    }, result
    run(tool, "verify", "--input", app, *options, "--staged", native)
    assert launch(native) == expected

    mapping = work / "classes.map"
    mapping.write_text(run(tool, "generate-class-map", "--input", app, "--include", "demo/Worker", "--seed", "42").stdout,
                       encoding="utf-8")
    mapped = work / "app-mapped.jar"
    jvm = ("--input", app, "--class-map", mapping, "--jvm-all-seed", "42")
    run(tool, "protect-jvm", *jvm, "--output", mapped)
    run(tool, "verify-jvm", *jvm, "--staged", mapped)
    assert launch(mapped) == expected
    for archive in (native, mapped):
        with ZipFile(archive) as output:
            assert output.read("assets/embedded.class") == payload
            assert output.read("assets/spare.class") == spare
            assert output.read("fabric.mod.json") == b"unrelated resource"

    inspection = report(tool, "inspect-jar", "--input", mod, *minecraft)
    assert inspection["minecraftNativeKeeps"] == {
        "demo/Entrypoint": "Fabric entrypoint", "demo/LegacyMod": "Forge annotated entrypoint"
    }, inspection
    assert inspection["minecraftEffectiveNativeExclusions"] == {"demo/LegacyMod": "Forge annotated entrypoint"}
    for loader in ("fabric", "quilt"):
        combined = work / f"{loader}-forge.jar"
        metadata = {"entrypoints": {"main": ["demo.Entrypoint", "demo.LegacyMod"]}}
        if loader == "quilt":
            metadata = {"quilt_loader": metadata}
        with ZipFile(mod) as control, ZipFile(combined, "w") as output:
            for entry in control.infolist():
                if entry.filename != "fabric.mod.json":
                    output.writestr(entry, control.read(entry))
            output.writestr(loader + ".mod.json", json.dumps(metadata))
        for keep in (False, True):
            flags = ["--input", combined, *minecraft]
            if keep:
                flags.append("--minecraft-keep-entrypoints")
            info = report(tool, "inspect-jar", *flags)
            assert info["minecraftEffectiveNativeExclusions"]["demo/LegacyMod"] == "Forge annotated entrypoint", info
            assert ("demo/Entrypoint" in info["minecraftEffectiveNativeExclusions"]) == keep
            assert "demo/Entrypoint" in info["minecraftClassKeeps"]
            rows = [json.loads(line) for line in run(tool, "analyze", *flags, *selectors).stdout.splitlines()]
            decisions = {row["method"]: row["result"] for row in rows if row.get("method")}
            assert decisions["demo/LegacyMod#marker()I"] == "excluded", decisions
            assert decisions["demo/Entrypoint#text()Ljava/lang/String;"] == ("excluded" if keep else "eligible")
    config = work / "minecraft.json"
    config.write_text('{"application":{"profile":"minecraft"}}', encoding="utf-8")
    protected_mod = work / "mod-native.jar"
    mod_flags = ("--input", mod, "--config", config, *selectors, "--padding", "off", "--jvm-all-seed", "42")
    stage = report(tool, "harden", *mod_flags, "--output", protected_mod)
    # The minecraft profile virtualizes Fabric/Quilt entrypoint bodies by default (demo/Entrypoint), while
    # the class name is still kept from renaming. The Forge entrypoint (demo/LegacyMod) stays bytecode.
    assert set(stage["verification"]["verifiedMethods"]) == {
        "demo/Worker#calc(I)I", "demo/Entrypoint#text()Ljava/lang/String;"
    }, stage
    run(tool, "verify", *mod_flags, "--staged", protected_mod)
    assert launch(protected_mod) == expected
    run(tool, "verify", "--input", mod, *selectors, "--padding", "off", "--jvm-all-seed", "42",
        "--staged", protected_mod, expected=1)
    jvm_mod = work / "mod-jvm.jar"
    jvm_flags = ("--input", mod, "--config", config, "--jvm-string-seed", "42")
    run(tool, "protect-jvm", *jvm_flags, "--output", jvm_mod)
    run(tool, "verify-jvm", *jvm_flags, "--staged", jvm_mod)
    run(tool, "verify-jvm", "--input", mod, "--jvm-string-seed", "42", "--staged", jvm_mod, expected=1)
    assert launch(jvm_mod) == expected
    assert "externally registered class" in run(tool, "generate-class-map", "--input", mod, *minecraft,
        "--include", "demo/Entrypoint", "--seed", "42", expected=1).stderr
    assert "Expected --application-profile" in run(tool, "analyze", "--input", mod, *selectors,
        "--application-profile", "unknown", expected=2).stderr

print("Java and Minecraft profiles, opaque class resources, and native and JVM archive workflows passed.")
