#!/usr/bin/env python3
"""Exercise JPMS and multi-release inputs through the installed CLI."""
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime_layout import generated_loader

tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"


def run(*args, expected=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result.stdout


def java_sources(folder, sources):
    paths = []
    for key, source in sources.items():
        path = folder / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        paths.append(path)
    return paths


def runtime(app, library, version, resource):
    path = os.pathsep.join(map(str, (app, library)))
    result = run(jdk / "java", "-Xcheck:jni", "--enable-native-access=demo.app,demo.library",
                 "--module-path", path, "-m", "demo.app/demo.app.App")
    assert result.strip() == f"42:{version}:{resource}", result


def version_source(label):
    return f"""package demo.app;
public class Version {{
    private static int token = 13;
    private static int secret() {{ return 29; }}
    static String text() {{
        if (token + secret() != 42) throw new IllegalStateException();
        return "{label}";
    }}
}}"""


with tempfile.TemporaryDirectory(prefix="native-module-archives-") as directory:
    work = Path(directory)
    library_sources = java_sources(work / "library", {
        "module-info.java": "module demo.library { exports demo.api; opens demo.reflect; "
                            "provides demo.api.Value with demo.impl.Impl; }",
        "demo/api/Value.java": "package demo.api; public interface Value { int value(); }",
        "demo/api/Utility.java": "package demo.api; public class Utility {}",
        "demo/reflect/Model.java": "package demo.reflect; public class Model {}",
        "demo/impl/Impl.java": "package demo.impl; public class Impl implements demo.api.Value { "
                              "public int value() { return 40; } }",
    })
    app_sources = java_sources(work / "app", {
        "module-info.java": "module demo.app { requires demo.library; uses demo.api.Value; }",
        "demo/app/Version.java": version_source("base"),
        "demo/internal/Engine.java": """package demo.internal;
public class Engine {
    public static int calculate(int value) { return new Kernel().apply(value); }
    static final class Kernel { int apply(int value) { return Peer.add(value); } }
}""",
        "demo/internal/Peer.java": "package demo.internal; final class Peer { static int add(int value) { return value + 2; } }",
        "demo/app/App.java": """package demo.app;
import demo.api.Value;
import demo.internal.Engine;
import java.nio.charset.StandardCharsets;
import java.util.ServiceLoader;
public class App {
    static int kernel(int x) { return Engine.calculate(x); }
    public static void main(String[] args) throws Exception {
        var value = ServiceLoader.load(Value.class).findFirst().orElseThrow();
        try (var input = App.class.getResourceAsStream("data.txt")) {
            System.out.println(kernel(value.value()) + ":" + Version.text() + ":" +
                new String(input.readAllBytes(), StandardCharsets.UTF_8).trim());
        }
    }
}""",
    })
    similar = "Runtime" + "0" * 32
    app_sources += java_sources(work / "app", {
        f"demo/app/{similar}.java": f"package demo.app; public class {similar} {{}}"
    })
    lib_classes, app_classes = work / "lib-classes", work / "app-classes"
    library, app = work / "library.jar", work / "app.jar"
    run(jdk / "javac", "--release", "11", "-d", lib_classes, *library_sources)
    run(jdk / "jar", "--create", "--file", library, "-C", lib_classes, ".")
    run(jdk / "javac", "--release", "11", "--module-path", library, "-d", app_classes, *app_sources)
    (app_classes / "demo/app/data.txt").write_text("base-resource", encoding="utf-8")
    run(jdk / "jar", "--create", "--file", app, "--main-class", "demo.app.App", "-C", app_classes, ".")
    runtime(app, library, "base", "base-resource")

    protected_library, protected_app = work / "protected-library.jar", work / "protected-app.jar"
    library_options = ["--input", library, "--include", "demo/impl/Impl#value*", "--padding", "off",
                       "--native-layout", "bundle", "--native-string-seed", "42"]
    app_options = ["--input", app, "--include", "demo/app/App#kernel*", "--padding", "off"]
    run(tool, "harden", *library_options, "--output", protected_library)
    run(tool, "harden", *app_options, "--output", protected_app)
    run(tool, "verify", *app_options, "--staged", protected_app)
    runtime(protected_app, protected_library, "base", "base-resource")

    relocation = work / "relocation.map"
    relocation_plan = ["generate-class-map", "--input", app, "--include", "demo/internal/Engine",
                       "--seed", "42", "--relocate-packages"]
    mapping = run(tool, *relocation_plan)
    assert mapping == run(tool, *relocation_plan)
    aliases = dict(line.split("=") for line in mapping.splitlines())
    assert set(aliases) == {"demo/internal/Engine", "demo/internal/Engine$Kernel", "demo/internal/Peer"}
    destination = aliases["demo/internal/Engine"].rsplit("/", 1)[0]
    assert destination != "demo/internal" and all(name.startswith(destination + "/") for name in aliases.values())
    relocation.write_text(mapping, encoding="utf-8")
    moved = work / "relocated-module.jar"
    moved_options = ["--input", app, "--class-map", relocation]
    run(tool, "protect-jvm", *moved_options, "--output", moved)
    run(tool, "verify-jvm", *moved_options, "--staged", moved)
    runtime(moved, library, "base", "base-resource")
    description = run(jdk / "jar", "--describe-module", "--file", moved)
    assert f"contains {destination.replace('/', '.')}" in description and "demo.internal" not in description
    with ZipFile(moved) as output:
        assert b"demo/internal" not in output.read("module-info.class")
        assert all(f"{name}.class" in output.namelist() for name in aliases.values())
    moved_native = work / "relocated-native.jar"
    moved_native_options = [*moved_options, "--include", f"{aliases['demo/internal/Engine']}#calculate*", "--padding", "off"]
    run(tool, "harden", *moved_native_options, "--output", moved_native)
    run(tool, "verify", *moved_native_options, "--staged", moved_native)
    runtime(moved_native, protected_library, "base", "base-resource")

    with ZipFile(protected_app) as a, ZipFile(protected_library) as b:
        assert f"demo/app/{similar}.class" in a.namelist()
        packages = set()
        for z in (a, b):
            ids = {path.split("/")[1] for path in z.namelist() if re.match(r"META-INF/Runtime[0-9a-f]{32}/", path)}
            runtime_id, = ids
            loader = generated_loader(z.namelist(), runtime_id)
            assert loader.split("/")[-2] == "m" + runtime_id.removeprefix("Runtime")
            packages.add(loader.rsplit("/", 1)[0])
        assert len(packages) == 2, packages
    target_dir = work / "targets"
    run(tool, "split-native", "--input", protected_app, "--output-directory", target_dir)
    runtime(next(target_dir.glob("*.jar")), protected_library, "base", "base-resource")

    tampered = work / "tampered.jar"
    with ZipFile(app) as base, ZipFile(protected_app) as staged, ZipFile(tampered, "w") as output:
        for entry in staged.infolist():
            output.writestr(entry, base.read(entry.filename) if entry.filename == "module-info.class" else staged.read(entry))
    result = run(tool, "verify", *app_options, "--staged", tampered, expected=1)
    assert "Module descriptor does not match trusted build inputs" in result, result

    for declared, version, excluded in ((False, None, False), (False, "21", False),
                                        (True, "other", False), (True, "21", True), (True, "999", True)):
        fixture = work / f"selection-{declared}-{version}.jar"
        extra = f"META-INF/versions/{version}/demo/app/App.class"
        with ZipFile(app) as source, ZipFile(fixture, "w") as output:
            for item in source.infolist():
                data = source.read(item)
                if declared and item.filename == "META-INF/MANIFEST.MF":
                    data = data.replace(b"\r\n\r\n", b"\r\nMulti-Release: true\r\n\r\n", 1)
                output.writestr(item, data)
            if version:
                output.writestr(extra, source.read("demo/app/App.class"))
        options = ["--input", fixture, "--include", "demo/app/App#kernel*", "--padding", "off"]
        rows = [json.loads(line) for line in run(tool, "analyze", *options).splitlines()]
        kernel, = [row for row in rows if row.get("method", "").startswith("demo/app/App#kernel")]
        assert kernel["result"] == ("excluded" if excluded else "eligible"), kernel
        if excluded:
            assert kernel["reason"] == "multi-release class"
        elif version:
            output = work / ("stage-" + fixture.name)
            plain = work / ("clean-" + fixture.name)
            run(tool, "harden", *options, "--output", output)
            run(tool, "strip-metadata", "--input", fixture, "--output", plain)
            with ZipFile(output) as staged, ZipFile(plain) as control:
                assert staged.read(extra) == control.read(extra)

    variants = {}
    for target in (21, 25):
        source, = java_sources(work / f"src-{target}", {"demo/app/Version.java": version_source(f"java{target}")})
        classes = work / f"classes-{target}"
        run(jdk / "javac", "--release", "21", "-d", classes, source)
        variants[f"META-INF/versions/{target}/demo/app/Version.class"] = (classes / "demo/app/Version.class").read_bytes()
    multi = work / "multi.jar"
    with ZipFile(app) as original, ZipFile(multi, "w") as output:
        descriptor = original.read("module-info.class")
        for entry in original.infolist():
            contents = original.read(entry)
            if entry.filename == "META-INF/MANIFEST.MF":
                contents = contents.replace(b"\r\n\r\n", b"\r\nMulti-Release: true\r\n\r\n", 1)
            output.writestr(entry, contents)
        output.writestr("META-INF/versions/21/module-info.class", descriptor)
        for path, contents in variants.items():
            output.writestr(path, contents)
        output.writestr("META-INF/versions/21/demo/app/data.txt", b"java21-resource")
        output.writestr("META-INF/versions/25/demo/app/data.txt", b"java25-resource")
        output.writestr("META-INF/versions/021/demo/app/data.txt", b"ignored")
        output.writestr("META-INF/versions/21/META-INF/ignored.txt", b"ignored")

    protected_multi = work / "protected-multi.jar"
    multi_options = ["--input", multi, "--include", "demo/app/App#kernel*", "--padding", "off", "--jvm-all-seed", "42"]
    run(tool, "harden", *multi_options, "--output", protected_multi)
    run(tool, "verify", *multi_options, "--staged", protected_multi)
    release = int(
        subprocess.run([jdk / "java", "-version"], capture_output=True, text=True, check=True)
        .stderr.split('"')[1].split(".")[0])
    current = 25 if release >= 25 else 21
    runtime(protected_multi, protected_library, f"java{current}", f"java{current}-resource")

    jvm_multi = work / "jvm-multi.jar"
    jvm_options = ["--input", multi, "--jvm-all-seed", "42"]
    run(tool, "protect-jvm", *jvm_options, "--output", jvm_multi)
    run(tool, "verify-jvm", *jvm_options, "--staged", jvm_multi)
    runtime(jvm_multi, protected_library, f"java{current}", f"java{current}-resource")
    jvm_multi_repeated = work / "jvm-multi-repeated.jar"
    run(tool, "protect-jvm", *jvm_options, "--output", jvm_multi_repeated)
    assert jvm_multi.read_bytes() == jvm_multi_repeated.read_bytes()

    keep = work / "keep.txt"
    keep.write_text("demo/app/Version\n", encoding="utf-8")
    kept = work / "jvm-kept.jar"
    run(tool, "protect-jvm", *jvm_options, "--jvm-keep", keep, "--output", kept)
    unchanged = work / "jvm-no-seed.jar"
    run(tool, "strip-metadata", "--input", multi, "--output", unchanged)
    with ZipFile(jvm_multi) as jvm, ZipFile(protected_multi) as native, ZipFile(kept) as frozen, ZipFile(unchanged) as plain:
        for path, secret in (("demo/app/Version.class", b"base"), *zip(variants, (b"java21", b"java25"))):
            baseline = plain.read(path)
            assert frozen.read(path) == baseline, path
            assert jvm.read(path) == native.read(path), path
            for literal in (secret, b"token", b"secret"):
                assert literal in baseline and literal not in jvm.read(path), (path, literal)
        assert jvm.read("META-INF/versions/21/module-info.class") == plain.read("META-INF/versions/21/module-info.class")
        assert b"Multi-Release: true" in jvm.read("META-INF/MANIFEST.MF")

    tampered_variant = work / "tampered-variant.jar"
    replaced = "META-INF/versions/25/demo/app/Version.class"
    with ZipFile(jvm_multi) as staged, ZipFile(unchanged) as plain, ZipFile(tampered_variant, "w") as output:
        for entry in staged.infolist():
            output.writestr(entry, plain.read(replaced) if entry.filename == replaced else staged.read(entry))
    result = run(tool, "verify-jvm", *jvm_options, "--staged", tampered_variant, expected=1)
    assert f"Unexpected bytes: {replaced}" in result, result

    class_map = work / "classes.map"
    plan = ["generate-class-map", "--input", multi, "--include", "demo/app/Version", "--seed", "42"]
    mapping = run(tool, *plan)
    assert mapping == run(tool, *plan)
    owner, alias = mapping.strip().split("=")
    assert owner == "demo/app/Version" and alias.rsplit("/", 1)[0] == "demo/app", mapping
    class_map.write_text(mapping, encoding="utf-8")
    mapped = work / "mapped.jar"
    mapped_hybrid = work / "mapped-hybrid.jar"
    run(tool, "protect-jvm", *jvm_options, "--class-map", class_map, "--output", mapped)
    run(tool, "verify-jvm", *jvm_options, "--class-map", class_map, "--staged", mapped)
    run(tool, "harden", *multi_options, "--class-map", class_map, "--output", mapped_hybrid)
    run(tool, "verify", *multi_options, "--class-map", class_map, "--staged", mapped_hybrid)
    runtime(mapped_hybrid, protected_library, f"java{current}", f"java{current}-resource")
    with ZipFile(jvm_multi) as baseline, ZipFile(mapped) as output:
        for prefix in ("", "META-INF/versions/21/", "META-INF/versions/25/"):
            assert f"{prefix}{alias}.class" in output.namelist()
            assert f"{prefix}{owner}.class" not in output.namelist()
        for descriptor in ("module-info.class", "META-INF/versions/21/module-info.class"):
            assert output.read(descriptor) == baseline.read(descriptor)

    for owner, reason in (("demo/api/Utility", "exported or opened module package"),
                          ("demo/reflect/Model", "exported or opened module package"),
                          ("demo/impl/Impl", "externally registered class")):
        result = subprocess.run([tool, "generate-class-map", "--input", library, "--include", owner, "--seed", "42"],
                                capture_output=True, text=True, timeout=120)
        assert result.returncode == 1 and reason in result.stderr, result

    for requested, version, resource in ((17, "base", "base-resource"), (21, "java21", "java21-resource"),
                                         (25, "java25", "java25-resource")):
        selected = work / f"release-{requested}.jar"
        report = json.loads(run(tool, "select-release", "--input", multi, "--java-release", str(requested),
                                "--output", selected))
        assert report["javaRelease"] == requested
        runtime(selected, protected_library, version, resource)
        protected_view = work / f"protected-view-{requested}.jar"
        run(tool, "select-release", "--input", mapped, "--java-release", str(requested), "--output", protected_view)
        runtime(protected_view, protected_library, version, resource)
        with ZipFile(selected) as archive:
            assert not any(name.startswith("META-INF/versions/") for name in archive.namelist())
            assert "META-INF/ignored.txt" not in archive.namelist()
            assert b"Multi-Release" not in archive.read("META-INF/MANIFEST.MF")
        if requested == 21:
            repeated = work / "repeat-21.jar"
            run(tool, "select-release", "--input", multi, "--java-release", "21", "--output", repeated)
            assert repeated.read_bytes() == selected.read_bytes()
            projected_native = work / "projected-native.jar"
            run(tool, "harden", "--input", selected, "--output", projected_native,
                "--include", "demo/app/Version#text*", "--padding", "off")
            runtime(projected_native, protected_library, version, resource)
            projected_jvm = work / "projected-jvm.jar"
            run(tool, "protect-jvm", "--input", selected, "--output", projected_jvm, "--jvm-noise-seed", "42")
            run(tool, "verify-jvm", "--input", selected, "--staged", projected_jvm, "--jvm-noise-seed", "42")
            runtime(projected_jvm, protected_library, version, resource)

print("Named modules, package relocation, service loading, native target splitting, and multi-release JVM protection passed.")
