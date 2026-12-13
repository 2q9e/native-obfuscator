#!/usr/bin/env python3
"""Exercise JPMS and multi-release inputs through the installed CLI."""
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


with tempfile.TemporaryDirectory(prefix="native-module-archives-") as directory:
    work = Path(directory)
    library_sources = java_sources(work / "library", {
        "module-info.java": "module demo.library { exports demo.api; provides demo.api.Value with demo.impl.Impl; }",
        "demo/api/Value.java": "package demo.api; public interface Value { int value(); }",
        "demo/impl/Impl.java": "package demo.impl; public class Impl implements demo.api.Value { "
                              "public int value() { return 40; } }",
    })
    app_sources = java_sources(work / "app", {
        "module-info.java": "module demo.app { requires demo.library; uses demo.api.Value; }",
        "demo/app/Version.java": 'package demo.app; public class Version { static String text() { return "base"; } }',
        "demo/app/App.java": """package demo.app;
import demo.api.Value;
import java.nio.charset.StandardCharsets;
import java.util.ServiceLoader;
public class App {
    static int kernel(int x) { return x + 2; }
    public static void main(String[] args) throws Exception {
        var value = ServiceLoader.load(Value.class).findFirst().orElseThrow();
        try (var input = App.class.getResourceAsStream("data.txt")) {
            System.out.println(kernel(value.value()) + ":" + Version.text() + ":" +
                new String(input.readAllBytes(), StandardCharsets.UTF_8).trim());
        }
    }
}""",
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
    with ZipFile(protected_app) as a, ZipFile(protected_library) as b:
        packages = [{path.rsplit("/", 1)[0] for path in z.namelist()
                     if path.startswith("dev/nativeobfuscator/runtime/") and path.endswith(".class")}
                    for z in (a, b)]
        assert all(packages) and not packages[0] & packages[1], packages
    target_dir = work / "targets"
    run(tool, "split-native", "--input", protected_app, "--output-directory", target_dir)
    runtime(next(target_dir.glob("*.jar")), protected_library, "base", "base-resource")

    tampered = work / "tampered.jar"
    with ZipFile(app) as base, ZipFile(protected_app) as staged, ZipFile(tampered, "w") as output:
        for entry in staged.infolist():
            output.writestr(entry, base.read(entry.filename) if entry.filename == "module-info.class" else staged.read(entry))
    result = run(tool, "verify", *app_options, "--staged", tampered, expected=1)
    assert "Module descriptor does not match trusted build inputs" in result, result

    variant_source, = java_sources(work / "variant", {
        "demo/app/Version.java": 'package demo.app; public class Version { static String text() { return "java21"; } }',
    })
    variant = work / "variant-classes"
    run(jdk / "javac", "--release", "21", "-d", variant, variant_source)
    multi = work / "multi.jar"
    with ZipFile(app) as original, ZipFile(multi, "w") as output:
        descriptor = original.read("module-info.class")
        for entry in original.infolist():
            contents = original.read(entry)
            if entry.filename == "META-INF/MANIFEST.MF":
                contents = contents.replace(b"\r\n\r\n", b"\r\nMulti-Release: true\r\n\r\n", 1)
            output.writestr(entry, contents)
        output.writestr("META-INF/versions/21/module-info.class", descriptor)
        output.writestr("META-INF/versions/21/demo/app/Version.class", (variant / "demo/app/Version.class").read_bytes())
        output.writestr("META-INF/versions/21/demo/app/data.txt", b"java21-resource")
        output.writestr("META-INF/versions/25/demo/app/data.txt", b"java25-resource")
        output.writestr("META-INF/versions/021/demo/app/data.txt", b"ignored")
        output.writestr("META-INF/versions/21/META-INF/ignored.txt", b"ignored")

    protected_multi = work / "protected-multi.jar"
    multi_options = ["--input", multi, "--include", "demo/app/App#kernel*", "--padding", "off"]
    run(tool, "harden", *multi_options, "--output", protected_multi)
    run(tool, "verify", *multi_options, "--staged", protected_multi)
    release = int(
        subprocess.run([jdk / "java", "-version"], capture_output=True, text=True, check=True)
        .stderr.split('"')[1].split(".")[0])
    runtime(protected_multi, protected_library, "java21", "java25-resource" if release >= 25 else "java21-resource")

    for requested, version, resource in ((17, "base", "base-resource"), (21, "java21", "java21-resource"),
                                         (25, "java21", "java25-resource")):
        selected = work / f"release-{requested}.jar"
        report = json.loads(run(tool, "select-release", "--input", multi, "--java-release", str(requested),
                                "--output", selected))
        assert report["javaRelease"] == requested
        runtime(selected, protected_library, version, resource)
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

print("Named modules, service loading, module descriptor validation, native target splitting and multi-release selection passed.")
