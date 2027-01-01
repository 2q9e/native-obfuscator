#!/usr/bin/env python3
"""Check application classes and runtime ZIP metadata in executable JAR and WAR layouts."""
from hashlib import sha1
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"


def run(*args, expected=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=90)
    assert result.returncode == expected, result
    return result.stdout


def reject(*args, reason):
    result = subprocess.run(args, capture_output=True, text=True, timeout=90)
    assert result.returncode == 1 and reason in result.stderr, result


def source(work, path, text):
    target = work / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def runtime(work, archive, root, library):
    extracted = work / ("runtime-" + archive.name)
    with ZipFile(archive) as contents:
        contents.extractall(extracted)
    classpath = os.pathsep.join(map(str, (extracted / root / "classes", extracted / library)))
    return run(jdk / "java", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
               "-cp", classpath, "example.App").strip()


with tempfile.TemporaryDirectory(prefix="native-app-archives-") as directory:
    work = Path(directory)
    dependency = work / "dep"
    run(jdk / "javac", "--release", "21", "-d", dependency, source(work, "Library.java", """
        package dep;
        public class Library { public static int score() { return 13; } }
    """))
    library = work / "dep.jar"
    run(jdk / "jar", "--create", "--file", library, "-C", dependency, ".")
    data = library.read_bytes()
    unpack = b"UNPACK:" + sha1(data).hexdigest().encode("ascii")
    classes = work / "classes"
    run(jdk / "javac", "--release", "21", "-cp", library, "-d", classes,
        source(work, "App.java", """
            package example;
            public class App {
                private static int number = 28;
                private static int kernel() { return dep.Library.score() + number + Internal.delta(); }
                public static void main(String[] args) {
                    System.out.println("application-message:" + kernel() + ":" + Kept.message());
                }
            }
        """), source(work, "Kept.java", """
            package example;
            public class Kept { public static String message() { return "keep-this-literal"; } }
        """), source(work, "Internal.java", """
            package example;
            final class Internal { static int delta() { return 1; } }
        """), source(work, "NamedByConfig.java", """
            package example;
            public class NamedByConfig { }
        """), source(work, "FrameworkBound.java", """
            package example;
            @Deprecated public class FrameworkBound { }
        """), source(work, "BootstrapTarget.java", """
            package example;
            public class BootstrapTarget { public static int value() { return 42; } }
        """), source(work, "Launcher.java", """
            package org.springframework.boot.loader.launch;
            public class Launcher { public static int probe() { return example.BootstrapTarget.value(); } }
        """))
    launcher = "org/springframework/boot/loader/launch/Launcher.class"
    keep = work / "keep.txt"
    keep.write_text("example/Kept\n", encoding="utf-8")

    for root, provided, extension in (("BOOT-INF", "BOOT-INF/lib", "jar"), ("WEB-INF", "WEB-INF/lib-provided", "war")):
        original = work / f"application.{extension}"
        first_library = f"{root}/lib/dep.jar"
        second_library = f"{provided}/unpack.jar"
        layers = f"{root}/custom-layers.idx"
        manifest = ("Manifest-Version: 1.0\r\nMain-Class: org.springframework.boot.loader.launch.Launcher\r\n"
                    f"Start-Class: example.App\r\nSpring-Boot-Layers-Index: {layers}\r\n\r\n").encode("utf-8")
        index = f"{root}/classpath.idx"
        application_layers = f'- "application":\r\n  - "{root}/classes/example/Internal.class"\r\n'.encode("utf-8")
        with ZipFile(original, "w", ZIP_DEFLATED) as output:
            output.writestr("META-INF/MANIFEST.MF", manifest)
            output.writestr("META-INF/BOOT.SF", b"")
            output.write(classes / launcher, launcher)
            for cls in (classes / "example").glob("*.class"):
                output.write(cls, f"{root}/classes/example/{cls.name}")
            output.writestr(f"{root}/classes/META-INF/services/example.Service", "example.Kept\n")
            output.writestr(f"{root}/classes/META-INF/spring.factories", "example.Contracts=example.\\\n  NamedByConfig\n")
            output.writestr(layers, application_layers)
            modern = ZipInfo(first_library)
            modern.comment = b"UNPACK"
            output.writestr(modern, data, compress_type=ZIP_STORED)
            info = ZipInfo(second_library)
            info.comment = unpack
            output.writestr(info, data, compress_type=ZIP_STORED)
            output.writestr(index, f'- "{first_library}"\n- "{second_library}"\n')
        inspection = json.loads(run(tool, "inspect-jar", "--input", original))
        assert inspection["bootLayout"] == (extension == "jar") and inspection["warLayout"] == (extension == "war")
        assert not inspection["signatureEntries"], inspection

        protected = work / f"protected.{extension}"
        mapping_args = ("generate-class-map", "--input", original, "--seed", "42", "--include")
        mapping = run(tool, *mapping_args, "example/Internal")
        owner, alias = mapping.strip().split("=")
        assert owner == "example/Internal" and alias.startswith("example/"), mapping
        assert run(tool, *mapping_args, "example/Internal") == mapping
        aliases = work / "classes.map"
        aliases.write_text(mapping, encoding="utf-8")
        for name, reason in (("App", "externally registered class"), ("Kept", "externally registered class"),
                             ("NamedByConfig", "spring.factories"), ("FrameworkBound", "type annotations"),
                             ("BootstrapTarget", launcher)):
            reject(tool, *mapping_args, f"example/{name}", reason=reason)
        reject(tool, *mapping_args, "example/Internal", "--relocate-packages", reason="existing packages")
        label = "project:build-42"
        reject(tool, "read-watermark", "--input", original, reason="Missing release watermark")
        options = ("--input", original, "--jvm-all-seed", "42", "--jvm-keep", keep, "--class-map", aliases,
                   "--watermark", label)
        run(tool, "protect-jvm", *options, "--output", protected)
        run(tool, "verify-jvm", *options, "--staged", protected)
        assert json.loads(run(tool, "read-watermark", "--input", protected)) == {"watermark": label}
        with ZipFile(protected) as archive, ZipFile(original) as input_jar:
            assert archive.read(launcher) == (classes / launcher).read_bytes()
            assert archive.read("META-INF/BOOT.SF") == b""
            assert archive.read("META-INF/MANIFEST.MF") == manifest and archive.read(index) == input_jar.read(index)
            assert archive.read(layers) == application_layers.replace(b"example/Internal", alias.encode("utf-8"))
            assert f"{root}/classes/{alias}.class" in archive.namelist()
            assert f"{root}/classes/example/Internal.class" not in archive.namelist()
            for name in (first_library, second_library):
                assert archive.read(name) == data and archive.getinfo(name).compress_type == ZIP_STORED
            assert archive.getinfo(first_library).comment == b"UNPACK"
            assert archive.getinfo(second_library).comment == unpack
            assert b"keep-this-literal" in archive.read(f"{root}/classes/example/Kept.class")
            contents = archive.read(f"{root}/classes/example/App.class")
            assert all(literal not in contents for literal in (b"application-message", b"number", b"kernel"))
            extracted = work / ("unpacked-" + extension)
            archive.extractall(extracted)
            classpath = os.pathsep.join(map(str, (extracted / root / "classes", extracted / first_library)))
            assert run(jdk / "java", "-Xverify:all", "-cp", classpath, "example.App").strip() == "application-message:42:keep-this-literal"

        tampered = work / f"tampered.{extension}"
        with ZipFile(protected) as archive, ZipFile(tampered, "w") as output:
            libraries = {name: archive.read(name) for name in (second_library, first_library)}
            for info in archive.infolist():
                if info.filename not in libraries:
                    output.writestr(info, archive.read(info))
            for name, contents in libraries.items():
                output.writestr(name, contents, compress_type=ZIP_STORED)
        failure = json.loads(run(tool, "verify-jvm", *options, "--staged", tampered, expected=1))
        assert "Nested JAR unpack metadata differs from the input layout" in failure["differences"], failure
        assert "Nested application library order differs from the input layout" in failure["differences"], failure

        native = work / f"native-{extension}.{extension}"
        native_options = ["--input", original, "--class-map", aliases, "--include", "example/App#kernel()I",
                          "--padding", "off", "--native-string-seed", "42", "--watermark", label]
        if extension == "war":
            native_options.extend(("--native-layout", "bundle"))
        staged = json.loads(run(tool, "harden", *native_options, "--output", native).splitlines()[-1])
        assert staged["verification"]["verifiedMethods"] == ["example/App#kernel()I"], staged
        run(tool, "verify", *native_options, "--staged", native)
        assert json.loads(run(tool, "read-watermark", "--input", native)) == {"watermark": label}
        conflict = work / f"conflicting-{extension}.{extension}"
        with ZipFile(native) as source_jar, ZipFile(conflict, "w") as duplicate:
            for item in source_jar.infolist():
                duplicate.writestr(item, source_jar.read(item))
            duplicate.writestr("META-INF/native-obfuscator-watermark.txt", b"native-obfuscator-watermark-v1\nother\n")
        reject(tool, "read-watermark", "--input", conflict, reason="Conflicting release watermarks")
        resource_root = f"{root}/classes/META-INF/"
        with ZipFile(native) as output:
            assert output.read(launcher) == (classes / launcher).read_bytes()
            assert output.getinfo(second_library).comment == unpack and output.read(second_library) == data
            registration, = (n for n in output.namelist()
                              if n.startswith(resource_root) and re.search(r"/[0-9a-f]{16}/0\.bin$", n))
            assert registration.encode("utf-8") in output.read(layers)
            assert any(n.startswith(f"{root}/classes/") and re.search(r"/Runtime[0-9a-f]{32}\.class$", n) for n in output.namelist())
        assert runtime(work, native, root, first_library) == "application-message:42:keep-this-literal"

        split = work / f"split-{extension}"
        run(tool, "split-native", "--input", native, "--output-directory", split)
        target, = split.glob(f"*.{extension}")
        assert runtime(work, target, root, first_library) == "application-message:42:keep-this-literal"
        extracted = work / f"native-libraries-{extension}"
        run(tool, "extract-native", "--input", native, "--output-directory", extracted)
        library_path, = [path for path in extracted.glob("*/*") if path.is_file()]
        repacked = work / f"repacked-{extension}.{extension}"
        run(tool, "repack-native", "--input", native, "--output", repacked,
            "--library", f"{library_path.parent.name}={library_path}")
        run(tool, "verify", *native_options, "--staged", repacked)
        assert runtime(work, repacked, root, first_library) == "application-message:42:keep-this-literal"

        tampered_native = work / f"tampered-native-{extension}.{extension}"
        with ZipFile(native) as archive, ZipFile(tampered_native, "w") as output:
            for info in archive.infolist():
                contents = archive.read(info)
                if info.filename == registration:
                    output.writestr(info.filename.removeprefix(f"{root}/classes/"), contents)
                else:
                    output.writestr(info, contents)
        failure = json.loads(run(tool, "verify", *native_options, "--staged", tampered_native, expected=1).splitlines()[-1])
        assert any("Unexpected entry outside the application" in error for error in failure["verification"]["errors"]), failure

        signed = work / f"signed.{extension}"
        with ZipFile(original) as archive, ZipFile(signed, "w") as output:
            for info in archive.infolist():
                contents = b"Signature-Version: 1.0\r\n\r\n" if info.filename == "META-INF/BOOT.SF" else archive.read(info)
                output.writestr(info, contents)
        result = subprocess.run([tool, "protect-jvm", "--input", signed, "--output", protected, "--jvm-all-seed", "42"],
                                capture_output=True, text=True, timeout=90)
        assert result.returncode == 1 and "Signed input JAR" in result.stderr, result

print("JVM and JNI protection, class maps, and native target tools passed for executable JAR and WAR layouts.")
