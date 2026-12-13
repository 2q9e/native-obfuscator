#!/usr/bin/env python3
"""Check application classes and runtime ZIP metadata in executable JAR and WAR layouts."""
from hashlib import sha1
import json
import os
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


def source(work, path, text):
    target = work / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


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
                private static int number = 29;
                private static int kernel() { return dep.Library.score() + number; }
                public static void main(String[] args) {
                    System.out.println("application-message:" + kernel() + ":" + Kept.message());
                }
            }
        """), source(work, "Kept.java", """
            package example;
            public class Kept { public static String message() { return "keep-this-literal"; } }
        """), source(work, "Launcher.java", """
            package org.springframework.boot.loader.launch;
            public class Launcher { public static String message() { return "bootstrap-literal"; } }
        """))
    launcher = "org/springframework/boot/loader/launch/Launcher.class"
    keep = work / "keep.txt"
    keep.write_text("example/Kept\n", encoding="utf-8")

    for root, provided, extension in (("BOOT-INF", "BOOT-INF/lib", "jar"), ("WEB-INF", "WEB-INF/lib-provided", "war")):
        original = work / f"application.{extension}"
        first_library = f"{root}/lib/dep.jar"
        second_library = f"{provided}/unpack.jar"
        manifest = (b"Manifest-Version: 1.0\r\nMain-Class: org.springframework.boot.loader.launch.Launcher\r\n"
                    b"Start-Class: example.App\r\n\r\n")
        index = f"{root}/classpath.idx"
        with ZipFile(original, "w", ZIP_DEFLATED) as output:
            output.writestr("META-INF/MANIFEST.MF", manifest)
            output.writestr("META-INF/BOOT.SF", b"")
            output.write(classes / launcher, launcher)
            for cls in ("example/App.class", "example/Kept.class"):
                output.write(classes / cls, f"{root}/classes/{cls}")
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
        options = ("--input", original, "--jvm-all-seed", "42", "--jvm-keep", keep)
        run(tool, "protect-jvm", *options, "--output", protected)
        run(tool, "verify-jvm", *options, "--staged", protected)
        with ZipFile(protected) as archive, ZipFile(original) as input_jar:
            assert archive.read(launcher) == (classes / launcher).read_bytes()
            assert archive.read("META-INF/BOOT.SF") == b""
            assert archive.read("META-INF/MANIFEST.MF") == manifest and archive.read(index) == input_jar.read(index)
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

        signed = work / f"signed.{extension}"
        with ZipFile(original) as archive, ZipFile(signed, "w") as output:
            for info in archive.infolist():
                contents = b"Signature-Version: 1.0\r\n\r\n" if info.filename == "META-INF/BOOT.SF" else archive.read(info)
                output.writestr(info, contents)
        result = subprocess.run([tool, "protect-jvm", "--input", signed, "--output", protected, "--jvm-all-seed", "42"],
                                capture_output=True, text=True, timeout=90)
        assert result.returncode == 1 and "Signed input JAR" in result.stderr, result

print("JVM application classes, executable JAR and WAR layouts, and nested library verification passed.")
