#!/usr/bin/env python3
"""Build a Java 8 application and check both generated loader variants."""
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"
legacy_java = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result
    return result.stdout


def runtime(archive, java, native_access):
    return run(java, "-Xverify:all", "-Xcheck:jni", *native_access, "-jar", archive).strip()


with tempfile.TemporaryDirectory(prefix="native-java8-runtime-") as directory:
    work = Path(directory)
    source = work / "Legacy.java"
    source.write_text("""
        import java.util.function.IntUnaryOperator;

        public final class Legacy {
            static int calculate(int value) {
                IntUnaryOperator adjust = input -> input + 2;
                try {
                    return adjust.applyAsInt(80 / value);
                } catch (ArithmeticException expected) {
                    return -1;
                }
            }

            static String message(int value) {
                if (value > 0) return "java-eight-compatible";
                return "java-eight-fallback";
            }

            public static void main(String[] args) {
                System.out.println(calculate(2) + ":" + calculate(0) + ":" + message(1) + ":" + message(0));
            }
        }
    """, encoding="utf-8")
    classes = work / "classes"
    run(jdk / "javac", "--release", "8", "-d", classes, source)
    original = work / "original.jar"
    run(jdk / "jar", "--create", "--file", original, "--main-class", "Legacy", "-C", classes, ".")
    expected = "42:-1:java-eight-compatible:java-eight-fallback"
    modern = ("--enable-native-access=ALL-UNNAMED",)
    assert runtime(original, jdk / "java", modern) == expected
    if legacy_java is not None:
        assert runtime(original, legacy_java, ()) == expected

    common = ["--input", original, "--include", "Legacy#calculate*", "--include", "Legacy#message*",
              "--padding", "off", "--native-layout", "bundle", "--native-string-seed", "42"]
    for profile, flags in (("plain", []), ("analysis", ["--analysis-resistance", "balanced"])):
        artifact = work / f"{profile}.jar"
        result = json.loads(run(tool, "harden", *common, *flags, "--output", artifact).splitlines()[-1])
        assert set(result["verification"]["verifiedMethods"]) >= {"Legacy#calculate(I)I", "Legacy#message(I)Ljava/lang/String;"}
        run(tool, "verify", *common, *flags, "--staged", artifact)
        with ZipFile(artifact) as archive:
            templates = [path for path in archive.namelist()
                         if path.endswith(".class") and re.search(r"Runtime[0-9a-f]{32}", path.rsplit("/", 1)[-1])]
            assert len(templates) == (2 if profile == "analysis" else 1), templates
            for path in templates:
                assert int.from_bytes(archive.read(path)[6:8], "big") == 52, path
        assert runtime(artifact, jdk / "java", modern) == expected
        if profile == "plain":
            configured = work / "java-tmp"
            configured.mkdir()
            unavailable = work / "not-a-directory"
            unavailable.write_text("fixture", encoding="utf-8")
            assert runtime(artifact, jdk / "java", (*modern, f"-Djava.io.tmpdir={configured}")) == expected
            refused = subprocess.run([jdk / "java", *modern, f"-Djava.io.tmpdir={unavailable}", "-jar", artifact],
                                     capture_output=True, text=True, timeout=120)
            assert refused.returncode != 0 and unavailable.name in refused.stderr, refused.stderr
            assert runtime(artifact, jdk / "java", (*modern, f"-Djava.io.tmpdir={unavailable}",
                           f"-Dnativeobfuscator.integrity.directory={configured}")) == expected
            assert unavailable.read_text(encoding="utf-8") == "fixture"
        if legacy_java is not None:
            assert runtime(artifact, legacy_java, ()) == expected

print("Java 8 class files, bundled native registration, masked strings, and analysis verification passed.")
