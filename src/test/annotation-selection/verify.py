#!/usr/bin/env python3
"""Verify full and simple annotation selection on equivalent real class files."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(*command, expected=0):
    result = subprocess.run(command, capture_output=True, text=True, timeout=90)
    assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
    return result


def annotation(source, package, name, retention):
    path = source / package / f"{name}.java"
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"package {package};\n"
                    f"@java.lang.annotation.Retention(java.lang.annotation.RetentionPolicy.{retention})\n"
                    f"public @interface {name} {{}}\n", encoding="utf-8")
    return path


def decisions(result, status):
    rows = (json.loads(line) for line in result.stdout.splitlines())
    return {row["method"] for row in rows if row.get("result") == status}


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"
fixtures = Path(__file__).resolve().parent
libraries = tool.parent.parent / "lib" / "*"

with tempfile.TemporaryDirectory(prefix="native-obfuscator-annotation-selection-") as temporary:
    work = Path(temporary)
    units = work / "units"
    run(jdk / "javac", "--release", "21", "-cp", libraries, "-d", units, fixtures / "VerifyMethodSelection.java")
    run(jdk / "java", "-Xverify:all", "-cp", f"{units}{os.pathsep}{libraries}", "dev.nativeobfuscator.VerifyMethodSelection")

    fixture = work / "Fixture.java"
    fixture.write_text("""package fixture;
public class Fixture {
    public static void main(String[] args) {
        System.out.println(First.selected() + First.skipA() + First.skipB() + Second.selected()
            + Third.selectA() + Third.selectB() + Third.suffix() + Fourth.selected());
    }
}
@a.Select class First {
    static int selected() { return 1; }
    @a.Skip static int skipA() { return 2; }
    @b.Skip static int skipB() { return 3; }
}
@b.Select class Second {
    static int selected() { return 4; }
}
class Third {
    @a.Select static int selectA() { return 5; }
    @b.Select static int selectB() { return 6; }
    @b.OtherSelect static int suffix() { return 7; }
}
@b.Skip class Fourth {
    @a.Select static int selected() { return 8; }
}
""", encoding="utf-8")
    annotations = [annotation(work, "a", "Select", "RUNTIME"), annotation(work, "a", "Skip", "CLASS"),
                   annotation(work, "b", "Select", "CLASS"), annotation(work, "b", "Skip", "RUNTIME"),
                   annotation(work, "b", "OtherSelect", "CLASS")]
    classes, original = work / "classes", work / "original.jar"
    run(jdk / "javac", "--release", "21", "-d", classes, fixture, *annotations)
    run(jdk / "jar", "--create", "--file", original, "--main-class", "fixture.Fixture", "-C", classes, ".")

    common = ["--input", original, "--padding", "off"]
    full = ["--include-annotation", "a.Select", "--exclude-annotation", "a.Skip"]
    simple = ["--annotation-match", "simple", "--include-annotation", "Select", "--exclude-annotation", "Skip"]
    expected_full = {"fixture/First#selected()I", "fixture/First#skipB()I", "fixture/Third#selectA()I",
                     "fixture/Fourth#selected()I"}
    expected_simple = {"fixture/First#selected()I", "fixture/Second#selected()I", "fixture/Third#selectA()I",
                       "fixture/Third#selectB()I"}
    configs = [(full, expected_full, {"fixture/First#skipA()I"}),
               (simple, expected_simple, {"fixture/First#skipA()I", "fixture/First#skipB()I", "fixture/Fourth#selected()I"})]
    baseline = run(jdk / "java", "-Xverify:all", "-jar", original).stdout
    for count, (options, included, excluded) in enumerate(configs):
        analysis = run(tool, "analyze", *common, *options)
        assert decisions(analysis, "eligible") == included, analysis.stdout
        assert decisions(analysis, "excluded") == excluded, analysis.stdout
        staged = work / f"protected-{count}.jar"
        protected = run(tool, "harden", *common, *options, "--output", staged)
        assert decisions(protected, "selected") == included, protected.stdout
        run(tool, "verify", *common, *options, "--staged", staged)
        result = run(jdk / "java", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar", staged)
        assert result.stdout == baseline and "WARNING in native method" not in result.stderr, result

    rejected = run(tool, "analyze", *common, "--annotation-match", "simple", "--include-annotation", "a.Select", expected=2)
    assert "simple Java type name" in rejected.stderr, rejected.stderr

print("Full and simple annotation selectors matched their expected methods and verified both staged archives.")
