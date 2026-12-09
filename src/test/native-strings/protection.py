"""Check encrypted literals in compiled JARs and execute the resulting JNI methods."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile


def run(*args, cwd=None):
    return subprocess.run(list(map(str, args)), cwd=cwd, check=True, stdout=subprocess.PIPE).stdout


def modified_utf8(value):
    units = value.encode("utf-16-be", "surrogatepass")
    return b"".join(
        b"\xc0\x80" if n == 0 else chr(n).encode("utf-8", "surrogatepass")
        for n in (int.from_bytes(units[i:i+2], "big") for i in range(0, len(units), 2))
    )


def inspect_generated_jar(path, protected, retained, targets):
    with zipfile.ZipFile(path) as jar:
        classes = [name for name in jar.namelist() if name.endswith(".class")]
        libraries = [name for name in jar.namelist() if name.endswith((".so", ".dll", ".dylib"))]
        assert "Cases.class" in classes and len(libraries) == targets, (classes, libraries)
        assert all(value.encode() in jar.read("Cases.class") for value in retained)
        assert jar.read("sample.txt") == b"deliberately-retained-resource"
        for name in jar.namelist():
            content = jar.read(name)
            if name in libraries:
                assert retained[0].encode() not in content, (name, "inlined field plaintext")
            for literal in protected:
                if len(literal) < 8:  # Short or empty needles are not useful artifact signatures.
                    continue
                for encoded in {modified_utf8(literal), literal.encode("utf-8", "surrogatepass"),
                                literal.encode("utf-16-be", "surrogatepass"),
                                literal.encode("utf-16-le", "surrogatepass")}:
                    assert encoded not in content, (name, len(literal), "eligible plaintext")
    return libraries


def verify(tool, jdk, work, zig, native_options):
    cases = {
        "empty": "",
        "Aa": "colliding-method-site-alpha",
        "BB": "colliding-method-site-bravo",
        "mixed": "supp-" + chr(0x1f603) + "\x00-" + chr(0xd800) + "-" + chr(0xdc00) + "-end",
    }
    for size in (31, 32, 33, 63, 64, 65, 127, 128, 129, 65534):
        prefix = f"native-literal-{size}-"
        cases[f"size{size}"] = prefix + "x" * (size - len(prefix))
    repeated = "native-literal-repeated-in-two-branches"
    retained = ("retained-field-constant", "retained-bootstrap-prefix:", "retained-jvm-direct")
    methods = []
    for name, value in cases.items():
        literal = json.dumps(value, ensure_ascii=True).replace("\\u0000", "\\000")
        methods.append(f"static String {name}() {{ return {literal}; }}")
    (work / "Cases.java").write_text(
        "public class Cases {\n" + "\n".join(methods)
        + f'\nstatic final String FIELD = "{retained[0]}";'
        + '\nstatic String inlineField() { return FIELD; }'
        + f'\nstatic String concat(int n) {{ return "{retained[1]}" + n; }}'
        + f'\nstatic String plain() {{ return "{retained[2]}"; }}'
        + f'\nstatic String repeat(boolean b) {{ if (b) return "{repeated}"; return "{repeated}"; }}'
        + f'\nstatic String loop(int n) {{ String s = null; for (int i=0; i<n; i++) s = "{repeated}"; return s; }}'
        + '\nstatic String recover(int n) { try { if (n == 0) throw new IllegalStateException(); return "native-try-section"; }'
        + ' catch (IllegalStateException e) { return "native-catch-section"; } }\n}'
    )
    (work / "Harness.java").write_text("""
import java.lang.reflect.Modifier;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.concurrent.*;
public class Harness {
    public static void main(String[] args) throws Exception {
        boolean nativeExpected = args.length != 0;
        var digest = MessageDigest.getInstance("SHA-256");
        for (var method : java.util.Arrays.stream(Cases.class.getDeclaredMethods())
                .filter(m -> !m.isSynthetic() && m.getParameterCount() == 0 && !m.getName().equals("plain"))
                .sorted(java.util.Comparator.comparing(java.lang.reflect.Method::getName)).toList()) {
            if (Modifier.isNative(method.getModifiers()) != nativeExpected) throw new AssertionError(method);
            String s = (String) method.invoke(null);
            if (s != s.intern() || s != method.invoke(null)) throw new AssertionError(method);
            for (int i = 0; i < s.length(); i++) {
                digest.update((byte)(s.charAt(i) >>> 8));
                digest.update((byte)s.charAt(i));
            }
            System.out.println(method.getName() + " " + s.length() + " " + HexFormat.of().formatHex(digest.digest()));
        }
        if (Cases.repeat(true) != Cases.repeat(false) || Cases.loop(200) != Cases.repeat(true))
            throw new AssertionError("interning");
        try (var pool = Executors.newFixedThreadPool(8)) {
            var tasks = new java.util.ArrayList<Callable<String>>();
            for (int i = 0; i < 64; i++) tasks.add(() -> Cases.loop(200));
            for (var result : pool.invokeAll(tasks))
                if (result.get() != Cases.repeat(true)) throw new AssertionError("concurrent identity");
        }
        System.out.println(Cases.recover(0) + "|" + Cases.recover(1) + "|" + Cases.concat(4) + "|" + Cases.plain());
    }
}
""")
    (work / "sample.txt").write_bytes(b"deliberately-retained-resource")
    classes, harness = work / "classes", work / "harness"
    run(jdk / "javac", "--release", "21", "-d", classes, work / "Cases.java")
    run(jdk / "javac", "--release", "21", "-cp", classes, "-d", harness, work / "Harness.java")
    original = work / "original.jar"
    run(jdk / "jar", "--create", "--file", original, "-C", classes, ".", "-C", work, "sample.txt")
    java = [jdk / "java", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED"]
    expected = run(*java, "-cp", f"{harness}{os.pathsep}{original}", "Harness")
    assert not expected.startswith(b"WARNING")
    selection = ["--input", original, "--include", "Cases#*", "--exclude", "Cases#<*",
                 "--exclude", "Cases#plain*", "--native-string-seed", "42", "--padding", "off"]
    if zig:
        native_options = [*native_options, "--target", "all", "--zig", zig, "--native-jobs", "2"]
    for optimization in ("speed", "size"):
        result = work / f"{optimization}.jar"
        options = [*selection, "--native-optimization", optimization, *native_options]
        report = [json.loads(row) for row in run(tool, "harden", *options, "--output", result).splitlines()]
        assert report[-1]["status"] == "staged"
        protected = [row["method"] for row in report if row.get("result") == "native-string-protected"]
        assert len(protected) == len(cases) + 4, protected
        assert "Cases#inlineField()Ljava/lang/String;" in protected
        retained_row = next(row for row in report if row.get("result") == "native-string-retained")
        assert "1 field ConstantValue strings, 1 string bootstrap arguments" in retained_row["reason"], retained_row
        actual = run(*java, "-cp", f"{harness}{os.pathsep}{result}", "Harness", "native")
        assert actual == expected, (expected, actual)
        other = work / "repeat.jar"
        run(tool, "protect", *options, "--output", other)
        assert result.read_bytes() == other.read_bytes(), "identical options must reproduce the JAR"
        libraries = inspect_generated_jar(result, [*cases.values(), repeated, "native-try-section", "native-catch-section"],
                                         retained, 6 if zig else 1)
        print(optimization, "verified compiled libraries:", ", ".join(name.split("/")[-2] for name in libraries))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("--zig", type=Path)
    args, options = parser.parse_known_args()
    with tempfile.TemporaryDirectory(prefix="native-string-verification-") as tmp:
        verify(args.tool.resolve(), Path(os.environ["JAVA_HOME"]) / "bin", Path(tmp),
               args.zig.resolve() if args.zig else None, options)
