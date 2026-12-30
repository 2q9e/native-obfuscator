"""Check encrypted literals in compiled JARs and execute the resulting JNI methods."""
import argparse
import json
import os
import re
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
    long_method = "linkageOnlyLongMethod" + "z" * 290
    lookup_markers = ("LinkageLookupFixture", "linkageOnlyStaticField", "linkageOnly𐐀Field",
                      "linkageOnly𐐀Method", long_method, "(LLinkageLookupFixture;I)I")
    retained = ("retained-field-constant", "retained-bootstrap-prefix:", "retained-jvm-direct",
                "constructor-bridge-literal")
    concat_literal = "concat-bootstrap-literal-marker"
    loop_literals = [f"native-loop-literal-{n:02}" for n in range(36)]
    loop_body = "".join(f'result ^= "{literal}".length();' for literal in loop_literals)
    methods = []
    for name, value in cases.items():
        literal = json.dumps(value, ensure_ascii=True).replace("\\u0000", "\\000")
        methods.append(f"static String {name}() {{ return {literal}; }}")
    (work / "Cases.java").write_text(
        "public class Cases {\n" + "\n".join(methods)
        + f'\nstatic final String FIELD = "{retained[0]}";'
        + '\nstatic String inlineField() { return FIELD; }'
        + f'\nstatic String concat(int n) {{ return "{retained[1]}" + n + "\\001\\002{concat_literal}"; }}'
        + f'\nstatic String plain() {{ return "{retained[2]}"; }}'
        + f'\nstatic String repeat(boolean b) {{ if (b) return "{repeated}"; return "{repeated}"; }}'
        + f'\nstatic String loop(int n) {{ String s = null; for (int i=0; i<n; i++) s = "{repeated}"; return s; }}'
        + f'\nstatic String construct(int n) {{ return new String("{retained[3]}"); }}'
        + '\nstatic String churn(int count) { String first = "native-loop-pinned"; int result = 0;'
        + 'for (int i = 0; i < count; i++) {' + loop_body + '}'
        + 'return result == 0 ? first : "native-loop-failure"; }'
        + '\nstatic String recover(int n) { try { if (n == 0) throw new IllegalStateException(); return "native-try-section"; }'
        + ' catch (IllegalStateException e) { return "native-catch-section"; } }'
        + '\nstatic int 등록메서드확인(int n) { return n + 3; }\n}'
        + '''
final class LinkageLookupFixture {
    private static int linkageOnlyStaticField = 3;
    private int linkageOnly𐐀Field = 2;

    private static int LONG_METHOD(LinkageLookupFixture item, int offset) {
        return item.linkageOnly𐐀Field + offset;
    }

    private int linkageOnly𐐀Method(int increment) {
        return linkageOnly𐐀Field += increment;
    }

    int run(int count) {
        int result = 0;
        for (int i = 0; i < count; i++) {
            result += LONG_METHOD(this, i) + linkageOnly𐐀Method(linkageOnlyStaticField++);
            result += linkageOnly𐐀Field;
        }
        return result;
    }
}
'''.replace("LONG_METHOD", long_method),
        encoding="utf-8",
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
        if (Modifier.isNative(Cases.class.getDeclaredMethod("churn", int.class).getModifiers()) != nativeExpected
            || Modifier.isNative(Cases.class.getDeclaredMethod("construct", int.class).getModifiers()) != nativeExpected)
            throw new AssertionError("the fixture must exercise native methods");
        if (Cases.churn(1024) != "native-loop-pinned") throw new AssertionError("loop interning");
        if (Modifier.isNative(Cases.class.getDeclaredMethod("등록메서드확인", int.class).getModifiers()) != nativeExpected
            || Cases.등록메서드확인(18) != 21)
            throw new AssertionError("modified UTF-8 native registration");
        System.out.println(Cases.construct(0));
        System.out.println(Cases.recover(0) + "|" + Cases.recover(1) + "|" + Cases.concat(4) + "|" + Cases.plain());
        if (Modifier.isNative(LinkageLookupFixture.class.getDeclaredMethod("run", int.class).getModifiers()) != nativeExpected)
            throw new AssertionError("JNI linkage fixture must run natively");
        System.out.println(new LinkageLookupFixture().run(64));
    }
}
""", encoding="utf-8")
    (work / "sample.txt").write_bytes(b"deliberately-retained-resource")
    classes, harness = work / "classes", work / "harness"
    run(jdk / "javac", "--release", "21", "-encoding", "UTF-8", "-d", classes, work / "Cases.java")
    run(jdk / "javac", "--release", "21", "-encoding", "UTF-8", "-cp", classes, "-d", harness, work / "Harness.java")
    original = work / "original.jar"
    run(jdk / "jar", "--create", "--file", original, "-C", classes, ".", "-C", work, "sample.txt")
    java = [jdk / "java", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED"]
    expected = run(*java, "-cp", f"{harness}{os.pathsep}{original}", "Harness")
    assert not expected.startswith(b"WARNING")
    selection = ["--input", original, "--include", "Cases#*", "--include", "LinkageLookupFixture#run*",
                 "--exclude", "Cases#<*", "--exclude", "Cases#plain*", "--padding", "off"]
    unmasked = work / "unmasked.jar"
    run(tool, "protect", *selection, *native_options, "--output", unmasked)
    with zipfile.ZipFile(unmasked) as jar:
        image = jar.read(next(name for name in jar.namelist() if name.endswith((".so", ".dll", ".dylib"))))
        missing = [marker for marker in lookup_markers if modified_utf8(marker) not in image]
        assert not missing, ("Missing plaintext lookup markers in unmasked image", missing)
    selection += ["--native-string-seed", "42"]
    if zig:
        native_options = [*native_options, "--target", "all", "--zig", zig, "--native-jobs", "2"]
    for optimization in ("speed", "size"):
        result = work / f"{optimization}.jar"
        options = [*selection, "--native-optimization", optimization, *native_options]
        report = [json.loads(row) for row in run(tool, "harden", *options, "--output", result).splitlines()]
        assert report[-1]["status"] == "staged"
        protected = [row["method"] for row in report if row.get("result") == "native-string-protected"]
        assert len(protected) == len(cases) + 5, protected
        assert "Cases#inlineField()Ljava/lang/String;" in protected
        lookup = next(row for row in report if row.get("result") == "native-lookup-protected"
                      and row.get("method") == "LinkageLookupFixture#run(I)I")
        assert lookup["reason"] == "5 distinct encrypted JNI lookups", lookup
        retained_row = next(row for row in report if row.get("result") == "native-string-retained")
        assert "1 generated JVM bridge string loads" in retained_row["reason"], retained_row
        assert "1 field ConstantValue strings, 2 string bootstrap arguments" in retained_row["reason"], retained_row
        actual = run(*java, "-cp", f"{harness}{os.pathsep}{result}", "Harness", "native")
        assert actual == expected, (expected, actual)
        other = work / "repeat.jar"
        run(tool, "protect", *options, "--output", other)
        assert result.read_bytes() == other.read_bytes(), "identical options must reproduce the JAR"
        markers = [*cases.values(), repeated, *loop_literals, "native-loop-pinned", "native-loop-failure",
                   "native-try-section", "native-catch-section"]
        libraries = inspect_generated_jar(result, markers, retained, 6 if zig else 1)
        with zipfile.ZipFile(result) as jar:
            # Registration and string-share resource names are randomized per build (derived from the
            # loader's per-build class name), so locate them structurally rather than by fixed names:
            # registrations are <16hex-token>/<index>.bin; the string share is the unique 32-byte
            # direct child of the runtime namespace (was "string-material.bin").
            registration, = [name for name in jar.namelist() if re.search(r"/[0-9a-f]{16}/0\.bin$", name)]
            runtime_root = registration.rsplit("/", 2)[0]
            material, = [name for name in jar.namelist()
                         if name.startswith(runtime_root + "/")
                         and "/" not in name[len(runtime_root) + 1:]
                         and len(jar.read(name)) == 32]
            share = jar.read(material)
            assert len(share) == 32
            for library in libraries:
                image = jar.read(library)
                assert share not in image, "Archive key share leaked into native image"
                assert all(modified_utf8(marker) not in image for marker in lookup_markers), (library, "plaintext JNI lookup")
            data = jar.read(registration)
            assert data.startswith(b"\0\0\1")
            assert modified_utf8("등록메서드확인") not in data
            assert b"()Ljava/lang/String;" not in data
            assert modified_utf8("등록메서드확인") in jar.read("Cases.class")
            if not zig and optimization == "speed":
                tampered = work / "tampered.jar"
                with zipfile.ZipFile(tampered, "w") as changed:
                    for name in jar.namelist():
                        contents = jar.read(name)
                        if name == registration:
                            contents = contents[:-1] + bytes([contents[-1] ^ 1])
                        changed.writestr(name, contents)
                runtime = subprocess.run([*map(str, java), "-cp", f"{harness}{os.pathsep}{tampered}",
                                          "Harness", "native"], capture_output=True)
                assert runtime.returncode and b"Native method registration failed" in runtime.stderr, runtime.stderr
                verification = subprocess.run([str(tool), "verify", *map(str, selection),
                                               "--staged", str(tampered)], capture_output=True)
                assert verification.returncode and b"Registration metadata does not match native method order" in (
                    verification.stdout + verification.stderr), verification
                for remove in (False, True):
                    bad_material = work / ("missing-material.jar" if remove else "changed-material.jar")
                    with zipfile.ZipFile(bad_material, "w") as changed:
                        for name in jar.namelist():
                            if remove and name == material:
                                continue
                            contents = jar.read(name)
                            if name == material:
                                contents = contents[:-1] + bytes([contents[-1] ^ 1])
                            changed.writestr(name, contents)
                    runtime = subprocess.run([*map(str, java), "-cp", f"{harness}{os.pathsep}{bad_material}",
                                              "Harness", "native"], capture_output=True)
                    message = b"Native method registration failed" if remove else b"Invalid native string material"
                    assert runtime.returncode and message in runtime.stderr, runtime.stderr
                    verification = subprocess.run([str(tool), "verify", *map(str, selection),
                                                   "--staged", str(bad_material)], capture_output=True)
                    assert verification.returncode and b"Missing or mismatched native string material" in (
                        verification.stdout + verification.stderr), verification
        print(optimization, "verified compiled libraries:", ", ".join(name.split("/")[-2] for name in libraries))

    if not zig:
        jvm = work / "jvm-assisted.jar"
        report = [json.loads(row) for row in run(tool, "harden", *selection, *native_options,
                  "--jvm-string-seed", "31", "--output", jvm).splitlines()]
        assert any(row.get("result") == "jvm-strings" for row in report)
        inspect_generated_jar(jvm, [*retained[1:], concat_literal], retained[:1], 1)
        assert run(*java, "-cp", f"{harness}{os.pathsep}{jvm}", "Harness", "native") == expected
        names = run(jdk / "javap", "-p", "-classpath", jvm, "Cases")
        assert b"$nativeobfuscator$string" not in names
        assert re.search(rb"\$[0-9a-f]{16}\(java\.lang\.String, int\)", names), names
        jvm_only = work / "jvm-only.jar"
        jvm_options = ["--input", original, "--jvm-string-seed", "31"]
        run(tool, "protect-jvm", *jvm_options, "--output", jvm_only)
        run(tool, "verify-jvm", *jvm_options, "--staged", jvm_only)
        with zipfile.ZipFile(jvm_only) as jar:
            contents = jar.read("Cases.class")
            assert modified_utf8(retained[1]) not in contents and modified_utf8(concat_literal) not in contents
        assert run(*java, "-cp", f"{harness}{os.pathsep}{jvm_only}", "Harness") == expected
        repeat = work / "jvm-repeat.jar"
        run(tool, "protect", *selection, *native_options, "--jvm-string-seed", "31", "--output", repeat)
        assert repeat.read_bytes() == jvm.read_bytes()
        run(tool, "protect", *selection, *native_options, "--jvm-string-seed", "32", "--output", repeat)
        assert repeat.read_bytes() != jvm.read_bytes()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("--zig", type=Path)
    args, options = parser.parse_known_args()
    with tempfile.TemporaryDirectory(prefix="native-string-verification-") as tmp:
        verify(args.tool.resolve(), Path(os.environ["JAVA_HOME"]) / "bin", Path(tmp),
               args.zig.resolve() if args.zig else None, options)
