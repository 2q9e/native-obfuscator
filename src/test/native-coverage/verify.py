#!/usr/bin/env python3
"""Run the JNI coverage differential locally; accepts a distribution directory and protect flags."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from zipfile import ZipFile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("distribution", type=Path)
parser.add_argument("--work", type=Path, help="retain local artifacts and a JSON result here")
args, flags = parser.parse_known_args()
root = Path(__file__).resolve().parent
java_home = os.environ.get("JAVA_HOME")
def executable(name):
    return str(Path(java_home) / "bin" / name) if java_home else name

def run(command, expected=0, timeout=None):
    result = subprocess.run([str(x) for x in command], text=True, capture_output=True, timeout=timeout)
    if result.returncode != expected:
        raise AssertionError(f"Command failed ({result.returncode}): {command}\n{result.stdout}\n{result.stderr}")
    return result

managed = tempfile.TemporaryDirectory(prefix="native-coverage-") if args.work is None else None
work = Path(managed.name) if managed else args.work.resolve()
work.mkdir(parents=True, exist_ok=True)
classes = work / "classes"
classes.mkdir(exist_ok=True)
classpath = args.distribution.resolve() / "lib" / "*"
run([executable("javac"), "--release", "21", "-Xlint:all", "-Werror", "-cp", classpath, "-d", classes, root / "GenerateChecks.java"])
checks = run([executable("java"), "-cp", str(classes) + os.pathsep + str(classpath), "GenerateChecks", classes])
(work / "operand-checks.txt").write_text(checks.stdout)
(classes / "GenerateChecks.class").unlink()
java_sources = [root / "Coverage.java", root / "ConcurrentCoverage.java", root / "SerializationCoverage.java"]
run([executable("javac"), "--release", "21", "-Xlint:all", "-Werror", "-cp", classes, "-d", classes, *java_sources])
original = work / "original.jar"
protected = work / "protected.jar"
run([executable("jar"), "--create", "--file", original, "--main-class", "Coverage", "-C", classes, "."])
tool = [executable("java"), "-cp", args.distribution.resolve() / "lib" / "*", "dev.nativeobfuscator.Main"]
serialization_owners = tuple("SerializationCoverage$" + name
                             for name in ("DefaultPrivate", "Inherited", "Explicit", "RecordValue", "ExternalValue",
                                          "PlatformDefault", "PlatformInherited", "PlatformExplicit"))
owners = ("Coverage", "RawOps", "RawConstructorFrame", "Coverage$SuperDispatch", "Coverage$InheritedOwner", "ConcurrentCoverage",
          *serialization_owners)
selection = ["--input", original]
for owner in owners:
    selection.extend(["--include", f"{owner}#cov*"])
for owner in ("Coverage", "RawOps", "RawConstructorFrame", *serialization_owners):
    selection.extend(["--include", f"{owner}#reject*"])
selection.extend(["--unsupported", "retain", "--padding", "off"])
report = run(tool + ["protect", "--output", protected] + selection + flags)
(work / "report.jsonl").write_text(report.stdout)
(work / "build.log").write_text(report.stderr)
decisions = [json.loads(line) for line in report.stdout.splitlines()]
raw_methods = {"covRawZ", "covRawB", "covRawC", "covRawS", "covRawCall", "covSpecial", "covReferenceCapacity",
               "covLinkageRaw", "covLinkageMissing", "covExternalNull", "covExternalProtected", "covExternalMissingField",
               "covCastMissing", "covAllocateMissingArray", "covPlainConcat", "covAncestorSuper", "covNullSuper",
               "covMissingSuper", "covMethodTypeLiteral", "covHandleLiteral", "covMissingHandle",
               "covMissingLiteral", "covLambdaBridge", "covOwnInheritedSpecial", "covOwnMissingMethod", "covOwnMissingField",
               "covOwnInheritedWrongCall", "covOwnInheritedWrongField", "covOwnInheritedFinalWrite", "covWidenedConstructorStack"}
expected = raw_methods | {name for source in java_sources for name in re.findall(r"\b(cov\w+)\(", source.read_text())}
utilities = {d["method"] for d in decisions if d.get("result") == "analysis-utility"}
selected = {d["method"].split("#")[1].split("(")[0] for d in decisions
            if d.get("result") == "selected" and d["method"] not in utilities}
assert selected == expected, {"unexpected": sorted(selected - expected), "missing": sorted(expected - selected)}
bridge_surface = {d["method"].split("#")[1].split("(")[0]: d["jvmBridges"] for d in decisions
                  if d.get("result") == "selected" and d["method"] not in utilities}
assert bridge_surface["covFields"] == {"methods": 0, "instructions": 0, "operations": {}}, bridge_surface["covFields"]
for direct_call in ("covSameClassSubtype", "covSameClassInterfaceChoice"):
    assert bridge_surface[direct_call] == {"methods": 0, "instructions": 0, "operations": {}}, bridge_surface[direct_call]
assert bridge_surface["covExternalSystemField"] == {
    "methods": 1, "instructions": 2, "operations": {"fieldAccesses": 1}}, bridge_surface["covExternalSystemField"]
assert bridge_surface["covRawCall"]["operations"] == {"methodCalls": 1}, bridge_surface["covRawCall"]
assert bridge_surface["covDirectTypeTests"]["methods"] == 0, bridge_surface["covDirectTypeTests"]
assert bridge_surface["covPrimitiveArrayTypes"]["methods"] == 0, bridge_surface["covPrimitiveArrayTypes"]
for direct_clone in ("covPrimitiveArrayClone", "covPrimitiveMatrixClone", "covPrimitiveCloneLoop"):
    assert bridge_surface[direct_clone]["methods"] == 0, bridge_surface[direct_clone]
clone_handler = bridge_surface["covPrimitiveCloneHandler"]
assert clone_handler["methods"] == 1 and clone_handler["operations"]["catchEntries"] == 1, clone_handler
assert bridge_surface["covReferenceArrayClone"]["operations"]["methodCalls"] == 1, bridge_surface["covReferenceArrayClone"]
assert bridge_surface["covInterfaceChoiceField"]["operations"] == {"fieldAccesses": 1}, bridge_surface["covInterfaceChoiceField"]
assert bridge_surface["covInterfaceChoiceDispatch"]["operations"] == {"methodCalls": 1}, bridge_surface["covInterfaceChoiceDispatch"]
assert bridge_surface["covInterfaceChoiceConstructor"]["operations"]["constructorCalls"] == 1
assert bridge_surface["covInstanceTypeTest"]["methods"] == 0, bridge_surface["covInstanceTypeTest"]
assert bridge_surface["covReferenceBranchAllocation"]["operations"]["constructorCalls"] == 1
assert bridge_surface["covConstructorSubtype"]["operations"]["constructorCalls"] == 2
nested_construction = bridge_surface["covNestedBranchConstruction"]
assert nested_construction["methods"] == 2, nested_construction
assert nested_construction["operations"]["constructorCalls"] == 2, nested_construction
assert nested_construction["operations"]["catchEntries"] == 1, nested_construction
assert bridge_surface["covWidenedConstructorStack"]["operations"]["constructorCalls"] == 1
assert bridge_surface["covConstructorPostIncrement"]["operations"]["constructorCalls"] == 1
assert bridge_surface["covAllocateFixedIntArray"]["methods"] == 0, bridge_surface["covAllocateFixedIntArray"]
assert bridge_surface["covAllocateFixedBooleanArray"]["methods"] == 0, bridge_surface["covAllocateFixedBooleanArray"]
assert bridge_surface["covAllocatePrimitiveArray"]["operations"] == {
    "allocations": 1}, bridge_surface["covAllocatePrimitiveArray"]
assert bridge_surface["covArrayInitializer"]["operations"] == {
    "allocations": 2, "constructorCalls": 1}, bridge_surface["covArrayInitializer"]
assert bridge_surface["covConcat"]["operations"] == {"dynamicCalls": 1}, bridge_surface["covConcat"]
assert bridge_surface["covCatchArray"]["operations"]["catchEntries"] > 0, bridge_surface["covCatchArray"]
declarations = run([executable("javap"), "-p", "-classpath", protected, *owners]).stdout
native_declarations = set(re.findall(r"\bnative\b[^;]*?\b(cov\w+)\(", declarations))
assert native_declarations == expected, declarations
synchronized_declarations = set(re.findall(r"\bsynchronized native int (cov\w+)\(", declarations))
assert synchronized_declarations == {"covStaticMonitor", "covInstanceMonitor", "covReentrantMonitor"}, declarations
(work / "declarations.txt").write_text(declarations)
retained = {d["method"].split("#")[1].split("(")[0]: d["reason"] for d in decisions if d.get("result") == "retained"}
serialization_retained = {"rejectDefaultPrivate", "rejectDefaultInherited", "rejectDefaultExternal",
                          "rejectDefaultPlatformDirect", "rejectDefaultPlatformIndirect"}
assert set(retained) == {"rejectUnknownHierarchy",
                         "rejectLongAllocation", "rejectMalformedLambdaLayout", "rejectSplitAllocation", "rejectCrossedNestedAllocation",
                         "rejectUnknownReturn", "rejectUnknownField"} | serialization_retained, retained
for method in serialization_retained:
    assert retained[method] == "native rewrite would change the default serialVersionUID", retained
for owner, method in (("DefaultPrivate", "rejectDefaultPrivate"), ("PlatformDefault", "rejectDefaultPlatformDirect"),
                      ("PlatformInherited", "rejectDefaultPlatformIndirect")):
    strict = run(tool + ["analyze", "--input", original, "--include", f"SerializationCoverage${owner}#{method}()I",
                         "--padding", "off"], expected=1)
    strict_decision = json.loads(strict.stdout)
    assert strict_decision["result"] == "rejected", strict.stdout
    assert strict_decision["reason"] == retained[method], strict.stdout
assert "bytecode verification failed" in retained["rejectUnknownHierarchy"]
assert "bytecode verification failed" in retained["rejectUnknownReturn"]
assert "bytecode verification failed" in retained["rejectUnknownField"]
assert "exceeds 128 instructions" in retained["rejectLongAllocation"]
assert "control-flow or exception boundary" in retained["rejectSplitAllocation"]
assert "external or unproven branch target" in retained["rejectCrossedNestedAllocation"]
assert "dynamic call-site linkage" in retained["rejectMalformedLambdaLayout"]
verified = run(tool + ["verify", "--staged", protected] + selection + flags)
(work / "verify.jsonl").write_text(verified.stdout)
verification = json.loads(verified.stdout.splitlines()[-1])
assert verification["verification"]["structurallyValid"], verification

platform_options = ["analyze", "--input", original, "--include", "Coverage#covPlatformModule*", "--unsupported", "retain",
                    "--padding", "off"]
restricted_tool = tool[:1] + ["--limit-modules", "java.base,java.compiler"] + tool[1:]
restricted = [json.loads(line) for line in run(restricted_tool + platform_options).stdout.splitlines()]
assert len(restricted) == 3 and all(d["result"] == "retained" for d in restricted), restricted

# This patch preserves the real timeout ancestry and adds a relationship absent from the JDK image.
# Tooling running with the patch must skip that class, and a dependency JAR cannot inject either proof.
patch_src = work / "patch-src" / "java" / "net" / "http" / "HttpConnectTimeoutException.java"
patch_src.parent.mkdir(parents=True, exist_ok=True)
patch_src.write_text("""package java.net.http;
public class HttpConnectTimeoutException extends HttpTimeoutException implements Runnable {
    public HttpConnectTimeoutException(String message) { super(message); }
    public void run() {}
}
""")
patch_classes = work / "patch-classes"
run([executable("javac"), "--patch-module", f"java.net.http={work / 'patch-src'}", "-d", patch_classes, patch_src])
patched_tool = tool[:1] + ["--patch-module", f"java.net.http={patch_classes}"] + tool[1:]
patched = [json.loads(line) for line in run(patched_tool + platform_options).stdout.splitlines()]
assert {d["method"].split("#")[1].split("(")[0]: d["result"] for d in patched} == {
    "covPlatformModuleDesktop": "eligible", "covPlatformModuleSql": "eligible", "covPlatformModuleHttp": "retained"
}, patched
shadow_src = work / "PlatformShadow.java"
shadow_src.write_text("""final class PlatformShadow {
    static Runnable run(java.net.http.HttpConnectTimeoutException failure) { return failure; }
}
""")
shadow_classes = work / "shadow-classes"
run([executable("javac"), "--patch-module", f"java.net.http={patch_classes}", "-d", shadow_classes, shadow_src])
shadow = work / "platform-shadow.jar"
headers = work / "platform-patch-headers.jar"
run([executable("jar"), "--create", "--file", shadow, "-C", shadow_classes, "."])
run([executable("jar"), "--create", "--file", headers, "-C", patch_classes, "."])
shadow_result = json.loads(run(tool + ["analyze", "--input", shadow, "--include", "PlatformShadow#run*", "--hierarchy-jar",
                                       headers, "--unsupported", "retain", "--padding", "off"]).stdout)
assert shadow_result["result"] == "retained", shadow_result

# A versioned superclass may supply a different hierarchy on another JVM.
versioned = work / "versioned.jar"
versioned_base = "Coverage$DefaultDispatch.class"
with ZipFile(original) as source, ZipFile(versioned, "w") as destination:
    for name in source.namelist():
        content = source.read(name)
        if name == "META-INF/MANIFEST.MF":
            content = content.rstrip(b"\r\n") + b"\r\nMulti-Release: true\r\n\r\n"
        destination.writestr(name, content)
    destination.writestr("META-INF/versions/25/" + versioned_base, source.read(versioned_base))
versioned_report = run(tool + ["analyze", "--input", versioned, "--include", "Coverage#covHierarchy*",
                               "--unsupported", "retain", "--padding", "off"])
versioned_decisions = [json.loads(line) for line in versioned_report.stdout.splitlines()]
assert {d["method"].split("#")[1].split("(")[0]: d["result"] for d in versioned_decisions} == {
    "covHierarchyReceiver": "eligible", "covHierarchyInterface": "retained", "covHierarchyArguments": "retained",
    "covHierarchyJoin": "retained", "covHierarchyAlternatives": "retained"
}, versioned_decisions

dependency = work / "hierarchy-library.jar"
conflicting = work / "hierarchy-conflict.jar"
split_input = work / "hierarchy-input.jar"
split_protected = work / "hierarchy-protected.jar"
serialization_marker = "SerializationCoverage$Marker.class"
serialization_platform_parent = "SerializationCoverage$PlatformDefault.class"
with ZipFile(original) as source, ZipFile(split_input, "w") as destination, ZipFile(dependency, "w") as library:
    for name in source.namelist():
        content = source.read(name)
        if name in {versioned_base, serialization_marker, serialization_platform_parent}:
            library.writestr(name, content)
            continue
        if name == "META-INF/MANIFEST.MF":
            content = content.rstrip(b"\r\n") + b"\r\nClass-Path: hierarchy-library.jar\r\n\r\n"
        destination.writestr(name, content)
with ZipFile(conflicting, "w") as library:
    library.writestr(versioned_base, (work / "conflicting-dispatch.class").read_bytes())
split_options = ["--input", split_input, "--include", "Coverage#covHierarchy*", "--unsupported", "retain", "--padding", "off"]
damaged = work / "hierarchy-damaged-resource.jar"
with ZipFile(dependency) as source, ZipFile(damaged, "w") as output:
    for name in source.namelist():
        output.writestr(name, source.read(name))
    output.writestr("assets/payload.bin", b"validated dependency resource" * 4096)
with ZipFile(damaged) as archive:
    offset = archive.getinfo("assets/payload.bin").header_offset
contents = bytearray(damaged.read_bytes())
name_size, extra_size = struct.unpack_from("<HH", contents, offset + 26)
contents[offset + 30 + name_size + extra_size + 65536] ^= 1
damaged.write_bytes(contents)
crc_rejection = run(tool + ["analyze"] + split_options + ["--hierarchy-jar", damaged], expected=1)
assert "Entry CRC mismatch: assets/payload.bin" in crc_rejection.stderr, crc_rejection.stderr
unresolved = run(tool + ["analyze"] + split_options)
ambiguous = run(tool + ["analyze"] + split_options + ["--hierarchy-jar", dependency, "--hierarchy-jar", conflicting])
assert json.loads(unresolved.stdout.splitlines()[0])["result"] == "eligible", unresolved.stdout
assert sum(json.loads(line)["result"] == "retained" for line in unresolved.stdout.splitlines()) == 4, unresolved.stdout
assert ambiguous.stdout == unresolved.stdout, ambiguous.stdout
dependency_config = work / "hierarchy.json"
dependency_config.write_text(json.dumps({
    "input": str(split_input), "include": ["Coverage#covHierarchy*"], "hierarchyJar": [str(dependency)], "padding": "off"
}))
resolved = run(tool + ["analyze", "--config", dependency_config])
assert [json.loads(line)["result"] for line in resolved.stdout.splitlines()] == ["eligible"] * 5, resolved.stdout
split_linkage = ["--hierarchy-jar", dependency]
for owner, method in (("Inherited", "rejectDefaultInherited"), ("PlatformInherited", "rejectDefaultPlatformIndirect")):
    serialization_options = ["--input", split_input, "--include", f"SerializationCoverage${owner}#{method}()I",
                             "--unsupported", "retain", "--padding", "off"]
    unresolved_serialization = json.loads(run(tool + ["analyze"] + serialization_options).stdout)
    resolved_serialization = json.loads(run(tool + ["analyze"] + serialization_options + split_linkage).stdout)
    assert unresolved_serialization["result"] == "retained", unresolved_serialization
    assert unresolved_serialization["reason"] == retained[method], unresolved_serialization
    assert resolved_serialization["result"] == "retained", resolved_serialization
    assert resolved_serialization["reason"] == retained[method], resolved_serialization
run(tool + ["harden", "--output", split_protected] + split_options + split_linkage + flags)
run(tool + ["verify", "--staged", split_protected] + split_options + split_linkage + flags)
run(tool + ["verify", "--staged", split_protected] + split_options + flags, expected=1)
with ZipFile(split_protected) as archive:
    assert versioned_base not in archive.namelist(), "Hierarchy library was copied into protected JAR"
split_result = run([executable("java"), "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
                    "-jar", split_protected], timeout=90)

original_result = run([executable("java"), "-Xverify:all", "-jar", original], timeout=90)
for outcome in ("interned-literal:true", "class-literals:true", "literal-loop:8192", "literal-initializations:0/1",
                "missing-literals:0/2/2", "method-type:(J[Ljava/lang/String;)I", "method-handle:true",
                "lambda-marker:true", "lambda-bridge:bridge/null", "constructor-skipped:true/0",
                "constructor-argument-failure:true/12", "constructor-expression:38/true/33/12234",
                "constructor-field-handler:-1/44/122344", "constructor-literal-skipped:true/0",
                "constructor-literal-resolution:2/1", "constructor-reflection:method/argument",
                "constructor-dynamic-skipped:true/0", "constructor-dynamic-failure:true/12",
                "constructor-dynamic:dynamic:null/-9223372036854775798/1223",
                "constructor-array:array", "reference-monitor:true/true", "nested-monitor:true", "nested-construction:nested",
                "subtype-returns:true/true/true", "subtype-fields:true", "subtype-null-fields:true",
                "same-class-subtype:15", "same-class-interface-choice:13/23/-1", "raw-narrow-call:257/-257",
                "platform-call:3/[7, 3, 1]", "platform-assignments:true", "unknown-call:last", "unknown-assignments:true",
                "conditional-allocation:7/9", "branch-allocation:-1/64/52/52266",
                "array-initializer:ok", "field-receiver:19", "fixed-arrays:127/0/true/5/false",
                "direct-type-tests:0/4/5/1/0", "reference-branch:yes/null/subtype",
                "nested-constructor-branches:17/true/4.5/true/6.5/123356456",
                "crossed-nested-allocation:true/true",
                "inherited-initialization:0/0/1/1", "inherited-static:24", "inherited-instance:45/75",
                "own-inherited-special:21", "own-linkage-errors:NoSuchMethodError/NoSuchFieldError/"
                "IncompatibleClassChangeError/IncompatibleClassChangeError/IllegalAccessError"):
    assert "value:" + outcome + ":effects=" in original_result.stdout, outcome
for outcome in ("concurrent-publication:512", "concurrent-monitors:1024/1024:throws-per-entry=256",
                "concurrent-reference-iterations:32772", "concurrent-block-monitor:1025"):
    assert outcome in original_result.stdout.splitlines(), outcome
assert original_result.stdout == split_result.stdout, split_result.stdout
assert "WARNING in native method" not in split_result.stderr, split_result.stderr
protected_result = run([executable("java"), "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar", protected],
                       timeout=90)
(work / "original.txt").write_text(original_result.stdout)
(work / "protected.txt").write_text(protected_result.stdout)
(work / "execution.log").write_text(protected_result.stderr)
assert protected_result.stdout == original_result.stdout, "Differential mismatch; compare original.txt and protected.txt"
assert "WARNING in native method" not in protected_result.stderr, protected_result.stderr
assert "WARNING in native method" not in protected_result.stdout, protected_result.stdout

def run_serialization(archive, operation, stream):
    result = run([executable("java"), "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
                  "-cp", archive, "SerializationCoverage", operation, stream], timeout=90)
    assert "WARNING in native method" not in result.stderr + result.stdout, result.stderr + result.stdout

original_stream = work / "original-serialization.bin"
protected_stream = work / "protected-serialization.bin"
run_serialization(original, "write", original_stream)
run_serialization(protected, "read", original_stream)
run_serialization(protected, "write", protected_stream)
run_serialization(original, "read", protected_stream)
assert protected_stream.read_bytes() == original_stream.read_bytes(), "Cross-build serialization bytes differ"

# Protect a class in the same archive without providing the serialization ancestors to the tool.
# The manifest makes those ancestors available to the application at runtime.
unknown_output = work / "serialization-unknown-ancestry.jar"
unknown_options = ["--input", split_input, "--output", unknown_output, "--padding", "off",
                   "--include", "Coverage#covHierarchyReceiver*",
                   "--include", "SerializationCoverage$Inherited#rejectDefaultInherited()I",
                   "--include", "SerializationCoverage$PlatformInherited#rejectDefaultPlatformIndirect()I"]
run(tool + ["harden"] + unknown_options + ["--unsupported", "fail"] + flags, expected=1)
assert not unknown_output.exists(), "A strict build wrote output despite unknown serialization ancestry"
run(tool + ["harden"] + unknown_options + ["--unsupported", "retain"] + flags)
run_serialization(unknown_output, "read", original_stream)
run_serialization(unknown_output, "write", protected_stream)
assert protected_stream.read_bytes() == original_stream.read_bytes(), "Unknown ancestry changed serialized bytes"
summary = {"malformedOperandChecks": 18, "randomizedNativeCalls": 20000, "selectedMethods": len(selected), "retainedMethods": retained, "outcomesCompared": len(original_result.stdout.splitlines()), "result": "pass", "compilerArguments": flags}
(work / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, indent=2))
if managed:
    managed.cleanup()
