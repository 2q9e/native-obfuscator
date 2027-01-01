"""Names expected in JNI test fixtures, based on the fixture's own class inventory."""

import re


def generated_loader(entries, runtime_id):
    assert re.fullmatch(r"Runtime[0-9a-f]{32}", runtime_id), runtime_id
    candidates = [path.removesuffix(".class") for path in entries
                  if path.endswith("/" + runtime_id + ".class") and not path.startswith("META-INF/")]
    assert len(candidates) == 1, f"Expected one loader for {runtime_id}, found {candidates}"
    return candidates[0]


def jni_export(entries, runtime_id, method):
    loader = generated_loader(entries, runtime_id)
    mangled = loader.replace("_", "_1").replace("/", "_")
    return f"Java_{mangled}_{method}".encode("ascii")
