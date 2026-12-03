#!/usr/bin/env python3
"""Check report scoring with synthetic verifier and Ghidra records."""

from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile


score = import_module("score-recovery").score
TARGETS = {
    "x86_64-linux": "libprotected.so",
    "aarch64-windows": "protected.dll",
    "aarch64-macos": "libprotected.dylib",
}
ROOT = ".nar1234"
HELPER = ".nah5678"


def ghidra_line(*fields):
    return "INFO Script> " + "\t".join(fields) + " (GhidraScript)\n"


class ScoreRecoveryTest(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(TemporaryDirectory()))
        self.staged = work / "staged.jar"
        self.verification = work / "verify.jsonl"
        self.ghidra = work / "ghidra.log"
        self.records = {}
        with ZipFile(self.staged, "w") as archive:
            for target, filename in TARGETS.items():
                payload = target.encode("ascii")
                archive.writestr(f"META-INF/native-obfuscator/RuntimeFixture/{target}/{filename}", payload)
                self.records[target] = ghidra_line("HELPER_INPUT", f"{target}-{filename}", sha256(payload).hexdigest(), "2")
                for phase in ("auto", "section-entry"):
                    known = phase == "section-entry"
                    self.records[target] += ghidra_line("HELPER_RESULT", phase, ROOT, "1000",
                                                         str(known).lower(), str(known).lower(), HELPER if known else "")
                    self.records[target] += ghidra_line("HELPER_RESULT", phase, HELPER, "2000", "true", "true", "")
            archive.writestr("other/resources/aarch64-macos/libprotected.dylib", b"unrelated")
        helper = {"status": "verified", "edges": [
            {"sourceSection": ROOT, "targetSection": HELPER, "status": "verified"},
        ]}
        self.report = {
            "structurallyValid": True,
            "stagedSha256": sha256(self.staged.read_bytes()).hexdigest(),
            "nativeTargets": list(TARGETS),
            "nativeHelpers": [{"target": target, "helpers": [helper]} for target in TARGETS],
        }
        self.verification.write_text("{}\n" + json.dumps({"verification": self.report}) + "\n\n", encoding="utf-8")

    def score(self, log, targets=None):
        self.ghidra.write_text(log, encoding="utf-8")
        return score(self.staged, self.verification, self.ghidra, targets)

    def test_complete_run(self):
        result = self.score("".join(self.records.values()))
        self.assertEqual(result["targets"].keys(), TARGETS.keys())
        for entry in result["targets"].values():
            self.assertEqual(entry["verifiedEdges"], 1)
            auto, supplied = (entry["phases"][phase] for phase in ("auto", "section-entry"))
            self.assertEqual(auto["missingEdges"], [(ROOT, HELPER)])
            self.assertEqual(auto["missingEdgesByCause"], {
                "sourceFunctionUndiscovered": [(ROOT, HELPER)],
                "sourceFunctionDecompilationFailed": [],
                "sourceFunctionDecompiledEdgeMissing": [],
            })
            self.assertEqual(auto["verifiedEdgesFromDecompiledSources"], 0)
            self.assertEqual(supplied["exactEdgesRecovered"], 1)
            self.assertEqual(supplied["missingEdgesByCause"], {
                "sourceFunctionUndiscovered": [],
                "sourceFunctionDecompilationFailed": [],
                "sourceFunctionDecompiledEdgeMissing": [],
            })
            self.assertEqual(supplied["verifiedEdgesFromDecompiledSources"], 1)

    def test_missing_edges_are_classified_by_source_recovery(self):
        target = "x86_64-linux"
        edges = [
            (".1000001", ".2000001"),
            (".1000002", ".2000002"),
            (".1000003", ".2000003"),
        ]
        self.report["nativeHelpers"][0] = {
            "target": target,
            "helpers": [{"status": "verified", "edges": [
                {"sourceSection": source, "targetSection": destination, "status": "verified"}
                for source, destination in edges
            ]}],
        }
        self.verification.write_text(json.dumps({"verification": self.report}), encoding="utf-8")

        input_row = self.records[target].splitlines()[0].replace("\t2 (GhidraScript)", "\t6 (GhidraScript)")
        lines = [input_row + "\n"]
        for phase in ("auto", "section-entry"):
            for index, (source, destination) in enumerate(edges):
                found = phase == "section-entry" or index != 0
                decompiled = found and index != 1
                calls = destination if phase == "section-entry" and index == 0 else ""
                lines.append(ghidra_line("HELPER_RESULT", phase, source, f"{0x1000 + index * 0x10:x}",
                                         str(found).lower(), str(decompiled).lower(), calls))
            for index, (_, destination) in enumerate(edges):
                lines.append(ghidra_line("HELPER_RESULT", phase, destination, f"{0x2000 + index * 0x10:x}",
                                         "true", "true", ""))

        phases = self.score("".join(lines), [target])["targets"][target]["phases"]
        auto = phases["auto"]
        self.assertEqual(auto["entriesDiscovered"], 5)
        self.assertEqual(auto["functionsDecompiled"], 4)
        self.assertEqual(auto["exactEdgesRecovered"], 0)
        self.assertEqual(auto["verifiedEdgesFromDecompiledSources"], 1)
        self.assertEqual(auto["missingEdges"], edges)
        self.assertEqual(auto["missingEdgesByCause"], {
            "sourceFunctionUndiscovered": [edges[0]],
            "sourceFunctionDecompilationFailed": [edges[1]],
            "sourceFunctionDecompiledEdgeMissing": [edges[2]],
        })

        section_entry = phases["section-entry"]
        self.assertEqual(section_entry["exactEdgesRecovered"], 1)
        self.assertEqual(section_entry["verifiedEdgesFromDecompiledSources"], 2)
        self.assertEqual(section_entry["missingEdges"], edges[1:])
        self.assertEqual(section_entry["missingEdgesByCause"], {
            "sourceFunctionUndiscovered": [],
            "sourceFunctionDecompilationFailed": [edges[1]],
            "sourceFunctionDecompiledEdgeMissing": [edges[2]],
        })

    def test_missing_target_requires_explicit_subset(self):
        target = "x86_64-linux"
        log = self.records[target]
        with self.assertRaisesRegex(ValueError, "input set differs"):
            self.score(log)
        self.assertEqual(list(self.score(log, [target])["targets"]), [target])
        with self.assertRaisesRegex(ValueError, "input set differs"):
            self.score("".join(self.records.values()), [target])

    def test_neutral_sections_use_private_role_map(self):
        target = "x86_64-linux"
        root, helper, utility = ".1234567", ".2345678", ".3456789"
        self.report["analysis"] = {"utilitySections": {"Fixture#utility()I": utility}}
        self.report["nativeHelpers"][0]["helpers"][0]["edges"][0].update(sourceSection=root, targetSection=helper)
        self.verification.write_text(json.dumps({"verification": self.report}), encoding="utf-8")
        log = self.records[target].replace(ROOT, root).replace(HELPER, helper)
        log = log.replace("\t2 (GhidraScript)", "\t3 (GhidraScript)")
        for phase in ("auto", "section-entry"):
            log += ghidra_line("HELPER_RESULT", phase, utility, "3000", "true", "true", helper)
        result = self.score(log, [target])["targets"][target]
        self.assertEqual(result["visibleSections"], 3)
        self.assertEqual(result["phases"]["auto"]["exactEdgesRecovered"], 0)
        self.assertEqual(result["phases"]["section-entry"]["exactEdgesRecovered"], 1)
        self.assertEqual(result["phases"]["section-entry"]["functionsDecompiled"], 2)

    def test_reject_inconsistent_logs(self):
        target = "x86_64-linux"
        log = self.records[target]
        for invalid, message in (
            ("\n".join(log.splitlines()[:-1]), "Missing or unexpected helper entries"),
            (log.replace(f"\t{ROOT}\t1000\tfalse\tfalse\t ", f"\t{ROOT}\t1000\tfalse\tfalse\t{HELPER} "),
             "Recovered calls without decompilation"),
            (log.replace(f"\t{ROOT}\t1000\tfalse\tfalse", f"\t{ROOT}\t1000\tfalse\ttrue"),
             "Decompilation without a function"),
            (log.replace(f"section-entry\t{ROOT}\t1000", f"section-entry\t{ROOT}\t9999"),
             "Invalid section addresses"),
            (log.replace(f"\ttrue\ttrue\t{HELPER}", "\ttrue\ttrue\t.nah0000"), "Unexpected call target"),
            (log.replace(sha256(target.encode("ascii")).hexdigest(), "0" * 64), "does not match staged JAR"),
            (log + "HELPER_RESULT\tauto\ttruncated\n", "Malformed Ghidra helper record"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.score(invalid, [target])

    def test_reject_missing_verifier_evidence(self):
        self.report["nativeHelpers"].pop()
        self.verification.write_text(json.dumps({"verification": self.report}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "evidence is missing verified targets"):
            self.score("".join(self.records.values()))


if __name__ == "__main__":
    unittest.main()
