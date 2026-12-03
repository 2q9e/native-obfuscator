#!/usr/bin/env python3
"""Compare headless Ghidra's helper calls with verified linked edges from the exact staged JAR."""

import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import NamedTuple
from zipfile import BadZipFile, ZipFile


ROW = re.compile(r"(HELPER_(?:INPUT|RESULT)\t.*?) \(GhidraScript\)\s*$")
MARKER = re.compile(r"\bHELPER_(?:INPUT|RESULT)\b")
PHASES = ("auto", "section-entry")
LIBRARY_NAMES = {"linux": "libprotected.so", "windows": "protected.dll", "macos": "libprotected.dylib"}


class Measurement(NamedTuple):
    address: str
    found: bool
    decompiled: bool
    calls: tuple[str, ...]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(stream):
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def read_cases(log):
    cases = {}
    phases = None
    with log.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            match = ROW.search(line)
            if not match:
                require(not MARKER.search(line), f"Malformed Ghidra helper record at line {number}")
                continue
            fields = match[1].split("\t")
            if fields[0] == "HELPER_INPUT":
                require(len(fields) == 4, f"Malformed Ghidra input at line {number}")
                _, binary, digest, count = fields
                require(binary not in cases, f"Duplicate input {binary}")
                require(re.fullmatch(r"[0-9a-fA-F]{64}", digest) and re.fullmatch(r"[0-9]+", count),
                        f"Invalid hash or section count for {binary}")
                phases = {phase: {} for phase in PHASES}
                cases[binary] = (digest.lower(), int(count), phases)
            else:
                require(len(fields) == 7, f"Malformed Ghidra result at line {number}")
                _, phase, section, address, found, decompiled, calls = fields
                detail = f"{phase} {section} at line {number}"
                require(phases is not None and phase in phases and section not in phases[phase] and address
                        and found in {"true", "false"} and decompiled in {"true", "false"}, f"Unexpected row for {detail}")
                require(decompiled != "true" or found == "true", f"Decompilation without a function for {detail}")
                require(not calls or decompiled == "true", f"Recovered calls without decompilation for {detail}")
                destinations = tuple(calls.split(",")) if calls else ()
                require(len(set(destinations)) == len(destinations), f"Duplicate recovered calls for {detail}")
                phases[phase][section] = Measurement(address, found == "true", decompiled == "true", destinations)
    require(cases, "No Ghidra helper records found")
    return cases


def verified_edges(final):
    expected = {}
    for target in final["nativeHelpers"]:
        key = target["target"]
        require(key not in expected, f"Duplicate native helper target {key}")
        edges = set()
        for helper in target["helpers"]:
            require(helper["status"] == "verified" and helper["edges"], f"Unverified helper graph for {key}")
            for edge in helper["edges"]:
                pair = (edge["sourceSection"], edge["targetSection"])
                require(edge["status"] == "verified" and pair not in edges,
                        f"Unverified or duplicate helper edge for {key}: {pair}")
                edges.add(pair)
        require(edges, f"No verified helper edges for {key}")
        expected[key] = edges
    require(expected, "Verification report has no native helper evidence")
    require(expected.keys() == set(final["nativeTargets"]), "Native helper evidence is missing verified targets")
    return expected


def missing_edges_by_cause(missing, rows):
    causes = {
        "sourceFunctionUndiscovered": [],
        "sourceFunctionDecompilationFailed": [],
        "sourceFunctionDecompiledEdgeMissing": [],
    }
    for source, target in sorted(missing):
        measurement = rows[source]
        if not measurement.found:
            cause = "sourceFunctionUndiscovered"
        elif not measurement.decompiled:
            cause = "sourceFunctionDecompilationFailed"
        else:
            cause = "sourceFunctionDecompiledEdgeMissing"
        causes[cause].append((source, target))
    return causes


def score(staged_jar, verification_log, ghidra_log, targets=None):
    with verification_log.open(encoding="utf-8") as stream:
        last_record = None
        for line in stream:
            if line.strip():
                last_record = line
    require(last_record is not None, "Empty verification report")
    final = json.loads(last_record)["verification"]
    with staged_jar.open("rb") as stream:
        digest = sha256(stream)
    require(final["structurallyValid"] is True and final["stagedSha256"] == digest,
            "Verification report does not match staged JAR")
    expected = verified_edges(final)
    selected = set(expected) if targets is None else set(targets)
    require(selected and selected <= expected.keys(), "Requested targets lack verified helper evidence: "
            + ", ".join(sorted(selected - expected.keys())))
    filenames = {target: LIBRARY_NAMES[target.rsplit("-", 1)[-1]] for target in selected}
    expected_binaries = {f"{target}-{filename}": target for target, filename in filenames.items()}
    cases = read_cases(ghidra_log)
    missing = expected_binaries.keys() - cases.keys()
    unexpected = cases.keys() - expected_binaries.keys()
    require(not missing and not unexpected,
            f"Ghidra input set differs from requested targets (missing: {sorted(missing)}, unexpected: {sorted(unexpected)})")
    results = {}
    with ZipFile(staged_jar) as archive:
        for binary, (binary_digest, count, phases) in cases.items():
            target = expected_binaries[binary]
            filename = filenames[target]
            matches = [name for name in archive.namelist() if name.startswith("META-INF/native-obfuscator/")
                       and name.count("/") == 4 and name.endswith(f"/{target}/{filename}")]
            require(len(matches) == 1, f"Expected one native binary for {target}")
            with archive.open(matches[0]) as stream:
                require(sha256(stream) == binary_digest, f"Analyzed binary for {target} does not match staged JAR")
            edges = expected[target]
            sections = {section for edge in edges for section in edge}
            helper_sections = {dest for _, dest in edges}
            utility_map = final.get("analysis", {}).get("utilitySections")
            utilities = set((utility_map or {}).values())
            require(sections.isdisjoint(utilities), f"Utility section overlaps a helper for {target}")
            candidates = sections | utilities
            destinations = candidates if utility_map is not None else helper_sections
            require(count == len(candidates), f"Section count differs from verified graph for {target}")
            summary = {}
            addresses = None
            for phase, rows in phases.items():
                require(rows.keys() == candidates, f"Missing or unexpected helper entries for {target} {phase}")
                phase_addresses = {section: row.address for section, row in rows.items()}
                require(len(set(phase_addresses.values())) == len(candidates)
                        and (addresses is None or phase_addresses == addresses), f"Invalid section addresses for {target} {phase}")
                addresses = phase_addresses
                require(all(dest in destinations for row in rows.values() for dest in row.calls),
                        f"Unexpected call target for {target} {phase}")
                observed = {(section, dest) for section in sections for dest in rows[section].calls
                            if dest in helper_sections}
                decompiled_edges = {edge for edge in edges if rows[edge[0]].decompiled}
                missing = edges - observed
                summary[phase] = {
                    "entriesDiscovered": sum(rows[section].found for section in sections),
                    "functionsDecompiled": sum(rows[section].decompiled for section in sections),
                    "exactEdgesRecovered": len(observed & edges),
                    "verifiedEdgesFromDecompiledSources": len(decompiled_edges),
                    "missingEdges": sorted(missing),
                    "missingEdgesByCause": missing_edges_by_cause(missing, rows),
                    "otherHelperEdges": sorted(observed - edges),
                }
            results[target] = {"sha256": binary_digest, "visibleSections": count,
                               "verifiedEdges": len(edges), "phases": summary}
    return {"stagedSha256": digest, "targets": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("staged_jar", type=Path)
    parser.add_argument("verification_log", type=Path)
    parser.add_argument("ghidra_log", type=Path)
    parser.add_argument("--target", action="append", help="Score only this verified target. Repeat for multiple targets.")
    args = parser.parse_args()
    try:
        report = score(args.staged_jar, args.verification_log, args.ghidra_log, args.target)
    except (BadZipFile, KeyError, OSError, TypeError, ValueError) as failure:
        parser.exit(1, f"{parser.prog}: {failure}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
