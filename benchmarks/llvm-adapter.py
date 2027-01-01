#!/usr/bin/env python3
"""Build the C comparison workload with a matched LLVM frontend and backend."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile

from tool_environment import tool_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--opt")
    parser.add_argument("--clang-arg", action="append", default=[])
    parser.add_argument("--opt-arg", action="append", default=[])
    parser.add_argument("--plugin", type=Path)
    parser.add_argument("--passes")
    parser.add_argument("--backend-opt", choices=("0", "1", "2", "3"), default="0",
                        help="machine code optimization level, default: 0")
    parser.add_argument("--disable-backend-llvm-passes", action="store_true",
                        help="use backend machine optimization without re-running LLVM passes")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("input", nargs="?")
    parser.add_argument("output", nargs="?")
    args = parser.parse_args()
    environment = tool_environment()
    llvm = (args.opt, args.plugin, args.passes)
    if any(llvm) and not all(llvm):
        parser.error("opt, plugin, and passes must be supplied together")
    if args.opt_arg and not args.opt:
        parser.error("opt-arg requires a plugin and passes")
    backend_flags = [f"-O{args.backend_opt}"]
    if args.disable_backend_llvm_passes:
        backend_flags += ["-Xclang", "-disable-llvm-passes"]
    if args.version:
        print(f"LLVM adapter backend flags {' '.join(backend_flags)}", flush=True)
        with Path(__file__).open("rb") as stream:
            print(f"LLVM adapter SHA-256 {hashlib.file_digest(stream, 'sha256').hexdigest()}", flush=True)
        subprocess.run([args.clang, "--version"], env=environment, check=True)
        if args.opt:
            subprocess.run([args.opt, "--version"], env=environment, check=True)
            with args.plugin.open("rb") as stream:
                print(f"Pass plugin SHA-256 {hashlib.file_digest(stream, 'sha256').hexdigest()}")
        return
    if not args.input or not args.output:
        parser.error("input and output are required for a build")
    with tempfile.TemporaryDirectory(prefix="llvm-benchmark-", dir=Path.cwd()) as work:
        baseline = Path(work) / "baseline.bc"
        subprocess.run([args.clang, "-std=c11", "-O2", *args.clang_arg,
                        "-emit-llvm", "-c", args.input, "-o", baseline], env=environment, check=True)
        backend = baseline
        if args.opt:
            backend = Path(work) / "protected.bc"
            subprocess.run([args.opt, "-verify-each", f"-load-pass-plugin={args.plugin}", *args.opt_arg,
                            f"-passes={args.passes},verify", baseline, "-o", backend], env=environment, check=True)
        subprocess.run([args.clang, *backend_flags, backend, "-o", args.output], env=environment, check=True)


if __name__ == "__main__":
    main()
