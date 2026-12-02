"""Read untimed operation digests and timed samples from the benchmark fixtures."""

import re


WORKLOADS = ("step", "per_call", "batched_32")
COMMON_PROBES = ("probe_step", "probe_mix", "probe_batch")
JAVA_PROBES = (*COMMON_PROBES, "probe_conditional", "probe_accumulate", "probe_array_update",
               "probe_monitor_read", "probe_monitor_exception", "probe_excluded")
SAMPLE = re.compile(r"(\w+) (\d+) ([0-9a-f]+)")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_samples(out, err, phase, trials, log, *, lane):
    require("WARNING in native method" not in out + err, f"JNI check warning. See {log}.*")
    if phase == "probe":
        names = JAVA_PROBES if lane == "java" else COMMON_PROBES
    else:
        names = WORKLOADS if phase == "steady" else (phase,)
    values = {name: [] for name in names}
    width = 16 if phase == "probe" else 8
    for line in out.splitlines():
        match = SAMPLE.fullmatch(line)
        require(match and match[1] in values and len(match[3]) == width,
                f"Invalid benchmark output. See {log}.*")
        values[match[1]].append((int(match[2]), match[3]))
    expected = trials if phase == "steady" else 1
    require(all(len(samples) == expected and len({value for _, value in samples}) == 1
                for samples in values.values()), f"Missing samples or inconsistent checksum. See {log}.*")
    checksums = {name: samples[0][1] for name, samples in values.items()}
    if phase == "steady":
        require(checksums["per_call"] == checksums["batched_32"], f"Batched recurrence differs. See {log}.*")
    return checksums, {name: [ns for ns, _ in samples] for name, samples in values.items()}
