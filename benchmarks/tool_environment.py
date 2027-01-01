"""Child environments for benchmark compilers, adapters and measurement tools."""

import os


def tool_environment(parent=None):
    source = os.environ if parent is None else parent
    return {key: value for key, value in source.items() if key.upper() != "NATIVE_OBFUSCATOR_KEY"}
