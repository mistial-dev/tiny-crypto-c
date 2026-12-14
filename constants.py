# SPDX-License-Identifier: GPL-2.0-or-later
"""Read constant values as data, without importing code from the library checkout."""
import ast
from collections import defaultdict


def constants(library, language):
    source = library / "bindings/python/tiny_crypto_constants.py"
    groups = defaultdict(list)
    for node in ast.parse(source.read_text()).body:
        if not isinstance(node, ast.ClassDef):
            continue
        if node.name not in ("Host", "Native"):
            raise ValueError(node.name)
        for field in node.body:
            if isinstance(field, ast.Assign):
                name = field.targets[0].id
                value = ast.literal_eval(field.value)
                if type(value) is not int:
                    raise ValueError(name)
                groups[node.name].append((name, value))
    if groups.keys() != {"Host", "Native"}:
        raise ValueError("Expected public and host constants")

    labels = {
        "c": "Include the public header for the operation. Host clients include `<tiny_crypto/ffi.h>`.",
        "cpp": "The C++ headers expose C constants with the same spelling. Use the installed header for each operation.",
        "rust": "Import `tiny_crypto_rust::constants` for protocol values. Host examples use the standalone `ffi` module.",
        "python": "Import `Native` and `Host` from `tiny_crypto_constants`. Use the binding's enum members when an operation takes a typed selector.",
        "dotnet": "Import `OpenPhysical.TinyCryptoNet`. Use typed enum members for protocol calls and these constants to inspect wire values and buffer sizes.",
    }
    text = [labels[language], """Choose the namespace that owns the call. Native results and host
status codes have different numbers. For example, an invalid record has native
result −1 and host status 4. Check the result before reading an output buffer.
The constants describe encodings and limits. The build profile determines
which operations are available."""]

    for group in ("Native", "Host"):
        prefix = "TC_" if group == "Native" else "TC_FFI_"
        text.append("## " + ("Protocol and native values" if group == "Native" else "Host ABI"))
        section = None
        for name, value in groups[group]:
            family = name.partition("_")[0]
            if family != section:
                section = family
                text.append(f"### {group} {family}\n\n| Constant | Decimal | Hex |\n| --- | ---: | ---: |")
            symbol = prefix + name
            if language == "rust":
                symbol = "constants::" + name if group == "Native" else "ffi::" + symbol
            elif language == "dotnet":
                symbol = group + "Constants." + "".join(w.title() for w in name.split("_"))
            elif language == "python":
                symbol = group + "." + name
            text[-1] += f"\n| `{symbol}` | {value} | {hex(value)} |"
    return "\n\n".join(text)
