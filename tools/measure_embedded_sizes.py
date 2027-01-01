#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Link small programs for RP2350 and STM32WB55 and report their memory use.

Each case in tools/embedded_size_cases.py compiles the library for its feature
selection and links one image with section garbage collection. The image holds
tools/embedded_sizes/startup.c, the program, the library functions it reaches
and the newlib-nano and libgcc routines they call.

flash       allocated sections stored in the image (code, constants, .data)
constants   .rodata of the program's own file: keys, messages, certificates
static RAM  allocated RAM sections, including the program's static workspaces
stack       deepest stack use of one run under QEMU (--run)

These are link-time sizes and emulator stack watermarks. A QEMU run says
nothing about timing or hardware."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from benchmark_report import run as run_tool, sections_from_objdump
import embedded_size_cases
import feature_registry
import resource_tolerance
import select_sources

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/flipper"))
from check_sources import FLAGS as FLIPPER_FLAGS  # noqa: E402

SUPPORT = ROOT / "tools/embedded_sizes"
# Stack painting and reporting, shared with tests/rust/check_probe_stack.py.
HARNESS = ROOT / "tests/rust/stack"
DOC = ROOT / "docs/embedded-sizes.md"
COMMON = ["-Os", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Wshadow"]
CORTEX = {"harness": "start.S", "entry": "reset"}
# RP2350 Arm flags follow the Pico SDK Cortex-M33 toolchain file as recorded in
# tools/benchmark_report.py, the STM32WB55 flags are those of
# tests/flipper/check_sources.py, and the Hazard3 -march is the Pico SDK's
# RP2350 choice for compilers without the Zc* extensions. QEMU's rv32 CPU
# leaves Zbkb off unless asked.
TARGETS = {
    "rp2350-arm": CORTEX | {
        "label": "RP2350, Cortex-M33", "compiler": "cc",
        "flags": ["-std=c99", "-mcpu=cortex-m33", "-mthumb", "-march=armv8-m.main+fp+dsp",
                  "-mfloat-abi=softfp", "-mcmse"],
        "origins": {"FLASH_ORIGIN": 0x10000000, "RAM_ORIGIN": 0x38000000},
        "qemu": ["qemu-system-arm", "-M", "mps2-an505", "-semihosting-config",
                 "enable=on,target=native", "-serial", "none"],
    },
    "stm32wb55": CORTEX | {
        "label": "STM32WB55 (Flipper Zero), Cortex-M4F", "compiler": "cc",
        "flags": [flag for flag in FLIPPER_FLAGS if flag not in (*COMMON, "-Isrc")],
        "origins": {"FLASH_ORIGIN": 0x00000000, "RAM_ORIGIN": 0x20000000},
        "qemu": ["qemu-system-arm", "-M", "mps2-an386", "-semihosting-config",
                 "enable=on,target=native", "-serial", "none"],
    },
    "rp2350-riscv": {
        "label": "RP2350, Hazard3 RISC-V", "compiler": "riscv_cc",
        "flags": ["-std=c99", "-march=rv32imac_zicsr_zifencei_zba_zbb_zbs_zbkb", "-mabi=ilp32",
                  "-mstrict-align"],
        "harness": "rv32.S", "entry": "_start",
        "origins": {"FLASH_ORIGIN": 0x80000000, "RAM_ORIGIN": 0x80100000},
        "qemu": ["qemu-system-riscv32", "-M", "virt", "-cpu", "rv32,zbkb=true", "-m", "32M",
                 "-bios", "none", "-serial", "stdio"],
    },
}


def run(command):
    """Run a tool in the repository root and return its output. Compiler
    warnings of a successful run are repeated on stderr."""
    output = run_tool(command, cwd=ROOT)
    if "warning:" in output:
        print(output, file=sys.stderr)
    return output


def selection(overrides, profile):
    """Sources and definitions the library's CMake project picks for a case."""
    choices = select_sources.selection("none", [])
    choices.update(overrides)
    if profile:
        choices["TC_RESOURCE_PROFILE"] = profile
    return select_sources.resolve(choices)


def cmake_library(features, target, compiler, build, profile, jobs):
    """Cross build and install the library with the -D features options, as a
    consumer does. Returns the static library and its include directory."""
    prefix = build / "prefix"
    options = [*features, "-DTINY_CRYPTO_BUILD_TESTS=OFF",
               "-DTINY_CRYPTO_BUILD_SPLIT_SECTIONS=ON", "-DCMAKE_BUILD_TYPE=MinSizeRel",
               "-DCMAKE_SYSTEM_NAME=Generic", "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
               f"-DCMAKE_C_COMPILER={compiler}", f"-DCMAKE_INSTALL_PREFIX={prefix}",
               "-DCMAKE_INSTALL_LIBDIR=lib",
               "-DCMAKE_C_FLAGS=" + " ".join(flag for flag in target["flags"]
                                              if not flag.startswith(("-std=", "-W")))]
    if profile:
        options.append(f"-DTINY_CRYPTO_RESOURCE_PROFILE={profile}")
    run(["cmake", "-S", ROOT, "-B", build / "library", *options])
    run(["cmake", "--build", build / "library", "--parallel", str(jobs)])
    run(["cmake", "--install", build / "library"])
    return prefix / "lib/libtiny-crypto-c.a", prefix / "include"


def memory(sections, ram_origin):
    """(flash, static RAM) bytes of the sections objdump -h reports."""
    allocated = [item for item in sections if "ALLOC" in item["flags"]]
    flash = sum(item["size"] for item in allocated if "LOAD" in item["flags"])
    ram = sum(item["size"] for item in allocated if item["vma"] >= ram_origin)
    return flash, ram


def image_sections(compiler, image):
    return sections_from_objdump(run([compiler[:-len("gcc")] + "objdump", "-h", image]))


def link(target, compiler, build, objects, entry, watermark=False):
    """Link entry (a source or object) with objects and the startup code. With
    watermark, add the QEMU harness. Returns the image path."""
    startup = [SUPPORT / "startup.c"]
    options = ["-fno-tree-loop-distribute-patterns", "-I" + str(ROOT / "src")]
    name = "image.elf"
    if watermark:
        startup.append(HARNESS / target["harness"])
        options += ["-DTC_WATERMARK", "-DTC_PROBE=tc_size_entry"]
        name = "image-qemu.elf"
    image = build / name
    libc = run([compiler, *target["flags"], "--print-file-name=libc_nano.a"]).strip()
    run([compiler, *target["flags"], *COMMON, *options, "-nostdlib", "-Wl,--gc-sections",
         "-Wl,--no-warn-rwx-segments", f"-Wl,-e,{target['entry']}",
         *(f"-Wl,--defsym,{key}={value}" for key, value in target["origins"].items()),
         "-T", SUPPORT / "memory.ld", *startup, entry, *objects, "-Wl,--start-group",
         "-lc_nano" if Path(libc).is_absolute() else "-lc", "-lgcc", "-Wl,--end-group",
         "-o", image])
    return image


def stack_watermark(target, image):
    command = [*target["qemu"], "-nic", "none", "-display", "none", "-monitor", "none",
               "-kernel", image]
    result = subprocess.run([str(item) for item in command], text=True, capture_output=True,
                            timeout=60)
    depths = re.findall(r"^([0-9a-f]{4,5})$", result.stdout + result.stderr, re.MULTILINE)
    if result.returncode or len(depths) != 1:
        raise SystemExit(f"{image}: QEMU exit {result.returncode} "
                         f"(1 is a wrong answer, 3 a fault)\n{result.stdout}{result.stderr}")
    return int(depths[0], 16)


def measure(name, target, compiler, build, profile, emulate, jobs):
    """Build, link and optionally run one case. Returns its report row."""
    case = embedded_size_cases.CASES[name]
    build.mkdir(parents=True, exist_ok=True)
    libraries, includes, sources, defines = [], [ROOT / "src"], [], {}
    if case.selection is None:
        features = ([f"-DTINY_CRYPTO_TARGET={case.target}"] if case.target else
                    [feature_registry.cmake_definition(macro, value)
                     for macro, value in case.definitions.items()])
        library, include = cmake_library(features, target, compiler, build, profile, jobs)
        libraries, includes = [library], [include]
    else:
        selected, defines = selection(case.selection, profile)
        sources = [ROOT / item for item in selected]
    includes += [ROOT / "examples", ROOT / "ports/flipper/template", ROOT / "ports/flipper"]
    flags = [*target["flags"], *COMMON, *(f"-I{item}" for item in includes)]
    flags += [f"-D{macro}={value}" for macro, value in sorted(defines.items())]
    entry = build / "main.c"
    entry.write_text(case.program())

    def compile_source(source, *options):
        obj = build / (Path(source).stem + ".o")
        run([compiler, *flags, *options, "-c", source, "-o", obj])
        return obj

    with ThreadPoolExecutor(jobs) as pool:
        objects = list(pool.map(compile_source, [*sources, *(ROOT / item for item in
                                                             case.sources)]))
    # A borrowed program may leave a shared template variable unused.
    main_object = compile_source(entry, "-Wno-error")
    objects += libraries
    image = link(target, compiler, build, objects, main_object)
    flash, ram = memory(image_sections(compiler, image), target["origins"]["RAM_ORIGIN"])
    constants = sum(item["size"] for item in image_sections(compiler, main_object)
                    if item["name"].startswith((".rodata", ".srodata")))
    row = {"case": name, "label": case.label, "flash": flash, "input_data": constants,
           "static_ram": ram, "stack": None, "verified": False,
           "linked_only": not case.runnable}
    if emulate and case.runnable:
        watermarked = link(target, compiler, build, objects, main_object, watermark=True)
        row["stack"] = stack_watermark(target, watermarked)
        row["verified"] = True
    return row


def markdown_table(header, rows):
    """A GFM table padded as mdformat writes it. The first column is aligned
    left and the others right."""
    widths = [max(len(row[column]) for row in (header, *rows)) for column in range(len(header))]

    def line(cells):
        padded = [cells[0].ljust(widths[0]),
                  *(cell.rjust(width) for cell, width in zip(cells[1:], widths[1:]))]
        return "| " + " | ".join(padded) + " |"

    rule = ["-" * widths[0], *("-" * (width - 1) + ":" for width in widths[1:])]
    return "\n".join([line(header), "| " + " | ".join(rule) + " |",
                      *(line(row) for row in rows)])


def table(report):
    """Markdown section of one target's results."""
    rows = []
    for row in report["rows"]:
        if row["linked_only"]:
            ram, stack = "-", "-"
        else:
            ram = f"{row['static_ram']:,}"
            stack = "-" if row["stack"] is None else f"{row['stack']:,}"
        rows.append([row["label"], f"{row['flash']:,}", f"{row['input_data']:,}", ram, stack])
    flags = " ".join(flag for flag in report["flags"] if flag.startswith(("-std", "-m")))
    header = ["Program", "Flash", "Program constants", "Static RAM", "Stack"]
    return "\n".join([f"### {report['label']}", "", f"`{report['compiler']}`", "",
                      f"`{flags} -Os`", "", markdown_table(header, rows)]) + "\n"


def update_document(path, name, text):
    """Replace one target's table between its markers."""
    contents = path.read_text()
    begin, end = f"<!-- sizes:{name} -->", f"<!-- /sizes:{name} -->"
    pattern = re.escape(begin) + ".*?" + re.escape(end)
    if not re.search(pattern, contents, re.DOTALL):
        raise SystemExit(f"{path}: missing {begin} markers")
    path.write_text(re.sub(pattern, lambda _: f"{begin}\n\n{text}\n{end}", contents,
                           flags=re.DOTALL))


def documented_rows(contents, name):
    """{program: figures} of one target's table. An unmeasured figure is None."""
    begin, end = f"<!-- sizes:{name} -->", f"<!-- /sizes:{name} -->"
    section = re.search(re.escape(begin) + "(.*?)" + re.escape(end), contents, re.DOTALL)
    if not section:
        raise SystemExit(f"missing {begin} markers")
    rows = {}
    for line in section.group(1).splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 5 or cells[0] == "Program" or cells[0].startswith("-"):
            continue
        rows[cells[0]] = [None if cell == "-" else int(cell.replace(",", ""))
                          for cell in cells[1:]]
    return rows


def documented_compiler(contents, name):
    begin, end = f"<!-- sizes:{name} -->", f"<!-- /sizes:{name} -->"
    section = re.search(re.escape(begin) + "(.*?)" + re.escape(end), contents, re.DOTALL)
    if not section:
        raise SystemExit(f"missing {begin} markers")
    compiler = re.search(r"^`([^`\n]+)`$", section.group(1), re.MULTILINE)
    if not compiler:
        raise SystemExit(f"{name}: missing documented compiler")
    return compiler.group(1)


def differences(contents, name, report, *, compare_values=True):
    """Lines describing where a measured report departs from the document. A
    stack figure that this run did not measure is skipped."""
    documented = documented_rows(contents, name)
    found = []
    for row in report["rows"]:
        figures = documented.pop(row["label"], None)
        if figures is None:
            found.append(f"{name}: {row['label']}: missing from the document")
            continue
        measured = [row["flash"], row["input_data"],
                    None if row["linked_only"] else row["static_ram"], row["stack"]]
        if not compare_values:
            continue
        for column, documented_value, value in zip(
                ("flash", "constants", "static RAM", "stack"), figures, measured):
            if value is None:
                continue
            if documented_value is None or not resource_tolerance.close(
                    documented_value, value, resource_tolerance.TOLERANCE_BYTES):
                found.append(f"{name}: {row['label']}: {column} is {value}, "
                             f"documented {documented_value}")
    found += [f"{name}: {label}: documented and not measured" for label in documented]
    return found


def budget_differences(reports, budgets):
    """Check executable limits independently of the compiler and size guide."""
    found = []
    targets = dict(budgets["targets"])
    for name, report in reports.items():
        limits = targets.pop(name, None)
        if limits is None:
            found.append(f"{name}: missing resource budget")
            continue
        limits = dict(limits)
        for row in report["rows"]:
            case = row["case"]
            ceiling = limits.pop(case, None)
            if ceiling is None:
                found.append(f"{name}/{case}: missing resource budget")
                continue
            for metric in ("flash", "static_ram", "stack"):
                if row["linked_only"] and metric != "flash":
                    continue
                value = row[metric]
                limit = ceiling.get(metric)
                if value is None or limit is None:
                    found.append(f"{name}/{case}: missing {metric} measurement or budget")
                elif value > limit:
                    found.append(f"{name}/{case}: {metric} is {value}, budget {limit}")
        found.extend(f"{name}/{case}: budgeted and not measured" for case in limits)
    found.extend(f"{name}: budgeted and not measured" for name in targets)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", action="append", choices=TARGETS,
                        help="repeat to pick several (default: rp2350-arm and stm32wb55)")
    parser.add_argument("--case", action="append", choices=embedded_size_cases.CASES,
                        help="repeat to pick several (default: all)")
    parser.add_argument("--cc", default="arm-none-eabi-gcc", help="Arm GCC")
    parser.add_argument("--riscv-cc", default="riscv32-pico-elf-gcc", help="RISC-V GCC")
    parser.add_argument("--resource-profile", choices=("micro", "mini", "desktop"),
                        help="TINY_CRYPTO_RESOURCE_PROFILE (default: unset)")
    parser.add_argument("-j", "--jobs", type=int, default=2, help="compilers run at once")
    parser.add_argument("--run", action="store_true",
                        help="run each program under QEMU, check its answer and measure stack")
    parser.add_argument("--build-dir", type=Path, help="keep images and objects here")
    parser.add_argument("--json", type=Path, help="write the results as JSON")
    parser.add_argument("--update-doc", action="store_true",
                        help="rewrite the tables in docs/embedded-sizes.md")
    parser.add_argument("--check", action="store_true",
                        help="fail when the tables in docs/embedded-sizes.md are out of date")
    parser.add_argument("--budget", type=Path,
                        help="check independent per-program flash, RAM and stack ceilings")
    args = parser.parse_args()
    if args.check and (args.case or args.resource_profile):
        parser.error("--check needs every case and the default profile")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if args.update_doc and (args.case or args.resource_profile or not args.run):
        parser.error("--update-doc needs --run, every case and the default profile")
    if args.budget and (args.case or args.resource_profile or not args.run):
        parser.error("--budget needs --run, every case and the default profile")

    compilers = {"cc": args.cc, "riscv_cc": args.riscv_cc}
    reports = {}
    with tempfile.TemporaryDirectory(prefix="tc-sizes-") as temporary:
        base = (args.build_dir or Path(temporary)).resolve()
        for name in args.target or ["rp2350-arm", "stm32wb55"]:
            target = TARGETS[name]
            compiler = shutil.which(compilers[target["compiler"]])
            if not compiler or not compiler.endswith("gcc"):
                raise SystemExit(f"{name}: GCC not found: {compilers[target['compiler']]}")
            if args.run and not shutil.which(target["qemu"][0]):
                raise SystemExit(f"--run needs {target['qemu'][0]}")
            version = run([compiler, "--version"]).splitlines()[0]
            rows = []
            for case in args.case or embedded_size_cases.CASES:
                print(f"{name}: {case}", file=sys.stderr, flush=True)
                rows.append(measure(case, target, compiler, base / name / case,
                                    args.resource_profile, args.run, args.jobs))
            reports[name] = {"label": target["label"], "compiler": version,
                             "flags": target["flags"], "rows": rows}

    for name, report in reports.items():
        print(table(report))
        if args.update_doc:
            update_document(DOC, name, table(report))
    if args.json:
        args.json.write_text(json.dumps(reports, indent=2) + "\n")
    if args.check:
        # Compiler versions can change sizes without changing the source.
        contents = DOC.read_text()
        found = []
        for name, report in reports.items():
            if f"<!-- sizes:{name} -->" not in contents:
                continue
            same_compiler = documented_compiler(contents, name) == report["compiler"]
            if not same_compiler:
                print(f"{name}: compiler differs from the documented version; "
                      "checking program names only", file=sys.stderr)
            found.extend(differences(contents, name, report, compare_values=same_compiler))
        if found:
            raise SystemExit("\n".join(found))
    if args.budget:
        found = budget_differences(reports, json.loads(args.budget.read_text()))
        if found:
            raise SystemExit("\n".join(found))


if __name__ == "__main__":
    main()
