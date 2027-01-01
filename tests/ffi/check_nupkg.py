# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check that the NuGet package holds an assembly for every supported .NET version.

The project targets the versions its SDK can build, so packing with an older SDK
produces a valid package that omits the newer ones.
"""
import argparse
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
from zipfile import ZipFile

FRAMEWORKS = ("net8.0", "net9.0", "net10.0", "net11.0")
PACKAGE = "OpenPhysical.TinyCryptoNet"


def problems(path):
    """Return a description of each difference from the expected package."""
    expected = {f"lib/{framework}/{PACKAGE}.{extension}"
                for framework in FRAMEWORKS for extension in ("dll", "xml")}
    with ZipFile(path) as package:
        names = {item.filename for item in package.infolist() if item.file_size}
        manifest = ET.fromstring(package.read(f"{PACKAGE}.nuspec"))
    assemblies = {name for name in names if name.startswith(("lib/", "ref/", "runtimes/"))}
    found = [f"missing {name}" for name in sorted(expected - assemblies)]
    found += [f"unexpected {name}" for name in sorted(assemblies - expected)]
    found += [f"missing {name}" for name in ("LICENSE", "README.md") if name not in names]
    found += [f"unexpected dependency {item.get('id')}" for item in manifest.iter()
              if item.tag.rpartition("}")[2] == "dependency"]
    return found


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    found = problems(parser.parse_args().package)
    if found:
        sys.exit("\n".join(found))
    print(f"{PACKAGE} supports {', '.join(FRAMEWORKS)}")
