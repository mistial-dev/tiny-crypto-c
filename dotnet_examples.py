# SPDX-License-Identifier: GPL-2.0-or-later
"""Compile every C# guide block as an independent .NET 8 console program."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from lesson import ExampleRun

library = Path(sys.argv[1]).resolve()
native = Path(sys.argv[2]).absolute()
binding = library / "bindings/dotnet/OpenPhysical.TinyCryptoNet.csproj"
sources = sorted(Path("guides/dotnet").glob("*.md"))
sources.append(binding.with_name("README.md"))
# The host ABI guide points to the package README for its C# quick start.
# Compile its blocks when it has them.
sources += [page for page in [library / "docs/ffi.md"] if "\n```csharp\n" in page.read_text()]


def run(*args):
    subprocess.run(args, check=True, cwd=library)


results = ExampleRun("dotnet")
with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    output = work / "app"
    project = work / "Lesson.csproj"
    project.write_text(f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>
  </PropertyGroup>
  <ItemGroup>
    <Compile Include="Program.cs" />
    <ProjectReference Include="{binding}" />
  </ItemGroup>
</Project>
""")
    artifacts = f"-p:ArtifactsPath={work / 'artifacts'}"
    run("dotnet", "restore", project, artifacts)
    output.mkdir()
    shutil.copy2(native, output / native.name)
    for source in sources:
        blocks = re.findall(r"^```csharp\n(.*?)^```", source.read_text(), re.M | re.S)
        if not blocks:
            raise SystemExit(f"{source} needs a runnable C# example")
        for number, block in enumerate(blocks, 1):
            if re.search(r"\bstackalloc\b", block):
                raise SystemExit(f"{source} example {number} needs a managed buffer")
            print(source, number, flush=True)
            (work / "Program.cs").write_text(block)
            run("dotnet", "build", project, artifacts, "--no-restore", "-c", "Release", "-o", output,
                "--nologo", "-v", "quiet")
            results.execute(source, ["dotnet", output / "Lesson.dll"], program=block, cwd=library)
results.finish()
