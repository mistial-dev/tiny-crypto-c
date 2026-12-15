# SPDX-License-Identifier: GPL-2.0-or-later
"""Compile and execute the native guide programs against an installed library."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from lesson import ExampleRun
from native import key_wrap_guide

from catalog import TUTORIALS, TUTORIAL_SECTIONS

library, prefix = (Path(arg).resolve() for arg in sys.argv[1:])
for lang, compiler, standard in [('c', 'cc', 'c99'), ('cpp', 'c++', 'c++11')]:
    results = ExampleRun(lang)
    tutorials = (*TUTORIALS, *TUTORIAL_SECTIONS, "examples", "credential-validation", "x509-store", "tlv", "piv-sm", "twic-ccl", "twic-barcode", "piv-card")
    if lang == "c":
        tutorials += ("md5", "osdp-sc", "gzip")
    for topic in (*tutorials, 'der', 'twic', 'crc', 'aes-kw', 'scp', 'x509-crypto', 'an10922'):
        path = Path(f'guides/{lang}/{topic}.md')
        if not path.exists():
            path = library / 'docs' / (topic + '.md')
        text = key_wrap_guide(library) if lang == 'c' and topic == 'aes-kw' else path.read_text()
        programs = re.findall(r'^```' + lang + r'\n(.*?)^```', text, re.S | re.M)
        if not programs or (topic in (*tutorials, 'aes-kw', 'der', 'crc', 'twic', 'scp', 'x509-crypto') and
                            not any('int main(' in code for code in programs)):
            raise ValueError(path)
        for i, code in enumerate(programs):
            print(path, i, flush=True)
            with tempfile.TemporaryDirectory() as tmp:
                source = Path(tmp) / ('example.' + lang)
                source.write_text(code)
                exe = Path(tmp) / 'test'
                flags = [compiler, '-std=' + standard, '-I' + str(prefix / 'include'),
                         '-Wall', '-Wextra', '-Wshadow', '-Werror', str(source), '-o', str(exe)]
                if 'int main(' in code:
                    subprocess.run([*flags, prefix / 'lib/libtiny-crypto-c.a'], check=True)
                    results.execute(path, [exe], program=code, cwd=library / 'tests/vectors/twic/synthetic/nexgen')
                else:
                    subprocess.run([*flags, '-c'], check=True)
                    results.compiled_only += 1
    results.finish()
