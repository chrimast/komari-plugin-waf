#!/usr/bin/env python3
"""Build dist/waf-panel.zip and its SHA-256 file."""
import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "waf-panel.zip"
FILES = ["LICENSE", "komari-plugin.json", "script.js"]
FILES += [p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "waf").glob("*.js"))]
FILES += [p.relative_to(ROOT).as_posix() for p in sorted((ROOT / "pages").rglob("*")) if p.is_file()]

OUT.parent.mkdir(exist_ok=True)
with ZipFile(OUT, "w", ZIP_DEFLATED) as z:
    for name in FILES:
        z.write(ROOT / name, name)
digest = hashlib.sha256(OUT.read_bytes()).hexdigest()
(ROOT / "dist" / "waf-panel.zip.sha256").write_text(digest + "  waf-panel.zip\n")
print(OUT, digest)
