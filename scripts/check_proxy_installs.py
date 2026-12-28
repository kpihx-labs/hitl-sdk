#!/usr/bin/env python3
"""Fail if any installed proxy points back into a mutable source tree."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HOME = Path.home()
PYTHON_PROXIES = ("browser-proxy", "desk-proxy", "mail-proxy", "tg-proxy", "tick-proxy", "ts-proxy")
NODE_PROXIES = ("whats-proxy", "link-proxy")
SOURCE_ROOT = Path(os.environ.get("PROXY_SOURCE_ROOT", str(HOME / "Labs" / "Projects" / "Proxies")))

errors: list[str] = []

for name in PYTHON_PROXIES:
    dist_info = HOME / ".local/share/uv/tools" / name / "lib"
    direct_urls = list(dist_info.glob("python*/site-packages/*proxy*.dist-info/direct_url.json"))
    if not direct_urls:
        errors.append(f"{name}: direct_url.json missing")
        continue
    for path in direct_urls:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("dir_info", {}).get("editable"):
            errors.append(f"{name}: editable install ({path})")

for name in NODE_PROXIES:
    link = HOME / ".bun/install/global/node_modules" / name
    if not link.exists():
        errors.append(f"{name}: global install missing")
        continue
    resolved = link.resolve()
    if resolved.is_relative_to(SOURCE_ROOT):
        errors.append(f"{name}: points into source tree ({resolved})")

if errors:
    for err in errors:
        print(f"FAIL {err}")
    raise SystemExit(1)

print(f"OK {len(PYTHON_PROXIES) + len(NODE_PROXIES)} proxies installed non-editable")
