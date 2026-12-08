#!/usr/bin/env python3
"""
Generate exact pixel-dimension transparent PNG icons (16, 32, 48, 128)
for Lan2FA Browser Extension from assets/logo.svg.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
LOGO_SVG = ROOT / "assets" / "logo.svg"
ICONS_DIR = ROOT / "icons"
SIZES = (16, 32, 48, 128)


def find_chromium_binary() -> str | None:
    candidates = [
        shutil.which("msedge"),
        shutil.which("chrome"),
        shutil.which("chromium"),
        shutil.which("google-chrome"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def render_with_cairosvg(svg_path: Path, out_dir: Path) -> bool:
    try:
        import cairosvg  # type: ignore
    except Exception:
        return False

    svg_bytes = svg_path.read_bytes()
    for size in SIZES:
        out_path = out_dir / f"icon-{size}.png"
        cairosvg.svg2png(
            bytestring=svg_bytes,
            write_to=str(out_path),
            output_width=size,
            output_height=size,
        )
    return True


def render_with_headless_chromium(svg_path: Path, out_dir: Path) -> bool:
    browser = find_chromium_binary()
    if not browser:
        return False

    svg_text = svg_path.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="lan2fa_icons_") as tmp:
        tmp_path = Path(tmp)
        html_path = tmp_path / "render.html"
        raw_png = tmp_path / "logo-512.png"
        html = (
            "<!DOCTYPE html><html><head><meta charset='utf-8'><style>"
            "html,body{margin:0;padding:0;width:512px;height:512px;"
            "background:transparent!important;overflow:hidden;}"
            "svg{display:block;width:512px;height:512px;}"
            "</style></head><body>"
            f"{svg_text}"
            "</body></html>"
        )
        html_path.write_text(html, encoding="utf-8")

        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--default-background-color=00000000",
            "--force-device-scale-factor=1",
            "--window-size=512,512",
            f"--screenshot={raw_png}",
            html_path.as_uri(),
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if res.returncode != 0 or not raw_png.is_file():
            # Fallback to legacy --headless flag for older Chromium builds
            cmd[1] = "--headless"
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            if res.returncode != 0 or not raw_png.is_file():
                return False

        master = Image.open(raw_png).convert("RGBA")
        if master.size != (512, 512):
            master = master.crop((0, 0, min(512, master.width), min(512, master.height)))
            if master.size != (512, 512):
                master = master.resize((512, 512), Image.LANCZOS)

        # Verify transparent corner (alpha == 0)
        if master.getpixel((0, 0))[3] != 0:
            # Strip white matte if browser ignored transparent background flag
            px = master.load()
            for y in range(master.height):
                for x in range(master.width):
                    r, g, b, a = px[x, y]
                    if r >= 252 and g >= 252 and b >= 252:
                        px[x, y] = (0, 0, 0, 0)

        for size in SIZES:
            resized = master.resize((size, size), Image.LANCZOS)
            out_path = out_dir / f"icon-{size}.png"
            resized.save(out_path, format="PNG", optimize=True)
    return True


def verify_icons(out_dir: Path) -> None:
    for size in SIZES:
        path = out_dir / f"icon-{size}.png"
        if not path.is_file():
            raise RuntimeError(f"Missing generated icon: {path}")
        with Image.open(path) as img:
            if img.size != (size, size):
                raise RuntimeError(f"{path.name} has wrong size {img.size}, expected {(size, size)}")
            if img.mode != "RGBA":
                raise RuntimeError(f"{path.name} mode is {img.mode}, expected RGBA")
            corner_alpha = img.getpixel((0, 0))[3]
            print(f"OK {path.relative_to(ROOT)}  {img.width}x{img.height}  mode={img.mode}  corner_alpha={corner_alpha}  bytes={path.stat().st_size}")


def main() -> int:
    if not LOGO_SVG.is_file():
        print(f"ERROR: {LOGO_SVG} not found", file=sys.stderr)
        return 1

    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    ok = render_with_cairosvg(LOGO_SVG, ICONS_DIR) or render_with_headless_chromium(LOGO_SVG, ICONS_DIR)
    if not ok:
        print("ERROR: Neither cairosvg nor headless Chromium/Edge could render logo.svg", file=sys.stderr)
        return 1

    verify_icons(ICONS_DIR)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
