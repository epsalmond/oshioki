#!/usr/bin/env python3
"""Generate a self-contained dark-mode HTML gallery for rendered prototypes."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from typing import Any
from urllib.parse import quote

SURFACES = (
    ("approval-window", "Approval Window", "approval-window"),
    ("ledger-mac", "Ledger Window", "ledger-mac"),
    ("browser", "Browser / Phone", "browser/screenshots"),
    ("vm", "VM Evidence", "vm"),
)

HIGHLIGHT_TOKENS = ("sudoedit",)
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
NATURAL_SPLIT = re.compile(r"(\d+)")


def natural_key(text: str) -> tuple[tuple[int, Any], ...]:
    parts: list[tuple[int, Any]] = []
    for chunk in NATURAL_SPLIT.split(text.lower()):
        if not chunk:
            continue
        if chunk.isdigit():
            parts.append((0, int(chunk)))
        else:
            parts.append((1, chunk))
    return tuple(parts)


def read_png_size(path: Path) -> tuple[int, int] | None:
    try:
        with path.open("rb") as handle:
            header = handle.read(24)
    except OSError:
        return None
    if len(header) < 24 or header[:8] != PNG_SIGNATURE or header[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", header[16:24])
    return (width, height)


def git_value(repo: Path, args: list[str], fallback: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return fallback
    value = result.stdout.strip()
    if result.returncode != 0 or not value:
        return fallback
    return value


def url_path(rel_posix: str) -> str:
    return "/".join(quote(part) for part in rel_posix.split("/"))


def is_highlighted(label: str) -> bool:
    lowered = label.lower()
    return any(token in lowered for token in HIGHLIGHT_TOKENS)


def collect_surface_images(out_dir: Path, rel_dir: str) -> list[dict[str, Any]]:
    base = out_dir / rel_dir
    if not base.is_dir():
        return []
    pngs = [p for p in base.rglob("*.png") if p.is_file()]
    pngs.sort(key=lambda p: natural_key(p.relative_to(base).as_posix()))
    items: list[dict[str, Any]] = []
    for png in pngs:
        rel_from_out = png.relative_to(out_dir).as_posix()
        rel_from_surface = png.relative_to(base).as_posix()
        size = read_png_size(png)
        items.append(
            {
                "src": url_path(rel_from_out),
                "label": rel_from_surface,
                "dims": f"{size[0]}×{size[1]}" if size else "",
                "highlight": is_highlighted(rel_from_surface),
            }
        )
    return items


def collect_vm_artifacts(out_dir: Path) -> list[dict[str, str]]:
    vm_dir = out_dir / "vm"
    if not vm_dir.is_dir():
        return []
    artifacts: list[Path] = []
    for path in vm_dir.rglob("*"):
        if not path.is_file():
            continue
        name_lower = path.name.lower()
        if path.suffix.lower() == ".log" or "summary" in name_lower:
            if path.suffix.lower() != ".png":
                artifacts.append(path)
    artifacts.sort(key=lambda p: natural_key(p.relative_to(vm_dir).as_posix()))
    return [
        {
            "href": url_path(p.relative_to(out_dir).as_posix()),
            "label": p.relative_to(vm_dir).as_posix(),
        }
        for p in artifacts
    ]


def build_html(
    out_dir: Path,
    theme: str,
    commit: str,
    branch: str,
    timestamp: str,
) -> tuple[str, dict[str, int]]:
    surface_data: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    all_images: list[dict[str, Any]] = []
    highlight_count = 0

    for surface_id, title, rel_dir in SURFACES:
        images = collect_surface_images(out_dir, rel_dir)
        counts[surface_id] = len(images)
        for img in images:
            img["index"] = len(all_images)
            img["surface"] = title
            if img["highlight"]:
                highlight_count += 1
            all_images.append(img)

        extras: list[dict[str, str]] = []
        if surface_id == "browser":
            approvals = out_dir / "browser/approvals.html"
            if approvals.is_file():
                extras.append(
                    {
                        "href": url_path("browser/approvals.html"),
                        "label": "Open interactive browser/approvals.html",
                    }
                )
        elif surface_id == "vm":
            extras = collect_vm_artifacts(out_dir)

        surface_data.append(
            {
                "id": surface_id,
                "title": title,
                "images": images,
                "extras": extras,
            }
        )

    nav_links = []
    for s in surface_data:
        count = len(s["images"])
        muted = " muted" if count == 0 and not s["extras"] else ""
        nav_links.append(
            f'<a class="nav-pill{muted}" href="#{html.escape(s["id"])}">'
            f'{html.escape(s["title"])} <span class="count">{count}</span></a>'
        )

    filter_controls = ""
    if highlight_count > 0:
        filter_controls = (
            '<div class="filter-group" role="group" aria-label="Filter screenshots">'
            f'<button type="button" class="filter-btn active" data-filter="all">All ({len(all_images)})</button>'
            f'<button type="button" class="filter-btn" data-filter="highlight">sudoedit ({highlight_count})</button>'
            "</div>"
        )

    sections_html: list[str] = []
    for s in surface_data:
        extra_links = ""
        if s["extras"]:
            links = "".join(
                f'<a class="extra-link" href="{html.escape(e["href"])}" target="_blank" rel="noopener">'
                f'{html.escape(e["label"])}</a>'
                for e in s["extras"]
            )
            extra_links = f'<div class="extras">{links}</div>'

        if s["images"]:
            cards = []
            for img in s["images"]:
                hl_class = " highlight" if img["highlight"] else ""
                hl_attr = "1" if img["highlight"] else "0"
                badge = '<span class="badge">sudoedit</span>' if img["highlight"] else ""
                dims = f'<span class="dims">{html.escape(img["dims"])}</span>' if img["dims"] else ""
                cards.append(
                    f'<figure class="card{hl_class}" data-highlight="{hl_attr}">'
                    f'<button type="button" class="thumb-btn" data-index="{img["index"]}" '
                    f'aria-label="Inspect {html.escape(img["label"])}">'
                    f'<img src="{html.escape(img["src"])}" alt="{html.escape(img["label"])}" loading="lazy">'
                    "</button>"
                    "<figcaption>"
                    f'<span class="filename" title="{html.escape(img["label"])}">{html.escape(img["label"])}</span>'
                    f'<span class="card-meta">{badge}{dims}</span>'
                    "</figcaption>"
                    "</figure>"
                )
            body = f'<div class="grid">{"".join(cards)}</div>'
        else:
            body = '<p class="empty">No screenshots rendered for this surface.</p>'

        sections_html.append(
            f'<section id="{html.escape(s["id"])}" class="surface">'
            '<div class="surface-head">'
            f'<h2>{html.escape(s["title"])} <span class="count">{len(s["images"])}</span></h2>'
            f"{extra_links}"
            "</div>"
            f"{body}"
            "</section>"
        )

    lightbox_items = [
        {
            "src": img["src"],
            "label": img["label"],
            "surface": img["surface"],
            "dims": img["dims"],
            "highlight": img["highlight"],
        }
        for img in all_images
    ]
    # Escape "</" so script tags cannot terminate early in HTML.
    items_json = json.dumps(lightbox_items).replace("</", "<\\/")

    document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Oshioki Prototype Gallery · {html.escape(commit)}</title>
<style>
:root {{
  color-scheme: dark;
  --bg: #0d1117;
  --surface: #161b22;
  --surface-2: #1f2630;
  --border: #2d3542;
  --text: #e6edf3;
  --muted: #8b949e;
  --accent: #58a6ff;
  --highlight: #d29922;
  --highlight-bg: rgba(210, 153, 34, 0.14);
  --shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
  --radius: 10px;
}}
* {{ box-sizing: border-box; }}
html {{ scroll-behavior: smooth; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
  line-height: 1.45;
}}
header.top {{
  position: sticky;
  top: 0;
  z-index: 20;
  background: rgba(13, 17, 23, 0.92);
  backdrop-filter: blur(10px);
  border-bottom: 1px solid var(--border);
  padding: 14px 24px;
}}
.top-inner {{
  max-width: 1520px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 10px;
}}
.title-row {{
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
}}
h1 {{
  margin: 0;
  font-size: 1.15rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}}
.meta {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 0.82rem;
  color: var(--muted);
}}
.meta code {{
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 2px 7px;
  color: var(--text);
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  font-size: 0.8rem;
}}
.nav-row {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}}
nav.jump {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}}
.nav-pill {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 11px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
  text-decoration: none;
  font-size: 0.84rem;
}}
.nav-pill:hover {{
  border-color: var(--accent);
  color: #fff;
}}
.nav-pill.muted {{ opacity: 0.55; }}
.count {{
  display: inline-block;
  min-width: 1.4em;
  text-align: center;
  padding: 0 6px;
  border-radius: 999px;
  background: var(--surface-2);
  color: var(--muted);
  font-size: 0.76rem;
  font-variant-numeric: tabular-nums;
}}
.filter-group {{
  display: inline-flex;
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
}}
.filter-btn {{
  appearance: none;
  border: 0;
  background: var(--surface);
  color: var(--muted);
  padding: 5px 12px;
  font: inherit;
  font-size: 0.82rem;
  cursor: pointer;
}}
.filter-btn + .filter-btn {{ border-left: 1px solid var(--border); }}
.filter-btn.active {{
  background: var(--surface-2);
  color: var(--text);
  font-weight: 600;
}}
main {{
  max-width: 1520px;
  margin: 0 auto;
  padding: 24px;
  display: flex;
  flex-direction: column;
  gap: 36px;
}}
section.surface {{ scroll-margin-top: 112px; }}
.surface-head {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 14px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--border);
}}
h2 {{
  margin: 0;
  font-size: 1.05rem;
  font-weight: 600;
  display: inline-flex;
  align-items: center;
  gap: 8px;
}}
.extras {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}}
.extra-link {{
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--accent);
  text-decoration: none;
  font-size: 0.82rem;
}}
.extra-link:hover {{ border-color: var(--accent); }}
.grid {{
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(310px, 1fr));
  gap: 16px;
}}
.card {{
  margin: 0;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
  display: flex;
  flex-direction: column;
  transition: border-color 0.14s ease, transform 0.14s ease;
}}
.card:hover {{
  border-color: var(--accent);
  transform: translateY(-1px);
}}
.card.highlight {{
  border-color: var(--highlight);
  box-shadow: 0 0 0 1px rgba(210, 153, 34, 0.25);
}}
.card.hidden {{ display: none; }}
.thumb-btn {{
  appearance: none;
  border: 0;
  margin: 0;
  padding: 12px;
  background: #090c10;
  cursor: zoom-in;
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: 220px;
  max-height: 360px;
  overflow: hidden;
}}
.thumb-btn img {{
  display: block;
  max-width: 100%;
  max-height: 336px;
  width: auto;
  height: auto;
  object-fit: contain;
  border-radius: 4px;
}}
figcaption {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 9px 12px;
  border-top: 1px solid var(--border);
  font-size: 0.8rem;
}}
.filename {{
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  color: var(--text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}}
.card-meta {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}}
.badge {{
  padding: 1px 6px;
  border-radius: 999px;
  border: 1px solid rgba(210, 153, 34, 0.55);
  background: var(--highlight-bg);
  color: #f2cc60;
  font-size: 0.72rem;
  font-weight: 600;
}}
.dims {{
  color: var(--muted);
  font-variant-numeric: tabular-nums;
  font-size: 0.74rem;
}}
.empty {{
  margin: 0;
  padding: 16px;
  border: 1px dashed var(--border);
  border-radius: var(--radius);
  color: var(--muted);
  font-size: 0.88rem;
}}
dialog#lightbox {{
  max-width: 96vw;
  max-height: 96vh;
  width: auto;
  padding: 0;
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--surface);
  color: var(--text);
  box-shadow: var(--shadow);
}}
dialog#lightbox::backdrop {{
  background: rgba(1, 4, 9, 0.82);
  backdrop-filter: blur(4px);
}}
.lb-shell {{
  display: flex;
  flex-direction: column;
  max-height: 94vh;
}}
.lb-bar {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--border);
  background: var(--surface-2);
}}
.lb-caption {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: 0.85rem;
}}
.lb-caption code {{
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  color: var(--text);
}}
.lb-actions {{
  display: flex;
  align-items: center;
  gap: 6px;
}}
.lb-btn {{
  appearance: none;
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--surface);
  color: var(--text);
  padding: 4px 10px;
  font: inherit;
  font-size: 0.82rem;
  text-decoration: none;
  cursor: pointer;
}}
.lb-btn:hover {{ border-color: var(--accent); }}
.lb-stage {{
  overflow: auto;
  padding: 16px;
  background: #090c10;
  display: flex;
  align-items: center;
  justify-content: center;
}}
.lb-stage img {{
  display: block;
  max-width: 90vw;
  max-height: 80vh;
  width: auto;
  height: auto;
  cursor: zoom-in;
}}
.lb-stage.actual img {{
  max-width: none;
  max-height: none;
  cursor: zoom-out;
}}
</style>
</head>
<body>
<header class="top">
  <div class="top-inner">
    <div class="title-row">
      <h1>Oshioki Prototype Review Gallery</h1>
      <div class="meta">
        <span>Commit <code>{html.escape(commit)}</code></span>
        <span>Ref <code>{html.escape(branch)}</code></span>
        <span>Theme <code>{html.escape(theme)}</code></span>
        <span>Generated <code>{html.escape(timestamp)}</code></span>
        <span>Images <code>{len(all_images)}</code></span>
      </div>
    </div>
    <div class="nav-row">
      <nav class="jump" aria-label="Surfaces">{"".join(nav_links)}</nav>
      {filter_controls}
    </div>
  </div>
</header>
<main>
{"".join(sections_html)}
</main>
<dialog id="lightbox" aria-label="Screenshot viewer">
  <div class="lb-shell">
    <div class="lb-bar">
      <div class="lb-caption">
        <span id="lb-surface" class="count"></span>
        <code id="lb-label"></code>
        <span id="lb-dims" class="dims"></span>
        <span id="lb-pos" class="dims"></span>
      </div>
      <div class="lb-actions">
        <button type="button" class="lb-btn" id="lb-prev" aria-label="Previous">← Prev</button>
        <button type="button" class="lb-btn" id="lb-next" aria-label="Next">Next →</button>
        <button type="button" class="lb-btn" id="lb-zoom">1:1</button>
        <a class="lb-btn" id="lb-raw" target="_blank" rel="noopener">Raw PNG</a>
        <button type="button" class="lb-btn" id="lb-close" aria-label="Close">Close</button>
      </div>
    </div>
    <div class="lb-stage" id="lb-stage">
      <img id="lb-img" alt="">
    </div>
  </div>
</dialog>
<script>
const ITEMS = {items_json};
const dialog = document.getElementById("lightbox");
const lbImg = document.getElementById("lb-img");
const lbStage = document.getElementById("lb-stage");
const lbSurface = document.getElementById("lb-surface");
const lbLabel = document.getElementById("lb-label");
const lbDims = document.getElementById("lb-dims");
const lbPos = document.getElementById("lb-pos");
const lbRaw = document.getElementById("lb-raw");
let current = 0;

function visibleIndices() {{
  return Array.from(document.querySelectorAll(".card:not(.hidden) .thumb-btn"))
    .map(btn => Number(btn.dataset.index));
}}

function show(index) {{
  const item = ITEMS[index];
  if (!item) return;
  current = index;
  lbStage.classList.remove("actual");
  lbImg.src = item.src;
  lbImg.alt = item.label;
  lbSurface.textContent = item.surface;
  lbLabel.textContent = item.label;
  lbDims.textContent = item.dims;
  const visible = visibleIndices();
  const pos = visible.indexOf(index);
  lbPos.textContent = pos >= 0 ? `${{pos + 1}} / ${{visible.length}}` : `${{index + 1}} / ${{ITEMS.length}}`;
  lbRaw.href = item.src;
  if (!dialog.open) dialog.showModal();
}}

function step(delta) {{
  const visible = visibleIndices();
  if (!visible.length) return;
  const pos = visible.indexOf(current);
  const next = pos < 0 ? 0 : (pos + delta + visible.length) % visible.length;
  show(visible[next]);
}}

document.querySelectorAll(".thumb-btn").forEach(btn => {{
  btn.addEventListener("click", () => show(Number(btn.dataset.index)));
}});
document.getElementById("lb-prev").addEventListener("click", () => step(-1));
document.getElementById("lb-next").addEventListener("click", () => step(1));
document.getElementById("lb-zoom").addEventListener("click", () => lbStage.classList.toggle("actual"));
lbImg.addEventListener("click", () => lbStage.classList.toggle("actual"));
document.getElementById("lb-close").addEventListener("click", () => dialog.close());
dialog.addEventListener("click", event => {{
  if (event.target === dialog) dialog.close();
}});
document.addEventListener("keydown", event => {{
  if (!dialog.open) return;
  if (event.key === "ArrowLeft") {{ event.preventDefault(); step(-1); }}
  else if (event.key === "ArrowRight") {{ event.preventDefault(); step(1); }}
}});
document.querySelectorAll(".filter-btn").forEach(btn => {{
  btn.addEventListener("click", () => {{
    const mode = btn.dataset.filter;
    document.querySelectorAll(".filter-btn").forEach(b => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".card").forEach(card => {{
      const hide = mode === "highlight" && card.dataset.highlight !== "1";
      card.classList.toggle("hidden", hide);
    }});
  }});
}});
</script>
</body>
</html>
"""
    return document, counts


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out_dir", type=Path, help="Rendered prototype output directory")
    parser.add_argument(
        "--theme",
        choices=("dark", "light", "both"),
        default="dark",
        help="Theme label recorded in the gallery header (default: dark)",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository checkout used for git metadata",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    out_dir = args.out_dir
    if not out_dir.is_dir():
        print(
            f"render-prototype-gallery: output directory does not exist: {out_dir}",
            file=sys.stderr,
        )
        return 1
    commit = git_value(args.repo, ["rev-parse", "--short", "HEAD"], "unknown")
    branch = git_value(args.repo, ["rev-parse", "--abbrev-ref", "HEAD"], "unknown")
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    document, counts = build_html(out_dir, args.theme, commit, branch, timestamp)
    index_path = out_dir / "index.html"
    index_path.write_text(document, encoding="utf-8")
    total = sum(counts.values())
    summary = ", ".join(f"{name}={count}" for name, count in counts.items())
    print(f"Wrote {index_path} ({total} PNGs: {summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
