"""Generate publication-grade multi-panel diagnostic figure for order-180 weighing matrices."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile

_REPO_ROOT_DEFAULT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT_DEFAULT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT_DEFAULT))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap
from matplotlib.patches import FancyBboxPatch, Rectangle
import numpy as np
from PIL import Image

from verification.release_guard import (
    CANONICAL_FIGURE_REL,
    CANONICAL_FIGURE_SHA256,
    MAX_FIGURE_BYTES,
    bind_output_target,
    close_bound_target,
    decode_strict_utf8_lf,
    publish_bytes_atomic,
    python_subprocess_flags,
    read_regular_bytes,
    read_repo_bytes,
    require,
    resolve_safe_path,
    run_guard_selftest,
    split_strict_lines,
    validate_png_bytes,
    verify_release_metadata_and_integrity,
    verify_repo_inventory,
)

W180_163_MAT_REL = "witnesses/strictly_immune/W180_163.mat"

PERREAULT_GS: frozenset[int] = frozenset({100, 101, 104, 122, 125, 136, 144, 169})
NAKANOH: frozenset[int] = frozenset(
    {
        91, 94, 98, 106, 107, 110, 113, 115, 121, 126,
        130, 131, 137, 146, 149, 154, 157, 162, 170,
    }
)
ELEM_PROD: frozenset[int] = frozenset({99, 108, 116, 117, 128})
ELEM_92: frozenset[int] = frozenset({92})
HELD_2K: frozenset[int] = frozenset({148, 160, 164})
COND_2K2: frozenset[int] = frozenset({102, 118, 124, 132, 138, 150, 166, 172})
STRICTLY_IMMUNE: frozenset[int] = frozenset(
    {
        93, 95, 96, 97, 103, 105, 109, 111, 112, 114, 119, 120, 123, 127, 129,
        133, 134, 139, 140, 141, 142, 143, 147, 151, 152, 155, 156, 158, 159,
        161, 163, 165, 171, 174,
    }
)
STILL_OPEN: frozenset[int] = frozenset({167, 168, 173, 175, 176, 177})
PRIMES: frozenset[int] = frozenset({97, 103, 109, 127, 139, 151, 163})


def load_mat_from_bytes(raw: bytes, label: str) -> np.ndarray:
    """Decode a 180x180 ternary .mat file strictly from raw UTF-8 LF bytes."""
    decode = {"-": -1, "0": 0, "+": 1}
    text = decode_strict_utf8_lf(raw, label, allow_crlf=False, require_trailing_lf=True)
    rows = split_strict_lines(text)
    require(len(rows) == 180, f"{label}: expected 180 rows, got {len(rows)}")
    matrix_rows: list[list[int]] = []
    for row_idx, row in enumerate(rows):
        require(len(row) == 180, f"{label}: row {row_idx} length must be 180, got {len(row)}")
        vals: list[int] = []
        for col_idx, ch in enumerate(row):
            if ch not in decode:
                raise ValueError(f"{label}: invalid matrix char {ch!r} at ({row_idx}, {col_idx})")
            vals.append(decode[ch])
        matrix_rows.append(vals)
    return np.array(matrix_rows, dtype=np.int64)


def verify_mat_163(mat_163: np.ndarray) -> None:
    """Verify exact shape, alphabet, and two-sided orthogonality of W(180, 163)."""
    require(mat_163.shape == (180, 180), "W(180, 163) shape must be (180, 180)")
    require(mat_163.dtype == np.int64, "W(180, 163) dtype must be int64")
    target = np.eye(180, dtype=np.int64) * 163
    require(bool(np.array_equal(mat_163 @ mat_163.T, target)), "W(180, 163) W*W^T != 163*I")
    require(bool(np.array_equal(mat_163.T @ mat_163, target)), "W(180, 163) W^T*W != 163*I")


def verify_weight_partition(catalog_sets: dict[str, set[int]] | None = None) -> frozenset[int]:
    """Verify exact disjoint partition of all 181 weights w in [0..180]."""
    all_w = frozenset(range(181))
    non_classical_groups = (
        PERREAULT_GS,
        NAKANOH,
        ELEM_PROD,
        ELEM_92,
        HELD_2K,
        COND_2K2,
        STRICTLY_IMMUNE,
        STILL_OPEN,
    )
    union_non_classical: set[int] = set()
    for group in non_classical_groups:
        require(group.issubset(all_w), "weight group contains value outside [0..180]")
        require(union_non_classical.isdisjoint(group), "overlapping weight classification groups")
        union_non_classical.update(group)

    classical = all_w - union_non_classical
    require(len(classical) == 97, f"expected 97 classical weights, got {len(classical)}")
    require(len(classical) + len(union_non_classical) == 181, "weight partition must total 181")
    require(PRIMES.issubset(STRICTLY_IMMUNE), "prime weight set must be subset of strictly_immune")

    if catalog_sets is not None:
        require(
            catalog_sets["strictly_doubling_immune"] == set(STRICTLY_IMMUNE),
            "catalog strictly_doubling_immune weights mismatch figure partition",
        )
        require(
            catalog_sets["conditional_order90_2k_plus_2"] == set(COND_2K2),
            "catalog conditional weights mismatch figure partition",
        )
        require(
            catalog_sets["elementary_reclassified"] == set(ELEM_92),
            "catalog elementary_reclassified weights mismatch figure partition",
        )
    return classical


def render_diagnostic_png(mat_163: np.ndarray) -> bytes:
    """Render figures/diagnostic.png in memory and return quantized PNG bytes."""
    verify_mat_163(mat_163)
    verify_weight_partition()

    ink = "#142438"
    sub = "#4a5f74"
    c_classical = "#d5dde5"
    c_perreault = "#6c8ebf"
    c_nakanoh = "#3b6ea5"
    c_elem = "#9aa7b4"
    c_elem92 = "#7e6b8f"
    c_held = "#e0b84c"
    c_cond = "#e88d3a"
    c_immune = "#00856f"
    c_open = "#c43e36"

    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "text.color": ink,
            "axes.labelcolor": sub,
            "xtick.color": sub,
            "ytick.color": sub,
            "font.size": 9.5,
        }
    )

    fig = plt.figure(figsize=(11.5, 7.6), facecolor="white")

    # Title block
    fig.text(
        0.04,
        0.945,
        "Order-180 Weighing Matrices W(180, w): Completeness & Verification",
        fontsize=17,
        fontweight="bold",
        color=ink,
    )
    fig.text(
        0.04,
        0.910,
        "42 non-elementary witnesses (34 strictly doubling-immune + 8 conditional order-90 2k+2) | 175/181 weights closed, 6 open",
        fontsize=10.5,
        color=sub,
    )

    # Panel A: Completeness map across all w in [0..180]
    fig.text(
        0.04,
        0.860,
        "A  |  Order-180 Completeness Map Across All Weights w in [0..180] (175/181 Closed)",
        fontsize=11.5,
        fontweight="bold",
        color=ink,
    )
    ax_a = fig.add_axes([0.04, 0.575, 0.92, 0.265])
    ax_a.set_xlim(-0.6, 30.6)
    ax_a.set_ylim(-0.3, 6.9)
    ax_a.axis("off")

    def cat_color(w: int) -> str:
        if w in STRICTLY_IMMUNE:
            return c_immune
        if w in COND_2K2:
            return c_cond
        if w in HELD_2K:
            return c_held
        if w in ELEM_92:
            return c_elem92
        if w in ELEM_PROD:
            return c_elem
        if w in NAKANOH:
            return c_nakanoh
        if w in PERREAULT_GS:
            return c_perreault
        if w in STILL_OPEN:
            return c_open
        return c_classical

    dark_cats = STRICTLY_IMMUNE | COND_2K2 | NAKANOH | PERREAULT_GS | ELEM_92 | STILL_OPEN
    for w in range(181):
        row = w // 30
        col = w % 30
        if w == 180:
            row = 5
            col = 30
        y = 5.6 - row * 1.05
        fc = cat_color(w)
        edge = ink if w in PRIMES else "white"
        lw = 1.4 if w in PRIMES else 0.7
        ax_a.add_patch(Rectangle((col - 0.44, y), 0.88, 0.82, fc=fc, ec=edge, lw=lw))
        txt_color = "white" if w in dark_cats else ink
        weight_txt = "bold" if (w in PRIMES or w in {171, 174} or w in STILL_OPEN) else "normal"
        ax_a.text(col, y + 0.41, str(w), ha="center", va="center", fontsize=6.4, color=txt_color, fontweight=weight_txt)

    # Legend for Panel A (two compact rows)
    legend_items = [
        (c_immune, "Strictly doubling-immune (34; black border = 7 primes)"),
        (c_cond, "Conditional order-90 2k+2 (8)"),
        (c_held, "Held order-90 2k (3)"),
        (c_elem92, "Elem. reclassified W(180,92) (1)"),
        (c_elem, "Elem. products (5)"),
        (c_nakanoh, "nakanoh prior (19)"),
        (c_perreault, "Perreault GS (8)"),
        (c_classical, "Classical (97)"),
        (c_open, "Still open (6)"),
    ]
    positions = [
        (0.04, 0.542), (0.37, 0.542), (0.61, 0.542), (0.76, 0.542),
        (0.04, 0.512), (0.19, 0.512), (0.35, 0.512), (0.50, 0.512), (0.63, 0.512),
    ]
    for (x, y), (color, label) in zip(positions, legend_items):
        fig.add_artist(Rectangle((x, y), 0.013, 0.018, fc=color, ec="#8a99a8", lw=0.4))
        fig.text(x + 0.018, y + 0.002, label, fontsize=8.4, color=ink)

    # Panel B: Heatmap of prime-weight Goethals-Seidel witness W(180, 163)
    fig.text(
        0.04,
        0.460,
        "B  |  Witness W(180, 163) (Prime Weight)",
        fontsize=11.5,
        fontweight="bold",
        color=ink,
    )
    ax_b = fig.add_axes([0.04, 0.082, 0.34, 0.358])
    ax_b.imshow(
        mat_163,
        cmap=ListedColormap(["#1b5286", "#ffffff", "#e5a038"]),
        interpolation="nearest",
        aspect="equal",
    )
    for bdy in (44.5, 89.5, 134.5):
        ax_b.axvline(bdy, color=ink, lw=0.8)
        ax_b.axhline(bdy, color=ink, lw=0.8)
    ax_b.set_xticks([])
    ax_b.set_yticks([])
    for sp in ax_b.spines.values():
        sp.set_edgecolor(ink)
        sp.set_linewidth(0.8)

    # Mini colorbar legend below Panel B
    for idx, (col, lbl) in enumerate([("#1b5286", "-1"), ("#ffffff", "0"), ("#e5a038", "+1")]):
        lx = 0.095 + idx * 0.082
        fig.add_artist(Rectangle((lx, 0.042), 0.015, 0.018, fc=col, ec=sub, lw=0.6))
        fig.text(lx + 0.020, 0.044, lbl, fontsize=8.8, color=ink)
    fig.text(0.055, 0.015, "4x4 Goethals-Seidel blocks on G = C3 x C3 x C5 (45x45 each)", fontsize=8.0, color=sub)

    # Panel C: Verification & Highlights Summary Card
    fig.text(
        0.43,
        0.460,
        "C  |  Headline Weights & Exact C++20 Verification",
        fontsize=11.5,
        fontweight="bold",
        color=ink,
    )
    ax_c = fig.add_axes([0.43, 0.055, 0.53, 0.388])
    ax_c.set_xlim(0, 1)
    ax_c.set_ylim(0, 1)
    ax_c.axis("off")

    card = FancyBboxPatch(
        (0.01, 0.02),
        0.98,
        0.96,
        boxstyle="round,pad=0.02,rounding_size=0.025",
        fc="#f6f8fa",
        ec="#c7d2dc",
        lw=1.1,
    )
    ax_c.add_patch(card)

    sections = [
        ("NON-ELEMENTARY HEADLINE COUNTS", "#00856f", [
            "42 non-elementary witnesses (W(180, 92) reclassified elementary)",
            "34 strictly doubling-immune | 8 conditional order-90 2k+2",
            "7 prime weights: 97, 103, 109, 127, 139, 151, 163",
            "6 OD2-immune weights: 143, 151, 158, 159, 171 (+ 172 cond.)",
            "Top high weights: W(180, 171) and W(180, 174)",
        ]),
        ("INDEPENDENT C++20 EXACT INTEGER VERIFICATION", "#1b5286", [
            "43/43 .mat files verified: W*W^T = w*I and W^T*W = w*I",
            "2,786,400 exact int64_t Gram dot products, 0 errors",
            "43/43 Goethals-Seidel .seq reconstructions match byte-for-byte",
            "SAT cross-check: alternate 4th sequence for W(180, 171) verified",
            "4/4 hostile negative controls rejected on W(180, 163)",
        ]),
        ("FRONTIER STATUS & SCHOLARLY CAVEATS", "#a63d34", [
            "175/181 closed; 6 top weights remain open: 167, 168, 173, 175, 176, 177",
            "Novelty checked vs. Perreault Table 3, nakanoh, AWM, live repos;",
            "pre-2010 unindexed orthogonal-design literature remains a caveat.",
        ]),
    ]

    y_cur = 0.915
    for header, col, bullets in sections:
        ax_c.text(0.045, y_cur, header, fontsize=8.6, fontweight="bold", color=col, va="top")
        y_cur -= 0.055
        for b in bullets:
            ax_c.text(0.06, y_cur, "- " + b, fontsize=8.1, color=ink, va="top")
            y_cur -= 0.050
        y_cur -= 0.030

    raw_buf = io.BytesIO()
    fig.savefig(raw_buf, format="png", dpi=180, facecolor="white")
    plt.close(fig)

    raw_buf.seek(0)
    with Image.open(raw_buf) as raw_img:
        rgb_img = raw_img.convert("RGB")
        quant = rgb_img.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        out_buf = io.BytesIO()
        quant.save(out_buf, format="PNG", optimize=True)
    png_bytes = out_buf.getvalue()
    validate_png_bytes(png_bytes, max_bytes=MAX_FIGURE_BYTES)
    return png_bytes


def run_preflight(
    repo_root: Path,
    *,
    allow_missing_canonical_figure: bool,
) -> tuple[np.ndarray, dict[str, bytes]]:
    """Run semantic verification first, then release metadata and digest checks."""
    allow_missing = frozenset({CANONICAL_FIGURE_REL}) if allow_missing_canonical_figure else frozenset()
    bytes_cache: dict[str, bytes] = {}
    verify_repo_inventory(repo_root, allow_missing_rels=allow_missing)

    # Mathematical and semantic checks FIRST using single-read bytes_cache
    mat_raw = read_repo_bytes(repo_root, W180_163_MAT_REL, bytes_cache, max_bytes=1024 * 1024)
    mat_163 = load_mat_from_bytes(mat_raw, W180_163_MAT_REL)
    verify_mat_163(mat_163)
    verify_weight_partition()

    # Metadata, shipped PNG, SHA256SUMS, and pinned immutable release digests
    catalog_sets = verify_release_metadata_and_integrity(
        repo_root,
        bytes_cache,
        allow_missing_rels=allow_missing,
        check_figure_png=True,
    )
    verify_weight_partition(catalog_sets)
    return mat_163, bytes_cache


def run_selftest(repo_root: Path) -> None:
    """Run isolated self-tests covering guard, rendering, PNG checks, and output safety."""
    run_guard_selftest(repo_root)

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        out_dir = td_path / "external_out"
        cmd = [
            sys.executable,
            *python_subprocess_flags(),
            str(repo_root / "figures" / "make_diagnostic.py"),
            "--repo",
            str(repo_root),
            "--output-dir",
            str(out_dir),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        require(res.returncode == 0, f"external render subprocess failed: {res.stderr.strip()}")
        produced = out_dir / "diagnostic.png"
        png_bytes = read_regular_bytes(produced, max_bytes=MAX_FIGURE_BYTES)
        validate_png_bytes(png_bytes, max_bytes=MAX_FIGURE_BYTES)
        digest = hashlib.sha256(png_bytes).hexdigest()
        require(digest == CANONICAL_FIGURE_SHA256, f"rendered PNG SHA-256 mismatch: {digest}")

        # Negative output target: existing regular sentinel file must stay untouched
        sentinel = td_path / "sentinel.txt"
        sentinel.write_bytes(b"KEEP\n")
        for bad_flag, bad_target in (
            ("--output-dir", str(sentinel)),
            ("-o", str(sentinel)),
            ("--output-dir", str(td_path / ".git")),
            ("--output-dir", str(td_path / ".GIT" / "sub")),
            ("-o", str(repo_root / "README.md")),
            ("-o", str(repo_root / "figures" / "other.png")),
        ):
            bad_cmd = [
                sys.executable,
                *python_subprocess_flags(),
                str(repo_root / "figures" / "make_diagnostic.py"),
                "--repo",
                str(repo_root),
                bad_flag,
                bad_target,
            ]
            bad_res = subprocess.run(bad_cmd, capture_output=True, text=True, check=False)
            require(bad_res.returncode != 0, f"expected failure for {bad_flag} {bad_target!r}")
        require(sentinel.read_bytes() == b"KEEP\n", "sentinel file was modified on rejected input")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify figures/diagnostic.png for order-180 weighing matrices."
    )
    parser.add_argument("--repo", default=None, help="Repository root path (default: parent of figures/).")
    parser.add_argument("--check-only", action="store_true", help="Verify witness math, metadata, and PNG without writing.")
    parser.add_argument("--selftest", action="store_true", help="Run isolated self-test suite without modifying the repo.")
    parser.add_argument("--output-dir", default=None, help="Output directory for diagnostic.png.")
    parser.add_argument("-o", "--output", default=None, help="Output directory or .png file path.")
    args = parser.parse_args(argv)

    mode_count = sum(
        1 for flag in (args.check_only, args.selftest, args.output_dir is not None, args.output is not None) if flag
    )
    require(mode_count <= 1, "choose at most one of --check-only, --selftest, --output-dir, or -o/--output")

    if args.repo is not None:
        repo_root = resolve_safe_path(args.repo, allow_missing_tail=False, expect_dir=True).resolved
    else:
        repo_root = resolve_safe_path(str(_REPO_ROOT_DEFAULT), allow_missing_tail=False, expect_dir=True).resolved

    if args.selftest:
        run_selftest(repo_root)
        print("SELFTEST PASS: make_diagnostic.py checks verified")
        return 0

    if args.check_only:
        run_preflight(repo_root, allow_missing_canonical_figure=False)
        print(f"CHECK PASS: {CANONICAL_FIGURE_REL} verified (SHA-256 {CANONICAL_FIGURE_SHA256})")
        return 0

    # Bind output directory descriptor BEFORE preflight and rendering
    if args.output_dir is not None:
        bound = bind_output_target(
            args.output_dir,
            repo_root,
            mode="dir",
            default_filename="diagnostic.png",
            canonical_rel=CANONICAL_FIGURE_REL,
        )
    elif args.output is not None:
        bound = bind_output_target(
            args.output,
            repo_root,
            mode="file_or_dir",
            default_filename="diagnostic.png",
            canonical_rel=CANONICAL_FIGURE_REL,
        )
    else:
        bound = bind_output_target(
            str(repo_root / CANONICAL_FIGURE_REL),
            repo_root,
            mode="file",
            default_filename="diagnostic.png",
            canonical_rel=CANONICAL_FIGURE_REL,
        )

    try:
        mat_163, _ = run_preflight(repo_root, allow_missing_canonical_figure=bound.is_canonical)
        png_bytes = render_diagnostic_png(mat_163)
        digest = hashlib.sha256(png_bytes).hexdigest()
        require(
            digest == CANONICAL_FIGURE_SHA256,
            f"rendered diagnostic.png SHA-256 mismatch: got {digest}, expected {CANONICAL_FIGURE_SHA256}",
        )
        out_path = publish_bytes_atomic(bound, png_bytes)
    finally:
        close_bound_target(bound)

    size_bytes = len(png_bytes)
    print(f"Wrote {out_path} ({size_bytes} bytes, {size_bytes / 1024:.1f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
