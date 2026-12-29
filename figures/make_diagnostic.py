"""Generate publication-grade multi-panel diagnostic figure for order-180 weighing matrices."""
from pathlib import Path
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap
from matplotlib.patches import FancyBboxPatch, Rectangle
import numpy as np
from PIL import Image


def load_mat(path: Path) -> np.ndarray:
    decode = {"-": -1, "0": 0, "+": 1}
    rows = path.read_text().splitlines()
    return np.array([[decode[c] for c in r] for r in rows], dtype=np.int64)


def main():
    root = Path(__file__).resolve().parent.parent
    mat_163 = load_mat(root / "witnesses/strictly_immune/W180_163.mat")
    assert mat_163.shape == (180, 180)
    assert np.array_equal(mat_163 @ mat_163.T, np.eye(180, dtype=np.int64) * 163)

    # Exact partition of all 181 weights w in [0..180]
    perreault_gs = {100, 101, 104, 122, 125, 136, 144, 169}
    nakanoh = {
        91, 94, 98, 106, 107, 110, 113, 115, 121, 126,
        130, 131, 137, 146, 149, 154, 157, 162, 170,
    }
    elem_prod = {99, 108, 116, 117, 128}
    elem_92 = {92}
    held_2k = {148, 160, 164}
    cond_2k2 = {102, 118, 124, 132, 138, 150, 166, 172}
    strictly_immune = {
        93, 95, 96, 97, 103, 105, 109, 111, 112, 114, 119, 120, 123, 127, 129,
        133, 134, 139, 140, 141, 142, 143, 147, 151, 152, 155, 156, 158, 159,
        161, 163, 165, 171, 174,
    }
    still_open = {167, 168, 173, 175, 176, 177}
    primes = {97, 103, 109, 127, 139, 151, 163}

    all_w = set(range(181))
    classical = all_w - (
        perreault_gs | nakanoh | elem_prod | elem_92 | held_2k | cond_2k2 | strictly_immune | still_open
    )
    assert len(classical) == 97
    assert (
        len(classical)
        + len(perreault_gs)
        + len(nakanoh)
        + len(elem_prod)
        + len(elem_92)
        + len(held_2k)
        + len(cond_2k2)
        + len(strictly_immune)
        + len(still_open)
        == 181
    )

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

    # 6 rows x 31 columns covers 0..180 cleanly (Row 0: 0..30, ..., Row 5: 150..180)
    def cat_color(w: int) -> str:
        if w in strictly_immune:
            return c_immune
        if w in cond_2k2:
            return c_cond
        if w in held_2k:
            return c_held
        if w in elem_92:
            return c_elem92
        if w in elem_prod:
            return c_elem
        if w in nakanoh:
            return c_nakanoh
        if w in perreault_gs:
            return c_perreault
        if w in still_open:
            return c_open
        return c_classical

    for w in range(181):
        row = w // 30
        col = w % 30
        if w == 180:
            row = 5
            col = 30
        y = 5.6 - row * 1.05
        fc = cat_color(w)
        edge = ink if w in primes else "white"
        lw = 1.4 if w in primes else 0.7
        ax_a.add_patch(Rectangle((col - 0.44, y), 0.88, 0.82, fc=fc, ec=edge, lw=lw))
        txt_color = "white" if w in (strictly_immune | cond_2k2 | nakanoh | perreault_gs | elem_92 | still_open) else ink
        weight_txt = "bold" if (w in primes or w in {171, 174} or w in still_open) else "normal"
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

    out_path = root / "figures/diagnostic.png"
    tmp_path = root / "figures/_diagnostic_raw.png"
    fig.savefig(tmp_path, dpi=180, facecolor="white")
    plt.close(fig)

    # Convert to clean indexed 8-bit PNG (256 colors) to keep crispness while staying well <= 150 KB
    img = Image.open(tmp_path).convert("RGB")
    quant = img.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
    quant.save(out_path, format="PNG", optimize=True)
    tmp_path.unlink()

    size_bytes = out_path.stat().st_size
    print(f"Wrote {out_path} ({size_bytes} bytes, {size_bytes / 1024:.1f} KB)")
    assert size_bytes <= 150 * 1024, f"diagnostic.png too large: {size_bytes} bytes"


if __name__ == "__main__":
    main()
