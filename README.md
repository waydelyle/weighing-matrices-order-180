# Order-180 Weighing Matrices W(180, w)

> **Update & Erratum:** All 181 weights `w in [0..180]` at order 180 are now completely closed and formally verified in Lean 4 at [waydelyle/weighing-matrix-180-lean4](https://github.com/waydelyle/weighing-matrix-180-lean4).
> **Retroactive classification note:** Weights `w = 165` and `w = 171` in this archive also follow classically from Wallis (1970) odd-order good matrices plugged into Baumert-Hall orthogonal designs via `W(4tm, t(4m - 1))` at `(t, m) = (15, 3)` and `(9, 5)`.

Explicit Goethals-Seidel generators (`.seq`), full `180 x 180` ternary matrix witnesses (`.mat`), and independent exact C++20 verification for **42 non-elementary** order-180 weighing matrices `W(180, w)` (**34 strictly doubling-immune** and **8 conditional under order-90 Geramita-Seberry `2k + 2` doubling**), closing open gaps in Perreault's December 2026 frontier table (Table 3).

Together with prior classical constructions, Perreault's Goethals-Seidel witnesses, `nakanoh`'s Lean certificates, elementary products, and held doubling cases, **175 of 181** weights `w in [0..180]` at order 180 are closed, while **6 top weights** (`167, 168, 173, 175, 176, 177`) remain open.

![Order-180 Weighing Matrices Completeness and Verification Diagnostic](figures/diagnostic.png)

## Summary of Order-180 Classification

All 181 weights `w in [0..180]` partition cleanly as follows:

| Disposition at Order 180 | Count | Weights |
|---|---:|---|
| **Strictly doubling-immune non-elementary witnesses (this repo)** | **34** | `93, 95, 96, 97, 103, 105, 109, 111, 112, 114, 119, 120, 123, 127, 129, 133, 134, 139, 140, 141, 142, 143, 147, 151, 152, 155, 156, 158, 159, 161, 163, 165, 171, 174` |
| **Conditional order-90 `2k + 2` doubling witnesses (this repo)** | **8** | `102, 118, 124, 132, 138, 150, 166, 172` (`k = (w - 2)/2 in {50, 58, 61, 65, 68, 74, 82, 85}`) |
| **Elementary reclassified witness (segregated, not novel)** | **1** | `92` (provably elementary via Geramita-Seberry 1979 zero-diagonal doubling of `W(6, 5) x W(15, 9) = W(90, 45)`) |
| Held for order-90 `2k` doubling (`W(2, 2) x W(90, k)`) | 3 | `148, 160, 164` (`k in {74, 80, 82}`) |
| Elementary Kronecker products | 5 | `99, 108, 116, 117, 128` |
| Prior `nakanoh` Lean certificates (excluded from novelty) | 19 | `91, 94, 98, 106, 107, 110, 113, 115, 121, 126, 130, 131, 137, 146, 149, 154, 157, 162, 170` |
| Perreault Table 3 Goethals-Seidel witnesses | 8 | `100, 101, 104, 122, 125, 136, 144, 169` |
| Classical constructions (Perreault Table 3) | 97 | `0..90, 135, 145, 153, 178, 179, 180` |
| **Still open (no witness constructed)** | **6** | `167, 168, 173, 175, 176, 177` |
| **Total** | **181** | **175 / 181 closed, 6 open** |

### Key Highlights

1. **42 non-elementary witnesses (34 strictly doubling-immune):**
   - `W(180, 92)` is explicitly reclassified as elementary via Geramita-Seberry (1979) zero-diagonal doubling of `W(6, 5) x W(15, 9) = W(90, 45)` and is segregated in [`witnesses/elementary_reclassified/`](witnesses/elementary_reclassified/) (never counted among novel candidates).
   - **All 7 prime weights** in the witness set are strictly doubling-immune: `97, 103, 109, 127, 139, 151, 163`. Prime weight rules out nontrivial Kronecker products (`180` has no proper divisor `>= w`), direct sums (requiring blocks of size `>= w`), and order-90 doubling (`2k` and `2k + 2` are even).
   - **6 OD2-immune weights:** `143, 151, 158, 159, 171` (all 5 strictly doubling-immune), plus `172` (explicitly classified as conditional on zero-diagonal `W(90, 85)` under `2k + 2` doubling).
   - **Top high-weight witnesses:** `W(180, 171)` (density 95.0%, with an independent SAT-verified alternate fourth sequence in [`witnesses/sat_completion_171.seq`](witnesses/sat_completion_171.seq)) and `W(180, 174)` (density 96.7%).
2. **8 conditional order-90 `2k + 2` doubling candidates:**
   - The 8 even weights `102, 118, 124, 132, 138, 150, 166, 172` correspond to `k = (w - 2)/2 in {50, 58, 61, 65, 68, 74, 82, 85}`. Under Geramita-Seberry (1979) Theorem 4.49, a zero-diagonal `W(90, k)` doubles to `W(180, 2k + 2)`. Because existence/non-existence of zero-diagonal `W(90, k)` for these 8 values is held pending, they are stored separately in [`witnesses/conditional_doubling/`](witnesses/conditional_doubling/) alongside the 3 weights (`148, 160, 164`) held for `2k` doubling.

## Headline Witness Digests (SHA-256)

| Weight `w` | Category | Properties | `.mat` SHA-256 |
|---:|---|---|---|
| `97` | `strictly_doubling_immune` | Prime | `13b53f353e61e8ac0db1d37c328ad9eb137a8e84862594bd78a86cc581faf2a8` |
| `103` | `strictly_doubling_immune` | Prime | `99454b0ab1cfd6a5b247b6332e092884318fd1987b9e5a49bcffba89120cabbb` |
| `109` | `strictly_doubling_immune` | Prime | `ae858357103632923aa1d74127d48f6d01650036317a0df454fddc7cf997daa8` |
| `127` | `strictly_doubling_immune` | Prime | `597f8b23709ae8a627c6ca6b01c02149b649141cb933493a0cd600c1bcc84713` |
| `139` | `strictly_doubling_immune` | Prime | `36a342a2bde92cc76f947154a31e93f22ddfcac71c9e0c128fc702c3258253fc` |
| `151` | `strictly_doubling_immune` | Prime, OD2-immune | `ddc19ab2e7e3d6a24d671d74e76978db988e29cffc10b53e202b079ffd2a653a` |
| `163` | `strictly_doubling_immune` | Prime | `6969c2456430dd557de0257920874e2fbf8e305f8ff7d7e6164e1779b74dbd9b` |
| `171` | `strictly_doubling_immune` | High weight, OD2-immune, SAT cross-checked | `95c8681e3d47c9ed0498eed9a2187b3252f4aee4e45caaf6a092d002917e752d` |
| `174` | `strictly_doubling_immune` | Highest constructed non-elementary weight | `98f843b76c269bd31b2f5a05684899814c80e76b052a2ddcaf7f315dc9029464` |

Complete metadata and SHA-256 digests for all 43 witnesses are recorded in [`catalog/order180_classification.csv`](catalog/order180_classification.csv) and [`SHA256SUMS`](SHA256SUMS).

## Compact Example: Prime Weight W(180, 163)

Every witness uses four ternary functions `A, B, C, D` on the abelian group `G = C_3 x C_3 x C_5` of order `m = 45`, indexed lexicographically by `15x + 5y + z` for `(x, y, z) in Z_3 x Z_3 x Z_5`. In [`witnesses/strictly_immune/W180_163.seq`](witnesses/strictly_immune/W180_163.seq), the header `3 5 163 137` gives `(p, t, w, template_tag)` followed by the four length-45 sequences over `{-1, 0, +1}` encoded as `-`, `0`, `+`:

```text
3 5 163 137
0++--+----+-----++++++----+++--++++-+++-++---
+----++++0++++0+0+++-+-+---+-++0+++--+-+-+-+-
-+--++0-+-+0-+-+-+-00-+--0--+-+-+-00--+-0-+--
-++++-+++--+++---+++0+---0---+--+++0---+0+---
```

The support sizes are `44, 41, 37, 41` (sum `163`) and signed row sums are `0, 9, -9, -1` (sum of squares `163`). Across all 44 nonzero shifts `h in G \ {0}`, the four periodic autocorrelations sum exactly to `0`.

Forming translation blocks `F[i, j] = f(j - i)` and involution `(R)[i, j] = delta(j, -i)`, the `180 x 180` Goethals-Seidel array is:

```text
[  A      B R     C R     D R  ]
[ -B R    A      -D^T R   C^T R ]
[ -C R    D^T R   A      -B^T R ]
[ -D R   -C^T R   B^T R   A    ]
```

Because `G` is abelian, `R^2 = I`, and `R F = F^T R`, off-diagonal Gram blocks cancel identically and `W W^T = W^T W = 163 I_180`.

## Repository Structure

```text
weighing-matrices-order-180/
├── README.md
├── LICENSE
├── .zenodo.json
├── SHA256SUMS
├── catalog/
│   └── order180_classification.csv          # Full table of all 43 witnesses (34 + 8 + 1)
├── witnesses/
│   ├── strictly_immune/                     # 34 .mat + 34 .seq strictly doubling-immune witnesses
│   ├── conditional_doubling/                # 8 .mat + 8 .seq conditional order-90 2k+2 witnesses
│   ├── elementary_reclassified/             # W180_92.mat + W180_92.seq (reclassified elementary)
│   └── sat_completion_171.seq               # Alternate 4th sequence for W(180, 171) via CaDiCaL
├── verification/
│   └── clean_verify.cpp                     # Portable C++20 exact verifier + 4/4 negative controls
├── solver/
│   ├── search.cpp                           # C++20 signed-orbit PAF search engine
│   ├── orbits.py                            # Deterministic automorphism orbit template generator
│   └── sat_verify_171.py                    # CaDiCaL SAT alternate completion script for W(180, 171)
└── figures/
    ├── diagnostic.png                       # Multi-panel completeness, matrix, and verification summary
    └── make_diagnostic.py                   # Script to regenerate figures/diagnostic.png
```

## Independent Verification & Reproduction

### 1. Exact C++20 Orthogonality, Reconstruction, and Negative-Control Suite

Requires only a C++20 compiler (`clang++` or `g++`):

```sh
clang++ -std=c++20 -O3 -Wall -Wextra verification/clean_verify.cpp -o clean_verify
./clean_verify witnesses
rm -f clean_verify
```

This independently verifies:
- All `43 / 43` `.mat` files (`34` strictly doubling-immune, `8` conditional, `1` elementary reclassified): exact `180 x 180` dimensions, strict `{-1, 0, +1}` alphabet, full `W * W^T == w * I_180` AND `W^T * W == w * I_180` across `2,786,400` exact `int64_t` Gram dot products with `0` errors.
- Independent Goethals-Seidel reconstruction from all `43 / 43` `.seq` files (including 45-shift PAF check) matching every `.mat` file byte-for-byte.
- Full 45-shift PAF and `64,800` exact Gram-entry verification of `witnesses/sat_completion_171.seq` (confirming identical rows `A, B, C` and distinct row `D` relative to `W180_171.seq`).
- `4 / 4` hostile negative controls rejected on `witnesses/strictly_immune/W180_163.mat` (flip `0 -> +1`, flip `+1 -> -1`, swap two entries in row 0, and corrupt weight `163 -> 164`).

### 2. Cryptographic Integrity Check

```sh
shasum -a 256 -c SHA256SUMS
```

### 3. Regenerating Orbit Templates and Search Binary

```sh
clang++ -std=c++20 -O3 -Wall -Wextra solver/search.cpp -o search
python3 solver/orbits.py > orbits.txt
```

## Scholarly Credits & Priority Caveats

This dataset builds directly upon prior open-table compilations, formalizations, and classical theory. We explicitly credit:

- **Perreault Table 3** (`mik-tf/weighing-matrices-160`, commit `bf611c29a5`, v1.1, 19 December 2026) for the frontier census of orders 164 through 200 and its 8 Goethals-Seidel witnesses at order 180.
- **`nakanoh`** (`nakanoh/weighing-matrix-196` and `nakanoh/weighing-matrix-200`) for Lean-verified certificates covering orders 196 and 200 and 19 order-180 weights (`91, 94, 98, 106, 107, 110, 113, 115, 121, 126, 130, 131, 137, 146, 149, 154, 157, 162, 170`); all 19 `nakanoh` order-180 weights and all `n = 196 / 200` hits are strictly excluded from novelty claims here.
- **Geramita & Seberry (1979)** (*Orthogonal Designs: Quadratic Forms and Hadamard Matrices*, Marcel Dekker) for the foundational doubling and orthogonal-design theory used to reclassify `W(180, 92)` as elementary and flag the 8 conditional `2k + 2` weights.
- **Harada & Munemasa** for the complete classification and explicit `W(15, 9)` witnesses underlying the `W(6, 5) x W(15, 9)` and `W(12, 11/12) x W(15, 9)` elementary products.
- **Dan Gordon / La Jolla Covering Repository (LJCR)** for combinatorial design reference tables.
- **`adrianmaciasquintero/weighing-matrices` (`arXiv:2610.33976`)** for the 2026 weighing matrix catalog.
- **Atlas of Weighing Matrices (AWM, `cargo.wlu.ca/AWM`)** for long-running public existence tables.

### Explicit Completeness and Priority Caveats

1. **Order 180 is not 100% closed:** 6 top weights (`167, 168, 173, 175, 176, 177`) remain open (`175 / 181` closed). Bounded orbit search gives no non-existence inference for those 6 weights.
2. **Historical literature caveat:** Novelty and non-duplication are verified against Perreault Table 3 (`bf611c29a5`), `nakanoh`'s Lean repositories, `adrianmaciasquintero/weighing-matrices` (`arXiv:2610.33976`), AWM (`cargo.wlu.ca/AWM`), and live online repositories checked on 29 December 2026. Exhaustive historical priority against pre-2010 unindexed orthogonal-design literature remains an explicit scholarly caveat.
3. **Conditional doubling status:** The 8 weights in `witnesses/conditional_doubling/` (`102, 118, 124, 132, 138, 150, 166, 172`) remain conditional pending resolution of zero-diagonal `W(90, k)` for `k in {50, 58, 61, 65, 68, 74, 82, 85}`.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Wayde Lyle.
