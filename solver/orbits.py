"""Deterministically sample automorphism groups of C_p^2 x C_t."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import itertools as it
import math
from pathlib import Path
import random

_REPO_ROOT_DEFAULT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT_DEFAULT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT_DEFAULT))

from verification.release_guard import (
    require,
    require_int,
    resolve_safe_path,
    run_guard_selftest,
    verify_release_metadata_and_integrity,
    verify_repo_inventory,
)

EXPECTED_TABLE_COUNT = 159
EXPECTED_LINE_COUNT = 583
EXPECTED_OUTPUT_SHA256 = "cfcfa3d5c4c138c0d2e9d7abc6f151b10619ab0d39a888942016d65c8179d2c7"


def families(
    tables: list[list[list[int]]],
    p: int,
    t: int,
    lo: int = 4,
    hi: int = 13,
) -> None:
    """Append sampled automorphism orbit tables for C_p^2 x C_t with orbit count in [lo, hi]."""
    require_int(p, "p")
    require_int(t, "t")
    require_int(lo, "lo")
    require_int(hi, "hi")
    require(p >= 2 and t >= 1, "p must be >= 2 and t must be >= 1")
    require(1 <= lo <= hi, "orbit bounds must satisfy 1 <= lo <= hi")

    m = p * p * t
    pts = list(it.product(range(p), range(p), range(t)))
    actions = [
        tuple(((a * x + b * y) % p * p + (c * x + d * y) % p) * t + e * z % t for x, y, z in pts)
        for a, b, c, d in it.product(range(p), repeat=4)
        if (a * d - b * c) % p
        for e in range(1, t + 1)
        if math.gcd(e, t) == 1
    ]
    neg = tuple(((-x % p) * p + (-y % p)) * t + (-z % t) for x, y, z in pts)

    def part(gens: tuple[tuple[int, ...], ...], signs: tuple[int, ...] | list[int]) -> tuple[int, ...]:
        arr = [0] * m
        mark = 0
        for i in range(m):
            if arr[i]:
                continue
            mark += 1
            arr[i] = mark
            todo = [i]
            zero = False
            for u in todo:
                for gen, sgn in zip(gens, signs):
                    v = gen[u]
                    if not arr[v]:
                        arr[v] = arr[u] * sgn
                        todo.append(v)
                    elif arr[v] != arr[u] * sgn:
                        zero = True
            if zero:
                for u in todo:
                    arr[u] = 999
                mark -= 1
        return tuple(x if x != 999 else 0 for x in arr)

    rand = random.Random(4242)
    seen: set[tuple[object, object]] = set()
    groups: list[tuple[int, int, list[tuple[int, ...]], tuple[int, ...]]] = []
    for gens in it.chain(
        ((g,) for g in actions),
        (tuple(rand.choices(actions, k=2)) for _ in range(14000)),
    ):
        orbs = part(gens, [1] * len(gens))
        r = max(orbs)
        if not lo <= r <= hi:
            continue
        pac = part(gens + (neg,), [1] * (len(gens) + 1))
        s = max(pac) - 1
        sig = (
            r,
            s,
            tuple(sorted((orbs.count(x), orbs[neg[orbs.index(x)]] == x) for x in range(1, r + 1))),
        )
        forms: set[tuple[int, ...]] = set()
        for signs in it.product([1, -1], repeat=len(gens)):
            f = part(gens, signs)
            if any(f):
                forms.add(f)
        shape = tuple(sorted((max(map(abs, f)), f.count(0)) for f in forms))
        if (sig, shape) in seen:
            continue
        seen.add((sig, shape))
        groups.append((r, s, sorted(forms), pac))
    for r, s, forms, pac in sorted(groups, key=lambda v: (v[0], v[1])):
        tables.append([[p, t, r, s, len(forms), *pac], *[list(f) for f in forms]])


def generate_tables() -> list[list[list[int]]]:
    """Generate and verify the exact 159 deterministic orbit template tables."""
    tables: list[list[list[int]]] = []
    for p, t in [(3, 5), (5, 2), (7, 1)]:
        families(tables, p, t)

    pts7 = list(it.product(range(7), repeat=2))
    for factor in [2, 4]:
        def partition(sign: bool, fac: int = factor) -> list[int]:
            arr = [0] * 49
            z = 0
            for i, (a, b) in enumerate(pts7):
                if arr[i]:
                    continue
                z += 1
                for e in range(3):
                    for d in ([1, -1] if sign else [1]):
                        arr[7 * (a * (2 ** e) * d % 7) + b * (fac ** e) * d % 7] = z
            return arr

        tables.append([[7, 1, 17, 8, 1, *partition(True)], partition(False)])

    def axes(sign: bool) -> list[int]:
        arr = [0] * 49
        z = 0
        for i, (a, b) in enumerate(pts7):
            if arr[i]:
                continue
            z += 1
            for e in range(3):
                for d in ([1, -1] if sign else [1]):
                    arr[7 * (a * d % 7) + b * (2 ** e) * d % 7] = z
        return arr

    tables.append([[7, 1, 21, 10, 1, *axes(True)], axes(False)])

    def repeat(ids: list[int]) -> None:
        for idx in ids:
            require_int(idx, "repeat index")
            require(1 <= idx <= len(tables), "repeat index out of bounds")
            tables.append(tables[idx - 1])

    repeat([42, 35, 40, 36, 41, 38, 43])
    families(tables, 3, 5, 14, 16)
    repeat([42, 35, 40, 41, 119, 123, 42, 119, 123, 124, 42])
    repeat([123, 42, 119, 124, 123, 42, 119, 124, 123, 42, 119, 124, 123, 119, 124, 123, 119, 124])

    require(len(tables) == EXPECTED_TABLE_COUNT, f"expected {EXPECTED_TABLE_COUNT} tables, got {len(tables)}")
    for tbl_idx, table in enumerate(tables):
        require(len(table) >= 2, f"table {tbl_idx} must contain header and at least one form")
        header = table[0]
        require(len(header) >= 5, f"table {tbl_idx} header too short")
        p_val, t_val, _r_val, _s_val, n_forms = header[:5]
        m_val = p_val * p_val * t_val
        require(len(header) == 5 + m_val, f"table {tbl_idx} header length mismatch")
        require(len(table) == 1 + n_forms, f"table {tbl_idx} form count mismatch")
        for form in table[1:]:
            require(len(form) == m_val, f"table {tbl_idx} form length mismatch")
    return tables


def render_tables_text(tables: list[list[list[int]]]) -> str:
    """Render orbit tables in exact space-delimited LF-only format and verify digest."""
    lines = [" ".join(str(x) for x in line) for table in tables for line in table]
    require(len(lines) == EXPECTED_LINE_COUNT, f"expected {EXPECTED_LINE_COUNT} lines, got {len(lines)}")
    rendered = "\n".join(lines) + "\n"
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    require(digest == EXPECTED_OUTPUT_SHA256, f"orbit output SHA-256 mismatch: {digest}")
    return rendered


def run_selftest(repo_root: Path) -> None:
    """Run orbit generator and repository integrity self-tests."""
    run_guard_selftest(repo_root)
    try:
        families([], True, 5)  # type: ignore[arg-type]
    except ValueError:
        pass
    else:
        raise RuntimeError("families() failed to reject bool p")
    tables = generate_tables()
    render_tables_text(tables)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic automorphism orbit templates.")
    parser.add_argument("--repo", default=None, help="Repository root path (default: parent of solver/).")
    parser.add_argument("--check-only", action="store_true", help="Verify orbit templates and repo integrity without dumping.")
    parser.add_argument("--selftest", action="store_true", help="Run self-tests without modifying repository files.")
    args = parser.parse_args(argv)

    require(not (args.check_only and args.selftest), "choose at most one of --check-only or --selftest")

    if args.check_only or args.selftest:
        if args.repo is not None:
            repo_root = resolve_safe_path(args.repo, allow_missing_tail=False, expect_dir=True).resolved
        else:
            repo_root = resolve_safe_path(str(_REPO_ROOT_DEFAULT), allow_missing_tail=False, expect_dir=True).resolved
        if args.selftest:
            run_selftest(repo_root)
            print(f"SELFTEST PASS: {EXPECTED_TABLE_COUNT} orbit tables verified (SHA-256 {EXPECTED_OUTPUT_SHA256})")
            return 0
        # Mathematical generation & digest check FIRST, then release integrity
        tables = generate_tables()
        render_tables_text(tables)
        cache: dict[str, bytes] = {}
        verify_repo_inventory(repo_root)
        verify_release_metadata_and_integrity(repo_root, cache)
        print(f"CHECK PASS: {EXPECTED_TABLE_COUNT} orbit tables ({EXPECTED_LINE_COUNT} lines) and repo integrity OK")
        return 0

    tables = generate_tables()
    sys.stdout.write(render_tables_text(tables))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
