"""Erase the fourth sequence of W(180, 171) and solve for an alternate completion via CaDiCaL."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
from itertools import product
import os
from pathlib import Path
import subprocess
import tempfile

_REPO_ROOT_DEFAULT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT_DEFAULT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT_DEFAULT))

from pysat.card import CardEnc, EncType
from pysat.formula import CNF, IDPool
from pysat.solvers import Cadical195

from verification.release_guard import (
    CANONICAL_SAT_171_REL,
    CANONICAL_SAT_171_SHA256,
    bind_output_target,
    close_bound_target,
    decode_strict_utf8_lf,
    is_same_or_descendant,
    publish_bytes_atomic,
    python_subprocess_flags,
    read_regular_bytes,
    read_repo_bytes,
    require,
    require_int,
    resolve_safe_path,
    run_guard_selftest,
    split_strict_lines,
    verify_release_metadata_and_integrity,
    verify_repo_inventory,
)

W180_171_SEQ_REL = "witnesses/strictly_immune/W180_171.seq"
_DECODE_MAP: dict[str, int] = {"-": -1, "0": 0, "+": 1}
_PTS: tuple[tuple[int, int, int], ...] = tuple(product(range(3), range(3), range(5)))


def _at(x: int, y: int, z: int) -> int:
    require_int(x, "x")
    require_int(y, "y")
    require_int(z, "z")
    return (x % 3) * 15 + (y % 3) * 5 + (z % 5)


def _shift(h: tuple[int, int, int]) -> list[int]:
    x, y, z = h
    return [_at(a + x, b + y, c + z) for a, b, c in _PTS]


def parse_seq_171_bytes(raw: bytes, label: str) -> tuple[str, list[str], list[list[int]], str]:
    """Strictly parse a W(180, 171) .seq witness file from raw UTF-8 LF bytes."""
    text = decode_strict_utf8_lf(raw, label, allow_crlf=False, require_trailing_lf=True)
    lines = split_strict_lines(text)
    require(len(lines) == 5, f"{label}: expected 5 lines (header + 4 sequences), got {len(lines)}")
    header = lines[0]
    header_parts = header.split(" ")
    require(len(header_parts) == 4, f"{label}: header must have 4 space-separated tokens")
    require(
        header_parts[0] == "3" and header_parts[1] == "5" and header_parts[2] == "171" and header_parts[3].isdigit(),
        f"{label}: invalid W(180, 171) header {header!r}",
    )
    known = lines[1:4]
    fourth_orig = lines[4]
    abc: list[list[int]] = []
    for seq_idx, seq_str in enumerate(known):
        require(len(seq_str) == 45, f"{label}: sequence {seq_idx} must have length 45, got {len(seq_str)}")
        row: list[int] = []
        for ch in seq_str:
            if ch not in _DECODE_MAP:
                raise ValueError(f"{label}: invalid ternary character {ch!r}")
            row.append(_DECODE_MAP[ch])
        abc.append(row)
    require(len(fourth_orig) == 45, f"{label}: fourth sequence must have length 45")
    for ch in fourth_orig:
        if ch not in _DECODE_MAP:
            raise ValueError(f"{label}: invalid ternary character {ch!r} in fourth sequence")

    support_abc = sum(x * x for v in abc for x in v)
    require(support_abc == 126, f"{label}: first three sequences must have total support 126, got {support_abc}")
    return header, known, abc, fourth_orig


def solve_alternate_fourth(
    header: str,
    known: list[str],
    abc: list[list[int]],
) -> tuple[bytes, str, int, int]:
    """Solve for an alternate fourth sequence via CaDiCaL 1.9.5 and check all 45 PAF shifts."""
    require(type(header) is str and len(header) > 0 and header.isascii(), "header must be a non-empty ASCII string")
    require("\n" not in header and "\r" not in header and "\x00" not in header, "header contains forbidden control characters")
    header_parts = header.split(" ")
    require(
        len(header_parts) == 4
        and header_parts[0] == "3"
        and header_parts[1] == "5"
        and header_parts[2] == "171"
        and len(header_parts[3]) > 0
        and header_parts[3].isascii()
        and header_parts[3].isdigit(),
        f"invalid W(180, 171) header {header!r}",
    )
    require(isinstance(known, (list, tuple)) and len(known) == 3, "known must contain 3 sequence lines")
    require(isinstance(abc, (list, tuple)) and len(abc) == 3, "abc must contain exactly 3 sequences")
    encode_map = {-1: "-", 0: "0", 1: "+"}
    for r_idx, row in enumerate(abc):
        kline = known[r_idx]
        require(type(kline) is str and len(kline) == 45, f"known[{r_idx}] must be a 45-char string")
        require(isinstance(row, (list, tuple)) and len(row) == 45, f"abc[{r_idx}] must have length 45")
        expected_chars: list[str] = []
        for c_idx, val in enumerate(row):
            require_int(val, f"abc[{r_idx}][{c_idx}]")
            require(val in (-1, 0, 1), f"abc[{r_idx}][{c_idx}] must be in {{-1, 0, 1}}, got {val}")
            expected_chars.append(encode_map[val])
        expected_line = "".join(expected_chars)
        require(kline == expected_line, f"known[{r_idx}] does not match decoded abc[{r_idx}]")
    support_abc = sum(x * x for row in abc for x in row)
    require(support_abc == 126, f"abc total support must be 126, got {support_abc}")

    pool = IDPool()
    cnf = CNF()
    v = [pool.id(("entry", i)) for i in range(45)]
    cnf.append([v[0]])

    # Automorphism (-x, -y, 2z) on C3 x C3 x C5. Each variable denotes +1.
    for i, (x, y, z) in enumerate(_PTS):
        j = _at(-x, -y, 2 * z)
        cnf.extend([[-v[i], v[j]], [-v[j], v[i]]])

    for h in _PTS[1:]:
        perm = _shift(h)
        target = -sum(row[i] * row[j] for row in abc for i, j in enumerate(perm))
        require((45 - target) % 2 == 0, "PAF parity invariant violated")
        bound_val = (45 - target) // 2
        require(0 <= bound_val <= 45, "PAF cardinality bound out of range")
        diff: list[int] = []
        for i, j in enumerate(perm):
            a, b = v[i], v[j]
            d_var = pool.id((h, i))
            cnf.extend([[a, b, -d_var], [-a, -b, -d_var], [a, -b, d_var], [-a, b, d_var]])
            diff.append(d_var)
        cnf.extend(
            CardEnc.equals(
                diff, bound=bound_val, vpool=pool, encoding=EncType.seqcounter
            ).clauses
        )

    nv = cnf.nv
    nc = len(cnf.clauses)
    with Cadical195(bootstrap_with=cnf.clauses) as solver:
        if not solver.solve():
            raise RuntimeError("no completion found")
        raw_assignment = solver.get_model()
        require(raw_assignment is not None, "solver returned empty assignment")
        assignment = set(raw_assignment)

    d_seq = [1 if a in assignment else -1 for a in v]
    for h in _PTS:
        total = sum(row[i] * row[j] for row in abc + [d_seq] for i, j in enumerate(_shift(h)))
        expected = 0 if any(h) else 171
        require(total == expected, f"PAF check failed at shift {h}: got {total}, expected {expected}")

    line = "".join("+" if a == 1 else "-" for a in d_seq)
    payload_text = "\n".join([header, *known, line]) + "\n"
    payload = payload_text.encode("utf-8")
    return payload, line, nv, nc


def run_selftest(repo_root: Path) -> None:
    """Run isolated self-tests for SAT completion, path checks, and output safety."""
    run_guard_selftest(repo_root)
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        out_file = td_path / "sat_out.seq"
        cmd = [
            sys.executable,
            *python_subprocess_flags(),
            str(repo_root / "solver" / "sat_verify_171.py"),
            "--repo",
            str(repo_root),
            str(repo_root / W180_171_SEQ_REL),
            str(out_file),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        require(res.returncode == 0, f"SAT external solve failed: {res.stderr.strip()}")
        produced = read_regular_bytes(out_file, max_bytes=64 * 1024)
        require(
            hashlib.sha256(produced).hexdigest() == CANONICAL_SAT_171_SHA256,
            "SAT completion digest mismatch in selftest",
        )

        # Negative tests: FIFO, trailing slash, external .git, and non-canonical in-repo target
        fifo = td_path / "pipe.fifo"
        os.mkfifo(fifo)
        sentinel = td_path / "sentinel.seq"
        sentinel.write_bytes(b"KEEP\n")
        ext_git = td_path / ".git"
        ext_git.mkdir()

        for bad_src, bad_out in (
            (str(fifo), str(td_path / "never.seq")),
            (str(repo_root / W180_171_SEQ_REL) + "/", str(td_path / "never.seq")),
            (str(repo_root / W180_171_SEQ_REL) + "/.", str(td_path / "never.seq")),
            (str(repo_root / W180_171_SEQ_REL), str(ext_git / "out.seq")),
            (str(repo_root / W180_171_SEQ_REL), str(repo_root / "README.md")),
            (str(repo_root / W180_171_SEQ_REL), str(sentinel) + "/"),
        ):
            bad_cmd = [
                sys.executable,
                *python_subprocess_flags(),
                str(repo_root / "solver" / "sat_verify_171.py"),
                "--repo",
                str(repo_root),
                bad_src,
                bad_out,
            ]
            bad_res = subprocess.run(bad_cmd, capture_output=True, text=True, check=False)
            require(bad_res.returncode != 0, f"expected rejection for src={bad_src!r}, out={bad_out!r}")
        require(sentinel.read_bytes() == b"KEEP\n", "sentinel modified on rejected SAT invocation")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify or generate alternate SAT completion for W(180, 171)."
    )
    parser.add_argument("src", nargs="?", default=None, help="Input W180_171.seq path.")
    parser.add_argument("out", nargs="?", default=None, help="Output completion .seq path.")
    parser.add_argument("--repo", default=None, help="Repository root path (default: parent of solver/).")
    parser.add_argument("--check-only", action="store_true", help="Verify SAT completion and repo integrity without writing.")
    parser.add_argument("--selftest", action="store_true", help="Run isolated self-test battery.")
    args = parser.parse_args(argv)

    require(not (args.check_only and args.selftest), "choose at most one of --check-only or --selftest")
    if args.check_only or args.selftest:
        require(args.src is None and args.out is None, "positional paths cannot be combined with --check-only/--selftest")

    if args.repo is not None:
        repo_root = resolve_safe_path(args.repo, allow_missing_tail=False, expect_dir=True).resolved
    else:
        repo_root = resolve_safe_path(str(_REPO_ROOT_DEFAULT), allow_missing_tail=False, expect_dir=True).resolved

    if args.selftest:
        run_selftest(repo_root)
        print(f"SELFTEST PASS: sat_verify_171.py verified (SHA-256 {CANONICAL_SAT_171_SHA256})")
        return 0

    if args.check_only:
        bytes_cache: dict[str, bytes] = {}
        verify_repo_inventory(repo_root)
        src_raw = read_repo_bytes(repo_root, W180_171_SEQ_REL, bytes_cache, max_bytes=64 * 1024)
        header, known, abc, orig_fourth = parse_seq_171_bytes(src_raw, W180_171_SEQ_REL)
        payload, line, nv, nc = solve_alternate_fourth(header, known, abc)
        require(line != orig_fourth, "SAT completion must differ from original fourth sequence")
        shipped_raw = read_repo_bytes(repo_root, CANONICAL_SAT_171_REL, bytes_cache, max_bytes=64 * 1024)
        require(payload == shipped_raw, "SAT completion does not match witnesses/sat_completion_171.seq")
        require(
            hashlib.sha256(payload).hexdigest() == CANONICAL_SAT_171_SHA256,
            "SAT completion digest does not match pinned SHA-256",
        )
        verify_release_metadata_and_integrity(repo_root, bytes_cache)
        print(f"CaDiCaL 1.9.5, {nv} variables, {nc} clauses")
        print("SAT", line, "45 shifts checked exactly")
        print(f"CHECK PASS: {CANONICAL_SAT_171_REL} verified")
        return 0

    raw_src = args.src if args.src is not None else str(repo_root / W180_171_SEQ_REL)
    raw_out = args.out if args.out is not None else str(repo_root / CANONICAL_SAT_171_REL)

    # Validate raw input path and bind output ancestor BEFORE preflight and SAT solve
    src_res = resolve_safe_path(raw_src, allow_missing_tail=False, expect_file=True)
    bound = bind_output_target(
        raw_out,
        repo_root,
        mode="file",
        default_filename="sat_completion_171.seq",
        canonical_rel=CANONICAL_SAT_171_REL,
    )

    try:
        src_is_canonical = os.path.samefile(src_res.resolved, repo_root / W180_171_SEQ_REL)
        if bound.is_canonical:
            require(src_is_canonical, "canonical output target requires canonical W180_171.seq input")

        bytes_cache = {}
        run_repo_checks = bound.is_canonical or is_same_or_descendant(src_res.resolved, repo_root)
        allow_missing = frozenset({CANONICAL_SAT_171_REL}) if bound.is_canonical else frozenset()
        if run_repo_checks:
            verify_repo_inventory(repo_root, allow_missing_rels=allow_missing)
            if src_is_canonical:
                src_raw = read_repo_bytes(repo_root, W180_171_SEQ_REL, bytes_cache, max_bytes=64 * 1024)
            else:
                src_raw = read_regular_bytes(src_res.resolved, max_bytes=64 * 1024)
        else:
            src_raw = read_regular_bytes(src_res.resolved, max_bytes=64 * 1024)

        header, known, abc, orig_fourth = parse_seq_171_bytes(src_raw, str(src_res.resolved))
        payload, line, nv, nc = solve_alternate_fourth(header, known, abc)
        require(line != orig_fourth, "SAT completion must differ from original fourth sequence")

        if src_is_canonical:
            require(
                hashlib.sha256(payload).hexdigest() == CANONICAL_SAT_171_SHA256,
                "canonical SAT completion digest mismatch",
            )
        if run_repo_checks:
            verify_release_metadata_and_integrity(
                repo_root,
                bytes_cache,
                allow_missing_rels=allow_missing,
            )

        publish_bytes_atomic(bound, payload)
    finally:
        close_bound_target(bound)

    print(f"CaDiCaL 1.9.5, {nv} variables, {nc} clauses")
    print("SAT", line, "45 shifts checked exactly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
