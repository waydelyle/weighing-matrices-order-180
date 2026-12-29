"""Erase the fourth sequence of W(180, 171) and solve for an alternate completion via CaDiCaL."""
from itertools import product
from pathlib import Path
import sys

from pysat.card import CardEnc, EncType
from pysat.formula import CNF, IDPool
from pysat.solvers import Cadical195


def main():
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("witnesses/strictly_immune/W180_171.seq")
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("witnesses/sat_completion_171.seq")

    header, *known = src.read_text().splitlines()[:4]
    pts = list(product(range(3), range(3), range(5)))

    def at(x, y, z):
        return (x % 3) * 15 + (y % 3) * 5 + (z % 5)

    def shift(h):
        x, y, z = h
        return [at(a + x, b + y, c + z) for a, b, c in pts]

    abc = [["-0+".index(ch) - 1 for ch in s] for s in known]
    assert sum(x * x for v in abc for x in v) == 126

    pool = IDPool()
    cnf = CNF()
    v = [pool.id(("entry", i)) for i in range(45)]
    cnf.append([v[0]])

    # Automorphism (-x, -y, 2z) on C3 x C3 x C5. Each variable denotes +1.
    for i, (x, y, z) in enumerate(pts):
        j = at(-x, -y, 2 * z)
        cnf.extend([[-v[i], v[j]], [-v[j], v[i]]])

    for h in pts[1:]:
        perm = shift(h)
        target = -sum(row[i] * row[j] for row in abc for i, j in enumerate(perm))
        assert (45 - target) % 2 == 0
        diff = []
        for i, j in enumerate(perm):
            a, b = v[i], v[j]
            d = pool.id((h, i))
            cnf.extend([[a, b, -d], [-a, -b, -d], [a, -b, d], [-a, b, d]])
            diff.append(d)
        cnf.extend(
            CardEnc.equals(
                diff, bound=(45 - target) // 2, vpool=pool, encoding=EncType.seqcounter
            ).clauses
        )

    print(f"CaDiCaL 1.9.5, {cnf.nv} variables, {len(cnf.clauses)} clauses")
    with Cadical195(bootstrap_with=cnf.clauses) as solver:
        if not solver.solve():
            raise RuntimeError("no completion found")
        model = set(solver.get_model())

    d = [1 if a in model else -1 for a in v]
    for h in pts:
        total = sum(row[i] * row[j] for row in abc + [d] for i, j in enumerate(shift(h)))
        assert total == (0 if any(h) else 171)

    line = "".join("+" if a == 1 else "-" for a in d)
    print("SAT", line, "45 shifts checked exactly")
    out.write_text("\n".join([header, *known, line]) + "\n")


if __name__ == "__main__":
    main()
