"""Deterministically sample automorphism groups of C_p^2 x C_t."""
import itertools as it
import math
import random

tables = []


def families(p, t, lo=4, hi=13):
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

    def part(gens, signs):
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
    seen = set()
    groups = []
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
        forms = set()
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
        tables.append([[p, t, r, s, len(forms), *pac], *forms])


for pair in [(3, 5), (5, 2), (7, 1)]:
    families(*pair)

pts7 = list(it.product(range(7), repeat=2))
for factor in [2, 4]:
    def partition(sign, fac=factor):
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


def axes(sign):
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


def repeat(ids):
    for i in ids:
        tables.append(tables[i - 1])


repeat([42, 35, 40, 36, 41, 38, 43])
families(3, 5, 14, 16)
repeat([42, 35, 40, 41, 119, 123, 42, 119, 123, 124, 42])
repeat([123, 42, 119, 124, 123, 42, 119, 124, 123, 42, 119, 124, 123, 119, 124, 123, 119, 124])
assert len(tables) == 159
for table in tables:
    for line in table:
        print(*line)
