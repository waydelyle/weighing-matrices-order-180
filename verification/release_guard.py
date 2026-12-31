"""Shared verification, strict I/O, path safety, and release integrity helpers."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import csv
from dataclasses import dataclass
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import tempfile
import unicodedata
import zlib

from PIL import Image

CANONICAL_FIGURE_REL = "figures/diagnostic.png"
CANONICAL_FIGURE_SHA256 = "3914c130d40182ffb63d32701680471ee21a7a9d2cae7e026753b039f8098aec"
CANONICAL_SAT_171_REL = "witnesses/sat_completion_171.seq"
CANONICAL_SAT_171_SHA256 = "142fb4414a63af1d22830fab8d7a8fd1e03394846add39844729b39d6cc87b39"
MAX_FIGURE_BYTES = 150 * 1024
EXPECTED_ORCID = "0009-0002-3379-4540"
EXPECTED_CREATOR_NAME = "Lyle, Wayde"

SCRIPT_FILES: frozenset[str] = frozenset(
    {
        "figures/make_diagnostic.py",
        "solver/orbits.py",
        "solver/sat_verify_171.py",
        "verification/release_guard.py",
    }
)

EXPECTED_DIRS: frozenset[str] = frozenset(
    {
        "catalog",
        "figures",
        "solver",
        "verification",
        "witnesses",
        "witnesses/conditional_doubling",
        "witnesses/elementary_reclassified",
        "witnesses/strictly_immune",
    }
)

IMMUTABLE_RELEASE_SHA256: dict[str, str] = {
    ".gitignore": "50366d406daba99a1cea1ea159f5276a1ccf58964b8b33c058acfe67e61ee439",
    ".zenodo.json": "bb8390355693aea6e2fd2bd366b7e2db31ddc95dab2beb8a45a5b202b36a7393",
    "LICENSE": "87139eeaa93ec7b45b301588027b7eac36bbdf2a43389ce15e93724649624c5b",
    "README.md": "f610cab80c6e96c3fbfdfc30cc6cfa73b43d183fbc347a09699564107282437b",
    "catalog/order180_classification.csv": "cbda4df7a12980a0e41bf18433cae6eb9e2ed04184c5a8c5a0fdd969afb2cefa",
    "figures/diagnostic.png": "3914c130d40182ffb63d32701680471ee21a7a9d2cae7e026753b039f8098aec",
    "solver/search.cpp": "549a836c3a673545906f5ef696ecf4b3655540d1b836baf5ea4c6d683b0677cc",
    "verification/clean_verify.cpp": "23ff2d601f744d81c5537035ee8f9714ff8ebea27b46726be8e6adb07ce73304",
    "witnesses/conditional_doubling/W180_102.mat": "4b7adf59360bd590242eb23397b9b4c31408b3e234ca434ece8450d00b463f44",
    "witnesses/conditional_doubling/W180_102.seq": "848a6dc8626c7db3a6da759e519e1e1db73c24ba44774380a3608a0b04d9cf51",
    "witnesses/conditional_doubling/W180_118.mat": "6d423dd1ed9a6f353104c6b09aa15a526ad2e14887338c5dfb0027f9c9a5b822",
    "witnesses/conditional_doubling/W180_118.seq": "18ce8cbe57d554918b8bfd438e3b42922b731020497b26b744aa2f08e592fd1f",
    "witnesses/conditional_doubling/W180_124.mat": "a985fbab63316a4614f5d965a87b9a6a4e62142539bceafb9cbcfc96d40c290b",
    "witnesses/conditional_doubling/W180_124.seq": "e3eaf1e6dda847cc73d5e800075038fd9d4ca25287dc5e49905a46425090cb6b",
    "witnesses/conditional_doubling/W180_132.mat": "c0e90c5a02e4e1c5888e16b083a1a4248b8a70c1f3611b31ce342666ab306c8a",
    "witnesses/conditional_doubling/W180_132.seq": "0b575724ed88c7ef287c1412bc5d6c332237b96041369ae75898426c212f5cc6",
    "witnesses/conditional_doubling/W180_138.mat": "b897233698d74709f1755c3d8511a0a361b6564a1fd141834532d26250efce15",
    "witnesses/conditional_doubling/W180_138.seq": "d521a494c48764324d68f17dc7417eccfad462cd407a98db0db8e026d045dc85",
    "witnesses/conditional_doubling/W180_150.mat": "a39fbba500e5c6ff77fdd1c443a92c7174f06a9a535012c5afb1928a5ea83d93",
    "witnesses/conditional_doubling/W180_150.seq": "483ba3b8d386dffb25e8130564cf4a773dac3d132a115d6ac5096261fbaf7316",
    "witnesses/conditional_doubling/W180_166.mat": "4a3028ee8f6afa2fe814d3dcd0ed621e9ad0e77315221826641023b8c911ab4b",
    "witnesses/conditional_doubling/W180_166.seq": "a83f42e84a1da3ca798b3a77dd9e91bd65e4f3765a671e34e73fa267c9ebe30f",
    "witnesses/conditional_doubling/W180_172.mat": "c918455bc58cd01ff8d4848585acdfeed77e7d958475e2b796a056b9807746c6",
    "witnesses/conditional_doubling/W180_172.seq": "a1e447fc5f2d71b2ee25239ffc98a8f1a71ba2c56f65e5eddafba39b2833856f",
    "witnesses/elementary_reclassified/W180_92.mat": "dc90ea2ad97a5e795ab67097e673c0aef284eec1c23c21960c06b51826a23a6c",
    "witnesses/elementary_reclassified/W180_92.seq": "617b0972a919428d7cb1c2a21e0f2639bb5c6c6d5ab6e9f1949f80c962bda940",
    "witnesses/sat_completion_171.seq": "142fb4414a63af1d22830fab8d7a8fd1e03394846add39844729b39d6cc87b39",
    "witnesses/strictly_immune/W180_103.mat": "99454b0ab1cfd6a5b247b6332e092884318fd1987b9e5a49bcffba89120cabbb",
    "witnesses/strictly_immune/W180_103.seq": "07e63877ea2f1a28c3b4853067f0ee5c267e794375b75f41dd140dbfde120121",
    "witnesses/strictly_immune/W180_105.mat": "2836ce160093f8c39fca429023ea35911c88fefa73b10cb9794467cd680009a2",
    "witnesses/strictly_immune/W180_105.seq": "dabd9747588035493bd0b684abe464111ff673ddcbb98a7aab3a50d5ee712cba",
    "witnesses/strictly_immune/W180_109.mat": "ae858357103632923aa1d74127d48f6d01650036317a0df454fddc7cf997daa8",
    "witnesses/strictly_immune/W180_109.seq": "b27cba95d407d68153a1af0b119e1f24385f495fd546ba370d97d7ed59713648",
    "witnesses/strictly_immune/W180_111.mat": "849752eedf2f58c50c036a6cbf4091ac616b4c8a431d3ca8e637c963625a2952",
    "witnesses/strictly_immune/W180_111.seq": "9a189f62c87bb80f1cbbd3811d08655f841120f2f868157d51b3d4604f39cf43",
    "witnesses/strictly_immune/W180_112.mat": "d0fd630809f367845cafc0689ef5869ab82e5d9b56098100ce42fac71acf036f",
    "witnesses/strictly_immune/W180_112.seq": "459c423103f105ffb12878c2c991bfb8a8f997ba088262213b3b652ca88a6446",
    "witnesses/strictly_immune/W180_114.mat": "41cb18f05b6acee121928d66ad662c2a69c315fc7635c71b3ff97afcb8bfcff1",
    "witnesses/strictly_immune/W180_114.seq": "429d47a217e6e373b594d0611269bed6548581e2c4c2dcc518ca2de07a06a037",
    "witnesses/strictly_immune/W180_119.mat": "c58787fcb4631a4d7fc897887f77f8c27d5971ccb91ec3f5805061323fe1b266",
    "witnesses/strictly_immune/W180_119.seq": "7f97871c4fc4d32c17d6040dc744c981e6b4af25792b0e7f534efb2a7c047183",
    "witnesses/strictly_immune/W180_120.mat": "2a9e08034de275d707698e08b9c44613a41f9753bdaad92cb52239ed416ccda3",
    "witnesses/strictly_immune/W180_120.seq": "ab49027acd805e6ecb4b55cf66d0088b191fd60287b9505fe8282be57594a462",
    "witnesses/strictly_immune/W180_123.mat": "868d7a51190108bc0b0dcb48bb908e6748e62eadcbae65c1b1f7176528e919c3",
    "witnesses/strictly_immune/W180_123.seq": "d87434cc0a57a0bafcdb0a7f596ec46bf94b068c308098977adce5fb599adb0e",
    "witnesses/strictly_immune/W180_127.mat": "597f8b23709ae8a627c6ca6b01c02149b649141cb933493a0cd600c1bcc84713",
    "witnesses/strictly_immune/W180_127.seq": "96e098b9e69077163942be6ab6b3d979de7765b1f19cb4c7d048d547b5339fa8",
    "witnesses/strictly_immune/W180_129.mat": "40f98339f6e95ca0fbe99542ab9044db103c1fb3324cb89f6ab258935150eafa",
    "witnesses/strictly_immune/W180_129.seq": "65512c29f13534cb00f27546f91bc4c19fe3d050d72f1afab5bfd1a7538ff10a",
    "witnesses/strictly_immune/W180_133.mat": "e6cea568bfcdfc25759e7e4fab94b29342979e366f0c276843357f05a2686d74",
    "witnesses/strictly_immune/W180_133.seq": "f53afa32952ac641a99072bfcc0787a68ecf91645cb403ec18d953fe2bc3efb8",
    "witnesses/strictly_immune/W180_134.mat": "8f7f60dd30e770d7c1cc5dea93d41c6eec7c5384a9a52cb8a99d0fcdf8fb8215",
    "witnesses/strictly_immune/W180_134.seq": "785e03272e42f7c91c58c3717edca33ad2d93b8a36003c34649ae87d9a6f646e",
    "witnesses/strictly_immune/W180_139.mat": "36a342a2bde92cc76f947154a31e93f22ddfcac71c9e0c128fc702c3258253fc",
    "witnesses/strictly_immune/W180_139.seq": "8d04ef5d625ad542f9f902f4a0ff3fa4b64f9293135af1f0b58dbb389f597a18",
    "witnesses/strictly_immune/W180_140.mat": "feb5092b76e1dc21fb08f63b6c68b57e4670a6dd4993bb871d25c8031eb29263",
    "witnesses/strictly_immune/W180_140.seq": "d25ca5cfc706685501de6f5e381c90ce2bb29e64e2a6ac87ffaa2d0e535f8fd0",
    "witnesses/strictly_immune/W180_141.mat": "7d47e83191e2400576e7c2c95b50631a1c11f62084df37eec8cac7339f8f1d49",
    "witnesses/strictly_immune/W180_141.seq": "f332b4d3e23a2baf2e99e0c84ab610df89502931e7ab1af2c3cbfdd4a342297a",
    "witnesses/strictly_immune/W180_142.mat": "b957dda778592e029ebfcf86b7a7a12a7008dec93f086b4a9f37fea50756e5f9",
    "witnesses/strictly_immune/W180_142.seq": "d6600cf12171690fd8360c0d6d713aec5402f8dcecc300a2415d397abb9d8867",
    "witnesses/strictly_immune/W180_143.mat": "22092579dccc4d0129b625c8346afff1f677ab4055471fd359a76b3ddb33176c",
    "witnesses/strictly_immune/W180_143.seq": "d319b413aa799057e8a71669d8c8a5e6089adc007e9850caa860fb6d83a416ef",
    "witnesses/strictly_immune/W180_147.mat": "6c35508d2baa96d8ae00fb879560bde1fb1564a5c4153f601fee9fa1d64e576e",
    "witnesses/strictly_immune/W180_147.seq": "27b662e872f51db85563886fb990abd66593be69eebfed03c02c30c361f1d8af",
    "witnesses/strictly_immune/W180_151.mat": "ddc19ab2e7e3d6a24d671d74e76978db988e29cffc10b53e202b079ffd2a653a",
    "witnesses/strictly_immune/W180_151.seq": "9815d30e270c4f87d869cc53a0957bd22a72ec423ee7d81b007d92c57dce86aa",
    "witnesses/strictly_immune/W180_152.mat": "0f9687ef9b3e178286a614a3f2c9f22c80d9f9b1923d43eaf2508d936d43fae6",
    "witnesses/strictly_immune/W180_152.seq": "a03ca0f7e8787323b266407d3736ba47d451b18d9e49055b1a20713c07762f2e",
    "witnesses/strictly_immune/W180_155.mat": "1f2fe099b6891593cd2007ebe65f6940fcd4d219a5463fecd639499c39a6ac98",
    "witnesses/strictly_immune/W180_155.seq": "f71aa126b8dedfafb21a25401f525071b0be29bac8d5d6669589eb8c8133f1e2",
    "witnesses/strictly_immune/W180_156.mat": "7a594dbe478c62d08515db577608beb613482d17f1c76c39fe8825edbcf00f3c",
    "witnesses/strictly_immune/W180_156.seq": "8f2c20c39c7e84e9335e43faa581f67a73134378b5ed4a115323ce50b822785d",
    "witnesses/strictly_immune/W180_158.mat": "956801ad8365b4c6da4d3e208df9792eb27b7529f0e329aec221ec484851b509",
    "witnesses/strictly_immune/W180_158.seq": "9c182ee9af6333350ff1e30888c521d1b037b4ac2b30659fa3e3deabb194681f",
    "witnesses/strictly_immune/W180_159.mat": "54dea110d83cb2e5b29f7ec571d0a320fdcbadc55c895c6d3f1a395d7547def9",
    "witnesses/strictly_immune/W180_159.seq": "a17c596f45a2421763e58359580f83270df48617d56f40050a74fc90da519734",
    "witnesses/strictly_immune/W180_161.mat": "91dea42d909f1c476b5cc0afad8fbb96792356993fce3461dbc926ad41e3bf2b",
    "witnesses/strictly_immune/W180_161.seq": "f9525d455a33417fe50acb1b132075e82ac5f1cedbe11b599e6e09a80b27fdfb",
    "witnesses/strictly_immune/W180_163.mat": "6969c2456430dd557de0257920874e2fbf8e305f8ff7d7e6164e1779b74dbd9b",
    "witnesses/strictly_immune/W180_163.seq": "3cca377e58817cfc913dd3793ee57bbf30b0d3bd95a8d719961b6927ec2da62c",
    "witnesses/strictly_immune/W180_165.mat": "8e240ca7b0ed1e8e97efcda176d8e79389fac42acc106a788489263f5e006289",
    "witnesses/strictly_immune/W180_165.seq": "e3e3f456c3e6ceabf917e713f3868259496379d3e5097495277ea6900e83a40b",
    "witnesses/strictly_immune/W180_171.mat": "95c8681e3d47c9ed0498eed9a2187b3252f4aee4e45caaf6a092d002917e752d",
    "witnesses/strictly_immune/W180_171.seq": "022b2b6854927ce473abfb266af5afbb6bc2be70f509d124fbc40320e03e68a3",
    "witnesses/strictly_immune/W180_174.mat": "98f843b76c269bd31b2f5a05684899814c80e76b052a2ddcaf7f315dc9029464",
    "witnesses/strictly_immune/W180_174.seq": "08dd4fbd3916378c0bd62f2a90ab7cbf3816780782ebb858168d69d6a90a6ea7",
    "witnesses/strictly_immune/W180_93.mat": "8287c3c8318d8d1cecf0948a0d7e396b9f0d8319ad0f13a6a2b7f90e6597fd23",
    "witnesses/strictly_immune/W180_93.seq": "69636c113128f54a1ecaf8f8cc1cd504bcfdb5bed52fffb8ab1036ebd4f7fa4c",
    "witnesses/strictly_immune/W180_95.mat": "1b3dac7ba10c6ae93fa5c2b1b3cb11b1315e580ac9d2462ea44478d392811a0a",
    "witnesses/strictly_immune/W180_95.seq": "7a7c3423baa44bef9f53683261518246d42c3d0f83e6dd33065f73836cf90fb4",
    "witnesses/strictly_immune/W180_96.mat": "647fb058ee45756614f3fc6463631a3ebe8a7ebb5e19fadd8c5e34672ba56a1f",
    "witnesses/strictly_immune/W180_96.seq": "78622b02d4e132397318ea24deb753e42a5a1320c98c100d34d973c3456583b6",
    "witnesses/strictly_immune/W180_97.mat": "13b53f353e61e8ac0db1d37c328ad9eb137a8e84862594bd78a86cc581faf2a8",
    "witnesses/strictly_immune/W180_97.seq": "df76bce8e1073e3965508642bde60e9f69ae091340d94342a6d71925b49b24e8",
}

EXPECTED_SHA256SUMS_FILES: frozenset[str] = frozenset(IMMUTABLE_RELEASE_SHA256) | SCRIPT_FILES
EXPECTED_REPO_FILES: frozenset[str] = EXPECTED_SHA256SUMS_FILES | {"SHA256SUMS"}

_FORBIDDEN_TEXT_CHARS: frozenset[str] = frozenset(
    {
        "\x00",
        "\x0b",
        "\x0c",
        "\x1c",
        "\x1d",
        "\x1e",
        "\x85",
        "\u2028",
        "\u2029",
    }
)

_ORCID_RE = re.compile(r"^[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9X]$", re.ASCII)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_GIT_SHA1_RE = re.compile(r"^[0-9a-f]{40}$", re.ASCII)
_GIT_OBJ_DIR_RE = re.compile(r"^[0-9a-f]{2}$", re.ASCII)
_GIT_OBJ_FILE_RE = re.compile(r"^[0-9a-f]{38}$", re.ASCII)
_GIT_PACK_FILE_RE = re.compile(
    r"^pack-[0-9a-f]{40}\.(pack|idx|rev|bitmap|mtimes)$",
    re.ASCII,
)
_GIT_COMMIT_GRAPH_FILE_RE = re.compile(
    r"^(commit-graph-chain|graph-[0-9a-f]{40}\.graph)$",
    re.ASCII,
)

_ALLOWED_GIT_TOP_FILES: frozenset[str] = frozenset(
    {
        "HEAD",
        "config",
        "description",
        "index",
        "packed-refs",
        "FETCH_HEAD",
        "ORIG_HEAD",
        "COMMIT_EDITMSG",
        "shallow",
    }
)

_ALLOWED_GIT_TOP_DIRS: frozenset[str] = frozenset(
    {
        "branches",
        "hooks",
        "info",
        "logs",
        "objects",
        "refs",
        "rr-cache",
    }
)

_ALLOWED_GIT_OBJECTS_INFO_FILES: frozenset[str] = frozenset(
    {
        "packs",
        "alternates",
        "http-alternates",
        "commit-graph",
    }
)

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_PNG_CRITICAL_CHUNKS: frozenset[bytes] = frozenset({b"IHDR", b"PLTE", b"IDAT", b"IEND"})
_PNG_VALID_BIT_DEPTHS: dict[int, frozenset[int]] = {
    0: frozenset({1, 2, 4, 8, 16}),
    2: frozenset({8, 16}),
    3: frozenset({1, 2, 4, 8}),
    4: frozenset({8, 16}),
    6: frozenset({8, 16}),
}
_PNG_SAMPLES_PER_PIXEL: dict[int, int] = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_ADAM7_PASSES: tuple[tuple[int, int, int, int], ...] = (
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
)


def require(cond: object, msg: str) -> None:
    """Always-on check active under both -O and -OO."""
    if type(cond) is not bool:
        raise ValueError(f"require condition must be bool: {msg}")
    if not cond:
        raise ValueError(msg)


def require_int(value: object, label: str) -> int:
    """Require an exact Python int (rejecting bool and non-int types)."""
    if type(value) is not int:
        raise ValueError(f"{label} must be int, got {type(value).__name__}")
    return value


def require_non_empty_str(value: object, label: str) -> str:
    """Require a non-empty string with no leading/trailing empty-only whitespace."""
    if type(value) is not str:
        raise ValueError(f"{label} must be str, got {type(value).__name__}")
    if not value.strip():
        raise ValueError(f"{label} must be non-empty")
    return value


def python_subprocess_flags() -> list[str]:
    """Return Python flags preserving -B and current -O/-OO level."""
    flags = ["-B"]
    if sys.flags.optimize >= 2:
        flags.append("-OO")
    elif sys.flags.optimize == 1:
        flags.append("-O")
    return flags


def _check_text_string(text: str, label: str, *, allow_cr: bool = False) -> None:
    """Validate string characters: reject NUL, surrogates, and forbidden line breaks."""
    for idx, ch in enumerate(text):
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"{label}: unpaired UTF-16 surrogate at index {idx}")
        if ch == "\r":
            if not allow_cr:
                raise ValueError(f"{label}: carriage return rejected at index {idx}")
            continue
        if ch in _FORBIDDEN_TEXT_CHARS:
            raise ValueError(f"{label}: forbidden character U+{code:04X} at index {idx}")


def decode_strict_utf8_lf(
    raw: bytes,
    label: str,
    *,
    allow_crlf: bool = False,
    require_trailing_lf: bool = True,
) -> str:
    """Strictly decode raw bytes as UTF-8 with LF-only (or strict CRLF) discipline."""
    if type(raw) is not bytes:
        raise ValueError(f"{label}: expected bytes, got {type(raw).__name__}")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{label}: UTF-8 BOM rejected")
    if b"\x00" in raw:
        raise ValueError(f"{label}: NUL byte rejected")
    if not allow_crlf and b"\r" in raw:
        raise ValueError(f"{label}: CR byte rejected")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label}: invalid UTF-8: {exc}") from exc
    if text.startswith("\ufeff"):
        raise ValueError(f"{label}: leading U+FEFF rejected")
    _check_text_string(text, label, allow_cr=allow_crlf)
    if allow_crlf:
        pos = 0
        n = len(text)
        while pos < n:
            ch = text[pos]
            if ch == "\r":
                if pos + 1 >= n or text[pos + 1] != "\n":
                    raise ValueError(f"{label}: bare CR at index {pos}")
                pos += 2
                continue
            if ch == "\n":
                raise ValueError(f"{label}: bare LF in CRLF file at index {pos}")
            pos += 1
        if require_trailing_lf and not text.endswith("\r\n"):
            raise ValueError(f"{label}: missing trailing CRLF")
    else:
        if require_trailing_lf and not text.endswith("\n"):
            raise ValueError(f"{label}: missing trailing LF")
    return text


def split_strict_lines(text: str, *, crlf: bool = False) -> list[str]:
    """Split validated LF-only or CRLF text into lines without .splitlines()."""
    if crlf:
        require(text.endswith("\r\n"), "CRLF text must end with CRLF")
        body = text[:-2]
        return [] if body == "" else body.split("\r\n")
    require(text.endswith("\n"), "LF text must end with LF")
    body = text[:-1]
    return [] if body == "" else body.split("\n")


def read_regular_bytes(
    path: Path | str,
    *,
    max_bytes: int | None = None,
    cache: dict[str, bytes] | None = None,
    cache_key: str | None = None,
) -> bytes:
    """Read a regular non-symlink file non-blockingly with lstat+fstat identity checks."""
    if cache is not None and cache_key is not None and cache_key in cache:
        return cache[cache_key]
    if max_bytes is not None:
        require_int(max_bytes, "max_bytes")
        require(max_bytes >= 0, "max_bytes must be non-negative")

    path_str = os.fspath(path)
    try:
        st_pre = os.lstat(path_str)
    except OSError as exc:
        raise ValueError(f"cannot lstat file {path_str!r}: {exc}") from exc
    if stat.S_ISLNK(st_pre.st_mode):
        raise ValueError(f"symlink rejected: {path_str!r}")
    if not stat.S_ISREG(st_pre.st_mode):
        raise ValueError(f"non-regular file rejected: {path_str!r}")

    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path_str, flags)
    except OSError as exc:
        raise ValueError(f"cannot open regular file {path_str!r}: {exc}") from exc

    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            raise ValueError(f"opened descriptor is not a regular file: {path_str!r}")
        if (st_fd.st_dev, st_fd.st_ino) != (st_pre.st_dev, st_pre.st_ino):
            raise ValueError(f"file identity changed during open: {path_str!r}")
        if max_bytes is not None and st_fd.st_size > max_bytes:
            raise ValueError(f"file exceeds size limit ({st_fd.st_size} > {max_bytes}): {path_str!r}")

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise ValueError(f"file read exceeded size limit ({total} > {max_bytes}): {path_str!r}")
            chunks.append(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)

    if cache is not None and cache_key is not None:
        cache[cache_key] = data
    return data


def _reject_json_constant(token: str) -> object:
    raise ValueError(f"forbidden JSON constant: {token!r}")


def _parse_json_int(token: str) -> int:
    if token == "-0":
        raise ValueError("JSON integer -0 rejected")
    return int(token)


def _parse_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"JSON float overflow/non-finite rejected: {token!r}")
    if val == 0.0:
        if math.copysign(1.0, val) < 0.0 or token.startswith("-"):
            raise ValueError(f"JSON float -0.0 rejected: {token!r}")
        mantissa = token.split("e")[0].split("E")[0]
        if any(ch in "123456789" for ch in mantissa):
            raise ValueError(f"JSON float underflow to 0.0 rejected: {token!r}")
    return val


def _parse_json_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in pairs:
        if type(key) is not str:
            raise ValueError("JSON object key must be str")
        _check_text_string(key, "JSON key", allow_cr=False)
        if key in out:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        out[key] = val
    return out


def _validate_json_tree(node: object, label: str) -> None:
    if node is None or type(node) is bool or type(node) is int:
        return
    if type(node) is float:
        if not math.isfinite(node):
            raise ValueError(f"{label}: non-finite float")
        if node == 0.0 and math.copysign(1.0, node) < 0.0:
            raise ValueError(f"{label}: negative zero float")
        return
    if type(node) is str:
        _check_text_string(node, label, allow_cr=False)
        return
    if type(node) is list:
        for item in node:
            _validate_json_tree(item, label)
        return
    if type(node) is dict:
        for key, val in node.items():
            if type(key) is not str:
                raise ValueError(f"{label}: non-string dict key")
            _check_text_string(key, label, allow_cr=False)
            _validate_json_tree(val, label)
        return
    raise ValueError(f"{label}: unsupported JSON value type {type(node).__name__}")


def parse_strict_json(raw: bytes, label: str) -> object:
    """Single strict JSON parser rejecting NaN/Inf, -0/-0.0, underflow, and duplicate keys."""
    text = decode_strict_utf8_lf(raw, label, allow_crlf=False, require_trailing_lf=True)
    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_json_float,
            parse_int=_parse_json_int,
            object_pairs_hook=_parse_json_object_pairs,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label}: invalid JSON: {exc}") from exc
    _validate_json_tree(parsed, label)
    return parsed


def dump_strict_json(obj: object) -> str:
    """Serialize JSON strictly with allow_nan=False and trailing LF."""
    _validate_json_tree(obj, "json_dump")
    return json.dumps(obj, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def _normalize_comp(comp: str) -> str:
    return unicodedata.normalize("NFC", comp).lower()


def has_git_component(parts: tuple[str, ...] | list[str]) -> bool:
    """Return True if any path component normalizes case-insensitively to '.git'."""
    for comp in parts:
        if _normalize_comp(comp) == ".git":
            return True
    return False


def _validate_path_string(raw_path: str) -> None:
    if type(raw_path) is not str:
        raise ValueError(f"path argument must be str, got {type(raw_path).__name__}")
    if raw_path == "":
        raise ValueError("empty path rejected")
    for idx, ch in enumerate(raw_path):
        code = ord(ch)
        if code < 32 or code == 127 or (0xD800 <= code <= 0xDFFF):
            raise ValueError(f"invalid control or surrogate char in path at index {idx}")


def _resolve_macos_root_symlink(seg: str, nxt: str) -> str:
    if sys.platform != "darwin" or seg not in ("tmp", "var", "etc"):
        raise ValueError(f"symlink component rejected: {nxt!r}")
    target = os.readlink(nxt)
    if target not in (f"private/{seg}", f"/private/{seg}"):
        raise ValueError(f"unexpected OS symlink target for {nxt!r}: {target!r}")
    for check_dir in ("/private", f"/private/{seg}"):
        st = os.lstat(check_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"macOS system target is not a real directory: {check_dir!r}")
    return f"/private/{seg}"


@dataclass(frozen=True)
class SafePathResult:
    resolved: Path
    existing_ancestor: Path
    pending_tail: tuple[str, ...]
    existing_parts: tuple[str, ...]
    raw_parts: tuple[str, ...]
    has_trailing_slash: bool
    exists: bool
    is_dir: bool
    is_reg: bool


def _walk_existing_abs_dir(abs_dir: str) -> str:
    """Validate an absolute directory path from '/' allowing only macOS /tmp,/var,/etc."""
    require(abs_dir.startswith("/"), "working directory must be absolute")
    cur = "/"
    st_root = os.lstat(cur)
    require(not stat.S_ISLNK(st_root.st_mode) and stat.S_ISDIR(st_root.st_mode), "root must be dir")
    for seg in abs_dir.split("/")[1:]:
        if seg == "":
            continue
        if seg in (".", ".."):
            raise ValueError(f"unexpected dot component in cwd: {abs_dir!r}")
        nxt = "/" + seg if cur == "/" else cur + "/" + seg
        st = os.lstat(nxt)
        if stat.S_ISLNK(st.st_mode):
            if cur == "/":
                cur = _resolve_macos_root_symlink(seg, nxt)
                continue
            raise ValueError(f"symlink in current working directory rejected: {nxt!r}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"non-directory in current working directory: {nxt!r}")
        cur = nxt
    return cur


def resolve_safe_path(
    raw_path: str,
    *,
    allow_missing_tail: bool = False,
    expect_dir: bool | None = None,
    expect_file: bool | None = None,
) -> SafePathResult:
    """Resolve raw POSIX path components before any lexical collapsing.

    Checks non-symlink on every component and non-symlink directory before every
    '.', '..', trailing '/', or descent step. Allows only macOS /tmp, /var, /etc
    leading OS symlinks.
    """
    _validate_path_string(raw_path)
    has_trailing_slash = raw_path.endswith("/")
    raw_split = raw_path.split("/")
    raw_nonempty = tuple(seg for seg in raw_split if seg != "")

    if raw_path.startswith("/"):
        cur = "/"
        segments = raw_split[1:]
    else:
        cur = _walk_existing_abs_dir(os.getcwd())
        segments = raw_split

    cur_is_dir = True
    cur_is_reg = False
    in_missing_tail = False
    existing_ancestor = cur
    pending_tail: list[str] = []

    for idx, seg in enumerate(segments):
        is_last = idx == len(segments) - 1
        if in_missing_tail:
            if seg == "":
                if is_last:
                    if expect_file is True:
                        raise ValueError(f"trailing slash rejected for file path: {raw_path!r}")
                    continue
                raise ValueError(f"empty path segment rejected in missing tail: {raw_path!r}")
            if seg in (".", ".."):
                raise ValueError(f"dot traversal rejected after missing component: {raw_path!r}")
            pending_tail.append(seg)
            continue

        # Still walking existing components
        if seg == "":
            # Caused by '/' (either repeated slash or trailing slash)
            if not cur_is_dir:
                raise ValueError(f"trailing or extra slash on non-directory rejected: {raw_path!r}")
            continue

        if seg == ".":
            if not cur_is_dir:
                raise ValueError(f"cannot traverse '.' through non-directory: {raw_path!r}")
            st_cur = os.lstat(cur)
            if stat.S_ISLNK(st_cur.st_mode) or not stat.S_ISDIR(st_cur.st_mode):
                raise ValueError(f"directory check failed on '.': {cur!r}")
            continue

        if seg == "..":
            if not cur_is_dir:
                raise ValueError(f"cannot traverse '..' through non-directory: {raw_path!r}")
            st_cur = os.lstat(cur)
            if stat.S_ISLNK(st_cur.st_mode) or not stat.S_ISDIR(st_cur.st_mode):
                raise ValueError(f"directory check failed on '..': {cur!r}")
            parent = os.path.dirname(cur) or "/"
            st_par = os.lstat(parent)
            if stat.S_ISLNK(st_par.st_mode) or not stat.S_ISDIR(st_par.st_mode):
                raise ValueError(f"parent is not a real directory: {parent!r}")
            cur = parent
            cur_is_dir = True
            cur_is_reg = False
            continue

        # Descending into named child seg
        if not cur_is_dir:
            raise ValueError(f"cannot descend through non-directory {cur!r} in {raw_path!r}")
        st_cur = os.lstat(cur)
        if stat.S_ISLNK(st_cur.st_mode) or not stat.S_ISDIR(st_cur.st_mode):
            raise ValueError(f"ancestor is not a real directory: {cur!r}")

        nxt = "/" + seg if cur == "/" else cur + "/" + seg
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            if not allow_missing_tail:
                raise ValueError(f"path does not exist: {raw_path!r}") from None
            in_missing_tail = True
            existing_ancestor = cur
            pending_tail.append(seg)
            cur_is_dir = False
            cur_is_reg = False
            continue
        except OSError as exc:
            raise ValueError(f"cannot lstat path component {nxt!r}: {exc}") from exc

        if stat.S_ISLNK(st.st_mode):
            if cur == "/":
                cur = _resolve_macos_root_symlink(seg, nxt)
                cur_is_dir = True
                cur_is_reg = False
                continue
            raise ValueError(f"symlink component rejected: {nxt!r}")

        mode = st.st_mode
        if stat.S_ISDIR(mode):
            cur = nxt
            cur_is_dir = True
            cur_is_reg = False
        elif stat.S_ISREG(mode):
            cur = nxt
            cur_is_dir = False
            cur_is_reg = True
        else:
            raise ValueError(f"non-regular, non-directory path component rejected: {nxt!r}")

    if not in_missing_tail:
        existing_ancestor = cur
        if has_trailing_slash and not cur_is_dir:
            raise ValueError(f"trailing slash on non-directory rejected: {raw_path!r}")
        if expect_dir is True and not cur_is_dir:
            raise ValueError(f"expected directory path: {raw_path!r}")
        if expect_file is True and not cur_is_reg:
            raise ValueError(f"expected regular file path: {raw_path!r}")
        resolved_path = Path(cur)
        existing_parts = tuple(p for p in cur.split("/") if p != "")
        return SafePathResult(
            resolved=resolved_path,
            existing_ancestor=resolved_path,
            pending_tail=(),
            existing_parts=existing_parts,
            raw_parts=raw_nonempty,
            has_trailing_slash=has_trailing_slash,
            exists=True,
            is_dir=cur_is_dir,
            is_reg=cur_is_reg,
        )

    if has_trailing_slash and expect_file is True:
        raise ValueError(f"trailing slash rejected for file path: {raw_path!r}")
    anc_path = Path(existing_ancestor)
    resolved_path = anc_path.joinpath(*pending_tail)
    existing_parts = tuple(p for p in existing_ancestor.split("/") if p != "")
    return SafePathResult(
        resolved=resolved_path,
        existing_ancestor=anc_path,
        pending_tail=tuple(pending_tail),
        existing_parts=existing_parts,
        raw_parts=raw_nonempty,
        has_trailing_slash=has_trailing_slash,
        exists=False,
        is_dir=False,
        is_reg=False,
    )


def is_same_or_descendant(path: Path, ancestor: Path) -> bool:
    """Return True if existing path equals or descends from ancestor using samefile."""
    cur = path
    while True:
        try:
            if os.path.samefile(cur, ancestor):
                return True
        except OSError:
            pass
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def collect_protected_inodes(
    repo_root: Path,
    *,
    allow_canonical_rel: str | None = None,
) -> set[tuple[int, int]]:
    """Collect (st_dev, st_ino) for all protected repo files and dirs (including .git)."""
    protected: set[tuple[int, int]] = set()

    def _on_err(err: OSError) -> None:
        raise ValueError(f"error scanning protected repository entries: {err}")

    st_root = os.lstat(repo_root)
    protected.add((st_root.st_dev, st_root.st_ino))

    for dirpath, dirnames, filenames in os.walk(repo_root, topdown=True, onerror=_on_err, followlinks=False):
        dp = Path(dirpath)
        for name in dirnames:
            full = dp / name
            st = os.lstat(full)
            protected.add((st.st_dev, st.st_ino))
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"symlink directory inside repository rejected: {full}")
        for name in filenames:
            full = dp / name
            rel = full.relative_to(repo_root).as_posix()
            st = os.lstat(full)
            if allow_canonical_rel is not None and rel == allow_canonical_rel:
                continue
            protected.add((st.st_dev, st.st_ino))
    return protected


@dataclass
class BoundOutputTarget:
    ancestor_fd: int
    ancestor_id: tuple[int, int]
    ancestor_path: Path
    pending_dirs: tuple[str, ...]
    filename: str
    is_canonical: bool
    canonical_rel: str | None
    protected_inodes: set[tuple[int, int]]
    final_display_path: Path


def close_bound_target(bound: BoundOutputTarget) -> None:
    """Close bound directory descriptor safely."""
    if bound.ancestor_fd >= 0:
        os.close(bound.ancestor_fd)
        bound.ancestor_fd = -1


def bind_output_target(
    raw_output: str,
    repo_root: Path,
    *,
    mode: str,
    default_filename: str,
    canonical_rel: str,
) -> BoundOutputTarget:
    """Validate and bind output ancestor directory descriptor before preflight/render.

    mode:
      - 'dir': target argument is a directory; writes default_filename inside it.
      - 'file_or_dir': directory if existing dir, trailing slash, or missing non-'.png' tail;
        otherwise file path.
      - 'file': target argument is a file path.
    """
    require(mode in ("dir", "file_or_dir", "file"), "invalid output binding mode")
    if mode == "dir":
        res = resolve_safe_path(raw_output, allow_missing_tail=True, expect_dir=True)
    elif mode == "file":
        res = resolve_safe_path(raw_output, allow_missing_tail=True, expect_file=True)
    else:
        res = resolve_safe_path(raw_output, allow_missing_tail=True)

    # Reject ANY .git component in raw args, existing ancestor, pending tail, or default_filename
    if (
        has_git_component(res.raw_parts)
        or has_git_component(res.existing_parts)
        or has_git_component(res.pending_tail)
        or _normalize_comp(default_filename) == ".git"
    ):
        raise ValueError(f"output path may not contain a .git component: {raw_output!r}")

    # Determine target parent path, pending directories, and target filename
    if mode == "dir":
        if res.exists:
            require(res.is_dir, f"output directory is not a directory: {raw_output!r}")
            ancestor_path = res.resolved
            pending_dirs: tuple[str, ...] = ()
            filename = default_filename
        else:
            ancestor_path = res.existing_ancestor
            pending_dirs = res.pending_tail
            filename = default_filename
    elif mode == "file":
        if res.exists:
            require(res.is_reg, f"output file is not a regular file: {raw_output!r}")
            ancestor_path = res.resolved.parent
            pending_dirs = ()
            filename = res.resolved.name
        else:
            require(len(res.pending_tail) >= 1, f"invalid missing file target: {raw_output!r}")
            ancestor_path = res.existing_ancestor
            pending_dirs = res.pending_tail[:-1]
            filename = res.pending_tail[-1]
    else:
        # file_or_dir: directory by default; regular file or missing .png tail treated as file
        if res.exists:
            if res.is_dir:
                ancestor_path = res.resolved
                pending_dirs = ()
                filename = default_filename
            elif res.is_reg:
                if not _normalize_comp(res.resolved.name).endswith(".png"):
                    raise ValueError(f"existing non-PNG regular file rejected as output target: {raw_output!r}")
                ancestor_path = res.resolved.parent
                pending_dirs = ()
                filename = res.resolved.name
            else:
                raise ValueError(f"unsupported existing output target: {raw_output!r}")
        else:
            require(len(res.pending_tail) >= 1, f"invalid missing output target: {raw_output!r}")
            last_comp = res.pending_tail[-1]
            if not res.has_trailing_slash and _normalize_comp(last_comp).endswith(".png"):
                ancestor_path = res.existing_ancestor
                pending_dirs = res.pending_tail[:-1]
                filename = last_comp
            else:
                ancestor_path = res.existing_ancestor
                pending_dirs = res.pending_tail
                filename = default_filename

    if filename in ("", ".", "..") or "/" in filename or _normalize_comp(filename) == ".git":
        raise ValueError(f"invalid output filename: {filename!r}")
    if has_git_component(pending_dirs):
        raise ValueError(f"output path may not contain a .git component: {raw_output!r}")

    # Containment and canonical alias check
    canon_path = repo_root / canonical_rel
    canon_parent = canon_path.parent
    canon_name = canon_path.name

    inside_repo = is_same_or_descendant(ancestor_path, repo_root)
    is_canonical = False
    if inside_repo:
        # Inside the repository, ONLY the exact canonical target (or its case/Unicode alias)
        # is permitted. Normalize to exact canonical directory and exact canonical filename.
        direct_canonical = (
            len(pending_dirs) == 0
            and os.path.samefile(ancestor_path, canon_parent)
            and _normalize_comp(filename) == _normalize_comp(canon_name)
        )
        parent_alias_canonical = (
            len(pending_dirs) == 1
            and os.path.samefile(ancestor_path, canon_parent.parent)
            and _normalize_comp(pending_dirs[0]) == _normalize_comp(canon_parent.name)
            and _normalize_comp(filename) == _normalize_comp(canon_name)
        )
        if direct_canonical or parent_alias_canonical:
            is_canonical = True
            ancestor_path = canon_parent
            pending_dirs = ()
            filename = canon_name
        else:
            raise ValueError(
                f"non-canonical in-repo output target rejected: {raw_output!r}"
            )

    protected = collect_protected_inodes(
        repo_root,
        allow_canonical_rel=canonical_rel if is_canonical else None,
    )

    # Bind existing ancestor directory descriptor BEFORE preflight and rendering
    st_anc_pre = os.lstat(ancestor_path)
    if stat.S_ISLNK(st_anc_pre.st_mode) or not stat.S_ISDIR(st_anc_pre.st_mode):
        raise ValueError(f"output ancestor is not a real directory: {ancestor_path}")

    anc_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        ancestor_fd = os.open(os.fspath(ancestor_path), anc_flags)
    except OSError as exc:
        raise ValueError(f"cannot bind output directory {ancestor_path}: {exc}") from exc

    try:
        st_anc_fd = os.fstat(ancestor_fd)
        if not stat.S_ISDIR(st_anc_fd.st_mode):
            raise ValueError(f"bound output descriptor is not a directory: {ancestor_path}")
        ancestor_id = (st_anc_fd.st_dev, st_anc_fd.st_ino)
        if ancestor_id != (st_anc_pre.st_dev, st_anc_pre.st_ino):
            raise ValueError(f"output ancestor identity changed during bind: {ancestor_path}")

        # If target already exists inside ancestor_fd (no pending_dirs), validate it now
        if len(pending_dirs) == 0:
            try:
                st_tgt = os.lstat(filename, dir_fd=ancestor_fd)
            except FileNotFoundError:
                st_tgt = None
            if st_tgt is not None:
                if stat.S_ISLNK(st_tgt.st_mode) or not stat.S_ISREG(st_tgt.st_mode):
                    raise ValueError(f"existing output target is not a regular file: {raw_output!r}")
                if (st_tgt.st_dev, st_tgt.st_ino) in protected:
                    raise ValueError(f"output target aliases a protected repository file: {raw_output!r}")
    except Exception:
        os.close(ancestor_fd)
        raise

    final_display = ancestor_path.joinpath(*pending_dirs, filename)
    return BoundOutputTarget(
        ancestor_fd=ancestor_fd,
        ancestor_id=ancestor_id,
        ancestor_path=ancestor_path,
        pending_dirs=pending_dirs,
        filename=filename,
        is_canonical=is_canonical,
        canonical_rel=canonical_rel if is_canonical else None,
        protected_inodes=protected,
        final_display_path=final_display,
    )


def publish_bytes_atomic(bound: BoundOutputTarget, payload: bytes) -> Path:
    """Publish bytes atomically via bound dir_fd, mkdir/open(O_NOFOLLOW), O_EXCL, os.replace."""
    require(bound.ancestor_fd >= 0, "bound output directory descriptor is closed")
    st_now = os.fstat(bound.ancestor_fd)
    if (st_now.st_dev, st_now.st_ino) != bound.ancestor_id:
        raise ValueError("bound output directory identity changed before publish")

    cur_fd = os.dup(bound.ancestor_fd)
    try:
        for sub in bound.pending_dirs:
            if sub in ("", ".", "..") or "/" in sub or _normalize_comp(sub) == ".git":
                raise ValueError(f"unsafe pending directory component: {sub!r}")
            try:
                os.mkdir(sub, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            next_fd = os.open(
                sub,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=cur_fd,
            )
            os.close(cur_fd)
            cur_fd = next_fd
            st_sub = os.fstat(cur_fd)
            if not stat.S_ISDIR(st_sub.st_mode):
                raise ValueError(f"pending component is not a directory: {sub!r}")

        # Re-check target inside final bound dir_fd immediately before publish
        try:
            st_tgt = os.lstat(bound.filename, dir_fd=cur_fd)
        except FileNotFoundError:
            st_tgt = None
        if st_tgt is not None:
            if stat.S_ISLNK(st_tgt.st_mode) or not stat.S_ISREG(st_tgt.st_mode):
                raise ValueError(f"target is not a regular file at publish time: {bound.filename!r}")
            if (st_tgt.st_dev, st_tgt.st_ino) in bound.protected_inodes:
                raise ValueError(f"target aliases protected repository file at publish time: {bound.filename!r}")

        tmp_name = f".tmp_{os.getpid()}_{secrets.token_hex(8)}"
        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        tmp_fd = os.open(tmp_name, tmp_flags, 0o644, dir_fd=cur_fd)
        tmp_created = True
        try:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                n = os.write(tmp_fd, view[written:])
                if n <= 0:
                    raise ValueError("short write while staging output file")
                written += n
            os.fsync(tmp_fd)
        except Exception:
            os.close(tmp_fd)
            if tmp_created:
                try:
                    os.unlink(tmp_name, dir_fd=cur_fd)
                except OSError:
                    pass
            raise
        os.close(tmp_fd)

        try:
            os.replace(tmp_name, bound.filename, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
            raise
    finally:
        os.close(cur_fd)

    return bound.final_display_path


def validate_orcid(orcid: object) -> str:
    """Validate ASCII ORCID format and ISO 7064 MOD 11-2 check digit."""
    if type(orcid) is not str:
        raise ValueError(f"ORCID must be str, got {type(orcid).__name__}")
    if _ORCID_RE.fullmatch(orcid) is None:
        raise ValueError(f"invalid ASCII ORCID syntax: {orcid!r}")
    digits = orcid.replace("-", "")
    total = 0
    for ch in digits[:-1]:
        total = (total + (ord(ch) - 48)) * 2
    remainder = total % 11
    result = (12 - remainder) % 11
    expected_check = "X" if result == 10 else chr(48 + result)
    if digits[-1] != expected_check:
        raise ValueError(f"ORCID ISO 7064 MOD 11-2 check digit mismatch: {orcid!r}")
    return orcid


def validate_zenodo_metadata(raw: bytes) -> dict[str, object]:
    """Validate closed-schema .zenodo.json and creator ORCID checksum."""
    data = parse_strict_json(raw, ".zenodo.json")
    if type(data) is not dict:
        raise ValueError(".zenodo.json root must be a JSON object")

    expected_keys = {"title", "upload_type", "description", "creators", "license", "keywords"}
    actual_keys = set(data.keys())
    if actual_keys != expected_keys:
        extra = sorted(actual_keys - expected_keys)
        missing = sorted(expected_keys - actual_keys)
        raise ValueError(f".zenodo.json schema mismatch: missing={missing}, extra={extra}")

    require_non_empty_str(data["title"], ".zenodo.json title")
    require(data["upload_type"] == "dataset", ".zenodo.json upload_type must be 'dataset'")
    require_non_empty_str(data["description"], ".zenodo.json description")
    require(data["license"] == "MIT", ".zenodo.json license must be 'MIT'")

    keywords = data["keywords"]
    if type(keywords) is not list or len(keywords) == 0:
        raise ValueError(".zenodo.json keywords must be a non-empty list")
    seen_kw: set[str] = set()
    for idx, kw in enumerate(keywords):
        val = require_non_empty_str(kw, f".zenodo.json keywords[{idx}]")
        if val in seen_kw:
            raise ValueError(f".zenodo.json duplicate keyword: {val!r}")
        seen_kw.add(val)

    creators = data["creators"]
    if type(creators) is not list or len(creators) == 0:
        raise ValueError(".zenodo.json creators must be a non-empty list")
    creator_keys = {"name", "affiliation", "orcid"}
    found_primary = False
    for idx, entry in enumerate(creators):
        if type(entry) is not dict:
            raise ValueError(f".zenodo.json creators[{idx}] must be an object")
        if set(entry.keys()) != creator_keys:
            raise ValueError(f".zenodo.json creators[{idx}] must have exact keys {sorted(creator_keys)}")
        name = require_non_empty_str(entry["name"], f".zenodo.json creators[{idx}].name")
        require_non_empty_str(entry["affiliation"], f".zenodo.json creators[{idx}].affiliation")
        orcid = validate_orcid(entry["orcid"])
        if name == EXPECTED_CREATOR_NAME:
            require(orcid == EXPECTED_ORCID, f".zenodo.json primary creator ORCID must be {EXPECTED_ORCID}")
            found_primary = True
    require(found_primary, f".zenodo.json must include creator {EXPECTED_CREATOR_NAME!r}")
    return data


def _validate_git_ref_component(comp: str, full_ref: str) -> None:
    if comp == "":
        raise ValueError(f"empty git ref component in {full_ref!r}")
    if comp.startswith("."):
        raise ValueError(f"leading dot in git ref component {comp!r} ({full_ref!r})")
    if comp.endswith("."):
        raise ValueError(f"trailing dot in git ref component {comp!r} ({full_ref!r})")
    if comp.endswith(".lock"):
        raise ValueError(f".lock suffix in git ref component {comp!r} ({full_ref!r})")
    if comp == "@":
        raise ValueError(f"bare '@' component in git ref {full_ref!r}")
    if ".." in comp or "@{" in comp:
        raise ValueError(f"forbidden sequence in git ref component {comp!r}")
    for ch in comp:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F or ch in ("~", "^", ":", "?", "*", "[", "\\"):
            raise ValueError(f"forbidden char {ch!r} in git ref {full_ref!r}")


def validate_git_ref_name(refname: str) -> None:
    """Validate a git ref name under refs/... against git-check-ref-format rules."""
    if type(refname) is not str:
        raise ValueError("git ref name must be str")
    if not refname.startswith("refs/"):
        raise ValueError(f"git ref must start with 'refs/': {refname!r}")
    if refname.endswith("/") or "//" in refname or ".." in refname or "@{" in refname:
        raise ValueError(f"malformed git ref name: {refname!r}")
    parts = refname.split("/")
    if len(parts) < 2:
        raise ValueError(f"git ref missing name after 'refs/': {refname!r}")
    for comp in parts[1:]:
        _validate_git_ref_component(comp, refname)


def _validate_git_ref_file(path: Path) -> None:
    raw = read_regular_bytes(path, max_bytes=4096)
    text = decode_strict_utf8_lf(raw, f".git ref {path.name}", allow_crlf=False, require_trailing_lf=True)
    lines = split_strict_lines(text)
    if len(lines) != 1:
        raise ValueError(f"git ref file must contain exactly 1 line: {path}")
    line = lines[0]
    if _GIT_SHA1_RE.fullmatch(line) is not None:
        return
    if line.startswith("ref: "):
        validate_git_ref_name(line[5:])
        return
    raise ValueError(f"invalid git ref content in {path}: {line!r}")


def validate_git_dir(git_dir: Path) -> None:
    """Strictly validate top-level .git directory when present."""
    st_git = os.lstat(git_dir)
    if stat.S_ISLNK(st_git.st_mode) or not stat.S_ISDIR(st_git.st_mode):
        raise ValueError(f".git must be a non-symlink directory: {git_dir}")

    try:
        top_entries = sorted(os.listdir(git_dir))
    except OSError as exc:
        raise ValueError(f"cannot list .git directory: {exc}") from exc

    top_set = set(top_entries)
    for req_entry in ("HEAD", "config", "objects", "refs"):
        if req_entry not in top_set:
            raise ValueError(f".git missing required entry: {req_entry}")

    for name in top_entries:
        full = git_dir / name
        st = os.lstat(full)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"symlink inside .git rejected: {full}")
        if stat.S_ISDIR(st.st_mode):
            if name not in _ALLOWED_GIT_TOP_DIRS:
                raise ValueError(f"unexpected top-level directory inside .git: {name!r}")
        elif stat.S_ISREG(st.st_mode):
            if name not in _ALLOWED_GIT_TOP_FILES:
                raise ValueError(f"unexpected top-level file inside .git: {name!r}")
        else:
            raise ValueError(f"non-regular entry inside .git rejected: {full}")

    # Validate HEAD and config
    _validate_git_ref_file(git_dir / "HEAD")
    cfg_raw = read_regular_bytes(git_dir / "config", max_bytes=1024 * 1024)
    cfg_text = decode_strict_utf8_lf(cfg_raw, ".git/config", allow_crlf=False, require_trailing_lf=True)
    cfg_lines = split_strict_lines(cfg_text)
    if not any(line.strip() == "[core]" for line in cfg_lines):
        raise ValueError(".git/config missing [core] section")

    # Global recursive safety walk over .git: zero symlinks, unreadable subtrees, non-regular files, or .py files
    def _on_git_walk_err(err: OSError) -> None:
        raise ValueError(f"unreadable subtree inside .git: {err}")

    for dirpath, dirnames, filenames in os.walk(git_dir, topdown=True, onerror=_on_git_walk_err, followlinks=False):
        dp = Path(dirpath)
        for dname in dirnames:
            dfull = dp / dname
            st = os.lstat(dfull)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"symlink or non-directory inside .git rejected: {dfull}")
            low = dname.lower()
            if low.endswith(".py") or low.endswith(".pyc") or low.endswith(".pyo"):
                raise ValueError(f"Python path inside .git rejected: {dfull}")
        for fname in filenames:
            ffull = dp / fname
            st = os.lstat(ffull)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ValueError(f"symlink or non-regular file inside .git rejected: {ffull}")
            low = fname.lower()
            if low.endswith(".py") or low.endswith(".pyc") or low.endswith(".pyo"):
                raise ValueError(f"Python file inside .git rejected: {ffull}")

    # Strict .git/objects validation
    objects_dir = git_dir / "objects"
    for entry in sorted(os.listdir(objects_dir)):
        full = objects_dir / entry
        st = os.lstat(full)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"unexpected non-directory in .git/objects: {entry!r}")
        if entry == "info":
            for item in sorted(os.listdir(full)):
                item_path = full / item
                ist = os.lstat(item_path)
                if item == "commit-graphs":
                    if not stat.S_ISDIR(ist.st_mode):
                        raise ValueError(".git/objects/info/commit-graphs must be a directory")
                    for cg in sorted(os.listdir(item_path)):
                        cg_path = item_path / cg
                        cgst = os.lstat(cg_path)
                        if not stat.S_ISREG(cgst.st_mode) or _GIT_COMMIT_GRAPH_FILE_RE.fullmatch(cg) is None:
                            raise ValueError(f"unexpected entry in .git/objects/info/commit-graphs: {cg!r}")
                elif stat.S_ISREG(ist.st_mode) and item in _ALLOWED_GIT_OBJECTS_INFO_FILES:
                    continue
                else:
                    raise ValueError(f"unexpected entry in .git/objects/info: {item!r}")
        elif entry == "pack":
            for item in sorted(os.listdir(full)):
                item_path = full / item
                ist = os.lstat(item_path)
                if not stat.S_ISREG(ist.st_mode):
                    raise ValueError(f"unexpected non-regular entry in .git/objects/pack: {item!r}")
                if item != "multi-pack-index" and _GIT_PACK_FILE_RE.fullmatch(item) is None:
                    raise ValueError(f"unexpected file in .git/objects/pack: {item!r}")
        elif _GIT_OBJ_DIR_RE.fullmatch(entry) is not None:
            for item in sorted(os.listdir(full)):
                item_path = full / item
                ist = os.lstat(item_path)
                if not stat.S_ISREG(ist.st_mode) or _GIT_OBJ_FILE_RE.fullmatch(item) is None:
                    raise ValueError(f"unexpected entry in .git/objects/{entry}: {item!r}")
        else:
            raise ValueError(f"unexpected directory in .git/objects: {entry!r}")

    # Strict .git/refs validation: validate EVERY loose ref path and subdir below .git/refs/
    refs_dir = git_dir / "refs"
    for dirpath, dirnames, filenames in os.walk(refs_dir, topdown=True, onerror=_on_git_walk_err, followlinks=False):
        dp = Path(dirpath)
        for dname in dirnames:
            rel_dir = (dp / dname).relative_to(refs_dir).as_posix()
            validate_git_ref_name("refs/" + rel_dir)
        for fname in filenames:
            ffull = dp / fname
            rel_ref = ffull.relative_to(refs_dir).as_posix()
            validate_git_ref_name("refs/" + rel_ref)
            _validate_git_ref_file(ffull)


def validate_png_bytes(raw: bytes, *, max_bytes: int = MAX_FIGURE_BYTES) -> tuple[int, int, int, int]:
    """Perform full PNG structural, zlib/scanline, and Pillow verification.

    Returns (width, height, bit_depth, color_type).
    """
    if type(raw) is not bytes:
        raise ValueError("PNG payload must be bytes")
    require_int(max_bytes, "max_bytes")
    if len(raw) == 0 or len(raw) > max_bytes:
        raise ValueError(f"PNG size out of bounds: {len(raw)} bytes (limit {max_bytes})")
    if not raw.startswith(_PNG_MAGIC):
        raise ValueError("invalid PNG magic header")

    pos = 8
    total_len = len(raw)
    ihdr_seen = False
    plte_seen = False
    plte_entries = 0
    idat_started = False
    idat_finished = False
    iend_seen = False
    idat_parts: list[bytes] = []

    width = 0
    height = 0
    bit_depth = 0
    color_type = 0
    interlace = 0

    while pos < total_len:
        if pos + 12 > total_len:
            raise ValueError("truncated PNG chunk header")
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        if length > 0x7FFFFFFF or pos + 12 + length > total_len:
            raise ValueError("invalid or truncated PNG chunk length")
        ctype = raw[pos + 4 : pos + 8]
        for byte_val in ctype:
            if not ((65 <= byte_val <= 90) or (97 <= byte_val <= 122)):
                raise ValueError(f"invalid PNG chunk type syntax: {ctype!r}")
        data = raw[pos + 8 : pos + 8 + length]
        expected_crc = struct.unpack(">I", raw[pos + 8 + length : pos + 12 + length])[0]
        actual_crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise ValueError(f"PNG CRC32 mismatch in chunk {ctype.decode('ascii')}")

        pos += 12 + length

        if not ihdr_seen:
            if ctype != b"IHDR":
                raise ValueError(f"first PNG chunk must be IHDR, got {ctype.decode('ascii')}")
            if length != 13:
                raise ValueError(f"IHDR length must be 13, got {length}")
            width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", data)
            if width == 0 or height == 0 or width > 20000 or height > 20000:
                raise ValueError(f"invalid PNG dimensions: {width}x{height}")
            if color_type not in _PNG_VALID_BIT_DEPTHS:
                raise ValueError(f"invalid PNG color type: {color_type}")
            if bit_depth not in _PNG_VALID_BIT_DEPTHS[color_type]:
                raise ValueError(f"invalid PNG bit depth {bit_depth} for color type {color_type}")
            if comp != 0 or flt != 0 or interlace not in (0, 1):
                raise ValueError(f"invalid PNG IHDR flags: comp={comp}, flt={flt}, interlace={interlace}")
            ihdr_seen = True
            continue

        if ctype == b"IHDR":
            raise ValueError("duplicate IHDR chunk")

        is_critical = (ctype[0] & 0x20) == 0
        if is_critical and ctype not in _PNG_CRITICAL_CHUNKS:
            raise ValueError(f"unknown critical PNG chunk rejected: {ctype.decode('ascii')}")

        if ctype == b"PLTE":
            if plte_seen:
                raise ValueError("duplicate PLTE chunk")
            if idat_started:
                raise ValueError("PLTE chunk after IDAT")
            if color_type in (0, 4):
                raise ValueError(f"PLTE chunk forbidden for grayscale color type {color_type}")
            if length == 0 or length % 3 != 0 or length > 768:
                raise ValueError(f"invalid PLTE length: {length}")
            if color_type == 3 and length > 3 * (1 << bit_depth):
                raise ValueError(f"PLTE exceeds max entries for bit depth {bit_depth}: {length}")
            plte_seen = True
            plte_entries = length // 3
        elif ctype == b"IDAT":
            if idat_finished:
                raise ValueError("non-contiguous IDAT chunk")
            if color_type == 3 and not plte_seen:
                raise ValueError("indexed PNG missing PLTE before IDAT")
            idat_started = True
            idat_parts.append(data)
        else:
            if idat_started:
                idat_finished = True
            if ctype == b"IEND":
                if length != 0:
                    raise ValueError(f"IEND chunk must be empty, got {length} bytes")
                if pos != total_len:
                    raise ValueError(f"trailing bytes after IEND: {total_len - pos} bytes")
                iend_seen = True
                break

    if not ihdr_seen or not idat_parts or not iend_seen:
        raise ValueError("PNG missing required IHDR, IDAT, or IEND chunk")

    # Decompress IDAT stream and validate zlib termination + exact scanline length & filters
    bpp = _PNG_SAMPLES_PER_PIXEL[color_type] * bit_depth
    if interlace == 0:
        row_bytes = (width * bpp + 7) // 8
        expected_size = height * (1 + row_bytes)
        pass_shapes = [(height, row_bytes)]
    else:
        expected_size = 0
        pass_shapes = []
        for x0, y0, dx, dy in _ADAM7_PASSES:
            pw = (width - x0 + dx - 1) // dx if width > x0 else 0
            ph = (height - y0 + dy - 1) // dy if height > y0 else 0
            if pw > 0 and ph > 0:
                rb = (pw * bpp + 7) // 8
                expected_size += ph * (1 + rb)
                pass_shapes.append((ph, rb))

    decomp = zlib.decompressobj()
    try:
        inflated = decomp.decompress(b"".join(idat_parts), expected_size + 1)
        inflated += decomp.flush()
    except zlib.error as exc:
        raise ValueError(f"PNG IDAT zlib decompression failed: {exc}") from exc

    if not decomp.eof:
        raise ValueError("PNG IDAT zlib stream did not reach EOF")
    if decomp.unused_data != b"" or decomp.unconsumed_tail != b"":
        raise ValueError("PNG IDAT zlib stream has trailing unused data")
    if len(inflated) != expected_size:
        raise ValueError(f"PNG scanline byte length mismatch: got {len(inflated)}, expected {expected_size}")

    offset = 0
    for ph, rb in pass_shapes:
        stride = 1 + rb
        for _ in range(ph):
            flt_byte = inflated[offset]
            if flt_byte > 4:
                raise ValueError(f"invalid PNG scanline filter byte: {flt_byte}")
            offset += stride

    # Pillow verification: verify() + load() + palette index bounds
    try:
        with Image.open(io.BytesIO(raw)) as im_verify:
            im_verify.verify()
        with Image.open(io.BytesIO(raw)) as im:
            im.load()
            if im.format != "PNG":
                raise ValueError(f"Pillow format mismatch: {im.format!r}")
            if im.size != (width, height):
                raise ValueError(f"Pillow size mismatch: {im.size} != {(width, height)}")
            if color_type == 3:
                if im.mode != "P":
                    raise ValueError(f"indexed PNG expected Pillow mode 'P', got {im.mode!r}")
                lo_idx, hi_idx = im.getextrema()
                if lo_idx < 0 or hi_idx >= plte_entries:
                    raise ValueError(f"PNG palette index out of bounds: max={hi_idx}, plte={plte_entries}")
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Pillow PNG verification failed: {exc}") from exc

    return (width, height, bit_depth, color_type)


def read_repo_bytes(
    repo_root: Path,
    rel: str,
    bytes_cache: dict[str, bytes],
    *,
    max_bytes: int | None = None,
) -> bytes:
    """Read a repository file once via bytes_cache."""
    return read_regular_bytes(repo_root / rel, max_bytes=max_bytes, cache=bytes_cache, cache_key=rel)


def verify_repo_inventory(
    repo_root: Path,
    *,
    allow_missing_rels: frozenset[str] = frozenset(),
) -> None:
    """Recursively verify exact repo inventory, zero symlinks/surplus, and strict .git."""
    st_root = os.lstat(repo_root)
    if stat.S_ISLNK(st_root.st_mode) or not stat.S_ISDIR(st_root.st_mode):
        raise ValueError(f"repository root must be a real directory: {repo_root}")

    found_dirs: set[str] = set()
    found_files: set[str] = set()

    def _on_walk_err(err: OSError) -> None:
        raise ValueError(f"repository walk error: {err}")

    for dirpath, dirnames, filenames in os.walk(repo_root, topdown=True, onerror=_on_walk_err, followlinks=False):
        dp = Path(dirpath)
        is_top = dp == repo_root

        if is_top and ".git" in dirnames:
            dirnames.remove(".git")
            validate_git_dir(repo_root / ".git")

        for dname in list(dirnames):
            dfull = dp / dname
            st = os.lstat(dfull)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"symlink or non-directory rejected in repo: {dfull}")
            rel = dfull.relative_to(repo_root).as_posix()
            if rel not in EXPECTED_DIRS:
                raise ValueError(f"surplus directory rejected in repo: {rel!r}")
            found_dirs.add(rel)

        for fname in filenames:
            ffull = dp / fname
            if is_top and fname == ".git":
                raise ValueError(".git must be a directory, not a file")
            st = os.lstat(ffull)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ValueError(f"symlink or non-regular file rejected in repo: {ffull}")
            rel = ffull.relative_to(repo_root).as_posix()
            if rel not in EXPECTED_REPO_FILES:
                raise ValueError(f"surplus file rejected in repo: {rel!r}")
            found_files.add(rel)

    if found_dirs != EXPECTED_DIRS:
        missing_d = sorted(EXPECTED_DIRS - found_dirs)
        raise ValueError(f"missing expected directories: {missing_d}")

    missing_files = EXPECTED_REPO_FILES - found_files
    disallowed_missing = sorted(missing_files - allow_missing_rels)
    if disallowed_missing:
        raise ValueError(f"missing expected repository files: {disallowed_missing}")


def validate_catalog_csv(raw: bytes) -> dict[str, set[int]]:
    """Strictly parse catalog/order180_classification.csv and verify witness counts."""
    text = decode_strict_utf8_lf(raw, "catalog/order180_classification.csv", allow_crlf=True, require_trailing_lf=True)
    lines = split_strict_lines(text, crlf=True)
    rows = list(csv.reader(lines))
    require(len(rows) == 44, f"catalog must have 1 header + 43 rows, got {len(rows)}")
    expected_header = ["weight", "category", "is_prime", "od2_immune", "group", "mat_sha256", "seq_sha256", "notes"]
    require(rows[0] == expected_header, "catalog header mismatch")

    by_category: dict[str, set[int]] = {
        "strictly_doubling_immune": set(),
        "conditional_order90_2k_plus_2": set(),
        "elementary_reclassified": set(),
    }
    dir_map = {
        "strictly_doubling_immune": "witnesses/strictly_immune",
        "conditional_order90_2k_plus_2": "witnesses/conditional_doubling",
        "elementary_reclassified": "witnesses/elementary_reclassified",
    }
    seen_weights: set[int] = set()
    for row_idx, row in enumerate(rows[1:], start=2):
        require(len(row) == 8, f"catalog row {row_idx} must have 8 columns")
        w_str, cat, is_prime, od2, grp, mat_h, seq_h, notes = row
        require(w_str.isdigit(), f"catalog row {row_idx} invalid weight {w_str!r}")
        w = int(w_str)
        require(0 <= w <= 180 and w not in seen_weights, f"catalog row {row_idx} duplicate/out-of-range weight {w}")
        seen_weights.add(w)
        require(cat in by_category, f"catalog row {row_idx} unknown category {cat!r}")
        require(is_prime in ("true", "false"), f"catalog row {row_idx} invalid is_prime")
        require(od2 in ("true", "false"), f"catalog row {row_idx} invalid od2_immune")
        require(grp == "C3xC3xC5", f"catalog row {row_idx} unexpected group {grp!r}")
        require(_SHA256_RE.fullmatch(mat_h) is not None, f"catalog row {row_idx} invalid mat_sha256")
        require(_SHA256_RE.fullmatch(seq_h) is not None, f"catalog row {row_idx} invalid seq_sha256")
        require(len(notes.strip()) > 0, f"catalog row {row_idx} empty notes")
        mat_rel = f"{dir_map[cat]}/W180_{w}.mat"
        seq_rel = f"{dir_map[cat]}/W180_{w}.seq"
        require(IMMUTABLE_RELEASE_SHA256.get(mat_rel) == mat_h, f"catalog mat_sha256 mismatch for {mat_rel}")
        require(IMMUTABLE_RELEASE_SHA256.get(seq_rel) == seq_h, f"catalog seq_sha256 mismatch for {seq_rel}")
        by_category[cat].add(w)

    require(len(by_category["strictly_doubling_immune"]) == 34, "catalog strictly_doubling_immune count must be 34")
    require(len(by_category["conditional_order90_2k_plus_2"]) == 8, "catalog conditional count must be 8")
    require(by_category["elementary_reclassified"] == {92}, "catalog elementary_reclassified must be {92}")
    return by_category


def validate_sha256sums_and_immutable(
    repo_root: Path,
    bytes_cache: dict[str, bytes],
    *,
    allow_missing_rels: frozenset[str] = frozenset(),
) -> None:
    """Validate sorted SHA256SUMS manifest and pinned immutable release digests."""
    sums_raw = read_repo_bytes(repo_root, "SHA256SUMS", bytes_cache, max_bytes=1024 * 1024)
    sums_text = decode_strict_utf8_lf(sums_raw, "SHA256SUMS", allow_crlf=False, require_trailing_lf=True)
    lines = split_strict_lines(sums_text)

    manifest: dict[str, str] = {}
    ordered_rels: list[str] = []
    for line_no, line in enumerate(lines, start=1):
        parts = line.split("  ")
        if len(parts) != 2:
            raise ValueError(f"SHA256SUMS line {line_no}: malformed format")
        digest, rel = parts
        if _SHA256_RE.fullmatch(digest) is None:
            raise ValueError(f"SHA256SUMS line {line_no}: invalid SHA-256 hex")
        if rel in manifest:
            raise ValueError(f"SHA256SUMS line {line_no}: duplicate entry {rel!r}")
        manifest[rel] = digest
        ordered_rels.append(rel)

    if ordered_rels != sorted(ordered_rels):
        raise ValueError("SHA256SUMS entries are not in strict sorted order")
    if set(manifest.keys()) != EXPECTED_SHA256SUMS_FILES:
        missing = sorted(EXPECTED_SHA256SUMS_FILES - set(manifest.keys()))
        extra = sorted(set(manifest.keys()) - EXPECTED_SHA256SUMS_FILES)
        raise ValueError(f"SHA256SUMS file set mismatch: missing={missing}, extra={extra}")

    # Verify manifest entries against pinned immutable digests first
    for rel, pinned in IMMUTABLE_RELEASE_SHA256.items():
        if manifest.get(rel) != pinned:
            raise ValueError(f"SHA256SUMS digest disagrees with pinned release digest for {rel!r}")

    # Verify every file on disk via single-read bytes_cache
    for rel in ordered_rels:
        if rel in allow_missing_rels and not (repo_root / rel).exists():
            continue
        raw = read_repo_bytes(repo_root, rel, bytes_cache)
        actual = hashlib.sha256(raw).hexdigest()
        if actual != manifest[rel]:
            raise ValueError(f"SHA-256 mismatch for {rel!r}: got {actual}, expected {manifest[rel]}")
        pinned = IMMUTABLE_RELEASE_SHA256.get(rel)
        if pinned is not None and actual != pinned:
            raise ValueError(f"pinned immutable release digest mismatch for {rel!r}")


def verify_release_metadata_and_integrity(
    repo_root: Path,
    bytes_cache: dict[str, bytes],
    *,
    allow_missing_rels: frozenset[str] = frozenset(),
    check_figure_png: bool = True,
) -> dict[str, set[int]]:
    """Run semantic metadata/figure checks first, then SHA256SUMS and pinned digests."""
    zen_raw = read_repo_bytes(repo_root, ".zenodo.json", bytes_cache, max_bytes=256 * 1024)
    validate_zenodo_metadata(zen_raw)

    cat_raw = read_repo_bytes(repo_root, "catalog/order180_classification.csv", bytes_cache, max_bytes=256 * 1024)
    catalog_sets = validate_catalog_csv(cat_raw)

    if check_figure_png:
        fig_exists = (repo_root / CANONICAL_FIGURE_REL).exists()
        if fig_exists or CANONICAL_FIGURE_REL not in allow_missing_rels:
            fig_raw = read_repo_bytes(repo_root, CANONICAL_FIGURE_REL, bytes_cache, max_bytes=MAX_FIGURE_BYTES)
            validate_png_bytes(fig_raw, max_bytes=MAX_FIGURE_BYTES)

    validate_sha256sums_and_immutable(
        repo_root,
        bytes_cache,
        allow_missing_rels=allow_missing_rels,
    )
    return catalog_sets


def run_guard_selftest(repo_root: Path) -> None:
    """Self-test core hardening primitives in an isolated temporary directory."""
    # 1. Always-on require and strict bool rejection under -O/-OO
    try:
        require(False, "expected failure")
    except ValueError:
        pass
    else:
        raise RuntimeError("require(False) did not raise ValueError")

    try:
        require_int(True, "flag")
    except ValueError:
        pass
    else:
        raise RuntimeError("require_int(True) failed to reject bool")

    # 2. Strict UTF-8 / LF / JSON parser negative checks
    for bad_raw in (
        b"\xef\xbb\xbf{}\n",
        b"{\x00}\n",
        b"{}\r\n",
        b"{}",
        b'{"a": NaN}\n',
        b'{"a": Infinity}\n',
        b'{"a": -0}\n',
        b'{"a": -0.0}\n',
        b'{"a": 1e-400}\n',
        b'{"a": 1e400}\n',
        b'{"a": 1, "a": 2}\n',
    ):
        try:
            parse_strict_json(bad_raw, "selftest")
        except ValueError:
            pass
        else:
            raise RuntimeError(f"strict JSON accepted bad input: {bad_raw!r}")

    # 3. ORCID ISO 7064 MOD 11-2 positive and negative checks
    require(validate_orcid(EXPECTED_ORCID) == EXPECTED_ORCID, "valid ORCID rejected")
    for bad_orcid in ("0009-0002-3379-4541", "0009-0002-3379-454X", "\u0660009-0002-3379-4540", "bad"):
        try:
            validate_orcid(bad_orcid)
        except ValueError:
            pass
        else:
            raise RuntimeError(f"bad ORCID accepted: {bad_orcid!r}")

    # 4. Path resolution, FIFO, trailing slash/dot, and external .git rejection
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        reg = td_path / "regular.txt"
        reg.write_bytes(b"ok\n")
        fifo = td_path / "pipe.fifo"
        os.mkfifo(fifo)
        sym = td_path / "sym"
        os.symlink(td_path, sym)
        ext_git = td_path / ".git"
        ext_git.mkdir()
        ext_git_upper = td_path / ".GIT_BOX" / ".GIT"
        ext_git_upper.mkdir(parents=True)

        for bad_path in (
            str(reg) + "/",
            str(reg) + "/.",
            str(reg) + "/../regular.txt",
            str(sym) + "/regular.txt",
            str(sym) + "/../regular.txt",
            str(fifo),
        ):
            try:
                resolve_safe_path(bad_path, allow_missing_tail=True)
            except ValueError:
                pass
            else:
                raise RuntimeError(f"resolve_safe_path accepted bad path: {bad_path!r}")

        try:
            read_regular_bytes(fifo)
        except ValueError:
            pass
        else:
            raise RuntimeError("read_regular_bytes accepted FIFO")

        for bad_out in (str(ext_git), str(ext_git / "sub"), str(ext_git_upper)):
            try:
                b = bind_output_target(
                    bad_out,
                    repo_root,
                    mode="dir",
                    default_filename="diagnostic.png",
                    canonical_rel=CANONICAL_FIGURE_REL,
                )
                close_bound_target(b)
            except ValueError:
                pass
            else:
                raise RuntimeError(f"bind_output_target accepted .git path: {bad_out!r}")

        # 5. PNG validator negative tests
        good_png = read_regular_bytes(repo_root / CANONICAL_FIGURE_REL, max_bytes=MAX_FIGURE_BYTES)
        validate_png_bytes(good_png)
        for bad_png in (
            b"not a png",
            good_png + b"X",
            good_png[:-1] + bytes([good_png[-1] ^ 0xFF]),
        ):
            try:
                validate_png_bytes(bad_png)
            except ValueError:
                pass
            else:
                raise RuntimeError("validate_png_bytes accepted malformed PNG")

    # 6. Git ref name validator negative tests
    for bad_ref in (
        "refs/heads/invalid.",
        "refs/heads/.hidden",
        "refs/heads/a..b",
        "refs/heads/foo.lock",
        "heads/main",
    ):
        try:
            validate_git_ref_name(bad_ref)
        except ValueError:
            pass
        else:
            raise RuntimeError(f"validate_git_ref_name accepted bad ref: {bad_ref!r}")

    # 7. Full repo check
    cache: dict[str, bytes] = {}
    verify_repo_inventory(repo_root)
    verify_release_metadata_and_integrity(repo_root, cache)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify order-180 weighing matrices release integrity.")
    parser.add_argument("--repo", default=None, help="Repository root path (default: parent of verification/).")
    parser.add_argument("--check-only", action="store_true", help="Run full repository integrity checks.")
    parser.add_argument("--selftest", action="store_true", help="Run hardening self-test battery.")
    args = parser.parse_args(argv)

    if args.repo is not None:
        repo_res = resolve_safe_path(args.repo, allow_missing_tail=False, expect_dir=True)
        repo_root = repo_res.resolved
    else:
        repo_root = resolve_safe_path(str(Path(__file__).resolve().parent.parent), expect_dir=True).resolved

    if args.selftest:
        run_guard_selftest(repo_root)
        print("SELFTEST PASS: release_guard checks verified")
        return 0

    cache: dict[str, bytes] = {}
    verify_repo_inventory(repo_root)
    verify_release_metadata_and_integrity(repo_root, cache)
    print(f"VERIFIED: {len(EXPECTED_SHA256SUMS_FILES)} files, metadata, PNG, and release integrity OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
