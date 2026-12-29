// Independent C++20 exact integer verifier for order-180 weighing matrices.
// Verifies:
//   1. All 43 .mat files across strictly_immune (34), conditional_doubling (8),
//      and elementary_reclassified (1): strict {-1, 0, +1} alphabet,
//      W * W^T == w * I_180, and W^T * W == w * I_180 using exact int64_t arithmetic.
//   2. Independent Goethals-Seidel reconstruction from all 43 .seq files on
//      G = C_3 x C_3 x C_5 (with PAF check across all 45 shifts) matching .mat byte-for-byte.
//   3. Independent PAF + full matrix verification of witnesses/sat_completion_171.seq
//      (alternate fourth sequence for W(180, 171)).
//   4. 4/4 hostile negative controls on witnesses/strictly_immune/W180_163.mat.

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

struct MatrixCheckResult {
    bool ok = false;
    std::string error;
    int n = 0;
    int w = 0;
    int64_t entries_checked = 0;
};

static std::vector<std::vector<int8_t>> load_mat(const fs::path &path, int expected_n, std::string &err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        err = "cannot open file";
        return {};
    }
    std::vector<std::vector<int8_t>> M;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            err = "CR character present";
            return {};
        }
        if (static_cast<int>(line.size()) != expected_n) {
            err = "row length mismatch: got " + std::to_string(line.size()) +
                  " expected " + std::to_string(expected_n);
            return {};
        }
        std::vector<int8_t> row(expected_n);
        for (int j = 0; j < expected_n; ++j) {
            char c = line[j];
            if (c == '+') row[j] = 1;
            else if (c == '-') row[j] = -1;
            else if (c == '0') row[j] = 0;
            else {
                err = std::string("invalid char: ") + c;
                return {};
            }
        }
        M.push_back(std::move(row));
    }
    if (static_cast<int>(M.size()) != expected_n) {
        err = "row count mismatch: got " + std::to_string(M.size()) +
              " expected " + std::to_string(expected_n);
        return {};
    }
    return M;
}

static MatrixCheckResult verify_matrix_exact(const std::vector<std::vector<int8_t>> &M, int expected_w) {
    MatrixCheckResult res;
    int n = static_cast<int>(M.size());
    res.n = n;
    res.w = expected_w;
    if (n == 0) {
        res.error = "empty matrix";
        return res;
    }
    for (int i = 0; i < n; ++i) {
        if (static_cast<int>(M[i].size()) != n) {
            res.error = "non-square row";
            return res;
        }
        for (int j = 0; j < n; ++j) {
            if (M[i][j] != -1 && M[i][j] != 0 && M[i][j] != 1) {
                res.error = "entry out of {-1,0,+1}";
                return res;
            }
        }
    }
    // Exact full W * W^T across all n * n entries
    for (int i = 0; i < n; ++i) {
        for (int j = 0; j < n; ++j) {
            int64_t dot = 0;
            for (int k = 0; k < n; ++k) {
                dot += static_cast<int64_t>(M[i][k]) * static_cast<int64_t>(M[j][k]);
            }
            int64_t target = (i == j) ? expected_w : 0;
            if (dot != target) {
                res.error = "W*W^T[" + std::to_string(i) + "," + std::to_string(j) + "]=" +
                            std::to_string(dot) + " != " + std::to_string(target);
                return res;
            }
            res.entries_checked++;
        }
    }
    // Exact full W^T * W across all n * n entries
    for (int i = 0; i < n; ++i) {
        for (int j = 0; j < n; ++j) {
            int64_t dot = 0;
            for (int k = 0; k < n; ++k) {
                dot += static_cast<int64_t>(M[k][i]) * static_cast<int64_t>(M[k][j]);
            }
            int64_t target = (i == j) ? expected_w : 0;
            if (dot != target) {
                res.error = "W^T*W[" + std::to_string(i) + "," + std::to_string(j) + "]=" +
                            std::to_string(dot) + " != " + std::to_string(target);
                return res;
            }
            res.entries_checked++;
        }
    }
    res.ok = true;
    return res;
}

struct SeqData {
    int p = 0;
    int t = 0;
    int w = 0;
    int tag = 0;
    std::array<std::vector<int8_t>, 4> f;
};

static bool load_seq(const fs::path &seq_path, SeqData &out, std::string &err) {
    std::ifstream in(seq_path);
    if (!in) {
        err = "cannot open .seq";
        return false;
    }
    if (!(in >> out.p >> out.t >> out.w >> out.tag)) {
        err = "bad header in .seq";
        return false;
    }
    std::string dummy;
    std::getline(in, dummy);
    int m = out.p * out.p * out.t;
    for (int b = 0; b < 4; ++b) {
        std::string line;
        if (!std::getline(in, line)) {
            err = "missing seq line";
            return false;
        }
        if (!line.empty() && line.back() == '\r') {
            err = "CR character in .seq";
            return false;
        }
        if (static_cast<int>(line.size()) != m) {
            err = "seq line length mismatch";
            return false;
        }
        out.f[b].resize(m);
        for (int i = 0; i < m; ++i) {
            if (line[i] == '+') out.f[b][i] = 1;
            else if (line[i] == '-') out.f[b][i] = -1;
            else if (line[i] == '0') out.f[b][i] = 0;
            else {
                err = "bad char in .seq";
                return false;
            }
        }
    }
    return true;
}

// Reconstruct Goethals-Seidel matrix from .seq on G = C_p x C_p x C_t.
// index(x, y, z) = (x * p + y) * t + z
// Translation block F[i, j] = f(j - i); R maps j -> -j.
// Array:
//  [  A    BR     CR     DR   ]
//  [ -BR   A     -D^T R  C^T R ]
//  [ -CR   D^T R  A     -B^T R ]
//  [ -DR  -C^T R  B^T R  A    ]
static bool reconstruct_gs_from_seq(const SeqData &seq,
                                    std::vector<std::vector<int8_t>> &M_out,
                                    std::string &err) {
    int p = seq.p;
    int t = seq.t;
    int m = p * p * t;

    auto unpack = [&](int idx) -> std::array<int, 3> {
        int z = idx % t;
        int rem = idx / t;
        int y = rem % p;
        int x = rem / p;
        return {x, y, z};
    };
    auto pack = [&](int x, int y, int z) -> int {
        x = ((x % p) + p) % p;
        y = ((y % p) + p) % p;
        z = ((z % t) + t) % t;
        return (x * p + y) * t + z;
    };
    auto add_g = [&](int a, int b) -> int {
        auto A = unpack(a), B = unpack(b);
        return pack(A[0] + B[0], A[1] + B[1], A[2] + B[2]);
    };
    auto sub_g = [&](int a, int b) -> int {
        auto A = unpack(a), B = unpack(b);
        return pack(A[0] - B[0], A[1] - B[1], A[2] - B[2]);
    };
    auto neg_g = [&](int a) -> int {
        auto A = unpack(a);
        return pack(-A[0], -A[1], -A[2]);
    };

    // Check periodic autocorrelation function (PAF) across all m shifts on G
    for (int h = 0; h < m; ++h) {
        int64_t paf = 0;
        for (int b = 0; b < 4; ++b) {
            for (int i = 0; i < m; ++i) {
                paf += static_cast<int64_t>(seq.f[b][i]) * static_cast<int64_t>(seq.f[b][add_g(i, h)]);
            }
        }
        int64_t target = (h == 0) ? seq.w : 0;
        if (paf != target) {
            err = "PAF failed at shift " + std::to_string(h) + ": got " + std::to_string(paf);
            return false;
        }
    }

    auto build_F = [&](int b) {
        std::vector<std::vector<int8_t>> F(m, std::vector<int8_t>(m));
        for (int i = 0; i < m; ++i)
            for (int j = 0; j < m; ++j)
                F[i][j] = seq.f[b][sub_g(j, i)];
        return F;
    };
    auto apply_R = [&](const std::vector<std::vector<int8_t>> &X) {
        std::vector<std::vector<int8_t>> Y(m, std::vector<int8_t>(m));
        for (int i = 0; i < m; ++i)
            for (int j = 0; j < m; ++j)
                Y[i][j] = X[i][neg_g(j)];
        return Y;
    };
    auto transpose = [&](const std::vector<std::vector<int8_t>> &X) {
        std::vector<std::vector<int8_t>> Y(m, std::vector<int8_t>(m));
        for (int i = 0; i < m; ++i)
            for (int j = 0; j < m; ++j)
                Y[i][j] = X[j][i];
        return Y;
    };
    auto neg_mat = [&](const std::vector<std::vector<int8_t>> &X) {
        std::vector<std::vector<int8_t>> Y(m, std::vector<int8_t>(m));
        for (int i = 0; i < m; ++i)
            for (int j = 0; j < m; ++j)
                Y[i][j] = static_cast<int8_t>(-X[i][j]);
        return Y;
    };

    auto A = build_F(0);
    auto B = build_F(1);
    auto C = build_F(2);
    auto D = build_F(3);
    auto BR = apply_R(B), CR = apply_R(C), DR = apply_R(D);
    auto BTR = apply_R(transpose(B)), CTR = apply_R(transpose(C)), DTR = apply_R(transpose(D));

    std::vector<std::vector<int8_t>> blocks[4][4] = {
        {A, BR, CR, DR},
        {neg_mat(BR), A, neg_mat(DTR), CTR},
        {neg_mat(CR), DTR, A, neg_mat(BTR)},
        {neg_mat(DR), neg_mat(CTR), BTR, A}
    };

    M_out.assign(4 * m, std::vector<int8_t>(4 * m, 0));
    for (int bu = 0; bu < 4; ++bu) {
        for (int bv = 0; bv < 4; ++bv) {
            for (int i = 0; i < m; ++i) {
                for (int j = 0; j < m; ++j) {
                    M_out[bu * m + i][bv * m + j] = blocks[bu][bv][i][j];
                }
            }
        }
    }
    return true;
}

static bool verify_seq_matches_mat(const fs::path &seq_path,
                                   const std::vector<std::vector<int8_t>> &M,
                                   int expected_n, int expected_w,
                                   std::string &err) {
    SeqData seq;
    if (!load_seq(seq_path, seq, err)) return false;
    int m = seq.p * seq.p * seq.t;
    if (4 * m != expected_n || seq.w != expected_w) {
        err = "header mismatch in .seq";
        return false;
    }
    std::vector<std::vector<int8_t>> recon;
    if (!reconstruct_gs_from_seq(seq, recon, err)) return false;
    for (int i = 0; i < expected_n; ++i) {
        for (int j = 0; j < expected_n; ++j) {
            if (recon[i][j] != M[i][j]) {
                err = "reconstruction mismatch at (" + std::to_string(i) + "," + std::to_string(j) + ")";
                return false;
            }
        }
    }
    return true;
}

int main(int argc, char **argv) {
    fs::path witness_root = (argc >= 2) ? fs::path(argv[1]) : fs::path("witnesses");

    const std::vector<std::pair<std::string, int>> subdirs = {
        {"strictly_immune", 34},
        {"conditional_doubling", 8},
        {"elementary_reclassified", 1},
    };

    int total = 0, passed = 0, failed = 0;
    int64_t total_dot_products = 0;

    std::cout << "=== EXACT INTEGER VERIFICATION (ORDER 180) ===\n";
    for (const auto &[sub, expected_count] : subdirs) {
        fs::path dir = witness_root / sub;
        if (!fs::exists(dir)) {
            std::cerr << "FAIL missing directory: " << dir << "\n";
            return 1;
        }
        std::vector<fs::path> mats;
        for (const auto &entry : fs::directory_iterator(dir)) {
            if (entry.path().extension() == ".mat") {
                mats.push_back(entry.path());
            }
        }
        std::sort(mats.begin(), mats.end());
        if (static_cast<int>(mats.size()) != expected_count) {
            std::cerr << "FAIL count mismatch in " << sub << ": got " << mats.size()
                      << " expected " << expected_count << "\n";
            failed++;
        }

        int sub_passed = 0;
        for (const auto &mat_path : mats) {
            std::string stem = mat_path.stem().string();
            size_t us = stem.find('_');
            if (us == std::string::npos || stem[0] != 'W') {
                std::cout << "FAIL invalid filename: " << stem << "\n";
                failed++;
                continue;
            }
            int n = std::stoi(stem.substr(1, us - 1));
            int w = std::stoi(stem.substr(us + 1));
            total++;

            std::string err;
            auto M = load_mat(mat_path, n, err);
            if (!err.empty()) {
                std::cout << "FAIL " << sub << "/" << stem << " load: " << err << "\n";
                failed++;
                continue;
            }
            auto res = verify_matrix_exact(M, w);
            if (!res.ok) {
                std::cout << "FAIL " << sub << "/" << stem << " matrix: " << res.error << "\n";
                failed++;
                continue;
            }
            fs::path seq_path = mat_path;
            seq_path.replace_extension(".seq");
            std::string serr;
            if (!verify_seq_matches_mat(seq_path, M, n, w, serr)) {
                std::cout << "FAIL " << sub << "/" << stem << " seq-recon: " << serr << "\n";
                failed++;
                continue;
            }
            passed++;
            sub_passed++;
            total_dot_products += res.entries_checked;
        }
        std::cout << "Category " << sub << ": " << sub_passed << "/" << expected_count
                  << " matrices and Goethals-Seidel .seq reconstructions passed\n";
    }

    std::cout << "SUMMARY: total_witnesses=" << total
              << " passed=" << passed
              << " failed=" << failed
              << " exact_gram_entries_verified=" << total_dot_products << "\n";

    // Verify SAT alternate fourth sequence completion for W(180, 171)
    std::cout << "\n=== SAT COMPLETION CROSS-CHECK (W(180, 171)) ===\n";
    bool sat_ok = false;
    {
        fs::path sat_path = witness_root / "sat_completion_171.seq";
        fs::path orig_171_path = witness_root / "strictly_immune" / "W180_171.seq";
        SeqData sat_seq, orig_seq;
        std::string serr, oerr;
        if (!load_seq(sat_path, sat_seq, serr) || !load_seq(orig_171_path, orig_seq, oerr)) {
            std::cerr << "FAIL sat_completion_171.seq load: " << serr << " " << oerr << "\n";
        } else {
            std::vector<std::vector<int8_t>> sat_M;
            std::string rerr;
            if (!reconstruct_gs_from_seq(sat_seq, sat_M, rerr)) {
                std::cerr << "FAIL sat_completion_171.seq recon: " << rerr << "\n";
            } else {
                auto r = verify_matrix_exact(sat_M, 171);
                bool same_first_three = (sat_seq.f[0] == orig_seq.f[0]) &&
                                        (sat_seq.f[1] == orig_seq.f[1]) &&
                                        (sat_seq.f[2] == orig_seq.f[2]);
                bool diff_fourth = (sat_seq.f[3] != orig_seq.f[3]);
                if (r.ok && same_first_three && diff_fourth) {
                    sat_ok = true;
                    std::cout << "PASS sat_completion_171.seq: 45 PAF shifts exact, "
                              << r.entries_checked << " Gram entries exact, shares rows A,B,C with W180_171.seq and differs in D\n";
                } else {
                    std::cerr << "FAIL sat_completion_171.seq validation: ok=" << r.ok
                              << " same_first_three=" << same_first_three
                              << " diff_fourth=" << diff_fourth << " " << r.error << "\n";
                }
            }
        }
    }

    // Hostile Negative Controls on W180_163.mat
    std::cout << "\n=== HOSTILE NEGATIVE CONTROLS (on strictly_immune/W180_163.mat) ===\n";
    std::string err;
    auto base = load_mat(witness_root / "strictly_immune" / "W180_163.mat", 180, err);
    if (!err.empty()) {
        std::cerr << "Failed to load W180_163.mat for negative controls: " << err << "\n";
        return 1;
    }
    int neg_rejected = 0;

    // Control 1: flip 1 entry 0 -> +1
    {
        auto M1 = base;
        bool flipped = false;
        for (int i = 0; i < 180 && !flipped; ++i)
            for (int j = 0; j < 180 && !flipped; ++j)
                if (M1[i][j] == 0) { M1[i][j] = 1; flipped = true; }
        auto r = verify_matrix_exact(M1, 163);
        std::cout << "Control 1 (0 -> +1): " << (!r.ok ? "REJECTED (" + r.error + ")" : "UNEXPECTED PASS") << "\n";
        if (!r.ok) neg_rejected++;
    }

    // Control 2: flip 1 sign +1 -> -1
    {
        auto M2 = base;
        bool flipped = false;
        for (int i = 0; i < 180 && !flipped; ++i)
            for (int j = 0; j < 180 && !flipped; ++j)
                if (M2[i][j] == 1) { M2[i][j] = -1; flipped = true; }
        auto r = verify_matrix_exact(M2, 163);
        std::cout << "Control 2 (+1 -> -1): " << (!r.ok ? "REJECTED (" + r.error + ")" : "UNEXPECTED PASS") << "\n";
        if (!r.ok) neg_rejected++;
    }

    // Control 3: swap 2 distinct entries inside row 0
    {
        auto M3 = base;
        int c1 = -1, c2 = -1;
        for (int j = 0; j < 180; ++j) {
            if (M3[0][j] == 0 && c1 == -1) c1 = j;
            if (M3[0][j] == 1 && c2 == -1) c2 = j;
        }
        std::swap(M3[0][c1], M3[0][c2]);
        auto r = verify_matrix_exact(M3, 163);
        std::cout << "Control 3 (swap in row 0): " << (!r.ok ? "REJECTED (" + r.error + ")" : "UNEXPECTED PASS") << "\n";
        if (!r.ok) neg_rejected++;
    }

    // Control 4: corrupt w -> w + 1
    {
        auto r = verify_matrix_exact(base, 164);
        std::cout << "Control 4 (w -> w+1): " << (!r.ok ? "REJECTED (" + r.error + ")" : "UNEXPECTED PASS") << "\n";
        if (!r.ok) neg_rejected++;
    }

    std::cout << "NEGATIVE CONTROLS REJECTED: " << neg_rejected << "/4\n";
    return (failed == 0 && total == 43 && passed == 43 && sat_ok && neg_rejected == 4) ? 0 : 1;
}
