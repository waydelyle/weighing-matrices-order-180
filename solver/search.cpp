// C++20. Signed orbit enumeration and exact complementary PAF matching
// for Goethals-Seidel weighing matrices on G = C_p x C_p x C_t.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <vector>
using namespace std;
using V = array<int, 50>;
using Key = array<int, 14>;
int m, p, t, sumidx[50][50], inv[50];
map<int, set<int>> gaps;
struct Seq {
  V x;
  Key a;
  uint64_t hash;
  int dc;
};
struct Pair {
  uint16_t i, j;
  int prev;
};
uint64_t mix(uint64_t v) {
  v ^= v >> 30;
  v *= 0xbf58476d1ce4e5b9ULL;
  v ^= v >> 27;
  v *= 0x94d049bb133111ebULL;
  return v ^ (v >> 31);
}
int add(int a, int b) {
  return (((a / t / p + b / t / p) % p) * p + (a / t % p + b / t % p) % p) * t +
         (a % t + b % t) % t;
}
void emit(array<V, 4> x, int k, int tag) {
  for (int h = 0; h < m; h++) {
    int d = 0;
    for (auto &v : x)
      for (int i = 0; i < m; i++)
        d += v[i] * v[sumidx[i][h]];
    if (d != (h ? 0 : k))
      throw logic_error("PAF");
  }
  string root = "witness/W" + to_string(4 * m) + "_" + to_string(k);
  ofstream gen(root + ".seq"), mat(root + ".mat");
  gen << p << " " << t << " " << k << " " << tag << "\n";
  for (auto &v : x) {
    for (int i = 0; i < m; i++)
      gen << "-0+"[1 + v[i]];
    gen << "\n";
  }
  int pattern[4][4] = {
      {1, 2, 3, 4}, {-2, 1, -4, 3}, {-3, 4, 1, -2}, {-4, -3, 2, 1}};
  for (int u = 0; u < 4; u++)
    for (int i = 0; i < m; i++) {
      for (int v = 0; v < 4; v++)
        for (int j = 0; j < m; j++) {
          int code = pattern[u][v];
          int z = u == v ? sumidx[inv[i]][j]
                         : (!u || !v ? inv[sumidx[i][j]] : sumidx[i][j]);
          mat << "-0+"[1 + (code < 0 ? -1 : 1) * x[abs(code) - 1][z]];
        }
      mat << "\n";
    }
  if (!gen || !mat)
    throw runtime_error("write");
  gaps[m * 4].erase(k);
  cout << "HIT " << 4 * m << " " << k << " " << tag << endl;
}
int main(int argc, char **argv) {
  filesystem::create_directories("witness");
  ifstream table("frontier.txt");
  for (string line; getline(table, line);)
    if (line.starts_with("open at ")) {
      istringstream in(line.substr(8));
      int n, k;
      char c;
      in >> n >> c;
      while (in >> k)
        if (n == 180 || n == 196 || n == 200)
          gaps[n].insert(k);
    }
  ifstream data("orbits.txt");
  if (!data || gaps.empty())
    throw runtime_error("missing input (requires frontier.txt and orbits.txt)");
  int r, s, f, tag = 0;
  while (data >> p >> t >> r >> s >> f) {
    ++tag;
    m = p * p * t;
    if (m > 50 || m <= 0 || r > 21 || f < 1)
      throw runtime_error("invalid header");
    V pac;
    for (int i = 0; i < m; i++)
      data >> pac[i];
    vector<V> forms(f);
    for (auto &v : forms)
      for (int i = 0; i < m; i++)
        data >> v[i];
    if (!data || m > 50 || r > 21)
      throw runtime_error("bad orbit table");
    if ((argc > 1 && atoi(argv[1]) != 4 * m) || gaps[m * 4].empty() || s > 13)
      continue;
    for (int i = 0; i < m; i++)
      for (int j = 0; j < m; j++)
        if (!(sumidx[i][j] = add(i, j)))
          inv[i] = j;
    int limit = *gaps[m * 4].rbegin();
    // DFT of the autocorrelation is the power spectrum, computed on the full
    // product group.
    double coeff[50][14] = {};
    for (int h = 0; h < m; h++)
      for (int i = 0; i < m; i++)
        coeff[h][pac[i] - 1] +=
            cos(2 * acos(-1.0) *
                (((h / t / p) * (i / t / p) + (h / t % p) * (i / t % p)) /
                     double(p) +
                 (h % t) * (i % t) / double(t)));
    map<Key, Seq> dict;
    for (auto &form : forms) {
      int z = 0, N = 1;
      for (int i = 0; i < m; i++)
        z = max(z, abs(form[i]));
      if (r < 17)
        for (int i = 0; i < z; i++)
          N *= 3;
      if (r >= 17)
        N = 1 << (r == 17 ? 17 : 19);
      for (int b = 0; b <= (r >= 17 ? N - 1 : N / 2); b++) {
        int val[22] = {}, q = b;
        for (int i = 1; i <= z; i++) {
          if (r >= 17) {
            val[i] = (q & 1) ? 1 : -1;
            q /= 2;
          } else {
            val[i] = q % 3 - 1;
            q /= 3;
          }
        }
        if (r == 17) {
          if (val[2] < 0 && val[1] < 0)
            continue;
          if (val[1] < 0)
            val[1] = 0;
        }
        if (r == 21) {
          val[20] = val[1];
          val[1] = 0;
          val[21] = 1;
        }
        V x = {};
        int d = 0;
        for (int i = 0; i < m; i++) {
          x[i] = (form[i] < 0 ? -1 : 1) * val[abs(form[i])];
          d += x[i];
        }
        // Extra windows for high weights and weights divisible by 16.
        if (tag > 141) {
          int zc = static_cast<int>(count(x.begin(), x.begin() + m, 0));
          if (tag <= 145) {
            if ((abs(d) != 4 && abs(d) != 8) || zc < 9 || zc > 25)
              continue;
          } else if (tag <= 149) {
            if (d % 2 || zc > 13)
              continue;
          } else if (tag <= 153) {
            if (d % 2 || zc > 7)
              continue;
          } else if (tag <= 156) {
            if (d % 4 || zc != 1)
              continue;
          } else if (zc > 3)
            continue;
        }
        if (tag > 118 && tag <= 130 && count(x.begin(), x.begin() + m, 0) > 6)
          continue;
        if (tag > 130 && tag <= 136 && d % 4)
          continue;
        if (tag > 136 && tag <= 140 &&
            (count(x.begin(), x.begin() + m, 0) > 10 ||
             count(x.begin(), x.begin() + m, 0) < 1))
          continue;
        if (tag == 141 && (d % 2 || count(x.begin(), x.begin() + m, 0) > 11))
          continue;
        if (d * d > limit || (r == 21 && d % 4))
          continue;
        if (r == 17 && (val[1] ? (abs(d) != 7 && abs(d) != 11)
                               : (abs(d) != 0 && abs(d) != 6 && abs(d) != 12)))
          continue;
        if (tag == 108 && count(x.begin(), x.begin() + m, 0) > 1)
          continue;
        Key a = {};
        for (int h = 0; h < m; h++) {
          int tmp = 0;
          for (int i = 0; i < m; i++)
            tmp += x[i] * x[sumidx[i][h]];
          a[pac[h] - 1] = tmp;
        }
        if (a[0] + 3 * m < *gaps[m * 4].begin() || dict.count(a))
          continue;
        bool ok = true;
        for (int h = 0; h < m; h++) {
          double v = 0;
          for (int i = 0; i <= s; i++)
            v += coeff[h][i] * a[i];
          if (v > limit + 1e-6) {
            ok = false;
            break;
          }
        }
        if (!ok)
          continue;
        uint64_t hash = 0;
        for (int i = 1; i <= s; i++)
          hash += mix(i) * static_cast<uint64_t>(a[i]);
        dict.emplace(a, Seq{x, a, hash, d * d});
      }
    }
    vector<Seq> seq;
    for (auto &[key, a] : dict)
      seq.push_back(a);
    int L = static_cast<int>(seq.size());
    cout << "GROUP " << tag << " " << m * 4 << " " << r << " " << s << " " << L
         << endl;
    if (r == 21) {
      vector<int> ids[14];
      for (int i = 0; i < L; i++)
        ids[int(sqrt(seq[i].dc))].push_back(i);
      for (int w : {0, 4, 8, 12})
        cout << "BUCKET " << w << " " << ids[w].size() << endl;
      for (int z : {0, 12}) {
        auto &X = ids[z], &Y = ids[z ? 4 : 8];
        const int B = 1 << 22;
        struct Entry {
          int i, j, prev;
        };
        vector<int> head(B, -1);
        vector<Entry> chain;
        chain.reserve(B);
        int step = B / max(1, int(Y.size()));
        if (Y.empty())
          continue;
        for (int start = 0; start < int(X.size()) && gaps[196].count(192);
             start += step) {
          fill(head.begin(), head.end(), -1);
          chain.clear();
          for (int xi = start; xi < min(start + step, int(X.size())); xi++)
            for (int j : Y) {
              int i = X[xi];
              int slot = static_cast<int>(mix(seq[i].hash + seq[j].hash) & (B - 1));
              chain.push_back({i, j, head[slot]});
              head[slot] = int(chain.size()) - 1;
            }
          for (int i : Y)
            for (int j : Y) {
              if (i < j || !gaps[196].count(192))
                break;
              auto h = seq[i].hash + seq[j].hash;
              for (int idx = head[mix(-h) & (B - 1)]; idx >= 0;
                   idx = chain[idx].prev) {
                auto &a = seq[chain[idx].i], &b = seq[chain[idx].j];
                if (a.hash + b.hash + h)
                  continue;
                bool ok = true;
                for (int x = 1; x <= s; x++)
                  if (a.a[x] + b.a[x] + seq[i].a[x] + seq[j].a[x])
                    ok = false;
                if (ok) {
                  emit({a.x, b.x, seq[i].x, seq[j].x}, 192, tag);
                  break;
                }
              }
            }
        }
      }
      continue;
    }
    if (r == 17) {
      vector<int> ids[14];
      for (int i = 0; i < L; i++)
        ids[int(sqrt(seq[i].dc))].push_back(i);
      for (int w : {0, 6, 7, 11, 12})
        cout << "BUCKET " << w << " " << ids[w].size() << endl;
      for (auto spec :
           {array<int, 4>{7, 12, 0, 0}, array<int, 4>{11, 0, 6, 6}}) {
        if (!gaps[196].count(193))
          break;
        auto &X = ids[spec[0]], &Y = ids[spec[1]], &Z = ids[spec[2]],
             &T = ids[spec[3]];
        int B = 16;
        while (B < int(X.size() * Y.size()))
          B *= 2;
        vector<int> head(B, -1);
        vector<Pair> ps;
        ps.reserve(X.size() * Y.size());
        if (L >= 65536)
          throw logic_error("too many");
        for (int i : X)
          for (int j : Y) {
            int slot = static_cast<int>(mix(seq[i].hash + seq[j].hash) & (B - 1));
            ps.push_back({static_cast<uint16_t>(i), static_cast<uint16_t>(j), head[slot]});
            head[slot] = int(ps.size()) - 1;
          }
        for (int i : Z)
          for (int j : T) {
            if (i < j || !gaps[196].count(193))
              break;
            auto h = seq[i].hash + seq[j].hash;
            for (int idx = head[mix(-h) & (B - 1)]; idx >= 0;
                 idx = ps[idx].prev) {
              auto &a = seq[ps[idx].i], &b = seq[ps[idx].j];
              if (a.hash + b.hash + h)
                continue;
              bool ok = true;
              for (int x = 1; x <= s; x++)
                if (a.a[x] + b.a[x] + seq[i].a[x] + seq[j].a[x])
                  ok = false;
              if (ok) {
                emit({a.x, b.x, seq[i].x, seq[j].x}, 193, tag);
                break;
              }
            }
          }
      }
      continue;
    }
    // Dense passes keep the heaviest functions; other capped passes sample by hash.
    if (tag > 111 && (tag <= 130 || tag == 141)) {
      if (seq.empty())
        continue;
      stable_sort(seq.begin(), seq.end(), [](auto &a, auto &b) {
        if (a.a[0] != b.a[0])
          return a.a[0] > b.a[0];
        return mix(a.hash) < mix(b.hash);
      });
      if (L > 11000) {
        seq.resize(11000);
        L = static_cast<int>(seq.size());
      }
      cout << "DENSE " << tag << " " << seq.back().a[0] << endl;
    } else if (L > 10000) {
      stable_sort(seq.begin(), seq.end(), [tag](auto &a, auto &b) {
        uint64_t seed = tag > 141 ? mix(static_cast<uint64_t>(tag)) : 0;
        return mix(a.hash + seed) < mix(b.hash + seed);
      });
      seq.resize(10000);
      L = static_cast<int>(seq.size());
      cout << "SAMPLE " << tag << endl;
    }
    int B = 16;
    while (B < L * L / 2)
      B *= 2;
    vector<int> head(B, -1);
    vector<Pair> pairs;
    pairs.reserve(static_cast<size_t>(L) * (L + 1) / 2);
    for (int i = 0; i < L; i++)
      for (int j = 0; j <= i; j++) {
        auto &u = seq[i], &v = seq[j];
        if (u.dc + v.dc > limit)
          continue;
        uint64_t h = u.hash + v.hash;
        int slot = static_cast<int>(mix(h) & (B - 1));
        int index = static_cast<int>(pairs.size());
        pairs.push_back({static_cast<uint16_t>(i), static_cast<uint16_t>(j), head[slot]});
        head[slot] = index;
        for (int prev = head[mix(-h) & (B - 1)]; prev >= 0;
             prev = pairs[prev].prev) {
          auto &a = seq[pairs[prev].i], &b = seq[pairs[prev].j];
          if (a.hash + b.hash + h)
            continue;
          int k = a.a[0] + b.a[0] + u.a[0] + v.a[0];
          if (!gaps[m * 4].count(k))
            continue;
          bool ok = true;
          for (int x = 1; x <= s; x++)
            if (a.a[x] + b.a[x] + u.a[x] + v.a[x]) {
              ok = false;
              break;
            }
          if (ok)
            emit({a.x, b.x, u.x, v.x}, k, tag);
        }
      }
  }
  if (tag != 159)
    throw runtime_error("incomplete table");
  for (auto &[n, ks] : gaps) {
    if (argc > 1 && atoi(argv[1]) != n)
      continue;
    cout << "LEFT " << n;
    for (int k : ks)
      cout << " " << k;
    cout << endl;
  }
}
