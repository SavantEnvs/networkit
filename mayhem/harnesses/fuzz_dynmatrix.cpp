// libFuzzer harness: DynamicMatrix / CSRMatrix products on fuzzer-built, possibly non-square
// operands (reaches DynamicMatrix::operator* and SparseAccumulator, upstream fix cdd0212f71).
// The two representations must agree on A*B; a disagreement is a correctness bug -> abort.
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <utility>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "nk_fuzz_common.hpp"
#include <networkit/algebraic/CSRMatrix.hpp>
#include <networkit/algebraic/DynamicMatrix.hpp>

using NetworKit::count;
using NetworKit::Triplet;

// Triplets inside the declared dimensions (the constructors' documented contract), one per cell,
// with small integer values so both products are exact in double.
static std::vector<Triplet> makeTriplets(FuzzedDataProvider &fdp, count rows, count cols) {
    std::vector<Triplet> t;
    std::set<std::pair<count, count>> seen;
    const size_t n = fdp.ConsumeIntegralInRange<size_t>(0, rows * cols);
    for (size_t i = 0; i < n && fdp.remaining_bytes() > 0; ++i) {
        count r = fdp.ConsumeIntegralInRange<count>(0, rows - 1);
        count c = fdp.ConsumeIntegralInRange<count>(0, cols - 1);
        double v = fdp.ConsumeIntegralInRange<int>(-8, 8);
        if (v == 0 || !seen.insert({r, c}).second)
            continue;
        t.push_back({r, c, v});
    }
    return t;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider fdp(data, size);
    const count r = fdp.ConsumeIntegralInRange<count>(1, 16);
    const count k = fdp.ConsumeIntegralInRange<count>(1, 16);
    const count c = fdp.ConsumeIntegralInRange<count>(1, 16);
    const std::vector<Triplet> ta = makeTriplets(fdp, r, k);
    const std::vector<Triplet> tb = makeTriplets(fdp, k, c);

    NetworKit::DynamicMatrix A(r, k, ta), B(k, c, tb);
    const NetworKit::DynamicMatrix P = A * B;
    const NetworKit::DynamicMatrix Pt = B.transpose() * A.transpose();

    NetworKit::CSRMatrix CA(r, k, ta), CB(k, c, tb);
    const NetworKit::CSRMatrix CP = CA * CB;

    if (P.numberOfRows() != r || P.numberOfColumns() != c || CP.numberOfRows() != r
        || CP.numberOfColumns() != c) {
        fprintf(stderr, "product has wrong shape\n");
        abort();
    }
    for (count i = 0; i < r; ++i) {
        for (count j = 0; j < c; ++j) {
            const double d = P(i, j), s = CP(i, j), t = Pt(j, i);
            if (d != s || d != t) {
                fprintf(stderr, "product mismatch at (%zu,%zu): dynamic=%g csr=%g (B'A')'=%g\n",
                        (size_t)i, (size_t)j, d, s, t);
                abort();
            }
        }
    }
    return 0;
}
