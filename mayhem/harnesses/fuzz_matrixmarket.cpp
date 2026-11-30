// libFuzzer harness: MatrixMarketReader::read(std::istream&) (.mtx -> CSRMatrix), then transpose and product
#include <exception>
#include "nk_fuzz_common.hpp"
#include <sstream>
#include <string>
#include <networkit/algebraic/CSRMatrix.hpp>
#include <networkit/io/MatrixMarketReader.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    std::istringstream in(std::string(reinterpret_cast<const char *>(data), size));
    try {
        NetworKit::CSRMatrix M = NetworKit::MatrixMarketReader().read(in);
        // The product is quadratic in the dimensions; keep it to matrices a fuzzer input can fill.
        if (M.numberOfRows() <= 256 && M.numberOfColumns() <= 256) {
            NetworKit::CSRMatrix P = M * M.transpose();
            (void)P.nnz();
        }
    } catch (const std::exception &) {
    }
    return 0;
}
