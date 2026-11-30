// libFuzzer harness: RBMatrixReader::read(std::istream&) (Rutherford-Boeing matrix format, .rb)
#include <exception>
#include "nk_fuzz_common.hpp"
#include <sstream>
#include <string>
#include <networkit/algebraic/CSRMatrix.hpp>
#include <networkit/io/RBMatrixReader.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    std::istringstream in(std::string(reinterpret_cast<const char *>(data), size));
    try {
        NetworKit::CSRMatrix M = NetworKit::RBMatrixReader().read(in);
        (void)M.nnz();
    } catch (const std::exception &) {
    }
    return 0;
}
