// libFuzzer harness: MTXGraphReader::read (MatrixMarket as graph, MTXParser)
#include <exception>
#include "nk_fuzz_common.hpp"
#include <networkit/io/MTXGraphReader.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nkfuzz::TempFile f(data, size);
    try {
        NetworKit::Graph G = NetworKit::MTXGraphReader().read(f.path());
        (void)G.numberOfEdges();
    } catch (const std::exception &) {
    }
    return 0;
}
