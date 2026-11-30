// libFuzzer harness: SNAPGraphReader::read (SNAP edge list); byte 0 picks directed/remapNodes
#include <exception>
#include "nk_fuzz_common.hpp"
#include <networkit/io/SNAPGraphReader.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return -1;
    const uint8_t sel = data[0];
    nkfuzz::TempFile f(data + 1, size - 1);
    try {
        NetworKit::Graph G = NetworKit::SNAPGraphReader(sel & 1, (sel >> 1) & 1).read(f.path());
        (void)G.numberOfEdges();
    } catch (const std::exception &) {
    }
    return 0;
}
