// libFuzzer harness: GraphToolBinaryReader::read (graph-tool binary format, .gt)
#include <exception>
#include "nk_fuzz_common.hpp"
#include <networkit/io/GraphToolBinaryReader.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nkfuzz::TempFile f(data, size);
    try {
        NetworKit::Graph G = NetworKit::GraphToolBinaryReader().read(f.path());
        (void)G.numberOfEdges();
    } catch (const std::exception &) {
    }
    return 0;
}
