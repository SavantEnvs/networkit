// libFuzzer harness: DGSReader::read (DGS format) driving GraphEventProxy on a Graph
#include <exception>
#include "nk_fuzz_common.hpp"
#include <networkit/dynamics/GraphEventProxy.hpp>
#include <networkit/graph/Graph.hpp>
#include <networkit/io/DGSReader.hpp>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    nkfuzz::init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nkfuzz::TempFile f(data, size);
    try {
        NetworKit::Graph G;
        NetworKit::GraphEventProxy proxy(G);
        NetworKit::DGSReader().read(f.path(), proxy);
        (void)G.numberOfEdges();
    } catch (const std::exception &) {
    }
    return 0;
}
