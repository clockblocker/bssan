#include "bssan/io/runtime_json.hpp"

#include "bssan/core/file_io.hpp"

#include <rfl/DefaultIfMissing.hpp>
#include <rfl/json.hpp>

namespace bssan {

namespace detail_runtime_io {

struct WireRuntimeBench {
    std::string name;
    std::string unit;
    std::optional<bool> higher_is_better;
    std::optional<bool> paired;
    std::vector<double> base_samples;
    std::vector<double> cand_samples;
};

struct WireRuntimeAbDoc {
    std::string name;
    std::string unit = "ns";
    bool higher_is_better = false;
    bool paired = true;
    std::vector<double> base_samples;
    std::vector<double> cand_samples;
    std::vector<WireRuntimeBench> benchmarks;
};

}  // namespace detail_runtime_io

bool parse_runtime_ab_json_str(std::string_view json_text,
                               std::string_view source_label,
                               RuntimeAbInput& out,
                               std::string& err) {
    auto res = rfl::json::read<detail_runtime_io::WireRuntimeAbDoc, rfl::DefaultIfMissing>(
        std::string(json_text));
    if (!res) {
        err = "Failed to parse runtime AB JSON (" + std::string(source_label) + "): " + res.error().what();
        return false;
    }
    const auto& doc = res.value();
    out = RuntimeAbInput{};
    out.source_path = std::string(source_label);
    out.unit = doc.unit.empty() ? "ns" : doc.unit;
    out.higher_is_better = doc.higher_is_better;
    out.paired = doc.paired;

    if (!doc.benchmarks.empty()) {
        for (const auto& b : doc.benchmarks) {
            RuntimeAbBenchmarkInput bm;
            bm.name = b.name.empty() ? "benchmark" : b.name;
            bm.unit = b.unit.empty() ? out.unit : b.unit;
            bm.higher_is_better = b.higher_is_better.value_or(out.higher_is_better);
            bm.paired = b.paired.value_or(out.paired);
            bm.base_samples = b.base_samples;
            bm.cand_samples = b.cand_samples;
            out.benchmarks.push_back(std::move(bm));
        }
    } else if (!doc.base_samples.empty() || !doc.cand_samples.empty()) {
        RuntimeAbBenchmarkInput bm;
        bm.name = doc.name.empty() ? "runtime" : doc.name;
        bm.unit = out.unit;
        bm.higher_is_better = out.higher_is_better;
        bm.paired = out.paired;
        bm.base_samples = doc.base_samples;
        bm.cand_samples = doc.cand_samples;
        out.benchmarks.push_back(std::move(bm));
    } else {
        err = "Runtime AB JSON contains neither `benchmarks` nor `base_samples`/`cand_samples`";
        return false;
    }
    return true;
}

bool load_runtime_ab_json_file(const std::filesystem::path& path,
                               RuntimeAbInput& out,
                               std::string& err) {
    std::string text;
    if (!read_file_to_string(path, text, err)) return false;
    return parse_runtime_ab_json_str(text, path.string(), out, err);
}

}  // namespace bssan
