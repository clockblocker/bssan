#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

// Input snapshot representation (decoupled from JSON library).
struct DiffSnapshotPass1Header {
    std::string header;
    bool ok = true;
    bool timed_out = false;
    std::optional<int64_t> pp_loc;
    bool banned_valid = true;
    std::map<std::string, std::vector<std::string>> banned;
    std::map<std::string, std::string> banned_culprits;
};

struct DiffFinding {
    std::string file;
    int line = 0;
    int col = 1;
    std::string check;
    std::string message;
};

struct DiffSnapshotPass3Tu {
    std::string tu;
    bool ok = false;
    std::map<std::string, double> metrics;  // extracted PASS3_METRICS keys
};

struct DiffSnapshotInput {
    bool has_pass1 = false;
    bool pass1_has_invalid_entry = false;
    std::vector<DiffSnapshotPass1Header> pass1_headers;

    std::optional<int64_t> pass2_total_findings;
    std::vector<DiffFinding> pass2_findings;

    std::vector<DiffSnapshotPass3Tu> pass3_tus;
};

// Output multi-snapshot diff report (`schema_version = 1`, `subcommand = "diff"`).
struct DiffBannedChange {
    std::string header;
    std::string snapshot;
    std::map<std::string, std::vector<std::string>> new_banned;
    std::map<std::string, std::vector<std::string>> removed_banned;
};

struct DiffPass1HeaderRow {
    std::string header;
    std::vector<std::optional<int64_t>> pp_loc;
    std::vector<std::optional<int64_t>> deltas;
    std::vector<std::optional<double>> pcts;
    int64_t max_abs_delta = 0;
    std::vector<std::map<std::string, std::vector<std::string>>> new_banned;
    std::vector<std::map<std::string, std::vector<std::string>>> removed_banned;
};

struct DiffPass1Section {
    std::vector<DiffPass1HeaderRow> headers;
    int64_t total_changed_headers = 0;
    std::vector<DiffBannedChange> banned_changes;
    // Internal full list kept for regression gate (not emitted in public JSON).
    std::vector<DiffPass1HeaderRow> all_changed;
};

struct DiffPass2Comparison {
    std::string snapshot;
    int64_t new_count = 0;
    int64_t fixed_count = 0;
    std::vector<DiffFinding> new_findings;
    std::vector<DiffFinding> fixed_findings;
};

struct DiffPass2Section {
    std::vector<std::optional<int64_t>> totals;
    std::vector<DiffPass2Comparison> comparisons;
    std::vector<DiffFinding> new_findings;
    std::vector<DiffFinding> fixed_findings;
};

struct DiffPass3MetricSeries {
    std::string label;
    std::string format;
    std::vector<std::optional<double>> values;
    std::vector<std::optional<double>> deltas;
    std::vector<std::optional<double>> pcts;
};

struct DiffPass3TuRow {
    std::string tu;
    std::map<std::string, DiffPass3MetricSeries> metrics;
};

struct DiffPass3Alert {
    std::string id;
    std::string tu;
    std::string snapshot;
    int64_t base = 0;
    int64_t cur = 0;
    double ratio = 0.0;
    std::string summary;
};

struct DiffPass3Section {
    std::vector<DiffPass3TuRow> tus;
    std::vector<DiffPass3Alert> alerts;
};

struct MultiDiffReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "diff";
    std::vector<std::string> labels;
    DiffPass1Section pass1;
    DiffPass2Section pass2;
    DiffPass3Section pass3;
    std::optional<std::vector<std::string>> regressions;
    std::optional<bool> passed;
};

}  // namespace bssan
