/**
 * XGBoost binary-classification inference for eBPF.
 *
 * The flattened arrays contain N nodes for each tree. Feature inputs are
 * raw integer feature values; thresholds are fixed-point values using
 * XGB_FEATURE_SCALE. Leaf values and XGB_BASE_SCORE are fixed-point raw
 * margins using XGB_LOGIT_SCALE.
 */
#ifndef DT_BPF_H
#define DT_BPF_H

#define N 293
#define NUM_FEATURES 16
#define MAX_TREE_DEPTH 10
#define N_ESTIMATORS 10
#define OUTPUT_DIM 2

#define XGB_FEATURE_SCALE 65536LL
#define XGB_LOGIT_SCALE   1048576LL
#define XGB_BASE_SCORE    (-74199LL)

#define CHILDREN_LEFT_SIZE  2930
#define CHILDREN_RIGHT_SIZE 2930
#define FEATURES_SIZE       2930
#define THRESHOLD_SIZE      2930
#define VALUE_SIZE          2930

#define XGB_CLASSES_SIZE 2
#define TREE_LEAF         (-1LL)
#define TREE_UNDEFINED    (-2LL)

struct XGB {
    int64_t children_left[CHILDREN_LEFT_SIZE];
    int64_t children_right[CHILDREN_RIGHT_SIZE];
    int64_t features[FEATURES_SIZE];
    int64_t threshold[THRESHOLD_SIZE];
    int64_t values[VALUE_SIZE];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, int32_t);
    __type(value, struct XGB);
    __uint(max_entries, 1);
    // __uint(pinning, LIBBPF_PIN_BY_NAME);
} xgb_params_map SEC(".maps");

static __always_inline int xgb_classifier(
    const int64_t *x,
    const int64_t *children_left,
    const int64_t *children_right,
    const int64_t *features,
    const int64_t *threshold,
    const int64_t *values)
{
    int64_t score = XGB_BASE_SCORE;

#pragma clang loop unroll(full)
    for (int tree = 0; tree < N_ESTIMATORS; tree++) {
        __u32 current_node = 0;
        int leaf_found = 0;

        /* A max_depth=10 tree can have a leaf at depth 10. */
#pragma clang loop unroll(full)
        for (int depth = 0; depth <= MAX_TREE_DEPTH; depth++) {
            if (current_node >= N)
                break;

            __u32 idx = (__u32)tree * (__u32)N + current_node;

            /* Check the exact index before every model-array access. */
            if (idx >= CHILDREN_LEFT_SIZE ||
                idx >= CHILDREN_RIGHT_SIZE ||
                idx >= FEATURES_SIZE ||
                idx >= THRESHOLD_SIZE) {
                break;
            }

            int64_t left = children_left[idx];
            int64_t right = children_right[idx];
            int64_t feature = features[idx];
            int64_t split_threshold = threshold[idx];

            /* The exporter uses (-1, -1, -2, -2) for a leaf. */
            if (left == TREE_LEAF &&
                right == TREE_LEAF &&
                feature == TREE_UNDEFINED &&
                split_threshold == TREE_UNDEFINED) {
                leaf_found = 1;
                break;
            }

            if (feature < 0 || feature >= NUM_FEATURES)
                break;

            __u32 feature_idx = (__u32)feature;
            int64_t feature_value =
                x[feature_idx] * XGB_FEATURE_SCALE;

            /* XGBoost's left branch is the strict-less-than branch. */
            int64_t next_node;
            if (feature_value < split_threshold)
                next_node = left;
            else
                next_node = right;

            if (next_node < 0 || next_node >= N)
                break;

            current_node = (__u32)next_node;
        }

        /* Do not use an internal node's value after an invalid traversal. */
        if (!leaf_found || current_node >= N)
            continue;

        __u32 value_idx = (__u32)tree * (__u32)N + current_node;
        if (value_idx >= VALUE_SIZE)
            continue;

        /* Gradient-boosted trees add leaf weights to the raw margin. */
        score += values[value_idx];
    }

    /* sigmoid(score) >= 0.5 exactly when score >= 0. */
    return score >= 0 ? 1 : 0;
}

#endif /* DT_BPF_H */
