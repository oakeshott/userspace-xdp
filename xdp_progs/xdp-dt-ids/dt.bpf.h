/**
 * @author      : t-hara (t-hara@$HOSTNAME)
 * @file        : dt.bpf
 * @created     : Tuesday Dec 02, 2025 00:54:54 JST
 */

#ifndef DT_BPF_H

#define DT_BPF_H
#define MAX_TREE_DEPTH 10
#define TREE_LEAF -1
#define TREE_UNDEFINED -2
#define MAX_ENTRIES 65535
#define NUM_FEATURES 16

#define CHILDLEN_LEFT_SIZE 163
#define CHILDLEN_RIGHT_SIZE 163
#define FEATURES_SIZE 163
#define THRESHOLD_SIZE 163
#define VALUE_SIZE 163

struct DT {
  int64_t children_left[CHILDLEN_LEFT_SIZE];
  int64_t children_right[CHILDLEN_RIGHT_SIZE];
  int64_t features[FEATURES_SIZE];
  int64_t threshold[THRESHOLD_SIZE];
  int64_t values[VALUE_SIZE];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, int32_t);
	__type(value, struct DT);
	__uint(max_entries, 1);
	// __uint(pinning, LIBBPF_PIN_BY_NAME); // <- pin
} dt_params_map SEC(".maps");

static inline int dt_classifier(int64_t *x, int64_t *children_left, int64_t *children_right, int64_t *features, int64_t *threshold, int64_t *values) {
  int current_node = 0;
  int32_t zero = 0;

  for (int i = 0; i < MAX_TREE_DEPTH; i++) {

    int64_t current_left_child  = children_left[current_node];
    int64_t current_right_child = children_right[current_node];
    int64_t current_feature     = features[current_node];
    int64_t current_threshold   = threshold[current_node];
    if (current_left_child == TREE_LEAF || current_feature == TREE_UNDEFINED) {
      break;
    } else {
      if (current_feature >= 0 && current_feature < NUM_FEATURES ) {
        int64_t current_feature_value = x[current_feature];
        if (current_feature_value) {
          if (current_feature_value <= current_threshold) {
            current_node = (int) current_left_child;
          } else {
            current_node = (int) current_right_child;
          }
        }
      }
    }
  }
  int64_t current_value = values[current_node];
  if (current_value == 0 || current_value == 1) {
    return current_value;
  }
  return 0;
}

#endif /* end of include guard DT_BPF_H */

