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
#define NUM_FEATURES 12

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, int);
  __type(value, int64_t);
} children_left_map SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, int);
  __type(value, int64_t);
} children_right_map SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, int);
  __type(value, int64_t);
} features_map SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, int);
  __type(value, int64_t);
} threshold_map SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_ENTRIES);
  __type(key, int);
  __type(value, int64_t);
} value_map SEC(".maps");


static inline int dt_classifier(int64_t *x) {
  int current_node = 0;

  for (int i = 0; i < MAX_TREE_DEPTH; i++) {

    int64_t *current_left_child  = (int64_t *)bpf_map_lookup_elem(&children_left_map, &current_node);
    int64_t *current_right_child = (int64_t *)bpf_map_lookup_elem(&children_right_map, &current_node);
    int64_t *current_feature     = (int64_t *)bpf_map_lookup_elem(&features_map, &current_node);
    int64_t *current_threshold   = (int64_t *)bpf_map_lookup_elem(&threshold_map, &current_node);
    if (current_left_child == NULL || current_right_child == NULL || current_feature == NULL || current_threshold == NULL || *current_left_child == TREE_LEAF || *current_feature == TREE_UNDEFINED) {
      break;
    } else {
      if (*current_feature >= 0 && *current_feature < NUM_FEATURES ) {
        int64_t current_feature_value = x[*current_feature];
        if (current_feature_value) {
          if (current_feature_value <= *current_threshold) {
            current_node = (int) *current_left_child;
          } else {
            current_node = (int) *current_right_child;
          }
        }
      }
    }
  }
  int64_t *current_value = (int64_t *)bpf_map_lookup_elem(&value_map, &current_node);
  if (current_value) {
    if (*current_value == 0 || *current_value == 1) {
      return *current_value;
    }
  }
  return 0;
}

#endif /* end of include guard DT_BPF_H */

