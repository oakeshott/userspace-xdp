/**
 * @author      : t-hara (t-hara@$HOSTNAME)
 * @file        : dt.bpf
 * @created     : Tuesday Dec 02, 2025 00:54:54 JST
 */

#ifndef DT_BPF_H

#define DT_BPF_H
#define OUTPUT_DIM 2
#define TREE_LEAF -1
#define TREE_UNDEFINED -2
#define MAX_ENTRIES 65535
#define M 137
#define NUM_FEATURES 16
#define MAX_TREE_DEPTH 10
#define N_ESTIMATORS 5
#define CHILDLEN_LEFT_SIZE 685
#define CHILDLEN_RIGHT_SIZE 685
#define FEATURES_SIZE 685
#define THRESHOLD_SIZE 685
#define VALUE_SIZE 685

struct RF {
  int64_t children_left[CHILDLEN_LEFT_SIZE];
  int64_t children_right[CHILDLEN_RIGHT_SIZE];
  int64_t features[FEATURES_SIZE];
  int64_t threshold[THRESHOLD_SIZE];
  int64_t values[VALUE_SIZE];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, int32_t);
	__type(value, struct RF);
	__uint(max_entries, 1);
	// __uint(pinning, LIBBPF_PIN_BY_NAME); // <- pin
} rf_params_map SEC(".maps");

static inline int rf_classifier(int64_t *x, int64_t *children_left, int64_t *children_right, int64_t *features, int64_t *threshold, int64_t *values) {
  int current_node;
  int accumulator[OUTPUT_DIM] = {0};

#pragma clang loop unroll(full)
  for (int j = 0; j < N_ESTIMATORS; j++) {
    current_node = 0;
    int m = j*M + current_node;
    if (m > CHILDLEN_LEFT_SIZE || m > CHILDLEN_RIGHT_SIZE || m > VALUE_SIZE || m > THRESHOLD_SIZE || m > FEATURES_SIZE)
      break;
    for (int i = 0; i < MAX_TREE_DEPTH; i++) {
      m = j*M + current_node;
      int64_t current_left_child  = children_left[m];
      int64_t current_right_child = children_right[m];
      int64_t current_feature     = features[m];
      int64_t current_threshold   = threshold[m];
      if (current_left_child == TREE_LEAF || current_feature == TREE_UNDEFINED) {
        break;
      } else {
        if (current_feature >= 0 && current_feature < NUM_FEATURES) {
          int64_t current_feature_value = x[current_feature];
          if (current_feature_value) {
            if (current_feature_value <= current_threshold) {
              current_node = (int)current_left_child;
            } else {
              current_node = (int)current_right_child;
            }
          }
        }
      }
    }
    if (current_node < 0 || current_node >= CHILDLEN_LEFT_SIZE) {
      current_node = 0;
    }
    int64_t current_value = values[current_node];
    if (current_value) {
      if (current_value == 0 || current_value == 1) {
        accumulator[current_value]++;
      }
    }
  }
  int argmax = 0;
  int max_value = 0;
  for (int j = 0; j < OUTPUT_DIM; j++) {
    if (accumulator[j] > max_value) {
      argmax = j;
      max_value = accumulator[j];
    }
  }
  return argmax;
}
// struct {
//   __uint(type, BPF_MAP_TYPE_HASH);
//   __uint(max_entries, MAX_ENTRIES);
//   __type(key, int);
//   __type(value, int64_t);
// } children_left_map SEC(".maps");
// struct {
//   __uint(type, BPF_MAP_TYPE_HASH);
//   __uint(max_entries, MAX_ENTRIES);
//   __type(key, int);
//   __type(value, int64_t);
// } children_right_map SEC(".maps");
// struct {
//   __uint(type, BPF_MAP_TYPE_HASH);
//   __uint(max_entries, MAX_ENTRIES);
//   __type(key, int);
//   __type(value, int64_t);
// } features_map SEC(".maps");
// struct {
//   __uint(type, BPF_MAP_TYPE_HASH);
//   __uint(max_entries, MAX_ENTRIES);
//   __type(key, int);
//   __type(value, int64_t);
// } threshold_map SEC(".maps");
// struct {
//   __uint(type, BPF_MAP_TYPE_HASH);
//   __uint(max_entries, MAX_ENTRIES);
//   __type(key, int);
//   __type(value, int64_t);
// } value_map SEC(".maps");
//
//
// static inline int rf_classifier(int64_t *x) {
//   int current_node;
//   int accumulator[OUTPUT_DIM] = {0};
//
//   for (int j = 0; j < N_ESTIMATORS; j++) {
//     current_node = 0;
//     int m = j*M + current_node;
//     for (int i = 0; i < MAX_TREE_DEPTH; i++) {
//       int64_t *current_left_child  = (int64_t *)bpf_map_lookup_elem(&children_left_map, &m);
//       int64_t *current_right_child = (int64_t *)bpf_map_lookup_elem(&children_right_map, &m);
//       int64_t *current_feature     = (int64_t *)bpf_map_lookup_elem(&features_map, &m);
//       int64_t *current_threshold   = (int64_t *)bpf_map_lookup_elem(&threshold_map, &m);
//       if (current_left_child == NULL || current_right_child == NULL || current_feature == NULL || current_threshold == NULL || *current_left_child == TREE_LEAF || *current_feature == TREE_UNDEFINED) {
//         break;
//       } else {
//         if (*current_feature >= 0 && *current_feature < NUM_FEATURES ) {
//           int64_t current_feature_value = x[*current_feature];
//           if (current_feature_value) {
//             if (current_feature_value <= *current_threshold) {
//               current_node = (int) *current_left_child;
//             } else {
//               current_node = (int) *current_right_child;
//             }
//           }
//         }
//       }
//     }
//     int64_t *current_value = (int64_t *)bpf_map_lookup_elem(&value_map, &current_node);
//     if (current_value) {
//       if (*current_value == 0 || *current_value == 1) {
//         accumulator[*current_value]++;
//       }
//     }
//   }
//   int argmax = 0;
//   int max_value = 0;
//   for (int j = 0; j < OUTPUT_DIM; j++) {
//     if (accumulator[j] > max_value) {
//       argmax = j;
//       max_value = accumulator[j];
//     }
//   }
//   return argmax;
// }
//
#endif /* end of include guard DT_BPF_H */

