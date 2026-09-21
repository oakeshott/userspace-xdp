/**
 * @author      : t-hara (t-hara@$HOSTNAME)
 * @file        : dt.bpf
 * @created     : Tuesday Dec 02, 2025 00:54:54 JST
 */

#ifndef DT_BPF_H

#define DT_BPF_H
#define NUM_FEATURES 16
#define OUTPUT_DIM 2
#define SVM_NUM_CLASSIFIERS 1
#define SVM_SCALE 65536
#define SVM_COEF_SIZE 16
#define SVM_INTERCEPT_SIZE 1
#define SVM_CLASSES_SIZE 2

struct SVM {
  int64_t svm_coef[SVM_COEF_SIZE];
  int64_t svm_intercept[SVM_INTERCEPT_SIZE];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, int32_t);
	__type(value, struct SVM);
	__uint(max_entries, 1);
	// __uint(pinning, LIBBPF_PIN_BY_NAME); // <- pin
} svm_params_map SEC(".maps");

static inline int svm_classifier(const int64_t *x, int64_t *svm_coef, int64_t *svm_intercept) {
  int argmax = 0;

  if (OUTPUT_DIM == 2 && SVM_NUM_CLASSIFIERS == 1) {
    __int128 score = svm_intercept[0];
    for (int i = 0; i < NUM_FEATURES; i++) {
      score += (svm_coef[i] * x[i]) / SVM_SCALE;
    }
    argmax  = (score >= 0) ? 1 : 0;
    return argmax;
  }

  __int128 max_score = svm_intercept[0];
  for (int i = 0; i < NUM_FEATURES; i++) {
    max_score += (svm_coef[i] * x[i]) / SVM_SCALE;
  }

  for (int c = 1; c < OUTPUT_DIM; c++) {
    __int128 score = svm_intercept[c];
    for (int i = 0; i < NUM_FEATURES; i++) {
      score += (svm_coef[c * NUM_FEATURES + i] * x[i]) / SVM_SCALE;
    }
    if (score > max_score) {
      max_score = score;
      argmax = c;
    }
  }

  return argmax;
}
#endif /* end of include guard DT_BPF_H */

