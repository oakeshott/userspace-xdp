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

const int64_t svm_coef[SVM_COEF_SIZE] = {0, 449, 0, 0, 7, 0, 20415, -3, 73857, -93, -1396, 0, 0, -1, 96, 0};
const int64_t svm_intercept[SVM_INTERCEPT_SIZE] = {-49788};
const unsigned int svm_classes[SVM_CLASSES_SIZE] = {0, 1};

