#include <jni.h>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

extern "C" int yopu_hdc_connect(const char* key_root, const char* endpoint,
                                 unsigned char* output, size_t output_capacity,
                                 size_t* output_length, char* error_buffer,
                                 size_t error_capacity);
extern "C" int yopu_hdc_install(const char* key_root, const char* target,
                                 const char* hap_path, unsigned char* output,
                                 size_t output_capacity, size_t* output_length,
                                 char* error_buffer, size_t error_capacity);
extern "C" int yopu_hdc_disconnect(char* error_buffer, size_t error_capacity);
extern "C" int yopu_hdc_udid(const char* key_root, const char* target,
                              unsigned char* output, size_t output_capacity,
                              size_t* output_length, char* error_buffer,
                              size_t error_capacity);
extern "C" int yopu_sign_generate_keypair(const char* key_path, const char* csr_path,
                                           unsigned char* output, size_t output_capacity,
                                           size_t* output_length, char* error_buffer,
                                           size_t error_capacity);
extern "C" int yopu_sign_hap(const char* input_hap, const char* output_hap,
                              const char* key_path, const char* cert_path,
                              const char* profile_path, char* error_buffer,
                              size_t error_capacity);
extern "C" int yopu_hap_install_route(const char* udid, const char* hap_path,
    unsigned char* output, size_t output_capacity, size_t* output_length,
    char* error_buffer, size_t error_capacity);
extern "C" int yopu_sign_verify_profile(const char* profile_path, const char* key_path,
    const char* cert_path, char* error_buffer, size_t error_capacity);
extern "C" int yopu_hap_bundle_name(const char* hap_path, unsigned char* output,
                                     size_t output_capacity, size_t* output_length,
                                     char* error_buffer, size_t error_capacity);
extern "C" int yopu_sign_import_p12(const char* p12_path, const char* password,
                                    const char* key_out, const char* cert_out,
                                    char* error_buffer, size_t error_capacity);
extern "C" int yopu_sign_profile_expiry(const char* profile_path, unsigned char* output,
                                        size_t output_capacity, size_t* output_length,
                                        char* error_buffer, size_t error_capacity);
extern "C" int yopu_sign_verify_candidate(const char* key_path, const char* cert_path,
    const char* profile_path, const char* bundle_name, const char* udid, const char* approved_acls_json,
    unsigned char* output, size_t output_capacity, size_t* output_length,
    char* error_buffer, size_t error_capacity);
extern "C" int yopu_sign_verify_material(const char* key_path, const char* cert_path,
                                          char* error_buffer, size_t error_capacity);
extern "C" int yopu_ide_step(const char* credential_json, unsigned char* output,
                                        size_t output_capacity, size_t* output_length,
                                        char* error_buffer, size_t error_capacity);
extern "C" int yopu_service_account_jwt(const char* credential_json, unsigned char* output,
                                        size_t output_capacity, size_t* output_length,
                                        char* error_buffer, size_t error_capacity);
extern "C" int yopu_oauth_start(uint32_t port, const char* path,
                                 const char* expected_state, char* error_buffer,
                                 size_t error_capacity);
extern "C" int yopu_oauth_poll(unsigned char* output, size_t output_capacity,
                                size_t* output_length, char* error_buffer,
                                size_t error_capacity);
extern "C" int yopu_oauth_stop();


namespace {

constexpr size_t OUTPUT_CAPACITY = 256 * 1024;
constexpr size_t ERROR_CAPACITY = 2048;

struct UtfString {
  JNIEnv* env;
  jstring value;
  const char* chars = nullptr;

  UtfString(JNIEnv* env, jstring value) : env(env), value(value) {
    if (value != nullptr) {
      chars = env->GetStringUTFChars(value, nullptr);
    }
  }

  ~UtfString() {
    if (chars != nullptr) {
      env->ReleaseStringUTFChars(value, chars);
    }
  }

  UtfString(const UtfString&) = delete;
  UtfString& operator=(const UtfString&) = delete;
};

void ThrowRuntime(JNIEnv* env, const char* message) {
  if (env->ExceptionCheck()) {
    return;
  }
  jclass type = env->FindClass("java/lang/RuntimeException");
  if (type != nullptr) {
    env->ThrowNew(type, message);
  }
}

jstring NewJString(JNIEnv* env, const std::string& text) {
  return env->NewStringUTF(text.c_str());
}

jstring NewJString(JNIEnv* env, const unsigned char* data, size_t length) {
  std::string text(reinterpret_cast<const char*>(data), length);
  return env->NewStringUTF(text.c_str());
}

jstring CallStringWithResult(JNIEnv* env, const char* fallback, int result,
                             const unsigned char* output, size_t output_length,
                             const std::array<char, ERROR_CAPACITY>& error) {
  if (result != 0) {
    ThrowRuntime(env, error[0] != '\0' ? error.data() : fallback);
    return nullptr;
  }
  return NewJString(env, output, output_length);
}

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_connect(JNIEnv* env, jobject, jstring keyRoot,
                                            jstring endpoint) {
  UtfString root(env, keyRoot);
  UtfString target(env, endpoint);
  if (root.chars == nullptr || target.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_hdc_connect(
      root.chars, target.chars, output.data(), output.size(), &output_length,
      error.data(), error.size());
  if (result != 0) {
    ThrowRuntime(env, error[0] != '\0' ? error.data() : "内置 hdc 连接失败");
    return nullptr;
  }
  return NewJString(env, output.data(), output_length);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_install(JNIEnv* env, jobject, jstring keyRoot,
                                            jstring target, jstring hapPath) {
  UtfString root(env, keyRoot);
  UtfString device(env, target);
  UtfString hap(env, hapPath);
  if (root.chars == nullptr || device.chars == nullptr || hap.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_hdc_install(
      root.chars, device.chars, hap.chars, output.data(), output.size(),
      &output_length, error.data(), error.size());
  if (result != 0) {
    ThrowRuntime(env, error[0] != '\0' ? error.data() : "内置 hdc 安装失败");
    return nullptr;
  }
  return NewJString(env, output.data(), output_length);
}

extern "C" JNIEXPORT jint JNICALL
Java_com_yopu_helper_hdc_NativeHdc_disconnect(JNIEnv* env, jobject) {
  std::array<char, ERROR_CAPACITY> error{};
  const int dropped = yopu_hdc_disconnect(error.data(), error.size());
  if (dropped < 0) {
    ThrowRuntime(env, error[0] != '\0' ? error.data() : "断开设备失败");
    return 0;
  }
  return dropped;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_udid(JNIEnv* env, jobject, jstring keyRoot,
                                         jstring target) {
  UtfString root(env, keyRoot);
  UtfString device(env, target);
  if (root.chars == nullptr || device.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_hdc_udid(
      root.chars, device.chars, output.data(), output.size(), &output_length,
      error.data(), error.size());
  return CallStringWithResult(env, "读取设备 UDID 失败", result, output.data(),
                                output_length, error);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_generateKeypair(JNIEnv* env, jobject, jstring keyPath,
                                                    jstring csrPath) {
  UtfString key(env, keyPath);
  UtfString csr(env, csrPath);
  if (key.chars == nullptr || csr.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_sign_generate_keypair(
      key.chars, csr.chars, output.data(), output.size(), &output_length,
      error.data(), error.size());
  return CallStringWithResult(env, "生成签名密钥失败", result, output.data(),
                                output_length, error);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_signHap(JNIEnv* env, jobject, jstring inputHap,
                                            jstring outputHap, jstring keyPath,
                                            jstring certPath, jstring profilePath) {
  UtfString input(env, inputHap);
  UtfString output(env, outputHap);
  UtfString key(env, keyPath);
  UtfString cert(env, certPath);
  UtfString profile(env, profilePath);
  if (input.chars == nullptr || output.chars == nullptr || key.chars == nullptr ||
      cert.chars == nullptr || profile.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_sign_hap(
      input.chars, output.chars, key.chars, cert.chars, profile.chars,
      error.data(), error.size());
  if (result != 0) {
    ThrowRuntime(env, error[0] != '\0' ? error.data() : "HAP 签名失败");
    return nullptr;
  }
  return NewJString(env, "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_hapBundleName(JNIEnv* env, jobject, jstring hapPath) {
  UtfString hap(env, hapPath);
  if (hap.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_hap_bundle_name(
      hap.chars, output.data(), output.size(), &output_length, error.data(),
      error.size());
  return CallStringWithResult(env, "解析 HAP 失败", result, output.data(),
                                output_length, error);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_installRoute(JNIEnv* env, jobject, jstring hapPath, jstring udid) {
  UtfString id(env, udid);
  UtfString hap(env, hapPath);
  if (!id.chars || hap.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_hap_install_route(id.chars,
      hap.chars, output.data(), output.size(), &output_length, error.data(),
      error.size());
  return CallStringWithResult(env, "解析 HAP 失败", result, output.data(),
                                output_length, error);
}

extern "C" JNIEXPORT void JNICALL
Java_com_yopu_helper_hdc_NativeHdc_oauthStart(JNIEnv* env, jobject, jint port,
                                               jstring callbackPath, jstring expectedState) {
  UtfString path(env, callbackPath);
  UtfString state(env, expectedState);
  if (path.chars == nullptr || state.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return;
  }
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_oauth_start(
      static_cast<uint32_t>(port), path.chars, state.chars, error.data(), error.size());
  if (result != 0) {
    ThrowRuntime(env, error[0] != '\0' ? error.data() : "启动登录回调失败");
  }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_oauthPoll(JNIEnv* env, jobject) {
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_oauth_poll(
      output.data(), output.size(), &output_length, error.data(), error.size());
  std::string text;
  switch (result) {
    case 0:
      text = "pending";
      break;
    case 1:
      text = "ok:";
      text.append(reinterpret_cast<const char*>(output.data()), output_length);
      break;
    case 2:
      text = "err:";
      text += error[0] ? error.data() : "登录回调失败";
      break;
    case 3:
      text = "idle";
      break;
    default:
      text = "err:登录回调状态未知";
      break;
  }
  return NewJString(env, text);
}

extern "C" JNIEXPORT jint JNICALL
Java_com_yopu_helper_hdc_NativeHdc_oauthStop(JNIEnv*, jobject) {
  return yopu_oauth_stop();
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_importP12(JNIEnv* env, jobject, jstring p12Path,
                                              jstring password, jstring keyOut,
                                              jstring certOut) {
  UtfString p12(env, p12Path);
  UtfString pwd(env, password);
  UtfString key(env, keyOut);
  UtfString cert(env, certOut);
  if (p12.chars == nullptr || pwd.chars == nullptr || key.chars == nullptr ||
      cert.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_sign_import_p12(p12.chars, pwd.chars, key.chars,
                                           cert.chars, error.data(), error.size());
  if (result != 0) {
    ThrowRuntime(env, error[0] != '\0' ? error.data() : "导入 PKCS#12 失败");
    return nullptr;
  }
  return NewJString(env, "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_profileExpiry(JNIEnv* env, jobject, jstring profilePath) {
  UtfString path(env, profilePath);
  if (path.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_sign_profile_expiry(
      path.chars, output.data(), output.size(), &output_length, error.data(),
      error.size());
  return CallStringWithResult(env, "解析 Profile 有效期失败", result, output.data(),
                                output_length, error);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_verifyCandidate(JNIEnv* env, jobject,
    jstring keyPath, jstring certPath, jstring profilePath, jstring bundleName,
    jstring udid, jstring approvedAclsJson) {
  UtfString key(env, keyPath), cert(env, certPath), profile(env, profilePath);
  UtfString bundle(env, bundleName), device(env, udid), acls(env, approvedAclsJson);
  if (!key.chars || !cert.chars || !profile.chars || !bundle.chars || !device.chars || !acls.chars) {
    ThrowRuntime(env, "候选验证参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_sign_verify_candidate(key.chars, cert.chars, profile.chars,
      bundle.chars, device.chars, acls.chars, output.data(), output.size(), &output_length,
      error.data(), error.size());
  return CallStringWithResult(env, "候选 Profile 官方签名验证失败", result,
      output.data(), output_length, error);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_verifyMaterial(JNIEnv* env, jobject,
                                                  jstring keyPath, jstring certPath) {
  UtfString key(env, keyPath);
  UtfString cert(env, certPath);
  if (key.chars == nullptr || cert.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_sign_verify_material(key.chars, cert.chars, error.data(),
                                                error.size());
  if (result != 0) {
    ThrowRuntime(env, error[0] != '\0' ? error.data() : "校验私钥与证书失败");
    return nullptr;
  }
  return NewJString(env, "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_verifyProfile(JNIEnv* env, jobject,
                                                  jstring keyPath, jstring certPath, jstring profilePath) {
  UtfString profile(env, profilePath);
  UtfString key(env, keyPath);
  UtfString cert(env, certPath);
  if (!profile.chars || key.chars == nullptr || cert.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_sign_verify_profile(profile.chars, key.chars, cert.chars, error.data(),
                                                error.size());
  if (result != 0) {
    ThrowRuntime(env, error[0] != '\0' ? error.data() : "校验私钥与证书失败");
    return nullptr;
  }
  return NewJString(env, "");
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_ideStep(JNIEnv* env, jobject,
                                                      jstring credentialJson) {
  UtfString json(env, credentialJson);
  if (json.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_ide_step(
      json.chars, output.data(), output.size(), &output_length, error.data(),
      error.size());
  return CallStringWithResult(env, "开发工具请求 失败", result,
                                output.data(), output_length, error);
}
extern "C" JNIEXPORT jstring JNICALL
Java_com_yopu_helper_hdc_NativeHdc_serviceAccountJwt(JNIEnv* env, jobject,
                                                      jstring credentialJson) {
  UtfString json(env, credentialJson);
  if (json.chars == nullptr) {
    ThrowRuntime(env, "参数无效");
    return nullptr;
  }
  std::vector<unsigned char> output(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  const int result = yopu_service_account_jwt(
      json.chars, output.data(), output.size(), &output_length, error.data(),
      error.size());
  return CallStringWithResult(env, "生成 Service Account JWT 失败", result,
                                output.data(), output_length, error);
}
