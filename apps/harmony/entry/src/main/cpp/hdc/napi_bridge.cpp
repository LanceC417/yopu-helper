#include <napi/native_api.h>

#include <array>
#include <cstdint>
#include <cstring>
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
extern "C" int yopu_sign_verify_material(const char* key_path, const char* cert_path,
                                         char* error_buffer, size_t error_capacity);
extern "C" int yopu_sign_verify_candidate(const char* key_path, const char* cert_path,
                                          const char* profile_path, const char* bundle_name,
                                          const char* udid, const char* approved_acls_json,
                                          unsigned char* output, size_t output_capacity,
                                          size_t* output_length, char* error_buffer,
                                          size_t error_capacity);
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

constexpr size_t MAX_ARGUMENT_LENGTH = 4096;
constexpr size_t OUTPUT_CAPACITY = 256 * 1024;
constexpr size_t ERROR_CAPACITY = 2048;

bool ReadStringLimited(napi_env env, napi_value value, std::string& output, size_t max_length) {
  size_t length = 0;
  if (napi_get_value_string_utf8(env, value, nullptr, 0, &length) != napi_ok ||
      length == 0 || length > max_length) {
    return false;
  }
  std::vector<char> buffer(length + 1);
  if (napi_get_value_string_utf8(env, value, buffer.data(), buffer.size(), &length) != napi_ok) {
    return false;
  }
  output.assign(buffer.data(), length);
  return true;
}

bool ReadString(napi_env env, napi_value value, std::string& output) {
  return ReadStringLimited(env, value, output, MAX_ARGUMENT_LENGTH);
}

enum class TaskKind {
  Connect,
  Install,
  Udid,
  GenerateKeypair,
  SignHap,
  BundleName,
  ImportP12,
  ProfileExpiry,
  InstallRoute,
  VerifyProfile,
  VerifyMaterial,
  VerifyCandidate,
  IdeStep,
  ServiceAccountJwt,
};

struct HdcWork {
  napi_async_work work = nullptr;
  napi_deferred deferred = nullptr;
  TaskKind kind = TaskKind::Connect;
  std::string arg0;
  std::string arg1;
  std::string arg2;
  std::string arg3;
  std::string arg4;
  std::string arg5;
  std::vector<unsigned char> output = std::vector<unsigned char>(OUTPUT_CAPACITY);
  size_t output_length = 0;
  std::array<char, ERROR_CAPACITY> error{};
  int result = 1;
};

void Execute(napi_env, void* data) {
  auto* task = static_cast<HdcWork*>(data);
  switch (task->kind) {
    case TaskKind::Connect:
      task->result = yopu_hdc_connect(
          task->arg0.c_str(), task->arg1.c_str(), task->output.data(),
          task->output.size(), &task->output_length, task->error.data(),
          task->error.size());
      break;
    case TaskKind::Install:
      task->result = yopu_hdc_install(
          task->arg0.c_str(), task->arg1.c_str(), task->arg2.c_str(),
          task->output.data(), task->output.size(), &task->output_length,
          task->error.data(), task->error.size());
      break;
    case TaskKind::Udid:
      task->result = yopu_hdc_udid(
          task->arg0.c_str(), task->arg1.c_str(), task->output.data(),
          task->output.size(), &task->output_length, task->error.data(),
          task->error.size());
      break;
    case TaskKind::GenerateKeypair:
      task->result = yopu_sign_generate_keypair(
          task->arg0.c_str(), task->arg1.c_str(), task->output.data(),
          task->output.size(), &task->output_length, task->error.data(),
          task->error.size());
      break;
    case TaskKind::SignHap:
      task->result = yopu_sign_hap(
          task->arg0.c_str(), task->arg1.c_str(), task->arg2.c_str(),
          task->arg3.c_str(), task->arg4.c_str(), task->error.data(),
          task->error.size());
      break;
    case TaskKind::BundleName:
      task->result = yopu_hap_bundle_name(
          task->arg0.c_str(), task->output.data(), task->output.size(),
          &task->output_length, task->error.data(), task->error.size());
      break;
    case TaskKind::ImportP12:
      task->result = yopu_sign_import_p12(
          task->arg0.c_str(), task->arg1.c_str(), task->arg2.c_str(),
          task->arg3.c_str(), task->error.data(), task->error.size());
      break;
    case TaskKind::ProfileExpiry:
      task->result = yopu_sign_profile_expiry(
          task->arg0.c_str(), task->output.data(), task->output.size(),
          &task->output_length, task->error.data(), task->error.size());
      break;
    case TaskKind::InstallRoute:
      task->result = yopu_hap_install_route(
          task->arg1.c_str(), task->arg0.c_str(), task->output.data(), task->output.size(),
          &task->output_length, task->error.data(), task->error.size());
      break;
    case TaskKind::VerifyProfile:
      task->result = yopu_sign_verify_profile(
          task->arg2.c_str(), task->arg0.c_str(), task->arg1.c_str(),
          task->error.data(), task->error.size());
      break;
    case TaskKind::VerifyMaterial:
      task->result = yopu_sign_verify_material(
          task->arg0.c_str(), task->arg1.c_str(), task->error.data(), task->error.size());
      break;
    case TaskKind::VerifyCandidate:
      task->result = yopu_sign_verify_candidate(
          task->arg0.c_str(), task->arg1.c_str(), task->arg2.c_str(),
          task->arg3.c_str(), task->arg4.c_str(), task->arg5.c_str(),
          task->output.data(), task->output.size(), &task->output_length,
          task->error.data(), task->error.size());
      break;
    case TaskKind::IdeStep:
      task->result = yopu_ide_step(
          task->arg0.c_str(), task->output.data(), task->output.size(),
          &task->output_length, task->error.data(), task->error.size());
      break;
    case TaskKind::ServiceAccountJwt:
      task->result = yopu_service_account_jwt(
          task->arg0.c_str(), task->output.data(), task->output.size(),
          &task->output_length, task->error.data(), task->error.size());
      break;
  }
}

void Complete(napi_env env, napi_status status, void* data) {
  auto* task = static_cast<HdcWork*>(data);
  if (status == napi_ok && task->result == 0) {
    napi_value value = nullptr;
    napi_create_string_utf8(
        env, reinterpret_cast<const char*>(task->output.data()),
        task->output_length, &value);
    napi_resolve_deferred(env, task->deferred, value);
  } else {
    napi_value message = nullptr;
    napi_value error = nullptr;
    const char* detail = task->error[0] ? task->error.data() : "内置原生操作失败";
    napi_create_string_utf8(env, detail, NAPI_AUTO_LENGTH, &message);
    napi_create_error(env, nullptr, message, &error);
    napi_reject_deferred(env, task->deferred, error);
  }
  napi_delete_async_work(env, task->work);
  delete task;
}

bool QueueWork(napi_env env, HdcWork* state, const char* name_text,
               napi_value* promise_out) {
  napi_value promise = nullptr;
  if (napi_create_promise(env, &state->deferred, &promise) != napi_ok) {
    delete state;
    napi_throw_error(env, nullptr, "无法创建原生任务");
    return false;
  }
  napi_value name = nullptr;
  napi_create_string_utf8(env, name_text, NAPI_AUTO_LENGTH, &name);
  if (napi_create_async_work(env, nullptr, name, Execute, Complete, state,
                             &state->work) != napi_ok) {
    delete state;
    napi_throw_error(env, nullptr, "无法创建原生工作项");
    return false;
  }
  if (napi_queue_async_work(env, state->work) != napi_ok) {
    napi_delete_async_work(env, state->work);
    delete state;
    napi_throw_error(env, nullptr, "无法排队原生工作项");
    return false;
  }
  *promise_out = promise;
  return true;
}

bool ReadArgs(napi_env env, napi_callback_info info, size_t expected,
              napi_value* args) {
  size_t argc = expected;
  if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok ||
      argc != expected) {
    napi_throw_type_error(env, nullptr, "参数数量无效");
    return false;
  }
  return true;
}

napi_value ConnectHdc(napi_env env, napi_callback_info info) {
  napi_value args[2]{};
  if (!ReadArgs(env, info, 2, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::Connect;
  if (!ReadString(env, args[0], state->arg0) || !ReadString(env, args[1], state->arg1)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuHdcConnect", &promise)) return nullptr;
  return promise;
}

napi_value InstallHap(napi_env env, napi_callback_info info) {
  napi_value args[3]{};
  if (!ReadArgs(env, info, 3, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::Install;
  if (!ReadString(env, args[0], state->arg0) || !ReadString(env, args[1], state->arg1) ||
      !ReadString(env, args[2], state->arg2)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuHdcInstall", &promise)) return nullptr;
  return promise;
}

napi_value DisconnectHdc(napi_env env, napi_callback_info) {
  std::array<char, ERROR_CAPACITY> error{};
  const int dropped = yopu_hdc_disconnect(error.data(), error.size());
  napi_value value = nullptr;
  napi_create_int32(env, dropped, &value);
  return value;
}

napi_value Udid(napi_env env, napi_callback_info info) {
  napi_value args[2]{};
  if (!ReadArgs(env, info, 2, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::Udid;
  if (!ReadString(env, args[0], state->arg0) || !ReadString(env, args[1], state->arg1)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuHdcUdid", &promise)) return nullptr;
  return promise;
}

napi_value GenerateKeypair(napi_env env, napi_callback_info info) {
  napi_value args[2]{};
  if (!ReadArgs(env, info, 2, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::GenerateKeypair;
  if (!ReadString(env, args[0], state->arg0) || !ReadString(env, args[1], state->arg1)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuSignKeypair", &promise)) return nullptr;
  return promise;
}

napi_value SignHap(napi_env env, napi_callback_info info) {
  napi_value args[5]{};
  if (!ReadArgs(env, info, 5, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::SignHap;
  if (!ReadString(env, args[0], state->arg0) || !ReadString(env, args[1], state->arg1) ||
      !ReadString(env, args[2], state->arg2) || !ReadString(env, args[3], state->arg3) ||
      !ReadString(env, args[4], state->arg4)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuSignHap", &promise)) return nullptr;
  return promise;
}

napi_value HapBundleName(napi_env env, napi_callback_info info) {
  napi_value args[1]{};
  if (!ReadArgs(env, info, 1, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::BundleName;
  if (!ReadString(env, args[0], state->arg0)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuHapBundleName", &promise)) return nullptr;
  return promise;
}

napi_value ImportP12(napi_env env, napi_callback_info info) {
  napi_value args[4]{};
  if (!ReadArgs(env, info, 4, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::ImportP12;
  if (!ReadString(env, args[0], state->arg0) || !ReadStringLimited(env, args[1], state->arg1, 512) ||
      !ReadString(env, args[2], state->arg2) || !ReadString(env, args[3], state->arg3)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuImportP12", &promise)) return nullptr;
  return promise;
}

napi_value ProfileExpiry(napi_env env, napi_callback_info info) {
  napi_value args[1]{};
  if (!ReadArgs(env, info, 1, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::ProfileExpiry;
  if (!ReadString(env, args[0], state->arg0)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuProfileExpiry", &promise)) return nullptr;
  return promise;
}

napi_value IdeStep(napi_env env, napi_callback_info info) {
  napi_value args[1]{};
  if (!ReadArgs(env, info, 1, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::IdeStep;
  if (!ReadStringLimited(env, args[0], state->arg0, 256 * 1024)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuIdeStep", &promise)) return nullptr;
  return promise;
}
napi_value ServiceAccountJwt(napi_env env, napi_callback_info info) {
  napi_value args[1]{};
  if (!ReadArgs(env, info, 1, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::ServiceAccountJwt;
  if (!ReadStringLimited(env, args[0], state->arg0, 256 * 1024)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuServiceAccountJwt", &promise)) return nullptr;
  return promise;
}

napi_value VerifyMaterial(napi_env env, napi_callback_info info) {
  napi_value args[2]{};
  if (!ReadArgs(env, info, 2, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::VerifyMaterial;
  if (!ReadString(env, args[0], state->arg0) || !ReadString(env, args[1], state->arg1)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuVerifyMaterial", &promise)) return nullptr;
  return promise;
}

napi_value VerifyProfile(napi_env env, napi_callback_info info) {
  napi_value args[3]{};
  if (!ReadArgs(env, info, 3, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::VerifyProfile;
  if (!ReadString(env, args[0], state->arg0) || !ReadString(env, args[1], state->arg1) ||
      !ReadString(env, args[2], state->arg2)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuVerifyProfile", &promise)) return nullptr;
  return promise;
}

napi_value InstallRoute(napi_env env, napi_callback_info info) {
  napi_value args[2]{};
  if (!ReadArgs(env, info, 2, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::InstallRoute;
  if (!ReadString(env, args[0], state->arg0) || !ReadString(env, args[1], state->arg1)) {
    delete state;
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuInstallRoute", &promise)) return nullptr;
  return promise;
}

napi_value VerifyCandidate(napi_env env, napi_callback_info info) {
  napi_value args[6]{};
  if (!ReadArgs(env, info, 6, args)) return nullptr;
  auto* state = new HdcWork();
  state->kind = TaskKind::VerifyCandidate;
  if (!ReadString(env, args[0], state->arg0) || !ReadString(env, args[1], state->arg1) ||
      !ReadString(env, args[2], state->arg2) || !ReadString(env, args[3], state->arg3) ||
      !ReadString(env, args[4], state->arg4) ||
      !ReadStringLimited(env, args[5], state->arg5, 16 * 1024)) {
    delete state;
    napi_throw_type_error(env, nullptr, "候选签名参数无效");
    return nullptr;
  }
  napi_value promise = nullptr;
  if (!QueueWork(env, state, "yopuVerifyCandidate", &promise)) return nullptr;
  return promise;
}

napi_value OAuthStart(napi_env env, napi_callback_info info) {
  napi_value args[3]{};
  if (!ReadArgs(env, info, 3, args)) return nullptr;
  uint32_t port = 0;
  if (napi_get_value_uint32(env, args[0], &port) != napi_ok) {
    napi_throw_type_error(env, nullptr, "回调端口无效");
    return nullptr;
  }
  std::string path;
  std::string state;
  if (!ReadString(env, args[1], path) || !ReadString(env, args[2], state)) {
    napi_throw_type_error(env, nullptr, "参数无效");
    return nullptr;
  }
  std::array<char, ERROR_CAPACITY> error{};
  if (yopu_oauth_start(port, path.c_str(), state.c_str(), error.data(), error.size()) != 0) {
    napi_throw_error(env, nullptr, error[0] ? error.data() : "启动登录回调失败");
    return nullptr;
  }
  napi_value value = nullptr;
  napi_get_undefined(env, &value);
  return value;
}

napi_value OAuthPoll(napi_env env, napi_callback_info) {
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
  napi_value value = nullptr;
  napi_create_string_utf8(env, text.c_str(), text.size(), &value);
  return value;
}

napi_value OAuthStop(napi_env env, napi_callback_info) {
  const int stopped = yopu_oauth_stop();
  napi_value value = nullptr;
  napi_create_int32(env, stopped, &value);
  return value;
}

napi_value Init(napi_env env, napi_value exports) {
  napi_property_descriptor properties[] = {
      {"connectHdc", nullptr, ConnectHdc, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"installHap", nullptr, InstallHap, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"disconnectHdc", nullptr, DisconnectHdc, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"udid", nullptr, Udid, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"generateKeypair", nullptr, GenerateKeypair, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"signHap", nullptr, SignHap, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"hapBundleName", nullptr, HapBundleName, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"importP12", nullptr, ImportP12, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"profileExpiry", nullptr, ProfileExpiry, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"installRoute", nullptr, InstallRoute, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"verifyProfile", nullptr, VerifyProfile, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"verifyMaterial", nullptr, VerifyMaterial, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"verifyCandidate", nullptr, VerifyCandidate, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"ideStep", nullptr, IdeStep, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"serviceAccountJwt", nullptr, ServiceAccountJwt, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"oauthStart", nullptr, OAuthStart, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"oauthPoll", nullptr, OAuthPoll, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"oauthStop", nullptr, OAuthStop, nullptr, nullptr, nullptr, napi_default, nullptr},
  };
  napi_define_properties(env, exports,
                         sizeof(properties) / sizeof(properties[0]), properties);
  return exports;
}

napi_module module = {1, 0, nullptr, Init, "yopu_hdc", nullptr, {0}};

}  // namespace

extern "C" __attribute__((constructor, visibility("default"))) void RegisterYopuHdc() {
  napi_module_register(&module);
}
