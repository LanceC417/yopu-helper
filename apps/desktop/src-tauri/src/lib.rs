//! 有谱助手（yopu-helper）后端入口。
//!
//! 模块划分：
//! - `hdc`：设备发现 / UDID / 无线连接 / 安装（子进程调用开源 hdc）
//! - `agc`：华为 OAuth + AGC 接口层（注册设备 / 证书 / Profile）
//! - `sign`：hap-sign-tool 签名封装
//! - `hap`：HAP 包解析
//! - `state`：会话状态、钥匙串 token、续期判断
//! - `commands`：Tauri commands（前端唯一入口）
//! - `error`：统一错误类型（中文友好信息）
//! - `import_store`：导入签名材料的版本化存储（P0-2 事务提交/恢复）
//! - `online_store`：在线申请材料的版本化存储与崩溃恢复（P0-3 / P1-02）

mod agc;
mod commands;
mod error;
mod hap;
mod hdc;
mod import_store;
mod online_store;
mod service_account;
mod sign;
mod state;

use state::AppState;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let data_dir = app.path().app_data_dir().expect("无法确定应用数据目录");
            std::fs::create_dir_all(&data_dir).ok();
            app.manage(AppState::new(data_dir));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::discover_devices,
            commands::connect_wireless,
            commands::get_hdc_config,
            commands::save_hdc_path,
            commands::import_signing_materials,
            commands::get_oauth_config,
            commands::save_oauth_config,
            commands::get_service_account,
            commands::import_service_account,
            commands::clear_service_account,
            commands::set_auth_mode,
            commands::logout_oauth,
            commands::open_oauth_page,
            commands::open_huawei_console,
            commands::open_project_link,
            commands::exchange_oauth_code,
            commands::has_session,
            commands::prepare_signing,
            commands::save_agc_app_id,
            commands::clear_imported_signing,
            commands::switch_to_online_source,
            commands::get_saved_imported_version,
            commands::switch_to_imported_source,
            commands::parse_hap,
            commands::sign_and_install,
            commands::check_renewal,
        ])
        .run(tauri::generate_context!())
        .expect("有谱助手启动失败");
}
