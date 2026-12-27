//! HAP 包解析。HAP 本质是 zip，包信息在根目录 module.json 中，
//! pack.info 作为补充（部分构建产物只有 pack.info 带版本信息）。

use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HapInfo {
    pub path: String,
    pub bundle_name: String,
    pub version_name: String,
    pub version_code: u64,
    pub module_name: String,
    pub device_types: Vec<String>,
    pub file_size: u64,
    pub sha256: String,
}

/// module.json 的最小结构（只取需要的字段，其余忽略）。
#[derive(Debug, Deserialize)]
struct ModuleJson {
    app: AppSection,
    module: ModuleSection,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppSection {
    bundle_name: String,
    #[serde(default)]
    version_code: u64,
    #[serde(default)]
    version_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModuleSection {
    name: String,
    #[serde(default)]
    device_types: Vec<String>,
}

/// 解析 .hap 文件，返回包信息。文件不存在、不是 zip、缺 module.json
/// 都会给出明确的中文错误。
pub fn parse_hap(path: &str) -> AppResult<HapInfo> {
    let p = Path::new(path);
    if !p.is_file() {
        return Err(AppError::InvalidHap(format!("文件不存在：{path}")));
    }
    let file_size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    use sha2::Digest;
    use std::io::Seek;
    let mut file = std::fs::File::open(p)?;
    let mut hash = sha2::Sha256::new();
    let mut block = [0u8; 16 * 1024];
    loop {
        match file.read(&mut block) {
            Ok(0) => break,
            Ok(n) => hash.update(&block[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    let sha256 = hex::encode(hash.finalize());
    file.rewind()?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| AppError::InvalidHap(format!("不是有效的 zip/HAP 包（{e}）")))?;

    let module_json = read_zip_entry(&mut archive, "module.json")?
        .ok_or_else(|| AppError::InvalidHap("包内缺少 module.json".into()))?;
    // 复用下方经过单元测试的解析函数，避免两处解析逻辑分叉。
    let (bundle_name, version_name, version_code, module_name, device_types) =
        parse_module_json(&module_json)?;

    if bundle_name.trim().is_empty() {
        return Err(AppError::InvalidHap(
            "module.json 中 bundleName 为空".into(),
        ));
    }

    Ok(HapInfo {
        path: path.to_string(),
        bundle_name,
        version_name: if version_name.is_empty() {
            "未知".to_string()
        } else {
            version_name
        },
        version_code,
        module_name,
        device_types,
        file_size,
        sha256,
    })
}

fn read_zip_entry(
    archive: &mut zip::ZipArchive<std::fs::File>,
    name: &str,
) -> AppResult<Option<String>> {
    match archive.by_name(name) {
        Ok(mut entry) => {
            let mut buf = String::new();
            entry
                .read_to_string(&mut buf)
                .map_err(|e| AppError::InvalidHap(format!("读取 {name} 失败（{e}）")))?;
            Ok(Some(buf))
        }
        Err(zip::result::ZipError::FileNotFound) => Ok(None),
        Err(e) => Err(AppError::InvalidHap(format!("读取包内文件失败（{e}）"))),
    }
}

/// 从 module.json 文本解析（抽出来便于单元测试，不依赖真实文件）。
pub fn parse_module_json(text: &str) -> AppResult<(String, String, u64, String, Vec<String>)> {
    let parsed: ModuleJson = serde_json::from_str(text)
        .map_err(|e| AppError::InvalidHap(format!("module.json 格式错误（{e}）")))?;
    Ok((
        parsed.app.bundle_name,
        parsed.app.version_name,
        parsed.app.version_code,
        parsed.module.name,
        parsed.module.device_types,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "app": {
            "bundleName": "com.example.demo",
            "versionCode": 1000009,
            "versionName": "0.2.0"
        },
        "module": {
            "name": "entry",
            "type": "entry",
            "deviceTypes": ["phone", "tablet"]
        }
    }"#;

    #[test]
    fn parse_module_json_ok() {
        let (bundle, vname, vcode, module, devices) = parse_module_json(SAMPLE).unwrap();
        assert_eq!(bundle, "com.example.demo");
        assert_eq!(vname, "0.2.0");
        assert_eq!(vcode, 1000009);
        assert_eq!(module, "entry");
        assert_eq!(devices, vec!["phone".to_string(), "tablet".to_string()]);
    }

    #[test]
    fn parse_module_json_missing_fields_defaults() {
        let text = r#"{"app":{"bundleName":"com.x.y"},"module":{"name":"entry"}}"#;
        let (bundle, vname, vcode, _, devices) = parse_module_json(text).unwrap();
        assert_eq!(bundle, "com.x.y");
        assert_eq!(vname, "");
        assert_eq!(vcode, 0);
        assert!(devices.is_empty());
    }

    #[test]
    fn parse_module_json_invalid() {
        assert!(parse_module_json("not json").is_err());
        assert!(parse_module_json("{}").is_err());
    }

    #[test]
    fn parse_hap_missing_file() {
        let err = parse_hap("/nonexistent/nope.hap").unwrap_err();
        assert!(matches!(err, AppError::InvalidHap(_)));
    }
}
