//! CN IDE protocol. The login app ID identifies the browser channel, never the
//! user or the target HAP. Hosts own HTTPS, browser invocation and secure storage.
//! This module never opens a URL supplied by a caller or sends a private key.
use serde_json::{json, Value};

const AUTH: &str = "https://cn.devecostudio.huawei.com/authrouter/auth/api";
const API: &str = "https://connect-api.cloud.huawei.com/api";
const TEAMS: &str = "/ups/user-permission-service/v1/user-team-list";
const REAPPLY: &str = "/amis/app-manage/v1/objects/url/reapply";
const INVALID: &str = "华为开发工具服务响应无效，请检查授权后重试。";
const LOGIN: &str = "开发工具登录已失效，请重新登录华为账号。";

fn digits(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_digit())
}

fn text(v: &Value) -> Result<&str, String> {
    v.as_str()
        .filter(|s| !s.trim().is_empty() && s.len() <= 16384 && !s.chars().any(char::is_control))
        .ok_or_else(|| INVALID.into())
}

fn jwt(s: &str) -> bool {
    s.len() <= 16384
        && s.split('.').count() == 3
        && s.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

fn ticket<'a>(client: &str, raw: &'a str) -> Result<(&'a str, &'a str), String> {
    let (id, token) = raw
        .strip_prefix("ide:")
        .and_then(|s| s.strip_prefix(client))
        .and_then(|s| s.strip_prefix(':'))
        .and_then(|s| s.split_once(':'))
        .ok_or(LOGIN)?;
    if !digits(id) || !jwt(token) {
        return Err(LOGIN.into());
    }
    Ok((id, token))
}

/// A new browser login rotates the session, but does not change the developer
/// who owns the signing key. Never use this persistent owner for session checks.
pub fn signing_owner(client: &str, raw: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let (uid, _) = ticket(client, raw).ok()?;
    let identity = format!("ide-owner-v1:{client}:{uid}");
    Some(format!("{:x}", Sha256::digest(identity.as_bytes())))
}

/// IDE debug certificates are scoped to the developer and team. Profiles are
/// always application-specific. The caller also checks the developer identity.
pub fn same_certificate_team(a: &str, b: &str) -> bool {
    fn team(key: &str) -> Option<&str> {
        let (team, name) = key.strip_prefix("ide:")?.split_once(':')?;
        (digits(team) && !name.is_empty() && !name.contains(':')).then_some(team)
    }
    matches!((team(a), team(b)), (Some(left), Some(right)) if left == right)
}

pub fn session_matches(client: &str, raw: &str) -> bool {
    if client.starts_with("deveco.") {
        ticket(client, raw).is_ok()
    } else {
        !raw.starts_with("ide:")
    }
}

fn escape(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn done(v: Value) -> Value {
    json!({"value":v.to_string()})
}

fn request(url: String, headers: Value, body: Option<Value>, next: Value) -> Value {
    let mut plan = json!({"url":url, "headers":headers, "next":next.to_string()});
    if let Some(data) = body {
        plan["body"] = Value::String(data.to_string());
        plan["headers"]["Content-Type"] = json!("application/json");
    }
    plan
}

fn check_result(data: &Value) -> Result<(), String> {
    let ret = &data["ret"];
    let decoded;
    let code = if let Some(encoded) = ret.as_str() {
        decoded = parse(encoded)?;
        &decoded["code"]
    } else {
        &ret["code"]
    };
    if *code == 0 || *code == "0" {
        return Ok(());
    }
    if *code == 401 || *code == "401" {
        return Err(LOGIN.into());
    }
    let id = code.to_string().trim_matches('"').to_owned();
    if !digits(&id) {
        return Err(INVALID.into());
    }
    Err(format!(
        "华为开发工具服务拒绝了请求（{id}），请检查团队、权限和配额。"
    ))
}

fn session_request(token: &str, refresh: bool) -> Result<Value, String> {
    if !jwt(token) {
        return Err(LOGIN.into());
    }
    Ok(request(
        format!("{AUTH}/jwToken/check"),
        json!({"jwtToken":token,"refresh":refresh.to_string()}),
        None,
        json!({"stage":"session","jwt":token}),
    ))
}

fn bundle<'a>(s: &'a str, team: &str) -> Result<&'a str, String> {
    let name = s.strip_prefix(&format!("ide:{team}:")).ok_or(INVALID)?;
    if name.len() > 128
        || name.split('.').any(|part| {
            part.is_empty() || !part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
    {
        return Err("安装包中的应用包名无效。".into());
    }
    Ok(name)
}

fn parse(raw: &str) -> Result<Value, String> {
    if raw.len() > 256 * 1024 {
        return Err(INVALID.into());
    }
    serde_json::from_str(raw).map_err(|_| INVALID.into())
}

fn trusted_url(link: &Value) -> Result<&str, String> {
    let url = text(link)?;
    let host = url
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
        .map(|(h, _)| h)
        .ok_or(INVALID)?;
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        || (host != "nsp-appgallery-agcfs-drcn.obs.cn-north-2.myhuaweicloud.cn"
            && ![
                ".huawei.com",
                ".hicloud.com",
                ".myhuaweicloud.com",
                ".dbankcdn.com",
                ".dbankcloud.cn",
            ]
            .iter()
            .any(|suffix| host.ends_with(suffix)))
    {
        return Err("签名材料下载地址不可信。".into());
    }
    Ok(url)
}

/// A continuation carries only the next parser and bounded metadata. The
/// initial request stays in memory on the host until a terminal value arrives.
pub fn step(input: &Value) -> Result<Value, String> {
    let client = text(&input["client"])?;
    let id = client
        .strip_prefix("deveco.")
        .filter(|s| digits(s))
        .ok_or("未配置有谱的开发工具授权。")?;
    let path = text(&input["path"])?;
    let next = if let Some(s) = input["next"].as_str() {
        parse(s)?
    } else {
        Value::Null
    };
    let stage = next["stage"].as_str().unwrap_or("");
    let reply = input["reply"].as_str().unwrap_or("").trim();
    let saved = input["ticket"].as_str().unwrap_or("");
    if path == "login" || path == "refresh" {
        return match (path, stage) {
            ("login", "") => {
                let temporary = text(&input["code"])?;
                Ok(request(
                    format!(
                        "{AUTH}/temptoken/check?site=CN&tempToken={}&appid={id}&version=1.0.0",
                        escape(temporary)
                    ),
                    json!({}),
                    None,
                    json!({"stage":"temporary"}),
                ))
            }
            ("login", "temporary") => session_request(reply, false),
            ("refresh", "") => session_request(ticket(client, saved)?.1, true),
            (_, "session") => {
                let data = parse(reply)?;
                if data["status"] != true {
                    return Err(LOGIN.into());
                }
                let user = &data["userInfo"];
                let uid = text(&user["userId"])?;
                let token = text(&next["jwt"])?;
                if !digits(uid)
                    || !jwt(token)
                    || (path == "refresh" && ticket(client, saved)? != (uid, token))
                {
                    return Err(LOGIN.into());
                }
                // Use a short local revalidation interval when the server omits expiry.
                let ttl = user["expiresIn"].as_u64().unwrap_or(900).min(3600);
                if ttl == 0 {
                    return Err(LOGIN.into());
                }
                Ok(done(json!({"access_token":text(&user["accessToken"])?,
                    "refresh_token":format!("ide:{client}:{uid}:{token}"),"expires_in":ttl})))
            }
            _ => Err(INVALID.into()),
        };
    }
    let (uid, _) = ticket(client, saved)?;
    let team = if path == TEAMS {
        uid
    } else {
        text(&input["team"])?
    };
    if !digits(team) {
        return Err(LOGIN.into());
    }
    let headers = json!({"uid":uid,"teamId":team,"oauth2Token":text(&input["access"])?});
    let send = |suffix: &str, body: Option<Value>, next: Value| {
        request(format!("{API}{suffix}"), headers.clone(), body, next)
    };
    let urls = |object: &str, kind: &str, cert: &str| {
        send(
            REAPPLY,
            Some(json!({"sourceUrls":object})),
            json!({"stage":"url","kind":kind,"cert":cert}),
        )
    };
    let cert_list = |name: &str| {
        send(
            "/cps/harmony-cert-manage/v1/cert/list",
            Some(json!({})),
            json!({"stage":"certs","name":name}),
        )
    };
    if stage.is_empty() {
        let body = if let Some(s) = input["body"].as_str() {
            parse(s)?
        } else {
            Value::Null
        };
        return Ok(match path {
            TEAMS => send(TEAMS, None, json!({"stage":"teams"})),
            "/publish/v2/device" => {
                let devices = body["deviceList"]
                    .as_array()
                    .filter(|v| v.len() == 1)
                    .ok_or(INVALID)?;
                let d = &devices[0];
                send(
                    "/cps/device-manage/v1/device/add",
                    Some(json!({"deviceName":text(&d["deviceName"])?,
                    "udid":text(&d["udid"])?,"deviceType":4})),
                    json!({"stage":"device"}),
                )
            }
            "/publish/v3/cert/list" => cert_list(""),
            "/publish/v3/cert" => {
                let name = text(&body["certName"])?;
                send(
                    "/cps/harmony-cert-manage/v1/cert/add",
                    Some(json!({"certName":name,
                    "certType":1,"csr":text(&body["csr"])?})),
                    json!({"stage":"cert","name":name}),
                )
            }
            "/publish/v3/provision" => {
                let package = bundle(text(&body["appId"])?, team)?;
                let devices = body["deviceIdList"]
                    .as_array()
                    .filter(|v| v.len() == 1)
                    .ok_or(INVALID)?;
                let mut payload = json!({"packageName":package,"deviceList":[text(&devices[0])?],
                    "certList":[text(&body["certId"])?],"provisionName":text(&body["provisionName"])?});
                if let Some(permissions) = body["aclPermissionList"].as_array() {
                    payload["aclPermissionList"] = json!(permissions);
                }
                send(
                    "/cps/provision-manage/v1/ide/test/provision/add",
                    Some(payload),
                    json!({"stage":"profile"}),
                )
            }
            "object" => urls(text(&body["object"])?, "download", ""),
            _ => {
                let offset = path
                    .strip_prefix("/publish/v2/device/list?fromRecCount=")
                    .and_then(|s| s.strip_suffix("&maxReqCount=100"))
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|n| *n <= 2000 && n % 100 == 0)
                    .ok_or(INVALID)?;
                send(
                    &format!(
                        "/cps/device-manage/v1/device/list?encodeFlag=0&start={}&pageSize=100",
                        1 + offset / 100
                    ),
                    None,
                    json!({"stage":"devices"}),
                )
            }
        });
    }
    let data = parse(reply)?;
    check_result(&data)?;
    Ok(match stage {
        "teams" | "device" => done(data),
        "devices" => {
            done(json!({"ret":{"code":0},"deviceList":data["list"].as_array().ok_or(INVALID)?}))
        }
        "cert" if data["harmonyCert"].is_null() => cert_list(text(&next["name"])?),
        "cert" => urls(
            text(&data["harmonyCert"]["certObjectId"])?,
            "cert",
            text(&data["harmonyCert"]["id"])?,
        ),
        "certs" => {
            let name = next["name"].as_str().ok_or(INVALID)?;
            let mut rows = Vec::new();
            for row in data["certList"].as_array().ok_or(INVALID)? {
                let kind = &row["certType"];
                if *kind == 2 || *kind == "2" {
                    continue;
                }
                if *kind != 1 && *kind != "1" {
                    return Err(INVALID.into());
                }
                let cert_name = text(&row["certName"])?;
                if name.is_empty() || cert_name == name {
                    rows.push(
                        json!({"certName":cert_name,"certType":1,"id":text(&row["id"])?,
                        "certDownloadUrl":format!("ide-object:{}",text(&row["certObjectId"])?) }),
                    );
                }
            }
            if name.is_empty() {
                done(json!({"ret":{"code":0},"certList":rows}))
            } else if rows.len() == 1 {
                urls(
                    text(&rows[0]["certDownloadUrl"])?
                        .strip_prefix("ide-object:")
                        .ok_or(INVALID)?,
                    "cert",
                    text(&rows[0]["id"])?,
                )
            } else {
                return Err("无法确认新证书，请稍后核对，未重复申请。".into());
            }
        }
        "profile" => {
            // CLI returns an object reference. Some clients receive a signed URL directly.
            let nested = data.pointer("/profileInfo/provisionFileUrl");
            let direct = data.get("provisionFileUrl");
            match (nested, direct) {
                (Some(object), None) => urls(text(object)?, "profile", ""),
                (None, Some(link)) => {
                    let url = trusted_url(link)?;
                    done(json!({"provisionInfo":{"provisionDownloadUrl":url}}))
                }
                _ => return Err(INVALID.into()),
            }
        }
        "url" => {
            let list = data["urlsInfo"]
                .as_array()
                .filter(|v| v.len() == 1)
                .ok_or(INVALID)?;
            let url = trusted_url(&list[0]["newUrl"])?;
            done(match next["kind"].as_str() {
                Some("download") => json!({"url":url}),
                Some("cert") => {
                    json!({"certInfo":{"id":text(&next["cert"])?,"certDownloadUrl":url}})
                }
                Some("profile") => json!({"provisionInfo":{"provisionDownloadUrl":url}}),
                _ => return Err(INVALID.into()),
            })
        }
        _ => return Err(INVALID.into()),
    })
}

pub fn bridge(raw: &str) -> Result<String, String> {
    step(&parse(raw)?).map(|data| data.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    const CLIENT: &str = "deveco.99999999";
    const TICKET: &str = "ide:deveco.99999999:42:aa.bb.cc";

    // Round-trip the actual string contract used by JNI and NAPI.
    fn run(input: &Value) -> Value {
        parse(&bridge(&input.to_string()).unwrap()).unwrap()
    }

    fn advance(input: &mut Value, plan: &Value, response: Value) -> Value {
        input["next"] = plan["next"].clone();
        input["reply"] = json!(response.to_string());
        run(input)
    }

    fn api(path: &str, body: Value) -> Value {
        json!({"client":CLIENT,"path":path,"team":"88","ticket":TICKET,
            "access":"synthetic","body":body.to_string()})
    }

    #[test]
    fn owner_survives_relogin_and_team_limits_certificate_reuse() {
        let owner = |ticket| signing_owner("deveco.1007", ticket);
        let first = owner("ide:deveco.1007:77:a.b.c");
        assert!(first.is_some());
        assert_eq!(first, owner("ide:deveco.1007:77:d.e.f"));
        assert_ne!(first, owner("ide:deveco.1007:78:d.e.f"));
        assert_eq!(None, owner("ide:deveco.999:77:d.e.f"));
        assert!(same_certificate_team("ide:88:com.one", "ide:88:com.two"));
        assert!(!same_certificate_team("ide:88:com.one", "ide:89:com.one"));
        assert!(!same_certificate_team("ide:88:com.one", "88"));
    }

    #[test]
    fn session_and_refresh_are_bound_to_the_same_client_and_user() {
        let mut req = json!({"client":CLIENT,"path":"login","code":"A+B=&"});
        let plan = run(&req);
        assert!(text(&plan["url"])
            .unwrap()
            .contains("tempToken=A%2BB%3D%26"));
        req["next"] = plan["next"].clone();
        req["reply"] = json!("aa.bb.cc");
        let plan = run(&req);
        assert_eq!(plan["headers"]["refresh"], "false");
        let user = json!({"status":true,"userInfo":{"userId":"42","accessToken":"synthetic"}});
        let result = advance(&mut req, &plan, user.clone());
        let session = parse(text(&result["value"]).unwrap()).unwrap();
        assert_eq!(session["refresh_token"], TICKET);
        assert!(session_matches(CLIENT, TICKET));
        assert!(!session_matches("other", TICKET));
        assert!(!session_matches(CLIENT, "legacy-refresh"));
        assert!(!session_matches("deveco.1", TICKET));
        let mut refresh = json!({"client":CLIENT,"path":"refresh","ticket":TICKET});
        let plan = run(&refresh);
        assert_eq!(plan["headers"]["refresh"], "true");
        assert!(advance(&mut refresh, &plan, user)["value"].is_string());
        refresh["reply"] =
            json!(r#"{"status":true,"userInfo":{"userId":"43","accessToken":"synthetic"}}"#);
        assert!(step(&refresh).is_err());
    }

    #[test]
    fn unregistered_package_uses_only_selected_device_and_certificate() {
        let mut body = json!({"appId":"ide:88:com.example.unregistered","deviceIdList":["D1"],
            "certId":"C1","provisionName":"test"});
        let mut req = api("/publish/v3/provision", body.clone());
        let plan = run(&req);
        assert!(text(&plan["url"])
            .unwrap()
            .ends_with("/ide/test/provision/add"));
        assert_eq!(plan["headers"]["uid"], "42");
        assert_eq!(plan["headers"]["teamId"], "88");
        let sent = parse(text(&plan["body"]).unwrap()).unwrap();
        assert_eq!(
            sent,
            json!({"packageName":"com.example.unregistered","deviceList":["D1"],
            "certList":["C1"],"provisionName":"test"})
        );
        let plan = advance(
            &mut req,
            &plan,
            json!({"ret":{"code":0},"profileInfo":{"provisionFileUrl":"opaque"}}),
        );
        assert_eq!(
            parse(text(&plan["body"]).unwrap()).unwrap(),
            json!({"sourceUrls":"opaque"})
        );
        let url = "https://download.huawei.com/test.p7b";
        let done = advance(
            &mut req,
            &plan,
            json!({"ret":{"code":0},"urlsInfo":[{"newUrl":url}]}),
        );
        assert_eq!(
            parse(text(&done["value"]).unwrap()).unwrap()["provisionInfo"]["provisionDownloadUrl"],
            url
        );
        for dangerous in [
            "https://download.huawei.com.evil.invalid/x",
            "http://download.huawei.com/x",
            "https://localhost/x",
        ] {
            req["reply"] =
                json!(json!({"ret":{"code":0},"urlsInfo":[{"newUrl":dangerous}]}).to_string());
            assert!(step(&req).is_err());
        }
        body["deviceIdList"] = json!(["D1", "D2"]);
        assert!(step(&api("/publish/v3/provision", body.clone())).is_err());
        body["deviceIdList"] = json!(["D1"]);
        for app in ["123", "ide:77:com.example.app", "ide:88:bad/name"] {
            body["appId"] = json!(app);
            assert!(step(&api("/publish/v3/provision", body.clone())).is_err());
        }
    }

    #[test]
    fn profile_response_variants_fail_closed_on_conflict() {
        let mut req = api("/publish/v3/provision", Value::Null);
        req["next"] = json!(r#"{"stage":"profile"}"#);
        req["reply"] = json!(
            json!({"ret":"{\"code\":0}","provisionFileUrl":"https://download.huawei.com/p"})
                .to_string()
        );
        assert!(run(&req)["value"].is_string());
        req["reply"] = json!(
            json!({"ret":{"code":0},"profileInfo":{"provisionFileUrl":"first"},
            "provisionFileUrl":"https://download.huawei.com/other"})
            .to_string()
        );
        assert!(step(&req).is_err());
        req["reply"] =
            json!(json!({"ret":{"code":0},"provisionFileUrl":"http://localhost/p"}).to_string());
        assert!(step(&req).is_err());
    }

    #[test]
    fn device_and_cert_adapters_reject_unconfirmed_results() {
        let mut devices = api(
            "/publish/v2/device/list?fromRecCount=0&maxReqCount=100",
            Value::Null,
        );
        let plan = run(&devices);
        let list = json!([{"id":"D1","udid":"mock-device"}]);
        let found = advance(&mut devices, &plan, json!({"ret":{"code":0},"list":list}));
        assert_eq!(
            parse(text(&found["value"]).unwrap()).unwrap()["deviceList"],
            list
        );
        devices["reply"] = json!(r#"{"ret":{"code":403,"msg":"secret"}}"#);
        assert!(!step(&devices).unwrap_err().contains("secret"));
        assert!(step(&api("/publish/v2/appid-list", Value::Null)).is_err());
        let mut req = api("/publish/v3/cert", json!({"csr":"csr","certName":"ours"}));
        let plan = run(&req);
        let list = advance(&mut req, &plan, json!({"ret":{"code":0}}));
        assert!(text(&list["url"]).unwrap().ends_with("/cert/list"));
        let cert = json!({"certType":1,"id":"C1","certName":"ours","certObjectId":"object"});
        let download = advance(&mut req, &list, json!({"ret":{"code":0},"certList":[cert]}));
        assert_eq!(
            parse(text(&download["body"]).unwrap()).unwrap()["sourceUrls"],
            "object"
        );
        req["reply"] = json!(json!({"ret":{"code":0},"certList":[cert,cert]}).to_string());
        assert!(step(&req).is_err());
    }
}
