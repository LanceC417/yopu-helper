//! 移动端 OAuth 回环回调监听：复用桌面端的 127.0.0.1/callback 流程，无第三方依赖。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct CallbackState {
    expected_path: String,
    expected_state: String,
    pending: bool,
    cancelled: bool,
    result: Option<Result<String, String>>,
}

static ACTIVE: Mutex<Option<Arc<Mutex<CallbackState>>>> = Mutex::new(None);

pub fn start(port: u16, path: &str, expected_state: &str) -> Result<(), String> {
    if port == 0 {
        return Err("回调端口无效".into());
    }
    let mut active = ACTIVE.lock().map_err(|_| "回调状态锁不可用".to_string())?;
    if let Some(existing) = active.as_ref() {
        if let Ok(state) = existing.lock() {
            if state.pending && !state.cancelled {
                return Err("已在等待浏览器授权，请完成登录或关闭上一次登录页面后再试".into());
            }
        }
    }
    *active = None;
    drop(active);

    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("无法监听本机回调端口 {port}：{e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("初始化登录回调服务失败：{e}"))?;
    let state = Arc::new(Mutex::new(CallbackState {
        expected_path: if path.is_empty() {
            "/".into()
        } else {
            path.to_string()
        },
        expected_state: expected_state.to_string(),
        pending: true,
        cancelled: false,
        result: None,
    }));
    let thread_state = state.clone();
    thread::spawn(move || run_listener(listener, thread_state));
    let mut active = ACTIVE.lock().map_err(|_| "回调状态锁不可用".to_string())?;
    *active = Some(state);
    Ok(())
}

fn run_listener(listener: TcpListener, shared: Arc<Mutex<CallbackState>>) {
    let deadline = Instant::now() + Duration::from_secs(300);
    let outcome: Result<String, String> = loop {
        {
            let state = match shared.lock() {
                Ok(s) => s,
                Err(_) => break Err("登录回调状态异常".into()),
            };
            if state.cancelled {
                break Err("登录已取消".into());
            }
            if Instant::now() >= deadline {
                break Err("等待浏览器授权超时，请重新点击登录".into());
            }
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                if let Some(result) = handle_request(&mut stream, &shared) {
                    break result;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => break Err(format!("接收登录回调失败：{e}")),
        }
    };
    drop(listener);
    if let Ok(mut state) = shared.lock() {
        state.pending = false;
        if state.result.is_none() {
            state.result = Some(outcome);
        }
    }
}

fn handle_request(
    stream: &mut TcpStream,
    shared: &Arc<Mutex<CallbackState>>,
) -> Option<Result<String, String>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let state = shared.lock().ok()?.expected_state.clone();
    if let Some(nonce) = state.strip_prefix("ide:") {
        return ide_callback(stream, nonce);
    }
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf).unwrap_or(0);
    let request = String::from_utf8_lossy(&buf[..n]);
    let first_line = request.lines().next().unwrap_or("");
    let target = first_line.split_whitespace().nth(1).unwrap_or("");
    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let (expected_path, expected_state) = {
        let state = shared.lock().ok()?;
        (state.expected_path.clone(), state.expected_state.clone())
    };
    if raw_path != expected_path {
        write_response(stream, "404 Not Found", "Not Found");
        return None;
    }
    let mut code: Option<String> = None;
    let mut error: Option<String> = None;
    let mut state_param: Option<String> = None;
    for pair in raw_query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = url_decode(k);
        let value = url_decode(v);
        match key.as_str() {
            "code" => code = Some(value),
            "error" => error = Some(value),
            "state" => state_param = Some(value),
            _ => {}
        }
    }
    if state_param.as_deref() != Some(expected_state.as_str()) {
        write_response(
            stream,
            "400 Bad Request",
            &page("登录未完成", "回调状态校验失败，请关闭此页面并重新登录。"),
        );
        return Some(Err("登录回调状态校验失败，请重新登录".into()));
    }
    if let Some(err) = error {
        write_response(
            stream,
            "200 OK",
            &page(
                "登录未完成",
                "华为账号授权未通过，请关闭此页面回到有谱助手查看原因。",
            ),
        );
        return Some(Err(format!("华为登录返回错误：{err}")));
    }
    match code.filter(|c| !c.trim().is_empty()) {
        Some(c) => {
            if cfg!(any(target_env = "ohos", target_os = "android")) {
                write_response(stream, "200 OK", &return_page(true));
            } else {
                write_response(stream, "200 OK", &page("登录授权完成", "可以关闭此页面并返回有谱助手。"));
            }
            Some(Ok(c))
        }
        None => {
            write_response(
                stream,
                "400 Bad Request",
                &page("登录未完成", "回调地址中没有授权 code，请重新登录。"),
            );
            Some(Err("登录回调缺少授权 code，请重新登录".into()))
        }
    }
}

/// DevEco can submit a form POST instead of an OAuth query. Ignore unrelated
/// local requests. Only a matching challenge can complete or cancel this login.
pub fn ide_callback(stream: &mut TcpStream, nonce: &str) -> Option<Result<String, String>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut data = Vec::new();
    let mut buf = [0; 2048];
    let (start, len, query, embedded) = loop {
        if data.len() > 16384 || Instant::now() >= deadline {
            return None;
        }
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
        let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let mut lines = std::str::from_utf8(&data[..end]).ok()?.lines();
        let mut first = lines.next()?.split_whitespace();
        let method = first.next()?;
        let target = first.next()?;
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if !matches!(method, "GET" | "POST") || path != "/callback" {
            return None;
        }
        let port = stream.local_addr().ok()?.port();
        let mut host = None;
        let mut size = None;
        let mut embedded = false;
        for line in lines {
            let (key, val) = line.split_once(':')?;
            match key.to_ascii_lowercase().as_str() {
                "sec-fetch-dest" => embedded = matches!(val.trim(), "frame" | "iframe" | "empty"),
                "host" if host.is_none() => host = Some(val.trim()),
                "content-length" if size.is_none() => {
                    size = Some(val.trim().parse::<usize>().ok()?)
                }
                "host" | "content-length" | "transfer-encoding" => return None,
                _ => {}
            }
        }
        let host = host?;
        if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
            return None;
        }
        let len = size.unwrap_or(0);
        if len > 8192 || (len != 0 && method != "POST") {
            return None;
        }
        break (end + 4, len, query.to_owned(), embedded);
    };
    while data.len() < start + len {
        if Instant::now() >= deadline {
            return None;
        }
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
    }
    let raw = if len > 0 {
        std::str::from_utf8(&data[start..start + len]).ok()?
    } else {
        &query
    };
    let mut params = std::collections::HashMap::new();
    for pair in raw.split('&') {
        let (k, v) = pair.split_once('=')?;
        if params.insert(url_decode(k), url_decode(v)).is_some() {
            return None;
        }
    }
    let get = |key: &str| params.get(key).map(String::as_str).unwrap_or("");
    if nonce.len() < 32 || get("code") != nonce {
        write_response(stream, "400 Bad Request", "Invalid login state");
        return None;
    }
    let result = if matches!(get("quit"), "true" | "quit" | "access_denied") {
        Err("已取消华为登录。".to_owned())
    } else if get("siteId") != "1" {
        Err("此开发工具登录通道目前仅支持中国大陆账号。".to_owned())
    } else if get("tempToken").is_empty() || get("tempToken").chars().any(char::is_control) {
        Err("华为登录回调无效。".to_owned())
    } else {
        Ok(get("tempToken").to_owned())
    };
    if cfg!(any(target_env = "ohos", target_os = "android")) && !embedded {
        write_response(stream, "200 OK", &return_page(result.is_ok()));
    } else {
        // The Huawei authorization page expects its own result URL inside a frame.
        let _ = stream.write_all(ide_redirect(result.is_ok()).as_bytes());
        let _ = stream.flush();
    }
    Some(result)
}

fn ide_redirect(success: bool) -> String {
    let route = if success { "loginSuccess" } else { "loginFailed" };
    format!("HTTP/1.1 302 Found\r\nLocation: https://cn.devecostudio.huawei.com/console/DevEcoIDE/{route}\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

// A deep link only brings the existing ability forward. Never put the nonce,
// token, user or authorization result in a URI or accept one from a Want.
fn return_page(success: bool) -> String {
    let (title, detail) = if success {
        ("华为账号已授权", "正在返回有谱助手完成登录。若未自动跳转，请点下方按钮。")
    } else {
        ("华为授权未完成", "请返回有谱助手查看详情或重新登录。")
    };
    page(title, detail).replace("</main>", r#"<a id="back" href="yopuhelper://auth/return" style="display:inline-block;padding:13px 32px;border-radius:28px;background:#176342;color:white;text-decoration:none">返回有谱助手</a></main>
<script>
if (window.top === window.self) {
  try { history.replaceState(null, '', '/callback'); } catch (_) {}
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) window.close();
  });
  location.replace(document.getElementById('back').href);
}
</script>"#)
}

fn write_response(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn page(title: &str, message: &str) -> String {
    format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{title}</title><style>\
         body{{margin:0;min-height:100vh;display:grid;place-items:center;\
         font-family:-apple-system,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;\
         background:#F4F7F4;color:#1C2A22}}\
         main{{max-width:420px;padding:32px;text-align:center}}\
         h1{{font-size:20px}}p{{color:#66736C;line-height:1.6}}\
         </style></head><body><main><h1>{title}</h1><p>{message}</p></main></body></html>"
    )
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub enum PollResult {
    Pending,
    Idle,
    Success(String),
    Failed(String),
}

pub fn poll() -> PollResult {
    let active = match ACTIVE.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => return PollResult::Failed("回调状态锁不可用".into()),
    };
    let Some(state) = active else {
        return PollResult::Idle;
    };
    let Ok(mut state) = state.lock() else {
        return PollResult::Failed("回调状态锁不可用".into());
    };
    if let Some(result) = state.result.take() {
        match result {
            Ok(code) => PollResult::Success(code),
            Err(err) => PollResult::Failed(err),
        }
    } else if state.pending {
        PollResult::Pending
    } else {
        PollResult::Idle
    }
}

pub fn stop() {
    if let Ok(mut active) = ACTIVE.lock() {
        if let Some(state) = active.take() {
            if let Ok(mut state) = state.lock() {
                state.cancelled = true;
            }
        }
    }
}

#[cfg(test)]
mod ide_tests {
    use super::*;

    #[test]
    fn browser_result_and_return_link_are_independent_from_credentials() {
        for ok in [true, false] {
            let page = return_page(ok);
            assert_eq!(page.contains("华为账号已授权"), ok);
            assert!(page.contains("href=\"yopuhelper://auth/return\""));
            assert!(!page.contains("tempToken") && !page.contains("code="));
            let reply = ide_redirect(ok);
            assert!(reply.starts_with("HTTP/1.1 302 Found\r\nLocation: https://cn.devecostudio.huawei.com/console/DevEcoIDE/"));
            assert_eq!(reply.contains("loginSuccess"), ok);
            assert_eq!(reply.contains("loginFailed"), !ok);
            assert!(reply.contains("Referrer-Policy: no-referrer"));
        }
    }

    #[test]
    fn fragmented_callback_requires_host_code_site_and_unique_fields() {
        let nonce = "a".repeat(32);
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let submit = |body: &str, host: &str| {
            let mut client = TcpStream::connect(addr).unwrap();
            let (mut server, _) = listener.accept().unwrap();
            let request = format!(
                "POST /callback HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let writer = thread::spawn(move || {
                let n = request.len() - 2;
                client.write_all(&request.as_bytes()[..n]).unwrap();
                thread::sleep(Duration::from_millis(5));
                let _ = client.write_all(&request.as_bytes()[n..]);
            });
            let result = ide_callback(&mut server, &nonce);
            writer.join().unwrap();
            result
        };
        let host = addr.to_string();
        let body = format!("code={nonce}&siteId=1&tempToken=a%2Bb");
        assert!(submit(&body, "remote.invalid").is_none());
        assert!(submit(&body.replace(&nonce, "wrong"), &host).is_none());
        assert!(submit(&format!("{body}&code={nonce}"), &host).is_none());
        assert!(submit(&body.replace("siteId=1", "siteId=2"), &host)
            .unwrap()
            .is_err());
        assert!(submit(&format!("code={nonce}&quit=true"), &host)
            .unwrap()
            .is_err());
        assert_eq!(submit(&body, &host).unwrap().unwrap(), "a+b");
    }
}
