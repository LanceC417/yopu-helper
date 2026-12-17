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
            write_response(
                stream,
                "200 OK",
                &page("登录授权完成", "可以关闭此页面并返回有谱助手。"),
            );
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

fn write_response(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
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
