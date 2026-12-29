// SPDX-License-Identifier: AGPL-3.0-only
// 润宝快充控制台 · 非官方第三方客户端，仅用于控制自有家庭充电桩
// 润宝快充 · 家充桩网页控制台（Rust 无头服务）
// 逆向自 润宝快充 Android APK：登录 → 生成充电订单 → 开启充电
#![cfg_attr(windows, windows_subsystem = "windows")]

use chrono::{Local, LocalResult, NaiveDateTime, NaiveTime, TimeZone, Timelike};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Request, Response, Server};

const APP_NAME: &str = "runbao-console";
const VERSION: &str = "1.3.2";
mod zeekr;
const HOST: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 8765;
const BASE_URL: &str = "https://app.rcd-cloud.com";
const HTML: &str = include_str!("../static/index.html");

const OPERATOR_ID: &str = "582020101600000001";
const CLIENT_ID: &str = "cbest_android";
const CLIENT_SECRET: &str = "123456";
const CLIENT_TYPE: &str = "mobile";
const MOBILE_TYPE: &str = "app";
const GUN_SUFFIX: &str = "11";

const CHARGE_TYPE: &str = "0006002";
const CHARGE_TYPE_VALUE: &str = "9999";
const PAY_TYPE: &str = "wallet";
const RATE_ID: &str = "1";
const GROUP_ID: &str = "1";
const REQUEST_SOURCE: &str = "app";
const BEFORE_AMOUNT: &str = "9999";
const OPERATOR_PAYMENT_ID: &str = "9";
const OPEN_SCM: &str = "0";

const RUN_KEY: &str = "RunbaoConsole";
const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

// ----------------------------------------------------------------------------
// 配置与数据结构
// ----------------------------------------------------------------------------
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct ScheduleCfg {
    enabled: bool,
    at: String,
    daily: bool,
    interval: u64,
    retry_seconds: u64,
}

impl Default for ScheduleCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            at: "22:00".to_string(),
            daily: true,
            interval: 20,
            retry_seconds: 900,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct Config {
    phone: String,
    device_token: String,
    access_token: String,
    jwt_token: String,
    refresh_token: String,
    customer_id: String,
    pile_code: String,
    gun_code: String,
    active_order_no: String,
    schedule: ScheduleCfg,
    zeekr: zeekr::ZeekrCfg,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            phone: String::new(),
            device_token: String::new(),
            access_token: String::new(),
            jwt_token: String::new(),
            refresh_token: String::new(),
            customer_id: String::new(),
            pile_code: String::new(),
            gun_code: String::new(),
            active_order_no: String::new(),
            schedule: ScheduleCfg::default(),
            zeekr: zeekr::ZeekrCfg::default(),
        }
    }
}

#[derive(Clone, Serialize)]
struct LogItem {
    t: String,
    level: String,
    text: String,
}

struct SchedState {
    stop: Option<Arc<AtomicBool>>,
    next_ts: Option<f64>,
    running: bool,
    token: u64,
}

struct VehicleCache {
    ts: f64,
    data: Option<Value>,
    error: String,
    vehicles: Vec<Value>,
    paused: bool,
}

struct AppState {
    cfg: Mutex<Config>,
    piles: Mutex<Vec<Value>>,
    last_status: Mutex<Option<Value>>,
    vehicle: Mutex<VehicleCache>,
    logs: Mutex<VecDeque<LogItem>>,
    sched: Mutex<SchedState>,
    config_path: PathBuf,
    log_path: PathBuf,
    managed: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn mask_phone(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() >= 7 {
        let head: String = chars[..3].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{}****{}", head, tail)
    } else {
        s.to_string()
    }
}

fn mask_vin(s: &str) -> String {
    if s.len() > 8 {
        format!("{}••••{}", &s[..3], &s[s.len() - 4..])
    } else {
        s.to_string()
    }
}

fn state_names(code: &str) -> Option<&'static str> {
    match code {
        "0" => Some("空闲（未插枪）"),
        "1" => Some("待机"),
        "2" => Some("充电中"),
        "3" => Some("故障"),
        "4" => Some("离线"),
        "5" => Some("已插枪，未充电"),
        "6" => Some("已插枪，未充电"),
        "7" => Some("已插枪，未充电"),
        "maintenance" => Some("维护中"),
        _ => None,
    }
}

fn alarm_name(code: &str) -> &'static str {
    match code.trim() {
        "1" => "读卡器断开连接",
        "2" => "车端异常",
        "3" => "过温警告",
        "4" => "漏电流自检失败",
        "11" => "防雷器报警",
        "12" => "屏幕断开连接",
        "13" => "网线未连接",
        "14" => "网络异常",
        "15" => "未连接到服务器",
        "21" => "急停故障",
        "22" => "门禁",
        "23" => "掉电故障",
        "24" => "漏电流故障",
        "25" => "漏电流设备自检故障",
        "26" => "过温故障",
        "27" => "接地故障",
        "31" => "电表通讯故障",
        "32" => "输入欠压报警",
        "33" => "输入过流报警",
        "34" => "输入过压报警",
        "35" => "地锁通讯故障",
        "36" => "接触器故障",
        "37" => "电表计量异常故障",
        _ => "未知故障",
    }
}

fn json_code(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    if let Some(n) = v.as_i64() {
        return Some(n);
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<i64>().ok();
    }
    if let Some(n) = v.as_f64() {
        return Some(n as i64);
    }
    None
}

fn nested_code(v: &Value, key: &str) -> Option<i64> {
    json_code(v.get(key).and_then(|x| x.get("code")))
}

fn parse_hhmm_minutes(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() < 2 {
        return None;
    }
    let h: i64 = parts[0].trim().parse().ok()?;
    let m: i64 = parts[1].trim().parse().ok()?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some(h * 60 + m)
}

fn parse_local_datetime(s: &str) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(s.trim(), "%Y-%m-%d %H:%M:%S").ok()
}

fn appointment_is_active(d: &Value) -> bool {
    let st = match d.get("startTime").and_then(|x| x.as_str()).and_then(parse_hhmm_minutes) {
        Some(v) => v,
        None => return false,
    };
    let en = match d.get("endTime").and_then(|x| x.as_str()).and_then(parse_hhmm_minutes) {
        Some(v) => v,
        None => return false,
    };
    let now = Local::now();
    let now_naive = now.naive_local();
    if let Some(ps) = d.get("planStartTime").and_then(|x| x.as_str()).and_then(parse_local_datetime) {
        if ps > now_naive {
            return false;
        }
    }
    if let Some(pe) = d.get("planEndTime").and_then(|x| x.as_str()).and_then(parse_local_datetime) {
        if pe < now_naive {
            return false;
        }
    }
    let cur = now.hour() as i64 * 60 + now.minute() as i64;
    if st < en {
        cur >= st && cur < en
    } else if st > en {
        cur >= st || cur < en
    } else {
        false
    }
}

fn appointment_desc(d: &Value) -> String {
    let s = d.get("startTime").map(val_to_string).unwrap_or_default();
    let e = d.get("endTime").map(val_to_string).unwrap_or_default();
    let m = d.get("appointModelMessage").map(val_to_string).unwrap_or_default();
    let mut out = format!("{}–{}", if s.is_empty() { "—".into() } else { s }, if e.is_empty() { "—".into() } else { e });
    if !m.is_empty() {
        out.push_str(&format!("，{}", m));
    }
    out
}

fn active_appointment_in(details: &[Value]) -> Option<Value> {
    details.iter().find(|d| appointment_is_active(d)).cloned()
}

fn fetch_appointment_details(_st: &AppState, cfg: &Config) -> Result<Vec<Value>, String> {
    let path = format!("/app/v1/personal/pile/planAndConfig/{}", cfg.pile_code);
    let resp = api_request("GET", &path, None, None, Some(cfg))?;
    if !is_ok(&resp) {
        return Err(resp_msg(&resp, "读取官方预约失败"));
    }
    Ok(resp
        .get("data")
        .and_then(|d| d.get("appointDetails"))
        .and_then(|d| d.as_array())
        .cloned()
        .unwrap_or_default())
}

fn current_official_appointment(st: &AppState) -> Option<Value> {
    let cfg = st.cfg_snap();
    if cfg.access_token.is_empty() || cfg.pile_code.is_empty() {
        return None;
    }
    let details = fetch_appointment_details(st, &cfg).ok()?;
    active_appointment_in(&details)
}

fn settle_gun_state(gs: &Value) -> (String, String, bool, bool, String, bool) {
    // 返回：(state_code, state_text, plugged, car_connected, charge_type, maintenance)
    let gconn = nested_code(gs, "gunConnectionState");
    let car = nested_code(gs, "carConnectionState");
    let gs_code = nested_code(gs, "gunStates");
    let cur_type = nested_code(gs, "currentType");
    let car_connected = car == Some(2);
    let charge_type = match cur_type {
        Some(1) => "快充".to_string(),
        Some(2) => "慢充".to_string(),
        _ => String::new(),
    };
    if gconn == Some(0) || gs_code == Some(6) {
        return ("maintenance".into(), "维护中".into(), false, car_connected, charge_type, true);
    }
    match gs_code {
        Some(2) => ("2".into(), "充电中".into(), true, true, charge_type, false),
        Some(1) | Some(3) => ("7".into(), "已插枪，未充电".into(), true, true, charge_type, false),
        Some(0) if car_connected => ("7".into(), "已插枪，未充电".into(), true, true, charge_type, false),
        Some(0) => ("0".into(), "空闲（未插枪）".into(), false, false, charge_type, false),
        Some(other) if other > 0 => {
            let code = other.to_string();
            let text = state_names(&code).unwrap_or("未知状态").to_string();
            (code, text, car_connected, car_connected, charge_type, false)
        }
        _ => ("0".into(), "空闲".into(), car_connected, car_connected, charge_type, false),
    }
}

fn fetch_guns_state(cfg: &Config, gun: &str) -> Option<Value> {
    let body = json!({ "gunCode": gun });
    match api_request("POST", "/app/v1/res/gun/getGunsState", None, Some(body), Some(cfg)) {
        Ok(resp) if is_ok(&resp) => resp.get("data").cloned().filter(|d| !d.is_null()),
        _ => None,
    }
}

fn pile_snapshot(st: &AppState, code: &str) -> Option<Value> {
    lock(&st.piles)
        .iter()
        .find(|p| p.get("pileCode").and_then(|x| x.as_str()) == Some(code))
        .cloned()
}

fn format_kwh_from_wh(v: &Value) -> String {
    let n = v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()));
    match n {
        Some(x) if x.is_finite() => format!("{:.3}", x / 1000.0),
        _ => String::new(),
    }
}

impl AppState {
    fn new(config_path: PathBuf, log_path: PathBuf, managed: bool) -> Self {
        Self {
            cfg: Mutex::new(Config::default()),
            piles: Mutex::new(Vec::new()),
            last_status: Mutex::new(None),
            vehicle: Mutex::new(VehicleCache { ts: 0.0, data: None, error: String::new(), vehicles: Vec::new(), paused: false }),
            logs: Mutex::new(VecDeque::with_capacity(320)),
            sched: Mutex::new(SchedState {
                stop: None,
                next_ts: None,
                running: false,
                token: 0,
            }),
            config_path,
            log_path,
            managed,
        }
    }

    fn cfg_snap(&self) -> Config {
        lock(&self.cfg).clone()
    }

    fn save_cfg(&self) {
        let cfg = lock(&self.cfg).clone();
        let data = match serde_json::to_string_pretty(&cfg) {
            Ok(s) => s,
            Err(_) => return,
        };
        let tmp = self.config_path.with_extension("json.tmp");
        let _ = std::fs::write(&tmp, &data);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        if std::fs::rename(&tmp, &self.config_path).is_ok() {
            return;
        }
        let _ = std::fs::write(&self.config_path, &data);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.config_path, std::fs::Permissions::from_mode(0o600));
        }
    }

    fn log(&self, level: &str, text: impl Into<String>) {
        let t = Local::now().format("%H:%M:%S").to_string();
        let text = text.into();
        {
            let mut logs = lock(&self.logs);
            if logs.len() >= 300 {
                logs.pop_front();
            }
            logs.push_back(LogItem {
                t: t.clone(),
                level: level.to_string(),
                text: text.clone(),
            });
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.log_path) {
            let _ = writeln!(f, "[{}] [{}] {}", Local::now().format("%Y-%m-%d %H:%M:%S"), level, text);
        }
    }
}

// ----------------------------------------------------------------------------
// 润宝云端接口
// ----------------------------------------------------------------------------
fn build_agent(timeout: Duration) -> Option<ureq::Agent> {
    let connector = ureq::native_tls::TlsConnector::new().ok()?;
    Some(
        ureq::AgentBuilder::new()
            .timeout(timeout)
            .tls_connector(std::sync::Arc::new(connector))
            .build(),
    )
}

fn agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        build_agent(Duration::from_secs(20)).expect("初始化系统 TLS（schannel/OpenSSL）失败")
    })
}

fn read_json(resp: ureq::Response) -> Result<Value, String> {
    let s = resp.into_string().map_err(|e| format!("读取响应失败：{}", e))?;
    serde_json::from_str(&s).map_err(|_| {
        let preview: String = s.chars().take(200).collect();
        format!("接口返回非 JSON：{}", preview)
    })
}

fn api_request(
    method: &str,
    path: &str,
    params: Option<&[(&str, &str)]>,
    body: Option<Value>,
    cfg: Option<&Config>,
) -> Result<Value, String> {
    let mut url = format!("{}{}", BASE_URL, path);
    if let Some(ps) = params {
        if !ps.is_empty() {
            let q = ps
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect::<Vec<_>>()
                .join("&");
            url.push('?');
            url.push_str(&q);
        }
    }
    let mut req = agent()
        .request(method, &url)
        .set("accept", "application/json")
        .set("clientType", "store")
        .set("User-Agent", "runbao-console/1.0");
    if let Some(c) = cfg {
        req = req
            .set("Authorization", &format!("Bearer {}", c.jwt_token))
            .set("Token", &c.access_token);
    }
    let result = match body {
        Some(b) => req
            .set("Content-Type", "application/json; charset=utf-8")
            .send_string(&b.to_string()),
        None => req.call(),
    };
    match result {
        Ok(resp) => read_json(resp),
        Err(ureq::Error::Status(_, resp)) => read_json(resp),
        Err(e) => Err(format!("网络请求失败：{}", e)),
    }
}

fn is_ok(resp: &Value) -> bool {
    resp.get("code").and_then(|x| x.as_i64()) == Some(0)
}

fn resp_msg(resp: &Value, fallback: &str) -> String {
    if let Some(s) = resp.get("msg").and_then(|x| x.as_str()) {
        if !s.is_empty() {
            return s.to_string();
        }
    }
    if let Some(s) = resp.get("message").and_then(|x| x.as_str()) {
        if !s.is_empty() {
            return s.to_string();
        }
    }
    fallback.to_string()
}

fn val_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn gun_code_of(cfg: &Config) -> String {
    if !cfg.gun_code.is_empty() {
        cfg.gun_code.clone()
    } else {
        format!("{}{}", cfg.pile_code, GUN_SUFFIX)
    }
}

fn pile_name_of(st: &AppState, code: &str) -> String {
    let piles = lock(&st.piles);
    for p in piles.iter() {
        if p.get("pileCode").and_then(|x| x.as_str()) == Some(code) {
            if let Some(n) = p.get("name").and_then(|x| x.as_str()) {
                if !n.is_empty() {
                    return n.to_string();
                }
            }
        }
    }
    if let Some(ls) = lock(&st.last_status).as_ref() {
        if let Some(n) = ls.get("pile_name").and_then(|x| x.as_str()) {
            if !n.is_empty() {
                return n.to_string();
            }
        }
    }
    String::new()
}

fn preview_value(v: &Value) -> String {
    let s = v.to_string();
    let cut: String = s.chars().take(260).collect();
    cut
}

fn extract_customer_id(resp: &Value) -> Option<String> {
    let d = resp.get("data")?;
    let candidates = [
        d.get("customerId"),
        d.get("id"),
        d.get("customer").and_then(|c| c.get("id")),
        d.get("customer").and_then(|c| c.get("customerId")),
        d.get("appInfo").and_then(|c| c.get("customerId")),
        d.get("appInfo").and_then(|c| c.get("id")),
    ];
    for c in candidates.into_iter().flatten() {
        let s = val_to_string(c);
        if !s.is_empty() && s != "null" && s != "0" {
            return Some(s);
        }
    }
    None
}

fn fetch_customer_id(st: &AppState) -> Option<String> {
    let cfg = st.cfg_snap();
    // 首选：APK 实际使用的接口 getCustomerAppVoWithApp（param 传 query）
    let path = "/app/v1/member/customerApp/getCustomerAppVoWithApp";
    for res in ["app", "android", ""] {
        let params = [
            ("phone", cfg.phone.as_str()),
            ("operatorId", OPERATOR_ID),
            ("registryResource", res),
        ];
        match api_request("POST", path, Some(&params), None, Some(&cfg)) {
            Ok(resp) if is_ok(&resp) => {
                if let Some(id) = extract_customer_id(&resp) {
                    return Some(id);
                }
                st.log("warn", format!("客户信息未包含 customerId：{}", preview_value(&resp)));
            }
            Ok(resp) => {
                st.log("warn", format!("读取客户信息失败(code={}): {}", resp.get("code").map(val_to_string).unwrap_or_default(), resp_msg(&resp, "")));
            }
            Err(e) => {
                st.log("warn", format!("读取客户信息异常：{}", e));
            }
        }
    }
    // 兜底：/app/v1/member/customer/details（返回 data.appInfo.customerId 或 data.customer.id）
    let body = json!({ "phone": cfg.phone });
    match api_request("POST", "/app/v1/member/customer/details", None, Some(body), Some(&cfg)) {
        Ok(resp) if is_ok(&resp) => {
            if let Some(id) = extract_customer_id(&resp) {
                return Some(id);
            }
            st.log("warn", format!("客户详情未包含客户 ID：{}", preview_value(&resp)));
        }
        Ok(resp) => {
            st.log("warn", format!("读取客户详情失败(code={}): {}", resp.get("code").map(val_to_string).unwrap_or_default(), resp_msg(&resp, "")));
        }
        Err(e) => st.log("warn", format!("读取客户详情异常：{}", e)),
    }
    None
}

fn fetch_piles(st: &AppState) -> Vec<Value> {
    let mut cfg = st.cfg_snap();
    if cfg.customer_id.is_empty() && !cfg.access_token.is_empty() {
        if let Some(cid) = fetch_customer_id(st) {
            {
                let mut c = lock(&st.cfg);
                c.customer_id = cid.clone();
            }
            st.save_cfg();
            cfg.customer_id = cid;
            st.log("info", format!("已获取客户 ID：{}", cfg.customer_id));
        }
    }
    if cfg.customer_id.is_empty() {
        lock(&st.piles).clear();
        return Vec::new();
    }
    let path = format!("/app/v1/personal/pile/listMyPile/{}", cfg.customer_id);
    let mut piles: Vec<Value> = Vec::new();
    match api_request("GET", &path, None, None, Some(&cfg)) {
        Ok(resp) if is_ok(&resp) => {
            if let Some(arr) = resp.get("data").and_then(|x| x.as_array()) {
                for p in arr {
                    let code = p.get("pileCode").map(val_to_string).unwrap_or_default();
                    let name = {
                        let n = p.get("name").map(val_to_string).unwrap_or_default();
                        if n.is_empty() {
                            let n2 = p.get("pileName").map(val_to_string).unwrap_or_default();
                            if n2.is_empty() {
                                "我的充电桩".to_string()
                            } else {
                                n2
                            }
                        } else {
                            n
                        }
                    };
                    let state = p.get("state").map(val_to_string).unwrap_or_default();
                    let alarm_records: Vec<Value> = p
                        .get("alarmRecords")
                        .and_then(|x| x.as_array())
                        .map(|arr| {
                            arr.iter()
                                .map(|a| {
                                    let acode = a.get("alarmCode").map(val_to_string).unwrap_or_default();
                                    let ainfo = a.get("alarmInfo").map(val_to_string).unwrap_or_default();
                                    let aname = alarm_name(&acode);
                                    json!({
                                        "alarmCode": acode,
                                        "alarmInfo": ainfo,
                                        "alarmName": aname,
                                        "alarmLevel": a.get("alarmLevel").map(val_to_string).unwrap_or_default(),
                                        "alarmNum": a.get("alarmNum").map(val_to_string).unwrap_or_default(),
                                        "alarmSource": a.get("alarmSource").map(val_to_string).unwrap_or_default(),
                                        "alarmType": a.get("alarmType").map(val_to_string).unwrap_or_default(),
                                        "createTime": a.get("createTime").map(val_to_string).unwrap_or_default(),
                                        "deviceCode": a.get("deviceCode").map(val_to_string).unwrap_or_default(),
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    piles.push(json!({
                        "pileCode": code,
                        "name": name,
                        "state": state,
                        "pileNowVersion": p.get("pileNowVersion").cloned().unwrap_or(Value::Null),
                        "supportAppoint": p.get("supportAppoint").cloned().unwrap_or(Value::Null),
                        "power": p.get("power").map(val_to_string).unwrap_or_default(),
                        "chargeElectricity": p.get("chargeElectricity").map(val_to_string).unwrap_or_default(),
                        "chargeOrderNo": p.get("chargeOrderNo").map(val_to_string).unwrap_or_default(),
                        "chargeTimeLength": p.get("chargeTimeLength").map(val_to_string).unwrap_or_default(),
                        "totalElectricity": p.get("totalElectricity").map(val_to_string).unwrap_or_default(),
                        "totalTime": p.get("totalTime").map(val_to_string).unwrap_or_default(),
                        "alarmRecords": alarm_records,
                    }));
                }
            }
        }
        Ok(resp) => st.log("error", format!("读取家充桩列表失败：{}", resp_msg(&resp, "未知错误"))),
        Err(e) => st.log("error", format!("读取家充桩列表失败：{}", e)),
    }
    if !piles.is_empty() {
        let codes: Vec<String> = piles
            .iter()
            .map(|p| p.get("pileCode").map(val_to_string).unwrap_or_default())
            .collect();
        let mut cfg_mut = lock(&st.cfg);
        if !codes.contains(&cfg_mut.pile_code) {
            cfg_mut.pile_code = codes[0].clone();
            cfg_mut.gun_code.clear();
            cfg_mut.active_order_no.clear();
            drop(cfg_mut);
            st.save_cfg();
        }
    }
    *lock(&st.piles) = piles.clone();
    piles
}

#[allow(unused_assignments, unused_mut)]
fn query_status(st: &AppState) -> Value {
    let cfg = st.cfg_snap();
    if cfg.pile_code.is_empty() {
        return json!({ "ok": false, "error": "尚未选择家充桩" });
    }
    let path = format!("/app/v1/personal/pile/getPersonalGunByPileCode/{}", cfg.pile_code);
    let resp = match api_request("GET", &path, None, None, Some(&cfg)) {
        Ok(v) => v,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    if !is_ok(&resp) {
        return json!({ "ok": false, "error": resp_msg(&resp, "查询桩状态失败"), "raw": resp });
    }
    let d = resp.get("data").cloned().unwrap_or_else(|| json!({}));
    let mut state = d.get("state").map(val_to_string).unwrap_or_default();
    let mut message = String::new();
    if let Some(gs) = d.get("gunStates") {
        if !gs.is_null() {
            if let Some(c) = gs.get("code") {
                state = val_to_string(c);
            }
            if let Some(m) = gs.get("message") {
                message = val_to_string(m);
            }
        }
    }
    let gc = d.get("gunCode").map(val_to_string).unwrap_or_default();
    let gun = if gc.is_empty() { gun_code_of(&cfg) } else { gc.clone() };
    if !gc.is_empty() {
        let mut c = lock(&st.cfg);
        if c.gun_code != gc {
            c.gun_code = gc.clone();
            drop(c);
            st.save_cfg();
        }
    }

    // 与官方 APP 对齐：优先使用 getGunsState 的枪/车连接状态。
    let gs_data = fetch_guns_state(&cfg, &gun);
    let mut state_text = String::new();
    let plugged;
    let mut car_connected = false;
    let mut gun_connected = false;
    let mut charge_type = String::new();
    let mut maintenance = false;
    let mut gun_states_code = String::new();
    let mut car_state_code = String::new();
    let mut gun_connection_code = String::new();
    let source;
    if let Some(gs) = gs_data.as_ref() {
        source = "getGunsState";
        let (sc, stext, pl, cc, ct, mt) = settle_gun_state(gs);
        state = sc;
        state_text = stext;
        plugged = pl;
        car_connected = cc;
        gun_connected = nested_code(gs, "gunConnectionState") == Some(1);
        charge_type = ct;
        maintenance = mt;
        gun_states_code = nested_code(gs, "gunStates").map(|v| v.to_string()).unwrap_or_default();
        car_state_code = nested_code(gs, "carConnectionState").map(|v| v.to_string()).unwrap_or_default();
        gun_connection_code = nested_code(gs, "gunConnectionState").map(|v| v.to_string()).unwrap_or_default();
    } else {
        source = "getPersonalGunByPileCode";
        state_text = match state_names(&state) {
            Some(t) => t.to_string(),
            None => {
                if !message.is_empty() {
                    message.clone()
                } else if !state.is_empty() {
                    format!("状态码 {}", state)
                } else {
                    "未知".to_string()
                }
            }
        };
        plugged = matches!(state.as_str(), "2" | "5" | "6" | "7");
        car_connected = plugged;
        gun_connected = state != "0";
    }

    let pile_name_raw = d.get("pileName").map(val_to_string).unwrap_or_default();
    let pile_name = if pile_name_raw.is_empty() {
        pile_name_of(st, &cfg.pile_code)
    } else {
        pile_name_raw
    };
    let out = json!({
        "ok": true,
        "state": state,
        "state_text": state_text,
        "message": message,
        "plugged": plugged,
        "car_connected": car_connected,
        "gun_connected": gun_connected,
        "maintenance": maintenance,
        "charge_type": charge_type,
        "gun_states_code": gun_states_code,
        "car_state_code": car_state_code,
        "gun_connection_code": gun_connection_code,
        "source": source,
        "gun_code": if gun.is_empty() { gun_code_of(&cfg) } else { gun },
        "pile_name": pile_name,
        "raw": d,
        "ts": now_ts(),
    });
    *lock(&st.last_status) = Some(out.clone());
    out
}

fn do_start_once(st: &AppState) -> (bool, Option<String>, String) {
    let cfg = st.cfg_snap();
    if cfg.access_token.is_empty() || cfg.jwt_token.is_empty() {
        return (false, None, "尚未登录".to_string());
    }
    if cfg.pile_code.is_empty() {
        return (false, None, "尚未配置桩号".to_string());
    }
    // 启动前安全校验：未读取到插枪状态时不生成订单、不下发启动。
    let st_now = query_status(st);
    if st_now.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        let e = st_now.get("error").and_then(|x| x.as_str()).unwrap_or("查询桩状态失败");
        let msg = format!("无法确认插枪状态，已取消启动：{}", e);
        st.log("warn", msg.clone());
        return (false, None, msg);
    }
    let cur_state = st_now.get("state").and_then(|x| x.as_str()).unwrap_or("");
    if cur_state == "2" {
        let order = find_active_order(st);
        return (true, order, "充电桩已经在充电中".to_string());
    }
    if st_now.get("plugged").and_then(|x| x.as_bool()) != Some(true) {
        let msg = "当前未检测到车辆插枪，已取消启动（未生成订单、未下发开启充电）".to_string();
        st.log("warn", msg.clone());
        return (false, None, msg);
    }
    let gun = gun_code_of(&cfg);
    // 官方 APP 的 auxSource 取值：默认 "12"（ACK_PACK_NULL），若站点 auxiliarySourceType.code == "2" 则用 "24"
    let mut resp = Value::Null;
    let mut last_msg = String::new();
    for aux in ["12", "24"] {
        let body = json!({
            "gunCode": gun,
            "chargeType": CHARGE_TYPE,
            "chargeTypeValue": CHARGE_TYPE_VALUE,
            "phone": cfg.phone,
            "auxSource": aux,
            "payType": PAY_TYPE,
            "operatorId": "",
            "rateId": RATE_ID,
            "couponDistributeId": "",
            "groupId": GROUP_ID,
            "requestSource": REQUEST_SOURCE,
            "beforeAmount": BEFORE_AMOUNT,
            "operatorPaymentId": OPERATOR_PAYMENT_ID,
            "license": "",
            "isVip": false,
            "walletPassword": "",
            "openScm": OPEN_SCM,
            "appointStartTime": "",
            "appointModel": "",
        });
        resp = match api_request("POST", "/app/v1/charge/request", None, Some(body), Some(&cfg)) {
            Ok(v) => v,
            Err(e) => return (false, None, format!("生成订单请求异常：{}", e)),
        };
        if is_ok(&resp) {
            break;
        }
        last_msg = resp_msg(&resp, "生成充电订单失败");
        if !last_msg.contains("辅助电源") {
            break;
        }
        st.log("warn", format!("生成订单提示：{}，尝试切换辅助电源类型重试", last_msg));
    }
    if !is_ok(&resp) {
        st.log("error", format!("① 生成订单失败：{}", last_msg));
        return (false, None, last_msg);
    }
    let order_no = resp
        .get("data")
        .and_then(|d| d.get("chargeOrderNo"))
        .map(val_to_string)
        .unwrap_or_default();
    if order_no.is_empty() {
        st.log("error", "① 生成订单未返回订单号");
        return (false, None, "未返回充电订单号".to_string());
    }
    {
        let mut c = lock(&st.cfg);
        c.active_order_no = order_no.clone();
    }
    st.save_cfg();
    st.log("info", format!("① 已生成充电订单：{}", order_no));
    let body2 = json!({ "chargeOrderNo": order_no, "gunCode": gun });
    let resp2 = match api_request("POST", "/app/v1/opencharge/request", None, Some(body2), Some(&cfg)) {
        Ok(v) => v,
        Err(e) => return (false, Some(order_no), format!("开启充电请求异常：{}", e)),
    };
    if is_ok(&resp2) {
        st.log("success", format!("② 已下发「开启充电」，订单号 {}", order_no));
        return (true, Some(order_no), "已下发开启充电".to_string());
    }
    let msg = resp_msg(&resp2, "开启充电失败");
    st.log("error", format!("② 开启充电失败：{}", msg));
    (false, Some(order_no), msg)
}

fn find_active_order(st: &AppState) -> Option<String> {
    let cfg = st.cfg_snap();
    if !cfg.customer_id.is_empty() && !cfg.pile_code.is_empty() {
        let path = format!(
            "/app/v1/personal/pile/getPersonalPileOrder/charging/{}/{}",
            cfg.customer_id, cfg.pile_code
        );
        if let Ok(resp) = api_request("GET", &path, None, None, Some(&cfg)) {
            if is_ok(&resp) {
                if let Some(d) = resp.get("data") {
                    if let Some(obj) = d.as_object() {
                        for k in ["chargeOrderNo", "orderNo"] {
                            if let Some(v) = obj.get(k) {
                                let s = val_to_string(v);
                                if !s.is_empty() {
                                    return Some(s);
                                }
                            }
                        }
                    } else {
                        let s = val_to_string(d);
                        if !s.is_empty() && s != "null" {
                            return Some(s);
                        }
                    }
                }
            }
        }
    }
    if !cfg.active_order_no.is_empty() {
        return Some(cfg.active_order_no);
    }
    None
}

fn do_stop(st: &AppState) -> (bool, String) {
    let cfg = st.cfg_snap();
    let order_no = match find_active_order(st) {
        Some(o) => o,
        None => return (false, "没有找到充电中的订单，可能当前并未在充电".to_string()),
    };
    let body = json!({
        "chargeOrderNo": order_no,
        "gunCode": gun_code_of(&cfg),
        "customerId": cfg.customer_id,
        "requestSource": REQUEST_SOURCE,
    });
    let resp = match api_request("POST", "/app/v1/endcharge/request", None, Some(body), Some(&cfg)) {
        Ok(v) => v,
        Err(e) => return (false, format!("结束充电请求异常：{}", e)),
    };
    if is_ok(&resp) {
        {
            let mut c = lock(&st.cfg);
            c.active_order_no.clear();
        }
        st.save_cfg();
        st.log("success", format!("已下发「结束充电」，订单号 {}", order_no));
        (true, "已下发结束充电".to_string())
    } else {
        let msg = resp_msg(&resp, "结束充电失败");
        st.log("error", format!("结束充电失败：{}", msg));
        (false, msg)
    }
}

// ----------------------------------------------------------------------------
// 定时任务
// ----------------------------------------------------------------------------
fn parse_hhmm(s: &str) -> Result<(u32, u32), String> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 2 {
        return Err("时间格式应为 HH:MM".to_string());
    }
    let h: u32 = parts[0].parse().map_err(|_| "时间格式应为 HH:MM".to_string())?;
    let m: u32 = parts[1].parse().map_err(|_| "时间格式应为 HH:MM".to_string())?;
    if h > 23 || m > 59 {
        return Err("时间超出范围".to_string());
    }
    Ok((h, m))
}

fn next_occurrence(at: &str) -> Option<chrono::DateTime<Local>> {
    let (h, m) = parse_hhmm(at).ok()?;
    let now = Local::now();
    let t = NaiveTime::from_hms_opt(h, m, 0)?;
    let naive = now.date_naive().and_time(t);
    let mut target = match Local.from_local_datetime(&naive) {
        LocalResult::Single(dt) => dt,
        LocalResult::Ambiguous(a, _) => a,
        LocalResult::None => now,
    };
    if target <= now {
        target += chrono::Duration::days(1);
    }
    Some(target)
}

fn stop_requested(flag: &Arc<AtomicBool>) -> bool {
    flag.load(Ordering::SeqCst)
}

fn sleep_stop(stop: &Arc<AtomicBool>, dur: Duration) {
    let end = Instant::now() + dur;
    while !stop_requested(stop) && Instant::now() < end {
        let remain = end.saturating_duration_since(Instant::now());
        std::thread::sleep(remain.min(Duration::from_millis(200)));
    }
}

fn set_next_ts_if(st: &AppState, token: u64, ts: Option<f64>) {
    let mut s = lock(&st.sched);
    if s.token == token {
        s.next_ts = ts;
    }
}

fn scheduler_loop(st: Arc<AppState>, stop: Arc<AtomicBool>, params: ScheduleCfg, token: u64) {
    let at = params.at.clone();
    let daily = params.daily;
    let interval = params.interval.max(5);
    let retry_seconds = params.retry_seconds.max(30);
    loop {
        if stop_requested(&stop) {
            break;
        }
        let target = match next_occurrence(&at) {
            Some(t) => t,
            None => {
                st.log("error", "定时时间格式错误，任务退出");
                break;
            }
        };
        set_next_ts_if(&st, token, Some(target.timestamp() as f64));
        st.log("info", format!("定时已就绪：下次启动 {}", target.format("%m-%d %H:%M:%S")));
        loop {
            if stop_requested(&stop) {
                break;
            }
            if Local::now() >= target {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        if stop_requested(&stop) {
            break;
        }
        set_next_ts_if(&st, token, None);
        st.log("warn", format!("⏰ 到点（{}），开始尝试启动充电…", at));
        let deadline = Instant::now() + Duration::from_secs(retry_seconds);
        let mut attempt: u32 = 0;
        let mut ok = false;
        if let Some(appt) = current_official_appointment(&st) {
            st.log(
                "warn",
                format!(
                    "⏭ 检测到官方预约正在生效（{}），本次跳过控制台自动点击，由官方预约接管充电",
                    appointment_desc(&appt)
                ),
            );
            ok = true;
            attempt = 1;
        } else {
            while !stop_requested(&stop) && Instant::now() <= deadline {
                attempt += 1;
                let (succ, _order, msg) = do_start_once(&st);
                if succ {
                    ok = true;
                    break;
                }
                st.log("warn", format!("第 {} 次未成功：{}，{} 秒后重试", attempt, msg, interval));
                sleep_stop(&stop, Duration::from_secs(interval));
            }
        }
        if stop_requested(&stop) {
            break;
        }
        if ok {
            st.log("success", format!("✅ 定时启动成功（共尝试 {} 次）", attempt));
        } else {
            st.log("error", "❌ 定时重试超时，本次未充上");
        }
        if !daily {
            let is_current = { lock(&st.sched).token == token };
            if is_current {
                {
                    let mut c = lock(&st.cfg);
                    c.schedule.enabled = false;
                }
                st.save_cfg();
                let mut s = lock(&st.sched);
                if s.token == token {
                    s.next_ts = None;
                    s.running = false;
                    s.stop = None;
                }
                drop(s);
                st.log("info", "单次定时已结束，定时开关自动关闭");
            }
            break;
        }
    }
}

fn restart_scheduler(st: &Arc<AppState>) {
    let token = {
        let mut s = lock(&st.sched);
        if let Some(flag) = s.stop.take() {
            flag.store(true, Ordering::SeqCst);
        }
        s.token += 1;
        s.next_ts = None;
        s.running = false;
        s.token
    };
    let params = lock(&st.cfg).schedule.clone();
    if !params.enabled {
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut s = lock(&st.sched);
        s.stop = Some(stop.clone());
        s.running = true;
    }
    let st_clone = st.clone();
    std::thread::spawn(move || scheduler_loop(st_clone, stop, params, token));
}

// ----------------------------------------------------------------------------
// 开机自启（Windows 注册表，HKCU\...\Run）
// ----------------------------------------------------------------------------
#[cfg(windows)]
fn autorun_get() -> Option<bool> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey(RUN_SUBKEY) {
        if let Ok(val) = key.get_value::<String, _>(RUN_KEY) {
            return Some(!val.trim().is_empty());
        }
    }
    Some(false)
}

#[cfg(not(windows))]
fn autorun_get() -> Option<bool> {
    None
}

#[cfg(windows)]
fn autorun_set(enable: bool) -> Result<bool, String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(RUN_SUBKEY)
        .map_err(|e| format!("写入注册表失败：{}", e))?;
    if enable {
        let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败：{}", e))?;
        let cmd = format!("\"{}\" --autorun", exe.display());
        key.set_value(RUN_KEY, &cmd)
            .map_err(|e| format!("写入注册表失败：{}", e))?;
    } else {
        let _ = key.delete_value(RUN_KEY);
    }
    Ok(enable)
}

#[cfg(not(windows))]
fn autorun_set(_enable: bool) -> Result<bool, String> {
    Err("当前系统不支持开机自启设置".to_string())
}

// ----------------------------------------------------------------------------
// 状态组装
// ----------------------------------------------------------------------------
fn build_state(st: &AppState) -> Value {
    let cfg = st.cfg_snap();
    let piles = lock(&st.piles).clone();
    let (sched_enabled, next_ts, running) = {
        let s = lock(&st.sched);
        (cfg.schedule.enabled, s.next_ts, s.running)
    };
    let logs: Vec<LogItem> = {
        let logs = lock(&st.logs);
        logs.iter().rev().take(120).rev().cloned().collect()
    };
    let pile_name = pile_name_of(st, &cfg.pile_code);
    json!({
        "ok": true,
        "version": VERSION,
        "logged_in": !cfg.access_token.is_empty() && !cfg.jwt_token.is_empty(),
        "phone_masked": mask_phone(&cfg.phone),
        "piles": piles,
        "pile_code": cfg.pile_code,
        "pile_name": pile_name,
        "gun_code": if cfg.pile_code.is_empty() { String::new() } else { gun_code_of(&cfg) },
        "active_order_no": cfg.active_order_no,
        "schedule": {
            "enabled": sched_enabled && running,
            "at": cfg.schedule.at,
            "daily": cfg.schedule.daily,
            "interval": cfg.schedule.interval,
            "retry_seconds": cfg.schedule.retry_seconds,
            "next_ts": next_ts,
            "running": running
        },
        "autorun": autorun_get(),
        "vehicle": {
            "bound": cfg.zeekr.is_bound(),
            "phone_masked": mask_phone(&cfg.zeekr.phone),
            "name": cfg.zeekr.vehicle_name,
            "vin_mask": mask_vin(&cfg.zeekr.vin),
            "vehicles": lock(&st.vehicle).vehicles.clone(),
            "data": lock(&st.vehicle).data.clone(),
            "fetched_at": lock(&st.vehicle).ts,
            "error": lock(&st.vehicle).error,
            "paused": lock(&st.vehicle).paused,
        },
        "managed": st.managed,
        "server_now": now_ts(),
        "logs": logs
    })
}

// ----------------------------------------------------------------------------
// HTTP 服务
// ----------------------------------------------------------------------------
fn hdr(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap_or_else(|_| {
        Header::from_bytes("Content-Type", "text/plain").unwrap()
    })
}

const CSP: &str = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";

fn respond_json(req: Request, val: &Value) {
    let body = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string());
    let resp = Response::from_string(body)
        .with_status_code(200)
        .with_header(hdr("Content-Type", "application/json; charset=utf-8"))
        .with_header(hdr("Cache-Control", "no-store"))
        .with_header(hdr("X-Content-Type-Options", "nosniff"))
        .with_header(hdr("Referrer-Policy", "same-origin"));
    let _ = req.respond(resp);
}

fn respond_html(req: Request, html: &str) {
    let resp = Response::from_string(html.to_string())
        .with_status_code(200)
        .with_header(hdr("Content-Type", "text/html; charset=utf-8"))
        .with_header(hdr("Cache-Control", "no-store"))
        .with_header(hdr("X-Content-Type-Options", "nosniff"))
        .with_header(hdr("X-Frame-Options", "SAMEORIGIN"))
        .with_header(hdr("Referrer-Policy", "same-origin"))
        .with_header(hdr("Content-Security-Policy", CSP));
    let _ = req.respond(resp);
}

fn json_body(req: &mut Request) -> Value {
    let mut s = String::new();
    let _ = req.as_reader().read_to_string(&mut s);
    if s.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&s).unwrap_or_else(|_| json!({}))
    }
}

fn body_str(body: &Value, key: &str) -> String {
    body.get(key)
        .map(val_to_string)
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn body_u64(body: &Value, key: &str) -> Option<u64> {
    match body.get(key) {
        Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn is_valid_phone(phone: &str) -> bool {
    phone.len() == 11 && phone.chars().all(|c| c.is_ascii_digit())
}

fn new_device_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    format!("{:032x}", nanos ^ (pid << 64))
}

fn handle_send_code(st: &AppState, body: &Value) -> Value {
    let mut phone = body_str(body, "phone");
    if phone.is_empty() {
        phone = st.cfg_snap().phone;
    }
    if !is_valid_phone(&phone) {
        return json!({ "ok": false, "error": "请输入 11 位手机号" });
    }
    {
        let mut c = lock(&st.cfg);
        c.phone = phone.clone();
    }
    st.save_cfg();
    let path = format!("/oauth/sms/{}/{}/code", OPERATOR_ID, phone);
    match api_request("GET", &path, Some(&[("type", "")]), None, None) {
        Ok(resp) if is_ok(&resp) => {
            st.log("info", format!("验证码已发送至 {}", mask_phone(&phone)));
            json!({ "ok": true, "message": "验证码已发送，请查收短信" })
        }
        Ok(resp) => {
            let msg = resp_msg(&resp, "发送验证码失败");
            st.log("error", format!("发送验证码失败：{}", msg));
            json!({ "ok": false, "error": msg })
        }
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

fn handle_login(st: &AppState, body: &Value) -> Value {
    let mut phone = body_str(body, "phone");
    if phone.is_empty() {
        phone = st.cfg_snap().phone;
    }
    let code = body_str(body, "code");
    if !is_valid_phone(&phone) {
        return json!({ "ok": false, "error": "请输入 11 位手机号" });
    }
    if code.is_empty() {
        return json!({ "ok": false, "error": "请输入短信验证码" });
    }
    let device_token = {
        let cur = st.cfg_snap().device_token;
        if cur.is_empty() {
            new_device_token()
        } else {
            cur
        }
    };
    let payload = json!({
        "phone": phone,
        "valideCode": code,
        "mobileType": MOBILE_TYPE,
        "operatorId": OPERATOR_ID,
        "clientId": CLIENT_ID,
        "clientSecret": CLIENT_SECRET,
        "clientType": CLIENT_TYPE,
        "deviceToken": device_token,
    });
    let resp = match api_request("POST", "/oauth/mobile/appLogin/phone", None, Some(payload), None) {
        Ok(v) => v,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    if !is_ok(&resp) || resp.get("data").map(|d| d.is_null()).unwrap_or(true) {
        let msg = resp_msg(&resp, "登录失败");
        st.log("error", format!("登录失败：{}", msg));
        return json!({ "ok": false, "error": msg });
    }
    let d = resp.get("data").cloned().unwrap_or_else(|| json!({}));
    {
        let mut c = lock(&st.cfg);
        c.phone = phone.clone();
        c.device_token = device_token;
        c.access_token = val_to_string(d.get("access_token").unwrap_or(&Value::Null));
        c.jwt_token = val_to_string(d.get("jwt_token").unwrap_or(&Value::Null));
        c.refresh_token = val_to_string(d.get("refresh_token").unwrap_or(&Value::Null));
    }
    st.save_cfg();
    st.log("success", format!("登录成功：{}", mask_phone(&phone)));
    let cid = match fetch_customer_id(st) {
        Some(c) => c,
        None => {
            return json!({ "ok": false, "error": "登录成功，但未读取到客户 ID（详见下方运行日志）" })
        }
    };
    {
        let mut c = lock(&st.cfg);
        c.customer_id = cid;
    }
    st.save_cfg();
    let piles = fetch_piles(st);
    if piles.is_empty() {
        st.log("warn", "未读取到家充桩");
    } else {
        st.log("success", format!("已读取到 {} 个家充桩", piles.len()));
    }
    json!({ "ok": true, "message": "登录成功", "state": build_state(st) })
}

fn handle_logout(st: &Arc<AppState>) -> Value {
    {
        let mut c = lock(&st.cfg);
        c.access_token.clear();
        c.jwt_token.clear();
        c.refresh_token.clear();
        c.customer_id.clear();
        c.active_order_no.clear();
        c.schedule.enabled = false;
    }
    st.save_cfg();
    lock(&st.piles).clear();
    *lock(&st.last_status) = None;
    restart_scheduler(st);
    st.log("warn", "已退出登录");
    json!({ "ok": true, "state": build_state(st) })
}

fn handle_select_pile(st: &AppState, body: &Value) -> Value {
    let code = body_str(body, "pileCode");
    if code.is_empty() {
        return json!({ "ok": false, "error": "缺少桩号" });
    }
    {
        let mut c = lock(&st.cfg);
        c.pile_code = code;
        c.gun_code.clear();
        c.active_order_no.clear();
    }
    st.save_cfg();
    json!({ "ok": true, "state": build_state(st) })
}

fn ensure_customer_id(st: &AppState) -> Result<String, String> {
    let cfg = st.cfg_snap();
    if !cfg.customer_id.is_empty() {
        return Ok(cfg.customer_id);
    }
    if cfg.access_token.is_empty() {
        return Err("请先登录".to_string());
    }
    if let Some(cid) = fetch_customer_id(st) {
        {
            let mut c = lock(&st.cfg);
            c.customer_id = cid.clone();
        }
        st.save_cfg();
        Ok(cid)
    } else {
        Err("未获取到客户 ID，请刷新家充桩状态后重试".to_string())
    }
}

fn handle_charge_data(st: &AppState, body: &Value) -> Value {
    let cfg = st.cfg_snap();
    if cfg.access_token.is_empty() {
        return json!({ "ok": false, "error": "请先登录" });
    }
    if cfg.pile_code.is_empty() {
        return json!({ "ok": false, "error": "尚未选择家充桩" });
    }
    let customer_id = match ensure_customer_id(st) {
        Ok(v) => v,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let mut time = body_str(body, "time");
    if time.is_empty() {
        time = Local::now().format("%Y-%m-01 00:00:00").to_string();
    }
    let req = json!({
        "customerId": customer_id,
        "pileCode": cfg.pile_code,
        "time": time,
    });
    match api_request("POST", "/app/v1/personal/pile/statistic/monthly", None, Some(req), Some(&cfg)) {
        Ok(resp) if is_ok(&resp) => json!({
            "ok": true,
            "time": time,
            "data": resp.get("data").cloned().unwrap_or(Value::Null),
            "raw": resp,
        }),
        Ok(resp) => json!({ "ok": false, "error": resp_msg(&resp, "读取充电数据失败") }),
        Err(e) => json!({ "ok": false, "error": format!("读取充电数据异常：{}", e) }),
    }
}

fn handle_charge_records(st: &AppState, body: &Value) -> Value {
    let cfg = st.cfg_snap();
    if cfg.access_token.is_empty() {
        return json!({ "ok": false, "error": "请先登录" });
    }
    if cfg.pile_code.is_empty() {
        return json!({ "ok": false, "error": "尚未选择家充桩" });
    }
    let customer_id = match ensure_customer_id(st) {
        Ok(v) => v,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let page = body.get("page").and_then(|v| v.as_u64()).unwrap_or(1).max(1);
    let size = body.get("pageSize").and_then(|v| v.as_u64()).unwrap_or(10).clamp(1, 50);
    let state = body_str(body, "state");
    let beg = body_str(body, "chargeBegTimeStart");
    let end = body_str(body, "chargeBegTimeEnd");
    let req = json!({
        "currentPage": page,
        "pageSize": size,
        "t": {
            "customerId": customer_id,
            "pileCode": cfg.pile_code,
            "state": state,
            "chargeBegTimeStart": beg,
            "chargeBegTimeEnd": end,
        }
    });
    match api_request("POST", "/app/v1/personal/pile/listPersonalPileOrder", None, Some(req), Some(&cfg)) {
        Ok(resp) if is_ok(&resp) => json!({
            "ok": true,
            "data": resp.get("data").cloned().unwrap_or(Value::Null),
            "raw": resp,
        }),
        Ok(resp) => json!({ "ok": false, "error": resp_msg(&resp, "读取充电记录失败") }),
        Err(e) => json!({ "ok": false, "error": format!("读取充电记录异常：{}", e) }),
    }
}

fn handle_diagnostics(st: &AppState) -> Value {
    let cfg = st.cfg_snap();
    if cfg.access_token.is_empty() {
        return json!({ "ok": false, "error": "请先登录" });
    }
    if cfg.pile_code.is_empty() {
        return json!({ "ok": false, "error": "尚未选择家充桩" });
    }
    if let Err(e) = ensure_customer_id(st) {
        return json!({ "ok": false, "error": e });
    }
    // 刷新一次家充桩列表，拿到最新固件版本、支撑预约与告警记录。
    fetch_piles(st);
    let pile = pile_snapshot(st, &cfg.pile_code).unwrap_or_else(|| json!({}));
    let current_ver = pile.get("pileNowVersion").cloned().unwrap_or(Value::Null);
    let current_int = json_code(Some(&current_ver));

    let plan_path = format!("/app/v1/personal/pile/planAndConfig/{}", cfg.pile_code);
    let (plan_data, plan_error) = match api_request("GET", &plan_path, None, None, Some(&cfg)) {
        Ok(resp) if is_ok(&resp) => (resp.get("data").cloned().unwrap_or(Value::Null), String::new()),
        Ok(resp) => (Value::Null, resp_msg(&resp, "读取官方预约失败")),
        Err(e) => (Value::Null, format!("读取官方预约异常：{}", e)),
    };
    let (firmware_data, firmware_error) = match api_request(
        "GET",
        "/app/v1/personal/pile/version/publishing",
        None,
        None,
        Some(&cfg),
    ) {
        Ok(resp) if is_ok(&resp) => (resp.get("data").cloned().unwrap_or(Value::Null), String::new()),
        Ok(resp) => (Value::Null, resp_msg(&resp, "读取官方固件信息失败")),
        Err(e) => (Value::Null, format!("读取官方固件信息异常：{}", e)),
    };
    let latest_ver = firmware_data
        .get("versionNumber")
        .map(val_to_string)
        .unwrap_or_default();
    let mut firmware = json!({
        "current": current_ver,
        "latest": firmware_data,
        "latest_version": latest_ver,
        "current_supports_timed_wake": current_int.map(|v| v >= 34).unwrap_or(false),
        "error": firmware_error,
    });
    if latest_ver.is_empty() {
        if let Some(obj) = firmware.as_object_mut() {
            obj.insert("latest".into(), Value::Null);
        }
    }
    let alarms = pile.get("alarmRecords").cloned().unwrap_or_else(|| json!([]));
    json!({
        "ok": true,
        "pile": pile,
        "plan": plan_data,
        "plan_error": plan_error,
        "firmware": firmware,
        "alarms": alarms,
        "ts": now_ts(),
    })
}

fn fetch_charging_order(cfg: &Config, order_no: &str) -> Result<Value, String> {
    let path = format!("/app/v1/personal/pile/getChargingOrder/{}", order_no);
    let resp = api_request("GET", &path, None, None, Some(cfg))
        .map_err(|e| format!("读取实时充电数据异常：{}", e))?;
    if !is_ok(&resp) {
        return Err(resp_msg(&resp, "读取实时充电数据失败"));
    }
    Ok(resp)
}

fn telemetry_order_payload(order_no: &str, resp2: &Value) -> Value {
    let d = resp2.get("data").cloned().unwrap_or_else(|| json!({}));
    let st_code = nested_code(&d, "state").map(|v| v.to_string()).unwrap_or_default();
    let st_msg = d
        .get("state")
        .and_then(|x| x.get("message"))
        .map(val_to_string)
        .unwrap_or_default();
    let elec_raw = d.get("chargeElectricity").map(val_to_string).unwrap_or_default();
    let total_wh = d.get("chargeTotalElectricity").cloned().unwrap_or(Value::Null);
    let electricity_kwh = if !elec_raw.trim().is_empty() && elec_raw != "0" {
        elec_raw.trim().to_string()
    } else {
        format_kwh_from_wh(&total_wh)
    };
    let charge_type_msg = d
        .get("chargeType")
        .and_then(|x| x.get("message"))
        .map(val_to_string)
        .unwrap_or_default();
    let soc = d.get("soc").map(val_to_string).unwrap_or_default();
    let power = d.get("power").map(val_to_string).unwrap_or_default();
    let fee = d
        .get("fee")
        .map(val_to_string)
        .or_else(|| d.get("electricityFee").map(val_to_string))
        .unwrap_or_default();
    let charging = st_code == "2";
    json!({
        "ok": true,
        "charging": charging,
        "order_no": order_no,
        "power": power,
        "electricity": electricity_kwh,
        "charge_total_wh": total_wh,
        "charge_beg_time": d.get("chargeBegTime").map(val_to_string).unwrap_or_default(),
        "time_length": d.get("chargeTimeLength").cloned().unwrap_or(Value::Null),
        "state": st_code,
        "state_text": if st_msg.is_empty() { "充电中".to_string() } else { st_msg },
        "soc": soc,
        "gun_code": d.get("gunCode").map(val_to_string).unwrap_or_default(),
        "charge_type": charge_type_msg,
        "fee": fee,
        "raw": d,
        "ts": now_ts(),
    })
}

fn handle_telemetry(st: &AppState, body: &Value) -> Value {
    let cfg = st.cfg_snap();
    if cfg.access_token.is_empty() {
        return json!({ "ok": false, "error": "请先登录" });
    }
    if cfg.pile_code.is_empty() {
        return json!({ "ok": false, "error": "尚未选择家充桩" });
    }
    // 前端已知当前充电订单号时直接复用，省掉一次“查询当前订单”的云接口请求。
    let hint_order = body_str(body, "order_no").trim().to_string();
    if !hint_order.is_empty()
        && hint_order.len() <= 40
        && hint_order.chars().all(|c| c.is_ascii_digit())
    {
        if let Ok(resp2) = fetch_charging_order(&cfg, &hint_order) {
            return telemetry_order_payload(&hint_order, &resp2);
        }
        // 订单号已失效（比如上一单结束）时回退到正常查询当前充电订单。
    }
    let customer_id = match ensure_customer_id(st) {
        Ok(v) => v,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let mut order_no = String::new();
    let path = format!(
        "/app/v1/personal/pile/getPersonalPileOrder/charging/{}/{}",
        customer_id, cfg.pile_code
    );
    if let Ok(resp) = api_request("GET", &path, None, None, Some(&cfg)) {
        if is_ok(&resp) {
            if let Some(d) = resp.get("data") {
                if let Some(obj) = d.as_object() {
                    for k in ["chargeOrderNo", "orderNo"] {
                        let v = obj.get(k).map(val_to_string).unwrap_or_default();
                        if !v.is_empty() && v != "null" {
                            order_no = v;
                            break;
                        }
                    }
                } else {
                    let v = val_to_string(d);
                    if !v.is_empty() && v != "null" {
                        order_no = v;
                    }
                }
            }
        }
    }
    if order_no.is_empty() && !cfg.active_order_no.is_empty() {
        order_no = cfg.active_order_no.clone();
    }
    if order_no.is_empty() {
        return json!({
            "ok": true,
            "charging": false,
            "order_no": "",
            "message": "当前没有充电中的订单",
            "ts": now_ts(),
        });
    }
    let resp2 = match fetch_charging_order(&cfg, &order_no) {
        Ok(v) => v,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    telemetry_order_payload(&order_no, &resp2)
}

fn handle_rename_pile(st: &AppState, body: &Value) -> Value {
    let cfg = st.cfg_snap();
    if cfg.access_token.is_empty() {
        return json!({ "ok": false, "error": "请先登录" });
    }
    if cfg.pile_code.is_empty() {
        return json!({ "ok": false, "error": "尚未选择家充桩" });
    }
    let name = body_str(body, "name");
    if name.is_empty() {
        return json!({ "ok": false, "error": "请输入充电桩名称" });
    }
    if name.chars().count() > 30 {
        return json!({ "ok": false, "error": "充电桩名称不能超过 30 个字" });
    }
    let customer_id = match ensure_customer_id(st) {
        Ok(v) => v,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let payload = json!({
        "pileName": name,
        "pileCode": cfg.pile_code,
        "customerId": customer_id,
        "fastUse": "N",
        "bluetoothName": Value::Null,
        "bluetoothAddress": Value::Null,
        "apn": Value::Null,
        "serviceIp": Value::Null,
        "port": Value::Null,
        "electricity": Value::Null,
    });
    match api_request(
        "POST",
        "/app/v1/personal/pile/savePersonalPileConfig",
        None,
        Some(payload),
        Some(&cfg),
    ) {
        Ok(resp) if is_ok(&resp) => {
            fetch_piles(st);
            // 即使列表刷新失败，也先把本地缓存与状态里的桩名同步为新名称
            {
                let mut ps = lock(&st.piles);
                for p in ps.iter_mut() {
                    if p.get("pileCode").and_then(|x| x.as_str()) == Some(cfg.pile_code.as_str()) {
                        if let Some(obj) = p.as_object_mut() {
                            obj.insert("name".into(), Value::String(name.clone()));
                        }
                    }
                }
            }
            {
                let mut ls = lock(&st.last_status);
                if let Some(v) = ls.as_mut() {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("pile_name".into(), Value::String(name.clone()));
                    }
                }
            }
            st.log("success", format!("已将家充桩名称改为：{}", name));
            json!({ "ok": true, "message": "充电桩名称已更新", "state": build_state(st) })
        }
        Ok(resp) => json!({ "ok": false, "error": resp_msg(&resp, "修改充电桩名称失败") }),
        Err(e) => json!({ "ok": false, "error": format!("修改充电桩名称异常：{}", e) }),
    }
}

fn white_list_fetch(st: &AppState, cfg: &Config, customer_id: &str) -> Result<Vec<Value>, String> {
    let body = json!({ "pileCode": cfg.pile_code, "customerId": customer_id });
    let resp = api_request(
        "POST",
        "/app/v1/personal/pile/whiteList",
        None,
        Some(body),
        Some(cfg),
    )?;
    if !is_ok(&resp) {
        return Err(resp_msg(&resp, "读取白名单失败"));
    }
    let arr = match resp.get("data") {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Object(o)) => o
            .get("list")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let out = arr
        .into_iter()
        .map(|item| {
            let item_cid = item.get("customerId").map(val_to_string).unwrap_or_default();
            let is_self = item_cid == customer_id;
            let rel = item.get("relation").map(val_to_string).unwrap_or_default();
            let rel_text = match rel.as_str() {
                "family" => "家庭",
                "kinsfolk" => "亲属",
                "friend" => "朋友",
                "other" => "其他",
                _ => "",
            };
            let id = item.get("id").map(val_to_string).unwrap_or_default();
            let customer_name = item.get("customerName").map(val_to_string).unwrap_or_default();
            let phone = item.get("phone").map(val_to_string).unwrap_or_default();
            let mut obj = match item {
                Value::Object(map) => map,
                other => {
                    let mut m = serde_json::Map::new();
                    m.insert("raw".into(), other);
                    m
                }
            };
            obj.insert("is_self".into(), Value::Bool(is_self));
            obj.insert("relation_text".into(), Value::String(rel_text.to_string()));
            obj.insert("id".into(), Value::String(id));
            obj.insert("customerId".into(), Value::String(item_cid));
            obj.insert("customerName".into(), Value::String(customer_name));
            obj.insert("phone".into(), Value::String(phone));
            Value::Object(obj)
        })
        .collect();
    let _ = st;
    Ok(out)
}

fn valid_white_relation(rel: &str) -> bool {
    matches!(rel, "family" | "kinsfolk" | "friend" | "other")
}

fn white_list_precheck(st: &AppState) -> Result<(Config, String), Value> {
    let cfg = st.cfg_snap();
    if cfg.access_token.is_empty() {
        return Err(json!({ "ok": false, "error": "请先登录" }));
    }
    if cfg.pile_code.is_empty() {
        return Err(json!({ "ok": false, "error": "尚未选择家充桩" }));
    }
    let cid = ensure_customer_id(st).map_err(|e| json!({ "ok": false, "error": e }))?;
    Ok((cfg, cid))
}

fn handle_white_list(st: &AppState) -> Value {
    let (cfg, cid) = match white_list_precheck(st) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match white_list_fetch(st, &cfg, &cid) {
        Ok(list) => json!({ "ok": true, "list": list }),
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

fn handle_white_add(st: &AppState, body: &Value) -> Value {
    let (cfg, cid) = match white_list_precheck(st) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let name = body_str(body, "name");
    let phone = body_str(body, "phone");
    let relation = body_str(body, "relation");
    if name.is_empty() {
        return json!({ "ok": false, "error": "请输入授权人姓名" });
    }
    if name.chars().count() > 20 {
        return json!({ "ok": false, "error": "姓名不能超过 20 个字" });
    }
    if !is_valid_phone(&phone) {
        return json!({ "ok": false, "error": "请输入 11 位手机号" });
    }
    if !valid_white_relation(&relation) {
        return json!({ "ok": false, "error": "请选择与车主的关系" });
    }
    let payload = json!({
        "customerPiles": [{
            "customerId": cid,
            "pileCode": cfg.pile_code,
            "phone": phone,
            "relation": relation,
            "customerName": name,
        }]
    });
    match api_request(
        "POST",
        "/app/v1/personal/pile/addWhiteList",
        None,
        Some(payload),
        Some(&cfg),
    ) {
        Ok(resp) if is_ok(&resp) => {
            st.log("success", format!("已添加白名单授权人：{}", name));
            let list = white_list_fetch(st, &cfg, &cid).unwrap_or_default();
            json!({ "ok": true, "message": "已添加到白名单", "list": list })
        }
        Ok(resp) => json!({ "ok": false, "error": resp_msg(&resp, "添加白名单失败") }),
        Err(e) => json!({ "ok": false, "error": format!("添加白名单异常：{}", e) }),
    }
}

fn handle_white_update(st: &AppState, body: &Value) -> Value {
    let (cfg, cid) = match white_list_precheck(st) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let id = body_str(body, "id");
    let name = body_str(body, "name");
    let phone = body_str(body, "phone");
    let relation = body_str(body, "relation");
    if id.is_empty() {
        return json!({ "ok": false, "error": "缺少白名单记录 ID" });
    }
    if name.is_empty() || name.chars().count() > 20 {
        return json!({ "ok": false, "error": "请输入 1–20 个字的姓名" });
    }
    if !is_valid_phone(&phone) {
        return json!({ "ok": false, "error": "请输入 11 位手机号" });
    }
    if !valid_white_relation(&relation) {
        return json!({ "ok": false, "error": "请选择与车主的关系" });
    }
    match white_list_fetch(st, &cfg, &cid) {
        Ok(list) => {
            if let Some(item) = list.iter().find(|x| x.get("id").map(val_to_string).as_deref() == Some(id.as_str())) {
                if item.get("customerId").map(val_to_string).as_deref() == Some(cid.as_str()) {
                    return json!({ "ok": false, "error": "本人不可以编辑和删除" });
                }
            }
        }
        Err(e) => return json!({ "ok": false, "error": e }),
    }
    let payload = json!({
        "id": id,
        "customerId": cid,
        "pileCode": cfg.pile_code,
        "phone": phone,
        "customerName": name,
        "relation": relation,
    });
    match api_request(
        "POST",
        "/app/v1/personal/pile/updateWhiteList",
        None,
        Some(payload),
        Some(&cfg),
    ) {
        Ok(resp) if is_ok(&resp) => {
            st.log("success", format!("已更新白名单授权人：{}", name));
            let list = white_list_fetch(st, &cfg, &cid).unwrap_or_default();
            json!({ "ok": true, "message": "白名单已更新", "list": list })
        }
        Ok(resp) => json!({ "ok": false, "error": resp_msg(&resp, "更新白名单失败") }),
        Err(e) => json!({ "ok": false, "error": format!("更新白名单异常：{}", e) }),
    }
}

fn handle_white_delete(st: &AppState, body: &Value) -> Value {
    let (cfg, cid) = match white_list_precheck(st) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let id = body_str(body, "id");
    if id.is_empty() {
        return json!({ "ok": false, "error": "缺少白名单记录 ID" });
    }
    match white_list_fetch(st, &cfg, &cid) {
        Ok(list) => {
            if let Some(item) = list.iter().find(|x| x.get("id").map(val_to_string).as_deref() == Some(id.as_str())) {
                if item.get("customerId").map(val_to_string).as_deref() == Some(cid.as_str()) {
                    return json!({ "ok": false, "error": "本人不可以编辑和删除" });
                }
            }
        }
        Err(e) => return json!({ "ok": false, "error": e }),
    }
    let payload = json!({ "id": id, "customerId": cid });
    match api_request(
        "POST",
        "/app/v1/personal/pile/deleteWhiteList",
        None,
        Some(payload),
        Some(&cfg),
    ) {
        Ok(resp) if is_ok(&resp) => {
            st.log("success", "已删除白名单授权人");
            let list = white_list_fetch(st, &cfg, &cid).unwrap_or_default();
            json!({ "ok": true, "message": "已删除白名单授权人", "list": list })
        }
        Ok(resp) => json!({ "ok": false, "error": resp_msg(&resp, "删除白名单失败") }),
        Err(e) => json!({ "ok": false, "error": format!("删除白名单异常：{}", e) }),
    }
}

fn handle_start(st: &AppState, body: &Value) -> Value {
    if st.cfg_snap().access_token.is_empty() {
        return json!({ "ok": false, "error": "请先登录" });
    }
    let status = query_status(st);
    if status.get("ok").and_then(|x| x.as_bool()) == Some(true) {
        if status.get("state").and_then(|x| x.as_str()) == Some("2") {
            return json!({ "ok": true, "already": true, "message": "充电桩已经在充电中", "status": status });
        }
    }
    let force = body.get("force").and_then(|x| x.as_bool()).unwrap_or(false);
    if !force {
        if let Some(appt) = current_official_appointment(st) {
            let desc = appointment_desc(&appt);
            return json!({
                "ok": false,
                "conflict": true,
                "error": format!("检测到官方预约正在生效（{}）。为避免重复启动，本次未下发；如仍要手动启动，请确认后重试。", desc),
                "appointment": appt,
            });
        }
    }
    let (ok, order_no, msg) = do_start_once(st);
    json!({
        "ok": ok,
        "order_no": order_no,
        "message": if ok { msg } else { format!("启动失败：{}", msg) },
        "state": build_state(st)
    })
}

fn handle_stop(st: &AppState) -> Value {
    if st.cfg_snap().access_token.is_empty() {
        return json!({ "ok": false, "error": "请先登录" });
    }
    let (ok, msg) = do_stop(st);
    json!({ "ok": ok, "message": msg, "state": build_state(st) })
}

fn handle_schedule(st: &Arc<AppState>, body: &Value) -> Value {
    let mut at = body_str(body, "at");
    if at.is_empty() {
        at = "22:00".to_string();
    }
    if let Err(e) = parse_hhmm(&at) {
        return json!({ "ok": false, "error": format!("定时参数错误：{}", e) });
    }
    let daily = body.get("daily").and_then(|x| x.as_bool()).unwrap_or(true);
    let interval = body_u64(body, "interval").unwrap_or(20).clamp(5, 600);
    let retry_minutes = body_u64(body, "retry_minutes").unwrap_or(15).clamp(1, 120);
    let enabled = body.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
    if enabled && st.cfg_snap().access_token.is_empty() {
        return json!({ "ok": false, "error": "请先登录再启用定时" });
    }
    {
        let mut c = lock(&st.cfg);
        c.schedule = ScheduleCfg {
            enabled,
            at: at.clone(),
            daily,
            interval,
            retry_seconds: retry_minutes * 60,
        };
    }
    st.save_cfg();
    restart_scheduler(st);
    if enabled {
        st.log(
            "success",
            format!(
                "已启用定时：{}{}，重试 {} 分钟，间隔 {} 秒",
                at,
                if daily { "（每天）" } else { "（仅一次）" },
                retry_minutes,
                interval
            ),
        );
    } else {
        st.log("warn", "已取消定时任务");
    }
    json!({ "ok": true, "state": build_state(st) })
}

fn handle_autorun(st: &AppState, body: &Value) -> Value {
    if st.managed {
        return json!({ "ok": false, "error": "飞牛应用中心已负责开机自启，无需单独设置" });
    }
    let enable = body.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false);
    match autorun_set(enable) {
        Ok(enabled) => {
            st.log(
                "info",
                format!("开机自启已{}", if enabled { "开启" } else { "关闭" }),
            );
            json!({ "ok": true, "enabled": enabled })
        }
        Err(e) => json!({ "ok": false, "error": e }),
    }
}


// ----------------------------------------------------------------------------
// 极氪车辆信息（只读）
// ----------------------------------------------------------------------------
fn vehicle_payload(st: &AppState, cfg: &zeekr::ZeekrCfg, data: Option<Value>, fetched_at: f64, error: &str, ok: bool) -> Value {
    let (cache_vehicles, paused) = {
        let c = lock(&st.vehicle);
        (c.vehicles.clone(), c.paused)
    };
    json!({
        "ok": ok,
        "bound": cfg.is_bound(),
        "paused": paused,
        "phone_masked": mask_phone(&cfg.phone),
        "vehicle": {
            "name": cfg.vehicle_name,
            "vin_mask": mask_vin(&cfg.vin),
            "model": cfg.vehicle_model,
            "series": cfg.vehicle_series,
        },
        "vehicles": cache_vehicles,
        "data": data,
        "fetched_at": fetched_at,
        "error": error,
    })
}

fn handle_vehicle_send_code(st: &AppState, body: &Value) -> Value {
    let phone = body_str(body, "phone");
    if !is_valid_phone(&phone) {
        return json!({ "ok": false, "error": "请输入正确的 11 位手机号" });
    }
    // 确保本机设备号已生成并保存
    {
        let mut c = lock(&st.cfg);
        if c.zeekr.device_id.len() != 32 {
            let mut tmp = zeekr::ZeekrCfg::default();
            tmp.ensure_ids();
            c.zeekr.device_id = tmp.device_id;
        }
    }
    st.save_cfg();
    let dev_id = st.cfg_snap().zeekr.device_id;
    match zeekr::send_code(&phone, &dev_id) {
        Ok(v) => {
            if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                st.log("info", format!("已向极氪绑定手机号 {} 发送验证码", mask_phone(&phone)));
            } else {
                st.log("warn", format!("极氪验证码发送失败：{}", v.get("error").and_then(|x| x.as_str()).unwrap_or("未知原因")));
            }
            v
        }
        Err(e) => {
            st.log("error", format!("极氪验证码发送失败：{}", e));
            json!({ "ok": false, "error": e })
        }
    }
}

fn handle_vehicle_login(st: &AppState, body: &Value) -> Value {
    let phone = body_str(body, "phone");
    let code = body_str(body, "code");
    if !is_valid_phone(&phone) {
        return json!({ "ok": false, "error": "请输入正确的 11 位手机号" });
    }
    if code.len() < 4 {
        return json!({ "ok": false, "error": "请输入短信验证码" });
    }
    let mut cfg = st.cfg_snap();
    cfg.zeekr.phone = phone.clone();
    cfg.zeekr.ensure_ids();
    let logged = match zeekr::login(&mut cfg.zeekr, &phone, &code) {
        Ok(v) => v,
        Err(e) => {
            st.log("warn", format!("极氪账号绑定失败：{}", e));
            return json!({ "ok": false, "error": e });
        }
    };
    let vehicles = logged.get("vehicles").cloned().unwrap_or(json!([]));
    let status_res = zeekr::fetch_status(&mut cfg.zeekr);
    {
        let mut c = lock(&st.cfg);
        c.zeekr = cfg.zeekr.clone();
    }
    st.save_cfg();
    let (data_opt, err, ts) = match status_res {
        Ok(d) => {
            st.log("info", format!("极氪车辆已绑定：{}（只读）", cfg.zeekr.vehicle_name));
            (Some(d), String::new(), now_ts())
        }
        Err(e) => {
            st.log("warn", format!("极氪车辆已绑定，但首次读取车况失败：{}", e.message));
            (None, e.message, 0.0)
        }
    };
    {
        let mut cache = lock(&st.vehicle);
        cache.vehicles = vehicles.as_array().cloned().unwrap_or_default();
        cache.data = data_opt.clone();
        cache.ts = ts;
        cache.error = err.clone();
        cache.paused = false;
    }
    let mut out = vehicle_payload(st, &cfg.zeekr, data_opt.clone(), ts, &err, true);
    out["ok"] = json!(true);
    out["vehicles"] = vehicles;
    out["vehicle"] = json!({
        "name": cfg.zeekr.vehicle_name,
        "vin_mask": mask_vin(&cfg.zeekr.vin),
        "model": cfg.zeekr.vehicle_model,
        "series": cfg.zeekr.vehicle_series,
    });
    out
}

fn handle_vehicle_status(st: &AppState, body: &Value) -> Value {
    let force = body.get("force").and_then(|x| x.as_bool()).unwrap_or(false);
    let resume = body.get("resume").and_then(|x| x.as_bool()).unwrap_or(false);
    let cfg = st.cfg_snap();
    if !cfg.zeekr.is_bound() {
        return json!({ "ok": true, "bound": false });
    }
    if !force {
        let cached = {
            let cache = lock(&st.vehicle);
            if !cache.paused && now_ts() - cache.ts < 15.0 {
                cache.data.clone().map(|d| (d, cache.ts))
            } else {
                None
            }
        };
        if let Some((data, ts)) = cached {
            return vehicle_payload(st, &cfg.zeekr, Some(data), ts, "", true);
        }
    }
    let mut next = cfg.clone();
    if resume {
        if let Err(e) = zeekr::resume_session(&mut next.zeekr) {
            {
                let mut c = lock(&st.cfg);
                c.zeekr = next.zeekr.clone();
            }
            st.save_cfg();
            let (data, ts) = {
                let mut cache = lock(&st.vehicle);
                cache.paused = true;
                cache.error = e.clone();
                (cache.data.clone(), cache.ts)
            };
            st.log("warn", format!("手动恢复极氪会话失败：{}", e));
            let mut out = vehicle_payload(st, &next.zeekr, data, ts, &e, false);
            out["ok"] = json!(false);
            out["bound"] = json!(true);
            out["paused"] = json!(true);
            return out;
        }
    }
    let res = zeekr::fetch_status(&mut next.zeekr);
    {
        let mut c = lock(&st.cfg);
        c.zeekr = next.zeekr.clone();
    }
    st.save_cfg();
    let mut cache = lock(&st.vehicle);
    match res {
        Ok(d) => {
            cache.data = Some(d.clone());
            cache.ts = now_ts();
            cache.error.clear();
            cache.paused = false;
            let ts = cache.ts;
            drop(cache);
            vehicle_payload(st, &next.zeekr, Some(d), ts, "", true)
        }
        Err(e) => {
            let msg = e.message;
            cache.paused = e.paused;
            cache.error = msg.clone();
            let data = cache.data.clone();
            let ts = cache.ts;
            drop(cache);
            st.log("warn", format!("读取极氪车况失败：{}", msg));
            let mut out = vehicle_payload(st, &next.zeekr, data, ts, &msg, false);
            out["ok"] = json!(false);
            out["bound"] = json!(true);
            out
        }
    }
}

fn handle_vehicle_logout(st: &AppState) -> Value {
    {
        let mut c = lock(&st.cfg);
        zeekr::logout(&mut c.zeekr);
    }
    st.save_cfg();
    {
        let mut cache = lock(&st.vehicle);
        cache.data = None;
        cache.ts = 0.0;
        cache.error.clear();
        cache.vehicles.clear();
        cache.paused = false;
    }
    st.log("info", "已解除极氪车辆绑定");
    json!({ "ok": true })
}

fn handle_vehicle_select(st: &AppState, body: &Value) -> Value {
    let vin = body_str(body, "vin");
    if vin.is_empty() {
        return json!({ "ok": false, "error": "缺少 VIN" });
    }
    let vehicles = lock(&st.vehicle).vehicles.clone();
    let chosen = vehicles.iter().find(|v| v.get("vin").and_then(|x| x.as_str()) == Some(vin.as_str())).cloned();
    let chosen = match chosen {
        Some(v) => v,
        None => return json!({ "ok": false, "error": "列表中没有该车辆，请重新读取" }),
    };
    let mut cfg = st.cfg_snap();
    cfg.zeekr.vin = vin;
    cfg.zeekr.vehicle_name = chosen.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cfg.zeekr.vehicle_model = chosen.get("model").and_then(|x| x.as_str()).unwrap_or("").to_string();
    cfg.zeekr.vehicle_series = chosen.get("series").and_then(|x| x.as_str()).unwrap_or("").to_string();
    {
        let mut c = lock(&st.cfg);
        c.zeekr = cfg.zeekr.clone();
    }
    st.save_cfg();
    {
        let mut cache = lock(&st.vehicle);
        cache.data = None;
        cache.ts = 0.0;
        cache.error.clear();
        cache.paused = false;
    }
    handle_vehicle_status(st, &json!({ "force": true }))
}

fn handle_request(mut req: Request, st: Arc<AppState>) {
    let method = req.method().as_str().to_ascii_uppercase();
    let path = req.url().split('?').next().unwrap_or("/").to_string();

    if method == "GET" {
        if path == "/" || path == "/index.html" {
            respond_html(req, HTML);
        } else if path == "/api/state" {
            respond_json(req, &build_state(&st));
        } else if path == "/api/health" {
            respond_json(
                req,
                &json!({ "ok": true, "app": APP_NAME, "version": VERSION, "pid": std::process::id() }),
            );
        } else if path == "/api/logs" {
            let logs: Vec<LogItem> = lock(&st.logs).iter().cloned().collect();
            respond_json(req, &json!({ "ok": true, "logs": logs }));
        } else if path == "/api/autorun" {
            let supported = autorun_get().is_some();
            respond_json(
                req,
                &json!({ "ok": true, "supported": supported, "enabled": autorun_get().unwrap_or(false) }),
            );
        } else if path == "/favicon.ico" {
            let resp = Response::from_string("").with_status_code(204);
            let _ = req.respond(resp);
        } else {
            respond_json(req, &json!({ "ok": false, "error": "not found" }));
        }
        return;
    }

    if method != "POST" {
        respond_json(req, &json!({ "ok": false, "error": "method not allowed" }));
        return;
    }
    let is_json = req
        .headers()
        .iter()
        .any(|h| h.field.equiv("content-type") && h.value.as_str().to_ascii_lowercase().starts_with("application/json"));
    if !is_json {
        respond_json(req, &json!({ "ok": false, "error": "请求格式错误" }));
        return;
    }

    let body = json_body(&mut req);
    let out: Value = match path.as_str() {
        "/api/send_code" => handle_send_code(&st, &body),
        "/api/login" => handle_login(&st, &body),
        "/api/logout" => handle_logout(&st),
        "/api/select_pile" => handle_select_pile(&st, &body),
        "/api/status" => query_status(&st),
        "/api/charge_data" => handle_charge_data(&st, &body),
        "/api/charge_records" => handle_charge_records(&st, &body),
        "/api/diagnostics" => handle_diagnostics(&st),
        "/api/telemetry" => handle_telemetry(&st, &body),
        "/api/rename_pile" => handle_rename_pile(&st, &body),
        "/api/vehicle/send_code" => handle_vehicle_send_code(&st, &body),
        "/api/vehicle/login" => handle_vehicle_login(&st, &body),
        "/api/vehicle/status" => handle_vehicle_status(&st, &body),
        "/api/vehicle/logout" => handle_vehicle_logout(&st),
        "/api/vehicle/select" => handle_vehicle_select(&st, &body),
        "/api/white_list/list" => handle_white_list(&st),
        "/api/white_list/add" => handle_white_add(&st, &body),
        "/api/white_list/update" => handle_white_update(&st, &body),
        "/api/white_list/delete" => handle_white_delete(&st, &body),
        "/api/start" => handle_start(&st, &body),
        "/api/stop" => handle_stop(&st),
        "/api/schedule" => handle_schedule(&st, &body),
        "/api/autorun" => handle_autorun(&st, &body),
        "/api/logs/clear" => {
            lock(&st.logs).clear();
            json!({ "ok": true })
        }
        "/api/shutdown" if st.managed => {
            json!({ "ok": false, "error": "已由飞牛应用中心托管，请在应用中心停用或卸载" })
        }
        "/api/shutdown" => {
            {
                let mut s = lock(&st.sched);
                s.token += 1;
                if let Some(flag) = s.stop.take() {
                    flag.store(true, Ordering::SeqCst);
                }
                s.running = false;
                s.next_ts = None;
            }
            {
                let mut c = lock(&st.cfg);
                c.schedule.enabled = false;
            }
            st.save_cfg();
            st.log("warn", "收到退出指令，控制台即将停止");
            respond_json(req, &json!({ "ok": true, "message": "控制台已退出" }));
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_millis(350));
                std::process::exit(0);
            });
            return;
        }
        _ => json!({ "ok": false, "error": "not found" }),
    };
    respond_json(req, &out);
}

// ----------------------------------------------------------------------------
// 启动
// ----------------------------------------------------------------------------
fn existing_instance(port: u16, host: &str) -> bool {
    let check_host = if host == "0.0.0.0" || host == "::" { "127.0.0.1" } else { host };
    let url = format!("http://{}:{}/api/health", check_host, port);
    let agent = match build_agent(Duration::from_millis(800)) {
        Some(a) => a,
        None => return false,
    };
    match agent.get(&url).call() {
        Ok(resp) => {
            if let Ok(v) = read_json(resp) {
                return v.get("app").and_then(|x| x.as_str()) == Some(APP_NAME);
            }
            false
        }
        Err(_) => false,
    }
}

fn open_browser(url: &str) {
    let _ = open::that_detached(url);
}

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1).cloned())
        .filter(|v| !v.trim().is_empty())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("223.5.5.5:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    let bad = ip.is_loopback() || ip.is_unspecified() || match ip { std::net::IpAddr::V4(v4) => v4.is_link_local(), std::net::IpAddr::V6(v6) => v6.is_unicast_link_local() };
    if bad {
        None
    } else {
        Some(ip.to_string())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let managed = has_flag(&args, "--managed")
        || matches!(env_nonempty("RUNBAO_MANAGED").as_deref(), Some("1") | Some("true") | Some("yes"));
    let autorun_mode = has_flag(&args, "--autorun") || managed;
    let no_browser = managed
        || has_flag(&args, "--no-browser")
        || std::env::var("RUNBAO_NO_BROWSER").ok().as_deref() == Some("1");

    let host = arg_value(&args, "--host")
        .or_else(|| env_nonempty("RUNBAO_HOST"))
        .unwrap_or_else(|| HOST.to_string());
    let explicit_port: Option<u16> = arg_value(&args, "--port")
        .or_else(|| env_nonempty("RUNBAO_PORT"))
        .and_then(|v| v.parse::<u16>().ok());
    let data_dir = arg_value(&args, "--data-dir")
        .or_else(|| env_nonempty("RUNBAO_DATA_DIR"))
        .map(PathBuf::from)
        .unwrap_or_else(exe_dir);
    let _ = std::fs::create_dir_all(&data_dir);
    let dir = data_dir;
    let config_path = dir.join("runbao_web_config.json");
    let log_path = dir.join("runbao.log");

    let st = Arc::new(AppState::new(config_path.clone(), log_path.clone(), managed));

    // 读取上次配置
    if config_path.exists() {
        match std::fs::read_to_string(&config_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Config>(&s).ok())
        {
            Some(cfg) => *lock(&st.cfg) = cfg,
            None => st.log("warn", "读取配置失败，使用默认配置"),
        }
    }

    // 单实例 / 端口选择：显式指定端口或由应用中心托管时只绑定该端口
    let single_port = explicit_port.is_some() || managed;
    let ports: Vec<u16> = if let Some(p) = explicit_port {
        vec![p]
    } else if managed {
        vec![DEFAULT_PORT]
    } else {
        (DEFAULT_PORT..DEFAULT_PORT + 20).collect()
    };
    let mut chosen: Option<(Server, u16)> = None;
    for port in ports.iter().copied() {
        if port == ports[0] && existing_instance(port, &host) {
            let loop_host = if host == "0.0.0.0" || host == "::" { "127.0.0.1" } else { host.as_str() };
            let url = format!("http://{}:{}/", loop_host, port);
            if !autorun_mode && !no_browser {
                open_browser(&url);
            }
            return;
        }
        match Server::http((host.as_str(), port)) {
            Ok(server) => {
                chosen = Some((server, port));
                break;
            }
            Err(_) => continue,
        }
    }
    let (server, port) = match chosen {
        Some(v) => v,
        None => {
            st.log("error", format!("端口 {} 被占用或无法绑定（{}），启动失败", ports[0], host));
            if managed {
                if let Ok(log_file) = std::env::var("TRIM_TEMP_LOGFILE") {
                    let _ = std::fs::write(log_file, format!("端口 {} 无法绑定，启动失败", ports[0]));
                }
                std::process::exit(1);
            }
            return;
        }
    };
    let display_url = if host == "0.0.0.0" || host == "::" {
        match lan_ip() {
            Some(ip) => format!("http://{}:{}/", ip, port),
            None => format!("http://<NAS局域网IP>:{}/", port),
        }
    } else {
        format!("http://{}:{}/", host, port)
    };
    if managed {
        st.log("info", format!("润宝快充控制台 v{}（NAS 版）已启动：{} · 监听 {}:{}", VERSION, display_url, host, port));
    } else {
        st.log("info", format!("润宝快充控制台 v{} 已启动：{}", VERSION, display_url));
    }

    // 恢复上次登录后的桩列表
    let has_login = {
        let c = st.cfg_snap();
        !c.access_token.is_empty()
    };
    if has_login {
        let st_bg = st.clone();
        std::thread::spawn(move || {
            let _ = fetch_piles(&st_bg);
        });
    }
    // 恢复上次开启的定时任务
    if st.cfg_snap().schedule.enabled && !st.cfg_snap().access_token.is_empty() {
        restart_scheduler(&st);
    }

    if !autorun_mode && !no_browser {
        let u = if host == "0.0.0.0" || host == "::" {
            format!("http://127.0.0.1:{}/", port)
        } else {
            format!("http://{}:{}/", host, port)
        };
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            open_browser(&u);
        });
    }
    let _ = single_port;

    let server = Arc::new(server);
    loop {
        match server.recv() {
            Ok(req) => {
                let st2 = st.clone();
                std::thread::spawn(move || handle_request(req, st2));
            }
            Err(_) => break,
        }
    }
}
