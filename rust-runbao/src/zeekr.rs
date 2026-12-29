// SPDX-License-Identifier: AGPL-3.0-only
// 极氪国内版（+86 短信验证码）只读车况客户端
// 协议细节参考 RexzeLu/zeekr_ha（MIT）中公开的国内网关签名与登录流程。
// 仅用于读取自有车辆电量、续航与行程信息，不包含任何车控指令。

use crate::agent;
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

const GW1_HOST: &str = "https://api-gw-toc.zeekrlife.com";
const GW2_BASE: &str = "https://api.zeekrline.com";
const GW3_BASE: &str = "https://snc-tsp-api.zeekrlife.com";
const APP_VERSION: &str = "5.0.5";

const CA_SECRET: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCz09z6e9WOcNq+nUMX8Vq1Xe2EmJxuR3XbtureDCS90dfkok";
const LINE_SECRET: &str = "e83a60805fa54de9bdfcb0f2d6bca757";
const SNC_SECRET: &str = "890efe3207af95348b95f66b2ee7da04";
const AES_KEY: &str = "a01a6db985a2f5d4";
const AES_IV: &str = "ed446b8b8845013d";

const GW3_APP_ID: &str = "ZEEKRCNCH001M0001";
const GW3_APPID_HEADER: &str = "ONEX97FB91F061405";
const DEVICE_MODEL: &str = "Android SDK built for arm64";
const DEVICE_SDK: &str = "26";
const DEVICE_BRAND: &str = "Android";
const DEVICE_OS_RELEASE: &str = "8.0.0";

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ZeekrCfg {
    pub phone: String,
    pub device_id: String,
    pub jwt_token: String,
    pub access_token: String,
    pub refresh_token: String,
    pub user_id: String,
    pub client_id: String,
    pub gw3_access_token: String,
    pub gw3_refresh_token: String,
    pub vin: String,
    pub vehicle_name: String,
    pub vehicle_model: String,
    pub vehicle_series: String,
    pub login_device_id: String,
    pub bound_at: f64,
}

impl ZeekrCfg {
    pub fn is_bound(&self) -> bool {
        !self.vin.is_empty() && !self.jwt_token.is_empty() && !self.access_token.is_empty()
    }

    pub fn ensure_ids(&mut self) {
        if self.device_id.len() != 32 {
            self.device_id = rand_hex(32);
        }
        if self.login_device_id.is_empty() {
            self.login_device_id = format!(
                "{}-{}-{}-{}",
                DEVICE_BRAND, DEVICE_MODEL, DEVICE_SDK, DEVICE_OS_RELEASE
            );
        }
    }
}

// ----------------------------------------------------------------------------
// 小型工具
// ----------------------------------------------------------------------------
fn now_ms() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().to_string())
        .unwrap_or_else(|_| "0".into())
}

fn now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn nonce_u32() -> u32 {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let a = (ns ^ (ns >> 32)) as u64;
    ((a ^ ((std::process::id() as u64) << 13)) % 100_000_000) as u32
}

// 仅用于生成设备号/随机串，不需要密码学强度随机源。
fn rand_hex(n: usize) -> String {
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x1234_5678_9abc_def0)
        ^ ((std::process::id() as u64) << 17);
    let mut out = String::with_capacity(n);
    let hex = b"0123456789abcdef";
    for _ in 0..n {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.push(hex[(seed & 15) as usize] as char);
    }
    out
}

fn rand_uuid_dashed() -> String {
    let h = rand_hex(32);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

fn md5_bytes(data: &[u8]) -> [u8; 16] {
    use md5::Digest;
    let d = md5::Md5::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..]);
    out
}

fn sha1_hex(data: &[u8]) -> String {
    use sha1::Digest;
    hex_lower(&sha1::Sha1::digest(data))
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let d = sha2::Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d[..]);
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        use sha1::Digest;
        let d = sha1::Sha1::digest(key);
        k[..20].copy_from_slice(&d[..]);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    use sha1::Digest;
    let ih = sha1::Sha1::digest(&inner);
    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ih[..]);
    let oh = sha1::Sha1::digest(&outer);
    let mut out = [0u8; 20];
    out.copy_from_slice(&oh[..]);
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k.copy_from_slice(&sha256_bytes(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let ih = sha256_bytes(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ih);
    sha256_bytes(&outer)
}

fn encrypt_vin(vin: &str) -> String {
    let cipher = aes::Aes128::new_from_slice(AES_KEY.as_bytes()).expect("aes key");
    let mut data = vin.as_bytes().to_vec();
    let pad = 16 - (data.len() % 16);
    data.extend(std::iter::repeat(pad as u8).take(pad));
    let mut prev = [0u8; 16];
    prev.copy_from_slice(AES_IV.as_bytes());
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        let mut ga = GenericArray::clone_from_slice(&block);
        cipher.encrypt_block(&mut ga);
        prev.copy_from_slice(&ga);
        out.extend_from_slice(&ga);
    }
    B64.encode(out)
}

fn bearer(token: &str) -> String {
    if token.is_empty() {
        String::new()
    } else if token.to_ascii_lowercase().starts_with("bearer ") {
        token.to_string()
    } else {
        format!("Bearer {}", token)
    }
}

// ----------------------------------------------------------------------------
// HTTP
// ----------------------------------------------------------------------------
fn parse_resp_body(status: u16, text: String) -> (u16, Value) {
    match serde_json::from_str::<Value>(&text) {
        Ok(v) => (status, v),
        Err(_) => (
            status,
            json!({ "code": status.to_string(), "msg": text.chars().take(200).collect::<String>() }),
        ),
    }
}

fn http_json(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<(u16, Value), String> {
    let mut req = agent().request(method, url);
    let mut has_ct = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        req = req.set(k, v);
    }
    if body.is_some() && !has_ct {
        req = req.set("Content-Type", "application/json; charset=UTF-8");
    }
    let result = match body {
        Some(b) => req.send_bytes(b),
        None => req.call(),
    };
    match result {
        Ok(r) => {
            let status = r.status();
            let text = r.into_string().map_err(|e| format!("读取响应失败：{}", e))?;
            Ok(parse_resp_body(status, text))
        }
        Err(ureq::Error::Status(status, r)) => {
            let text = r.into_string().unwrap_or_default();
            Ok(parse_resp_body(status, text))
        }
        Err(e) => Err(format!("网络请求失败：{}", e)),
    }
}

fn code_of(v: &Value) -> String {
    v.get("code")
        .map(|x| match x {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        })
        .unwrap_or_default()
}

fn msg_of(v: &Value, fallback: &str) -> String {
    for k in ["msg", "message", "errorMsg", "error"] {
        if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
            if !s.trim().is_empty() {
                return s.trim().to_string();
            }
        }
    }
    fallback.to_string()
}

fn is_ok(v: &Value) -> bool {
    let c = code_of(v);
    c == "000000" || c == "1000" || v.get("success").and_then(|x| x.as_bool()) == Some(true)
}

// ----------------------------------------------------------------------------
// GW1：短信验证码 + JWT
// ----------------------------------------------------------------------------
fn sign_gw1(ts: &str, nonce: u32) -> String {
    let mut arr = vec![ts.to_string(), nonce.to_string(), CA_SECRET.to_string()];
    arr.sort();
    sha1_hex(arr.join("").as_bytes())
}

fn gw1_headers(cfg: &ZeekrCfg) -> Vec<(String, String)> {
    let ts = now_ms();
    let nonce = nonce_u32();
    vec![
        ("User-Agent".into(), "okhttp/4.12.0".into()),
        ("request-original".into(), "zeekr-app".into()),
        ("Accept-Language".into(), "zh-Hans-CN;q=1, en-CN;q=0.9".into()),
        ("Content-Type".into(), "application/json; charset=UTF-8".into()),
        ("app_code".into(), "toc_android_zeekrapp".into()),
        ("app_type".into(), "android".into()),
        ("app_version".into(), APP_VERSION.into()),
        ("platform".into(), "ANDROID".into()),
        ("phone_model".into(), DEVICE_MODEL.into()),
        ("phone_version".into(), DEVICE_SDK.into()),
        ("workspaceId".into(), "prod".into()),
        ("x_gray_code".into(), "".into()),
        ("x_ca_secret".into(), CA_SECRET.into()),
        ("x_ca_key".into(), "APP-SIGN-SECRET-KEY".into()),
        ("x_ca_timestamp".into(), ts.clone()),
        ("x_ca_nonce".into(), nonce.to_string()),
        ("x_ca_sign".into(), sign_gw1(&ts, nonce)),
        ("device_id".into(), cfg.device_id.clone()),
        ("Authorization".into(), cfg.jwt_token.clone()),
    ]
}

fn gw1_get(cfg: &ZeekrCfg, path: &str, query: &[(&str, String)]) -> Result<Value, String> {
    let qs = query
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&");
    let url = if qs.is_empty() {
        format!("{}{}", GW1_HOST, path)
    } else {
        format!("{}{}?{}", GW1_HOST, path, qs)
    };
    let (_, v) = http_json("GET", &url, &gw1_headers(cfg), None)?;
    Ok(v)
}

fn gw1_post(cfg: &ZeekrCfg, path: &str, payload: &Value) -> Result<Value, String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let (_, v) = http_json(
        "POST",
        &format!("{}{}", GW1_HOST, path),
        &gw1_headers(cfg),
        Some(&body),
    )?;
    Ok(v)
}

pub fn send_code(phone: &str, device_id: &str) -> Result<Value, String> {
    let mut cfg = ZeekrCfg::default();
    if device_id.len() == 32 { cfg.device_id = device_id.to_string(); } else { cfg.ensure_ids(); }
    let v = gw1_get(
        &cfg,
        "/zeekrlife-app-user/v1/user/pub/sms/authCode",
        &[
            ("mobile", phone.to_string()),
            ("x_ca_time", now_ms()),
            ("regionCode", "+86".to_string()),
        ],
    )?;
    if is_ok(&v) {
        Ok(json!({ "ok": true, "message": "验证码已发送，请查看手机短信" }))
    } else {
        Ok(json!({ "ok": false, "error": msg_of(&v, "验证码发送失败"), "code": code_of(&v) }))
    }
}

// ----------------------------------------------------------------------------
// GW2：ecar 会话、车辆列表、状态兜底
// ----------------------------------------------------------------------------
fn qs_raw(params: &[(&str, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&")
}

fn sign_gw2(cfg: &ZeekrCfg, method: &str, path: &str, params: &[(&str, String)], body: &[u8], ts: &str, nonce: &str) -> String {
    let _ = cfg;
    let body_b64 = B64.encode(md5_bytes(body));
    let mut sorted: Vec<(&str, String)> = params.iter().map(|(k, v)| (*k, v.clone())).collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let qs_str = sorted
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&");
    let signing = [
        "application/json;responseformat=3",
        &format!("x-api-signature-nonce:{}", nonce),
        "x-api-signature-version:1.0",
        "",
        qs_str.as_str(),
        body_b64.as_str(),
        ts,
        &method.to_ascii_uppercase(),
        path,
    ]
    .join("\n");
    let digest = hmac_sha1(LINE_SECRET.as_bytes(), signing.as_bytes());
    B64.encode(digest)
}

fn gw2_request(
    cfg: &ZeekrCfg,
    method: &str,
    path: &str,
    params: &[(&str, String)],
    payload: Option<&Value>,
) -> Result<Value, String> {
    let body = payload.map(|p| serde_json::to_vec(p).unwrap_or_default()).unwrap_or_default();
    let ts = now_ms();
    let nonce = rand_uuid_dashed().to_uppercase();
    let sig = sign_gw2(cfg, method, path, params, &body, &ts, &nonce);
    let headers = vec![
        ("content-type".into(), "application/json".into()),
        ("x-api-signature-version".into(), "1.0".into()),
        ("x-app-id".into(), "ZEEKRAPP".into()),
        ("user-agent".into(), "ZeekrLife/4.0.2 (iPhone; iOS 17.4.1; Scale/3.00)".into()),
        ("x-device-model".into(), "iPhone".into()),
        ("x-device-manufacture".into(), "Apple".into()),
        ("x-agent-type".into(), "iOS".into()),
        ("x-device-type".into(), "mobile".into()),
        ("platform".into(), "NON-CMA".into()),
        ("x-env-type".into(), "production".into()),
        ("accept-language".into(), "zh-Hans-CN;q=1, en-CN;q=0.9".into()),
        ("x-agent-version".into(), "17.4.1".into()),
        ("accept".into(), "application/json;responseformat=3".into()),
        ("x-device-brand".into(), "Apple".into()),
        ("x-operator-code".into(), "ZEEKR".into()),
        ("x-device-identifier".into(), cfg.device_id.clone()),
        ("authorization".into(), cfg.access_token.clone()),
        ("x-client-id".into(), cfg.client_id.clone()),
        ("x-timestamp".into(), ts),
        ("x-api-signature-nonce".into(), nonce),
        ("x-signature".into(), sig),
    ];
    let url = if params.is_empty() {
        format!("{}{}", GW2_BASE, path)
    } else {
        format!("{}{}?{}", GW2_BASE, path, qs_raw(params))
    };
    let (status, v) = http_json(
        method,
        &url,
        &headers,
        if payload.is_some() { Some(body.as_slice()) } else { None },
    )?;
    let _ = status;
    Ok(v)
}

fn scalar_field(v: &Value, keys: &[&str]) -> String {
    let mut leaves = Vec::new();
    flatten_leaves(v, "", &mut leaves);
    find_alias(&leaves, keys, &[])
        .map(val_str)
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn gw2_ecar_login(cfg: &mut ZeekrCfg, auth_code: &str) -> Result<(), String> {
    let payload = json!({ "authCode": auth_code });
    let v = gw2_request(
        cfg,
        "POST",
        "/auth/account/session/secure",
        &[("identity_type", "zeekr".into())],
        Some(&payload),
    )?;
    let data = v.get("data").cloned().unwrap_or(json!({}));
    let access = scalar_field(&data, &["accessToken"]);
    if access.is_empty() {
        return Err(format!("网关2登录失败：{}", msg_of(&v, "未返回 accessToken")));
    }
    cfg.access_token = access;
    let uid = scalar_field(&data, &["userId", "uid"]);
    if !uid.is_empty() {
        cfg.user_id = uid;
    }
    let cid = scalar_field(&data, &["clientId"]);
    if !cid.is_empty() {
        cfg.client_id = cid;
    }
    let rt = scalar_field(&data, &["refreshToken"]);
    if !rt.is_empty() {
        cfg.refresh_token = rt;
    }
    Ok(())
}

fn gw2_refresh(cfg: &mut ZeekrCfg) -> bool {
    if cfg.refresh_token.is_empty() {
        return false;
    }
    let payload = json!({ "refreshToken": cfg.refresh_token });
    match gw2_request(
        cfg,
        "PUT",
        "/auth/account/session/secure",
        &[],
        Some(&payload),
    ) {
        Ok(v) => {
            let data = v.get("data").cloned().unwrap_or(json!({}));
            let access = scalar_field(&data, &["accessToken"]);
            if !access.is_empty() {
                cfg.access_token = access;
                let rt = scalar_field(&data, &["refreshToken"]);
                if !rt.is_empty() {
                    cfg.refresh_token = rt;
                }
                let uid = scalar_field(&data, &["userId", "uid"]);
                if !uid.is_empty() {
                    cfg.user_id = uid;
                }
                let cid = scalar_field(&data, &["clientId"]);
                if !cid.is_empty() {
                    cfg.client_id = cid;
                }
                return true;
            }
            false
        }
        Err(_) => false,
    }
}

fn vehicle_entries(value: &Value) -> Vec<Value> {
    let d = value.get("data").unwrap_or(value);
    if let Some(a) = d.as_array() {
        return a.clone();
    }
    if let Some(o) = d.as_object() {
        for k in ["list", "vehicles", "vehicleList", "records", "items"] {
            if let Some(a) = o.get(k).and_then(|x| x.as_array()) {
                return a.clone();
            }
        }
    }
    Vec::new()
}

fn gw2_vehicle_list(cfg: &ZeekrCfg) -> Result<Vec<Value>, String> {
    let v = gw2_request(
        cfg,
        "GET",
        "/device-platform/user/vehicle/secure",
        &[
            ("id", cfg.user_id.clone()),
            ("needSharedCar", "1".into()),
        ],
        None,
    )?;
    if !is_ok(&v) {
        return Err(format!("{}|{}", code_of(&v), msg_of(&v, "GW2 车辆列表失败")));
    }
    Ok(vehicle_entries(&v))
}

fn gw2_status(cfg: &ZeekrCfg, vin: &str) -> Result<Value, String> {
    let path = format!("/remote-control/vehicle/status/{}", vin);
    let v = gw2_request(
        cfg,
        "GET",
        &path,
        &[
            ("latest", "Local".into()),
            ("target", "basic%2Cmore".into()),
            ("userId", cfg.user_id.clone()),
        ],
        None,
    )?;
    if !is_ok(&v) {
        return Err(format!("{}|{}", code_of(&v), msg_of(&v, "读取车况失败")));
    }
    let data = v.get("data").cloned().unwrap_or(json!({}));
    let vs = data.get("vehicleStatus").cloned().unwrap_or(data);
    Ok(vs)
}

// ----------------------------------------------------------------------------
// GW3：SNCTSP（优先状态源）
// ----------------------------------------------------------------------------
const GW3_SIGNED: &[&str] = &[
    "x-app-id",
    "content-type",
    "x-api-signature-nonce",
    "x-timestamp",
    "x-api-signature-version",
    "x-project-id",
    "authorization",
    "accept-language",
    "x-vin",
    "x-device-id",
    "x-platform",
];

fn gw3_escape_query(params: &[(&str, String)]) -> String {
    let mut sorted: Vec<(&str, String)> = params.iter().map(|(k, v)| (*k, v.clone())).collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    sorted
        .iter()
        .map(|(k, v)| {
            let escaped = v
                .replace('*', "%2A")
                .replace("%2F", "/")
                .replace("%3F", "?");
            format!("{}={}", k, escaped)
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn sign_gw3(method: &str, path: &str, headers: &[(String, String)], params: &[(&str, String)], body: &[u8], has_body: bool) -> String {
    let mut lower_headers: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .filter(|(k, _)| GW3_SIGNED.contains(&k.as_str()))
        .filter(|(k, v)| {
            if k == "x-vin" || k == "authorization" {
                !v.is_empty()
            } else {
                true
            }
        })
        .collect();
    lower_headers.sort_by(|a, b| a.0.cmp(&b.0));
    let mut head_part = String::new();
    for (k, v) in &lower_headers {
        head_part.push_str(&format!("{}:{}\n", k, v));
    }
    let query = gw3_escape_query(params);
    let query_part = if query.is_empty() {
        String::new()
    } else {
        format!("{}\n", query)
    };
    let ct = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    let body_part = if has_body && ct.contains("application/json") {
        format!("{}\n", B64.encode(md5_bytes(body)))
    } else {
        String::new()
    };
    let canonical = format!(
        "{}{}{}{}\n{}",
        head_part,
        query_part,
        body_part,
        method.to_ascii_uppercase(),
        path
    );
    let digest = hmac_sha256(SNC_SECRET.as_bytes(), canonical.as_bytes());
    B64.encode(digest)
}

fn gw3_headers(
    cfg: &ZeekrCfg,
    method: &str,
    path: &str,
    params: &[(&str, String)],
    body: &[u8],
    has_body: bool,
    vin: Option<&str>,
    token: Option<&str>,
) -> Vec<(String, String)> {
    let ts = now_ms();
    let nonce = rand_uuid_dashed();
    let mut headers: Vec<(String, String)> = vec![
        ("X-APP-ID".into(), GW3_APP_ID.into()),
        ("AppId".into(), GW3_APPID_HEADER.into()),
        ("X-TIMESTAMP".into(), ts),
        ("X-API-SIGNATURE-VERSION".into(), "2.0".into()),
        ("X-SIGNATURE".into(), String::new()),
        ("Accept-Language".into(), "en-US".into()),
        ("Content-Type".into(), "application/json; charset=UTF-8".into()),
        ("X-PROJECT-ID".into(), "ZEEKR".into()),
        ("X-P".into(), "Android".into()),
        ("X-DEVICE-ID".into(), cfg.device_id.clone()),
        ("X-APP-OS-VERSION".into(), APP_VERSION.into()),
        ("X-PLATFORM".into(), "APP".into()),
        ("X-API-SIGNATURE-NONCE".into(), nonce),
        ("User-Agent".into(), "okhttp/4.12.0".into()),
    ];
    if let Some(v) = vin {
        if !v.is_empty() {
            headers.push(("X-VIN".into(), encrypt_vin(v)));
        }
    }
    if let Some(t) = token {
        if !t.is_empty() {
            headers.push(("Authorization".into(), bearer(t)));
        }
    }
    let sig = sign_gw3(method, path, &headers, params, body, has_body);
    for h in headers.iter_mut() {
        if h.0 == "X-SIGNATURE" {
            h.1 = sig;
            break;
        }
    }
    headers
}

fn gw3_request(
    cfg: &ZeekrCfg,
    method: &str,
    path: &str,
    params: &[(&str, String)],
    payload: Option<&Value>,
    vin: Option<&str>,
    token: Option<&str>,
) -> Result<Value, String> {
    let body = payload.map(|p| serde_json::to_vec(p).unwrap_or_default()).unwrap_or_default();
    let headers = gw3_headers(cfg, method, path, params, &body, payload.is_some(), vin, token);
    let url = if params.is_empty() {
        format!("{}{}", GW3_BASE, path)
    } else {
        format!("{}{}?{}", GW3_BASE, path, qs_raw(params))
    };
    let (_, v) = http_json(
        method,
        &url,
        &headers,
        if payload.is_some() { Some(body.as_slice()) } else { None },
    )?;
    Ok(v)
}

fn snc_login(cfg: &mut ZeekrCfg) -> Result<(), String> {
    cfg.ensure_ids();
    let payload = json!({
        "credential": "",
        "identifier": "",
        "identityType": 5,
        "loginDeviceId": cfg.login_device_id,
        "loginDeviceJgId": "",
        "loginDeviceType": 1,
        "loginPhoneBrand": DEVICE_BRAND,
        "loginPhoneModel": DEVICE_MODEL,
        "loginSystem": DEVICE_BRAND,
        "token": bearer(&cfg.jwt_token),
    });
    let vin = if cfg.vin.is_empty() { None } else { Some(cfg.vin.as_str()) };
    let v = gw3_request(
        cfg,
        "POST",
        "/ms-user-auth/v1.0/auth/login",
        &[],
        Some(&payload),
        vin,
        None,
    )?;
    if code_of(&v) != "000000" {
        return Err(msg_of(&v, "GW3 登录失败"));
    }
    let data = v.get("data").cloned().unwrap_or(json!({}));
    let token = data
        .get("accessToken")
        .or_else(|| data.get("access_token"))
        .or_else(|| data.get("tokenValue"))
        .and_then(|x| x.as_str())
        .unwrap_or("");
    if token.is_empty() {
        return Err("GW3 登录未返回 accessToken".into());
    }
    cfg.gw3_access_token = token.to_string();
    if let Some(r) = data.get("refreshToken").and_then(|x| x.as_str()) {
        cfg.gw3_refresh_token = r.to_string();
    }
    Ok(())
}

fn snc_refresh(cfg: &mut ZeekrCfg) -> bool {
    if cfg.gw3_refresh_token.is_empty() {
        return false;
    }
    cfg.ensure_ids();
    let payload = json!({
        "loginDeviceId": cfg.login_device_id,
        "loginDeviceType": 1,
        "loginPhoneBrand": DEVICE_BRAND,
        "loginPhoneModel": DEVICE_MODEL,
        "loginSystem": DEVICE_BRAND,
        "refreshToken": cfg.gw3_refresh_token,
        "accessToken": cfg.gw3_access_token,
    });
    let vin = if cfg.vin.is_empty() { None } else { Some(cfg.vin.as_str()) };
    match gw3_request(
        cfg,
        "POST",
        "/ms-user-auth/v1.0/auth/refreshToken",
        &[],
        Some(&payload),
        vin,
        None,
    ) {
        Ok(v) if code_of(&v) == "000000" => {
            let data = v.get("data").cloned().unwrap_or(json!({}));
            if let Some(t) = data.get("accessToken").and_then(|x| x.as_str()) {
                cfg.gw3_access_token = t.to_string();
                if let Some(r) = data.get("refreshToken").and_then(|x| x.as_str()) {
                    cfg.gw3_refresh_token = r.to_string();
                }
                return true;
            }
            false
        }
        _ => false,
    }
}

fn gw3_vehicle_list(cfg: &mut ZeekrCfg) -> Result<Vec<Value>, String> {
    if cfg.gw3_access_token.is_empty() {
        if let Err(e) = snc_login(cfg) {
            if cfg.gw3_access_token.is_empty() {
                return Err(format!("GW3 登录失败：{}", e));
            }
        }
    }
    let token = if !cfg.gw3_access_token.is_empty() {
        cfg.gw3_access_token.clone()
    } else {
        cfg.jwt_token.clone()
    };
    if token.is_empty() {
        return Err("缺少 GW3 令牌".into());
    }
    let v = gw3_request(
        cfg,
        "GET",
        "/ms-app-bff/api/v3.0/veh/vehicle-list",
        &[("needSharedCar", "true".into())],
        None,
        None,
        Some(&token),
    )?;
    if !is_ok(&v) {
        return Err(format!("{}|{}", code_of(&v), msg_of(&v, "GW3 车辆列表失败")));
    }
    Ok(vehicle_entries(&v))
}

fn discover_vehicle_list(cfg: &mut ZeekrCfg) -> (Vec<Value>, Vec<String>) {
    let mut notes = Vec::new();
    let mut entries: Vec<Value> = Vec::new();
    match gw3_vehicle_list(cfg) {
        Ok(v) => {
            if v.is_empty() {
                notes.push("GW3 列表为空".to_string());
            } else {
                entries = v;
            }
        }
        Err(e) => notes.push(format!("GW3 {}", e)),
    }
    if entries.is_empty() {
        match gw2_vehicle_list(cfg) {
            Ok(v) => {
                if v.is_empty() {
                    let uid_state = if cfg.user_id.is_empty() { "userId=空" } else { "userId已取到" };
                    notes.push(format!("GW2 列表为空（{}）", uid_state));
                } else {
                    entries = v;
                }
            }
            Err(e) => notes.push(format!("GW2 {}", e)),
        }
    }
    (entries, notes)
}

fn parse_vehicle_entries(entries: &[Value]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for entry in entries {
        let (vin, name, model, series) = if let Some(s) = entry.as_str() {
            (s.trim().to_string(), "我的极氪".to_string(), String::new(), String::new())
        } else {
            pick_vehicle(entry)
        };
        if vin.is_empty() || !seen.insert(vin.clone()) {
            continue;
        }
        out.push(json!({
            "vin": vin,
            "name": name,
            "model": model,
            "series": series,
        }));
    }
    out
}

fn gw3_status(cfg: &mut ZeekrCfg, vin: &str) -> Result<Value, String> {
    if cfg.gw3_access_token.is_empty() {
        let _ = snc_refresh(cfg);
        if cfg.gw3_access_token.is_empty() {
            let _ = snc_login(cfg);
        }
    }
    if cfg.gw3_access_token.is_empty() {
        return Err("GW3 无令牌".into());
    }
    let token = cfg.gw3_access_token.clone();
    let params: Vec<(&str, String)> = vec![("latest", String::new()), ("target", "new".to_string())];
    let v = gw3_request(
        cfg,
        "GET",
        "/ms-vehicle-status/api/v1.0/vehicle/status/latest",
        &params,
        None,
        Some(vin),
        Some(&token),
    )?;
    let code = code_of(&v);
    if code == "000000" {
        let data = v.get("data").cloned().unwrap_or(json!({}));
        if data.is_object() && !data.as_object().map(|o| o.is_empty()).unwrap_or(true) {
            return Ok(data);
        }
        return Err("GW3 返回空车况".into());
    }
    // 会话被顶替或失效时重新登录一次
    if code == "079020" || code == "079021" || code == "079012" || code == "401" {
        let _ = snc_login(cfg);
        if !cfg.gw3_access_token.is_empty() {
            let token2 = cfg.gw3_access_token.clone();
            let v2 = gw3_request(
                cfg,
                "GET",
                "/ms-vehicle-status/api/v1.0/vehicle/status/latest",
                &params,
                None,
                Some(vin),
                Some(&token2),
            )?;
            if code_of(&v2) == "000000" {
                let data = v2.get("data").cloned().unwrap_or(json!({}));
                if data.is_object() && !data.as_object().map(|o| o.is_empty()).unwrap_or(true) {
                    return Ok(data);
                }
            } else {
                return Err(format!("{}|{}", code_of(&v2), msg_of(&v2, "读取车况失败")));
            }
        }
    }
    Err(format!("{}|{}", code, msg_of(&v, "GW3 读取车况失败")))
}

// ----------------------------------------------------------------------------
// 车辆元数据与状态归一化
// ----------------------------------------------------------------------------
fn normalise_seg(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn flatten_leaves(v: &Value, prefix: &str, out: &mut Vec<(Vec<String>, Value)>) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                let p = if prefix.is_empty() {
                    k.to_string()
                } else {
                    format!("{}.{}", prefix, k)
                };
                flatten_leaves(val, &p, out);
            }
        }
        Value::Array(arr) => {
            for (i, val) in arr.iter().enumerate() {
                let p = if prefix.is_empty() {
                    i.to_string()
                } else {
                    format!("{}.{}", prefix, i)
                };
                flatten_leaves(val, &p, out);
            }
        }
        Value::Null => {}
        other => {
            let mut segs: Vec<String> = Vec::new();
            for part in prefix.split('.') {
                let ns = normalise_seg(part);
                if ns.len() == 1 {
                    segs.push(ns[0].clone());
                } else if !ns.is_empty() {
                    segs.push(ns.join(""));
                }
            }
            out.push((segs, other.clone()));
        }
    }
}

fn find_alias<'a>(leaves: &'a [(Vec<String>, Value)], aliases: &[&str], exclude: &[&str]) -> Option<&'a Value> {
    for alias in aliases {
        let target = normalise_seg(alias);
        if target.is_empty() {
            continue;
        }
        for (segs, val) in leaves {
            let joined = segs.join("");
            if exclude.iter().any(|e| joined.contains(&e.to_ascii_lowercase())) {
                continue;
            }
            if target.len() == 1 {
                if segs.last().map(|x| x == &target[0]).unwrap_or(false) {
                    return Some(val);
                }
            } else if segs.len() >= target.len() && segs[segs.len() - target.len()..] == target[..] {
                return Some(val);
            }
        }
    }
    None
}

fn val_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn val_num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn clean_text(s: &str) -> String {
    s.trim().trim_matches('"').trim().to_string()
}

fn model_label(series: &str, model: &str) -> String {
    let s = series.to_ascii_lowercase();
    if s == "bx1e" {
        return "极氪 X".into();
    }
    if s == "dc1e" {
        return "极氪 001".into();
    }
    let m = model.trim();
    if m.is_empty() {
        return series.to_string();
    }
    // 去掉目录末尾的 "-001" / "（001）" 之类编号
    let bytes: Vec<char> = m.chars().collect();
    let mut cut = bytes.len();
    let mut i = bytes.len();
    while i > 0 && bytes[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i < bytes.len() && i > 0 {
        let sep = bytes[i - 1];
        if sep == '-' || sep == '_' || sep == '·' || sep == '（' || sep == '(' {
            let mut start = i - 1;
            if sep == '（' || sep == '(' {
                start = i - 1;
            }
            if start > 0 {
                let prev = bytes[start - 1];
                if prev == '-' || prev == '_' || prev == '·' || prev == ' ' || prev == '(' || prev == '（' {
                    while start > 0 && matches!(bytes[start - 1], '-' | '_' | '·' | ' ' | '(' | '（') {
                        start -= 1;
                    }
                }
                cut = start;
            }
        }
    }
    let trimmed: String = bytes[..cut].iter().collect();
    if trimmed.trim().is_empty() { m.to_string() } else { trimmed.trim().to_string() }
}

fn pick_vehicle(entry: &Value) -> (String, String, String, String) {
    if let Some(s) = entry.as_str() {
        return (clean_text(s), "我的极氪".to_string(), String::new(), String::new());
    }
    let mut leaves = Vec::new();
    flatten_leaves(entry, "", &mut leaves);
    let vin = find_alias(&leaves, &["vin", "vinNo", "vehicleVin", "vehicleIdentificationNumber"], &[])
        .map(val_str)
        .unwrap_or_default();
    let model = find_alias(&leaves, &["model", "modelName", "vehicleModel", "vehModel", "carType"], &[])
        .map(val_str)
        .unwrap_or_default();
    let series = find_alias(&leaves, &["series", "seriesName", "seriesCode", "vehicleSeries"], &[])
        .map(val_str)
        .unwrap_or_default();
    let nickname = find_alias(
        &leaves,
        &["nickName", "nickname", "vehName", "vehicleName", "carNickName", "vehicleNickName", "userVehicleName", "displayName", "carName", "alias", "name"],
        &[],
    )
    .map(val_str)
    .unwrap_or_default();
    let plate = find_alias(&leaves, &["plateNo", "plateNum", "plateNumber", "licensePlate", "carPlate", "plate"], &[])
        .map(val_str)
        .unwrap_or_default();
    let label = if !nickname.is_empty() {
        nickname
    } else if !plate.is_empty() {
        plate
    } else {
        model_label(&series, &model)
    };
    (clean_text(&vin), clean_text(&label), clean_text(&model), clean_text(&series))
}

fn fmt_ms(ms: f64) -> String {
    if ms <= 0.0 {
        return String::new();
    }
    let secs = (ms / 1000.0) as i64;
    Local
        .timestamp_opt(secs, 0)
        .single()
        .map(|d| d.format("%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

pub fn normalize_status(raw: &Value) -> Value {
    let mut leaves = Vec::new();
    flatten_leaves(raw, "", &mut leaves);

    let soc = find_alias(
        &leaves,
        &["electricVehicleStatus.chargeLevel", "batteryLevel", "powerBatteryLevel", "batterySoc", "evSoc", "soc"],
        &["mainbatterystatus", "charginglimit"],
    )
    .and_then(val_num);

    let mut range = None;
    for a in [
        "distanceToEmptyOnBatteryOnly",
        "remainKm",
        "remainingRange",
        "evRange",
        "electricRange",
        "range",
        "distanceToEmpty",
    ] {
        if let Some(v) = find_alias(&leaves, &[a], &[]) {
            if let Some(n) = val_num(v) {
                if n > 0.0 {
                    range = Some(n);
                    break;
                }
                if range.is_none() {
                    range = Some(n);
                }
            }
        }
    }

    let charger_raw = find_alias(
        &leaves,
        &["chargeSts", "chargeStatus", "chargerState", "chargingStatus", "chargeState", "chargingState", "bmsChargingStatus"],
        &[],
    );
    let plug_raw = find_alias(
        &leaves,
        &["statusOfChargerConnection", "chargePlugStatus", "plugStatus", "plugged", "chargeGunStatus", "chargingGunStatus"],
        &[],
    );
    let power = find_alias(&leaves, &["chargePower", "chargingPower", "chargePowerKw", "dcChargePower", "acChargePower"], &[])
        .and_then(val_num);
    let current = find_alias(&leaves, &["chargeIAct", "chargeCurrent", "bmsChargeCurrent", "chargingCurrent"], &[])
        .and_then(val_num);
    let voltage = find_alias(&leaves, &["chargeUAct", "chargeVoltage", "bmsChargeVoltage", "chargingVoltage"], &[])
        .and_then(val_num);
    let mut kw = power;
    if kw.is_none() {
        if let (Some(v), Some(i)) = (voltage, current) {
            if v > 1.0 && i > 0.0 {
                kw = Some(round2(v * i / 1000.0));
            }
        }
    }
    let charger_num = charger_raw.and_then(val_num);
    let charging = charger_num.map(|n| n > 0.0 && n != 25.0 && n != 26.0).unwrap_or(false)
        || current.map(|c| c > 0.5).unwrap_or(false)
        || kw.map(|k| k > 0.3).unwrap_or(false);
    let plug_num = plug_raw.and_then(val_num);
    let plugged = plug_raw
        .map(|v| {
            let s = val_str(v).to_ascii_lowercase();
            if s == "true" || s == "1" || s == "2" || s == "plugged" {
                true
            } else if let Some(n) = plug_num {
                n != 0.0
            } else {
                false
            }
        })
        .unwrap_or(false);

    let odometer = find_alias(&leaves, &["maintenanceStatus.odometer", "totalOdometer", "odometer", "totalMileage", "totalDistance", "vehicleMileage"], &[])
        .and_then(val_num);
    let trip1 = find_alias(&leaves, &["tripMeter1", "trip1", "tripAMeter"], &[]).and_then(val_num);
    let trip2 = find_alias(&leaves, &["tripMeter2", "trip2", "tripBMeter"], &[]).and_then(val_num);
    let avg_cons = find_alias(&leaves, &["averPowerConsumption", "averagePowerConsumption", "powerConsumption", "avgPowerConsumption"], &[])
        .and_then(val_num);
    let avg_speed = find_alias(&leaves, &["avgSpeed", "averageSpeed"], &[]).and_then(val_num);
    let inside_t = find_alias(&leaves, &["climateStatus.interiorTemp", "interiorTemp", "cabinTemp", "insideTemp"], &[]).and_then(val_num);
    let outside_t = find_alias(&leaves, &["exteriorTemp", "outsideTemp", "ambientTemp", "externalTemp"], &[]).and_then(val_num);
    let limit_raw = find_alias(&leaves, &["chargingLimit.soc", "chargingLimitSoc", "chargeLimitSoc", "chargeLimit", "socLimit", "targetSoc", "maxSoc"], &[])
        .and_then(val_num);
    let limit = limit_raw.map(|n| if n > 100.0 { n / 10.0 } else { n });
    let remain_raw = find_alias(&leaves, &["timeToFullyCharged", "remainingChargeTime", "remainingChargingTime", "leftChargeTime"], &[])
        .and_then(val_num);
    let remain_min = remain_raw.filter(|n| *n > 0.0 && *n < 2047.0);
    let update = find_alias(&leaves, &["updateTime", "reportTime", "lastUpdateTime"], &[]).and_then(val_num);
    let lock_raw = find_alias(&leaves, &["centralLockingStatus", "centralLockStatus", "vehicleLockStatus", "lockStatus"], &[])
        .and_then(val_num);
    let locked = lock_raw.map(|n| n != 0.0);

    let status_text = if charging {
        "充电中".to_string()
    } else if plugged {
        "已插枪，未充电".to_string()
    } else if soc.is_some() {
        "车辆在线".to_string()
    } else {
        "未知".to_string()
    };

    json!({
        "soc": soc.map(round1),
        "range": range.map(round1),
        "charging": charging,
        "plugged": plugged,
        "charging_state_raw": charger_raw.map(val_str),
        "plug_raw": plug_raw.map(val_str),
        "charge_power_kw": kw.map(round2),
        "charge_voltage": voltage.map(round1),
        "charge_current": current.map(round1),
        "charge_limit": limit.map(round1),
        "remaining_minutes": remain_min.map(round1),
        "odometer": odometer.map(round1),
        "trip1": trip1.map(round1),
        "trip2": trip2.map(round1),
        "avg_consumption": avg_cons.map(round1),
        "avg_speed": avg_speed.map(round1),
        "inside_temp": inside_t.map(round1),
        "outside_temp": outside_t.map(round1),
        "locked": locked,
        "status_text": status_text,
        "updated_at": now_ts(),
        "report_time": update.map(fmt_ms),
        "report_time_ms": update,
    })
}

// ----------------------------------------------------------------------------
// 对外主流程
// ----------------------------------------------------------------------------
pub fn login(cfg: &mut ZeekrCfg, phone: &str, sms_code: &str) -> Result<Value, String> {
    cfg.ensure_ids();
    cfg.phone = phone.to_string();

    // 1) 短信验证码换 JWT
    let login_payload = json!({
        "mobile": phone,
        "deviceId": cfg.device_id,
        "smsCode": sms_code,
        "channel": 2,
        "x_ca_time": now_ms(),
        "deviceName": DEVICE_MODEL,
        "skipSmsCode": "0",
        "regionCode": "+86",
        "ip": "192.168.1.1",
    });
    let login = gw1_post(cfg, "/zeekrlife-app-user/v1/user/pub/login/mobile", &login_payload)?;
    if !is_ok(&login) {
        return Err(format!("短信登录失败：{}", msg_of(&login, "验证码校验失败")));
    }
    let jwt = login
        .get("data")
        .and_then(|d| d.get("jwtToken"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if jwt.is_empty() {
        return Err("短信登录未返回 JWT".into());
    }
    cfg.jwt_token = jwt;

    // 2) accessCode
    let access = gw1_get(
        cfg,
        "/zeekrlife-mp-auth2/v1/auth/accessCodeList",
        &[("envType", "3".into())],
    )?;
    let yikat = access
        .get("data")
        .and_then(|d| d.get("YIKAT_NEW"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if yikat.is_empty() {
        return Err(format!("未获取到登录凭据：{}", msg_of(&access, "accessCode 为空")));
    }

    // 3) GW2 ecar 会话
    gw2_ecar_login(cfg, &yikat)?;

    // 4) 车辆列表：GW3（含分享车辆）优先，GW2 兜底
    let (entries, notes) = discover_vehicle_list(cfg);
    let vehicles = parse_vehicle_entries(&entries);
    if vehicles.is_empty() {
        return Err(format!("该极氪账号下没有可读取的车辆（{}）", notes.join("；")));
    }
    if let Some(first) = vehicles.first() {
        cfg.vin = first["vin"].as_str().unwrap_or("").to_string();
        cfg.vehicle_name = first["name"].as_str().unwrap_or("").to_string();
        cfg.vehicle_model = first["model"].as_str().unwrap_or("").to_string();
        cfg.vehicle_series = first["series"].as_str().unwrap_or("").to_string();
    }
    cfg.bound_at = now_ts();

    Ok(json!({
        "ok": true,
        "vehicles": vehicles,
        "vehicle": {
            "vin": cfg.vin,
            "name": cfg.vehicle_name,
            "model": cfg.vehicle_model,
            "series": cfg.vehicle_series,
        }
    }))
}

pub fn fetch_status(cfg: &mut ZeekrCfg) -> Result<Value, String> {
    if !cfg.is_bound() {
        return Err("尚未绑定极氪账号".into());
    }
    cfg.ensure_ids();

    if cfg.vin.is_empty() {
        let _ = gw2_refresh(cfg);
        let (entries, notes) = discover_vehicle_list(cfg);
        let vehicles = parse_vehicle_entries(&entries);
        if let Some(first) = vehicles.first() {
            cfg.vin = first["vin"].as_str().unwrap_or("").to_string();
            cfg.vehicle_name = first["name"].as_str().unwrap_or("").to_string();
            cfg.vehicle_model = first["model"].as_str().unwrap_or("").to_string();
            cfg.vehicle_series = first["series"].as_str().unwrap_or("").to_string();
        } else {
            return Err(format!("账号下没有读取到车辆（{}）", notes.join("；")));
        }
    }

    let vin = cfg.vin.clone();
    let mut last_err = String::new();

    // 优先 GW3（状态较新）
    if !cfg.gw3_access_token.is_empty() {
        match gw3_status(cfg, &vin) {
            Ok(raw) => return Ok(normalize_status(&raw)),
            Err(e) => last_err = e,
        }
    }

    // GW2 兜底；首次失败先尝试续期再重试一次
    let first = gw2_status(cfg, &vin);
    match first {
        Ok(raw) => return Ok(normalize_status(&raw)),
        Err(e) => {
            if gw2_refresh(cfg) {
                if let Ok(raw) = gw2_status(cfg, &vin) {
                    return Ok(normalize_status(&raw));
                }
            }
            last_err = e;
        }
    }

    Err(format!("读取车辆状态失败：{}", last_err))
}

pub fn logout(cfg: &mut ZeekrCfg) {
    *cfg = ZeekrCfg::default();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_numeric_gateway_ids() {
        let data = json!({
            "accessToken": "tok",
            "userId": 403215671,
            "clientId": 900123,
            "refreshToken": "rt"
        });
        assert_eq!(scalar_field(&data, &["userId", "uid"]), "403215671");
        assert_eq!(scalar_field(&data, &["clientId"]), "900123");
        let textual = json!({"userId": " 403215671 ", "clientId": "cid"});
        assert_eq!(scalar_field(&textual, &["userId", "uid"]), "403215671");
        assert_eq!(scalar_field(&textual, &["clientId"]), "cid");
    }

    #[test]
    fn extracts_vehicle_lists_across_shapes() {
        let gw2 = json!({"code": "1000", "data": {"list": [{"vin": "LGW1"}, {"vin": "LGW2"}]}});
        assert_eq!(vehicle_entries(&gw2).len(), 2);
        let gw3 = json!({"code": "000000", "data": [{"vin": "LGW3"}]});
        assert_eq!(vehicle_entries(&gw3).len(), 1);
        let parsed = parse_vehicle_entries(&[json!("LSTRING"), json!({"vin": "LSTRING"}), json!({"vin": "LOBJ"})]);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0]["vin"], "LSTRING");
        assert_eq!(parsed[1]["vin"], "LOBJ");
    }

    #[test]
    fn normalizes_real_shape_fixture() {
        let txt = match std::fs::read_to_string("/tmp/zeekr_ha/tests/fixtures/vehicle_payload.json") {
            Ok(t) => t,
            Err(_) => return,
        };
        let v: Value = serde_json::from_str(&txt).unwrap();
        let raw = &v["payloads"]["LTESTVIN0000000001"];
        let n = normalize_status(raw);
        println!("{}", serde_json::to_string_pretty(&n).unwrap());
        assert_eq!(n["soc"].as_f64(), Some(86.0));
        assert_eq!(n["range"].as_f64(), Some(321.0));
        assert_eq!(n["odometer"].as_f64(), Some(41065.0));
        assert_eq!(n["trip1"].as_f64(), Some(8372.1));
        assert_eq!(n["trip2"].as_f64(), Some(35.1));
        assert_eq!(n["avg_consumption"].as_f64(), Some(16.2));
    }

    #[test]
    #[ignore]
    fn gw2_signature_is_accepted_by_gateway() {
        let mut cfg = ZeekrCfg::default();
        cfg.ensure_ids();
        cfg.access_token = "bogus".into();
        cfg.user_id = "12345".into();
        let r = gw2_vehicle_list(&cfg);
        println!("{:?}", r);
        let txt = format!("{:?}", r);
        assert!(!txt.to_lowercase().contains("signature"));
        // GW3 用无效令牌时应走到 Invalid token，而不是签名错误
        let r3 = gw3_request(&cfg, "GET", "/ms-app-bff/api/v3.0/veh/vehicle-list",
            &[("needSharedCar", "true".into())], None, None, Some(&"x".repeat(80)));
        println!("gw3 {:?}", r3);
        let txt3 = format!("{:?}", r3).to_lowercase();
        assert!(!txt3.contains("signature"));
    }

    #[test]
    fn model_label_strips_variant() {
        assert_eq!(model_label("DC1E", "YOU版-013"), "极氪 001");
        assert_eq!(model_label("BX1E", "四座后驱版-001"), "极氪 X");
        assert_eq!(model_label("UNKNOWN", "STAR-001"), "STAR");
    }
}
