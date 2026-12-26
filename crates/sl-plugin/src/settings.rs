//! What the owner sets in SignalK, and the form it is asked with.
use serde_json::Value as Json;

pub const SCHEMA: &str = r#"{
  "type": "object",
  "properties": {
    "server": {
      "type": "string",
      "title": "Server",
      "description": "The server's name, and :port if it is not 443. Empty: only record."
    },
    "deviceId": {
      "type": "string",
      "title": "Device id",
      "description": "Given when the public key in the status line has been registered. It cannot be changed after the first upload."
    },
    "logLimitMiB": {
      "type": "number",
      "title": "Space for data that waits to be uploaded, in MiB",
      "default": 1024,
      "minimum": 16
    }
  }
}"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Name and port. `None`: record only.
    pub server: Option<(String, u16)>,
    pub device_id: Option<[u8; 16]>,
    pub log_bytes: u64,
}

impl Settings {
    /// From the JSON that SignalK starts the plugin with.
    pub fn parse(text: &str) -> Result<Self, String> {
        let json: Json =
            serde_json::from_str(text).map_err(|e| format!("the configuration: {e}"))?;
        let field = |key: &str| {
            let text = json.get(key).and_then(Json::as_str).unwrap_or("").trim();
            (!text.is_empty()).then(|| text.to_string())
        };
        let server = match field("server") {
            None => None,
            Some(text) => {
                let not_a_name = "Server: a name like ingest.example.com, without https://";
                if text.contains('/') {
                    return Err(not_a_name.into());
                }
                let (name, port) = match text.split_once(':') {
                    None => (text.as_str(), Some(443)),
                    Some((name, port)) => (name, port.parse().ok().filter(|p| *p != 0)),
                };
                let port = port.ok_or("Server: the part after \":\" is not a port")?;
                if name.is_empty() {
                    return Err(not_a_name.into());
                }
                Some((name.to_ascii_lowercase(), port))
            }
        };
        let device_id = match field("deviceId") {
            None => None,
            Some(text) => {
                Some(parse_device_id(&text).ok_or("Device id: 32 hexadecimal digits expected")?)
            }
        };
        let mib = match json.get("logLimitMiB") {
            None | Some(Json::Null) => 1_024,
            Some(v) => {
                v.as_f64()
                    .filter(|v| (16.0..=1_048_576.0).contains(v))
                    .ok_or("Space for data: a number of MiB, 16 or more")? as u64
            }
        };
        Ok(Self {
            server,
            device_id,
            log_bytes: mib * 1024 * 1024,
        })
    }
}

/// A device id as a person writes it: 32 hexadecimal digits, with or without a UUID's hyphens.
fn parse_device_id(text: &str) -> Option<[u8; 16]> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b'-')
        .map(|b| (b as char).to_digit(16).map(|d| d as u8))
        .collect::<Option<_>>()?;
    if digits.len() != 32 {
        return None;
    }
    let bytes: Vec<u8> = digits
        .chunks_exact(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect();
    bytes.try_into().ok()
}
