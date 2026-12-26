//! What the owner sets in SignalK, and the form it is asked with.
use serde_json::Value as Json;

use crate::identity::parse_device_id;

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
                let (name, port) = match text.split_once(':') {
                    None => (text.as_str(), Some(443)),
                    Some((name, port)) => (name, port.parse().ok().filter(|p| *p != 0)),
                };
                let port = port.ok_or("Server: the part after \":\" is not a port")?;
                if name.is_empty() || name.contains('/') {
                    return Err("Server: a name like ingest.example.com, without https://".into());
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
