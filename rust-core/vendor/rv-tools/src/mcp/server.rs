use crate::axml::decoder::decode;
use crate::core::report::analyze_bytes;
use crate::dex::DexFile;
use crate::error::{Result, RvError};
use crate::mcp::jsonrpc::{
    error_response, parse_json, parse_request, success_response, Json, INVALID_PARAMS,
    METHOD_NOT_FOUND, PARSE_ERROR,
};
use crate::resources::arsc_reader::parse as parse_arsc;
use crate::signer::verify::verify_apk;
use crate::smali::disassembler::format_class_smali;
use std::io::{BufRead, Write};

pub const PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "rv-tools";
pub const SERVER_VERSION: &str = crate::cli::VERSION;

/// MCP server over newline-delimited JSON-RPC (the stdio transport).
/// All tools are implemented with the in-crate libraries; nothing is
/// delegated to external processes.
pub struct McpServer;

fn tool_text(text: String) -> Json {
    Json::obj(vec![
        (
            "content",
            Json::Array(vec![Json::obj(vec![
                ("type", Json::str("text")),
                ("text", Json::str(text)),
            ])]),
        ),
        ("isError", Json::Bool(false)),
    ])
}

fn tool_error_text(message: String) -> Json {
    Json::obj(vec![
        (
            "content",
            Json::Array(vec![Json::obj(vec![
                ("type", Json::str("text")),
                ("text", Json::str(message)),
            ])]),
        ),
        ("isError", Json::Bool(true)),
    ])
}

fn arg_str(params: &Json, name: &str) -> Result<String> {
    params
        .get(name)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            RvError::invalid_argument(format!("missing or non-string parameter '{name}'"))
        })
}

fn read_file(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| RvError::invalid_data(format!("cannot read {path}: {e}")))
}

fn find_class(dex: &DexFile, class_desc: &str) -> Result<usize> {
    dex.class_defs
        .iter()
        .position(|d| dex.type_name(d.class_idx).ok() == Some(class_desc))
        .ok_or_else(|| RvError::not_found(format!("class '{class_desc}' not found in DEX")))
}

fn tools_list() -> Json {
    fn tool(name: &str, desc: &str, props: Vec<(&str, &str)>) -> Json {
        let properties: Vec<(String, Json)> = props
            .iter()
            .map(|(k, t)| {
                (
                    k.to_string(),
                    Json::obj(vec![
                        ("type", Json::str(t.to_string())),
                        ("description", Json::str(k.to_string())),
                    ]),
                )
            })
            .collect();
        Json::obj(vec![
            ("name", Json::str(name.to_string())),
            ("description", Json::str(desc.to_string())),
            (
                "inputSchema",
                Json::obj(vec![
                    ("type", Json::str("object")),
                    ("properties", Json::Object(properties)),
                ]),
            ),
        ])
    }
    Json::obj(vec![(
        "tools",
        Json::Array(vec![
            tool(
                "rv_analyze",
                "Identify a file by magic bytes (APK/ZIP, DEX, ELF, PE, Mach-O) and report facts",
                vec![("path", "string")],
            ),
            tool(
                "rv_dex_info",
                "Parse a DEX file and report section counts",
                vec![("path", "string")],
            ),
            tool(
                "rv_dex_classes",
                "List class descriptors defined in a DEX file",
                vec![("path", "string")],
            ),
            tool(
                "rv_disassemble_class",
                "Disassemble one DEX class to smali text",
                vec![("path", "string"), ("class", "string")],
            ),
            tool(
                "rv_decompile_class",
                "Decompile one DEX class to Java-like source",
                vec![("path", "string"), ("class", "string")],
            ),
            tool(
                "rv_verify_apk",
                "Verify APK v1 (JAR), v2 and v3 (signing block) signatures",
                vec![("path", "string")],
            ),
            tool(
                "rv_axml_decode",
                "Decode a binary Android XML (AXML) file to text",
                vec![("path", "string")],
            ),
            tool(
                "rv_resources",
                "Summarize a binary resources.arsc table",
                vec![("path", "string")],
            ),
        ]),
    )])
}

fn call_tool(name: &str, params: &Json) -> Result<Json> {
    Ok(match name {
        "rv_analyze" => {
            let path = arg_str(params, "path")?;
            let data = read_file(&path)?;
            let report = analyze_bytes(Some(&path), &data);
            tool_text(report.to_text())
        }
        "rv_dex_info" => {
            let path = arg_str(params, "path")?;
            let data = read_file(&path)?;
            let dex = DexFile::parse(&data)?;
            tool_text(format!(
                "{}\nversion={} file_size={} checksum={:08x}",
                dex.summary(),
                dex.header.version,
                dex.header.file_size,
                dex.header.checksum
            ))
        }
        "rv_dex_classes" => {
            let path = arg_str(params, "path")?;
            let mut limit = params
                .get("limit")
                .and_then(|v| v.as_i64())
                .unwrap_or(1000)
                .max(0) as usize;
            if limit == 0 {
                limit = usize::MAX;
            }
            let data = read_file(&path)?;
            let dex = DexFile::parse(&data)?;
            let mut lines: Vec<String> = dex
                .class_defs
                .iter()
                .take(limit)
                .filter_map(|d| dex.type_name(d.class_idx).ok().map(|s| s.to_string()))
                .collect();
            if dex.class_defs.len() > limit {
                lines.push(format!("... ({} more)", dex.class_defs.len() - limit));
            }
            tool_text(lines.join("\n"))
        }
        "rv_disassemble_class" => {
            let path = arg_str(params, "path")?;
            let class = arg_str(params, "class")?;
            let data = read_file(&path)?;
            let dex = DexFile::parse(&data)?;
            let idx = find_class(&dex, &class)?;
            tool_text(format_class_smali(&dex, idx)?)
        }
        "rv_decompile_class" => {
            let path = arg_str(params, "path")?;
            let class = arg_str(params, "class")?;
            let data = read_file(&path)?;
            let dex = DexFile::parse(&data)?;
            let idx = find_class(&dex, &class)?;
            tool_text(crate::decompiler::java_writer::decompile_class(&dex, idx)?)
        }
        "rv_verify_apk" => {
            let path = arg_str(params, "path")?;
            let data = read_file(&path)?;
            let report = verify_apk(&data)?;
            let mut s = String::new();
            match &report.v1 {
                Some(v1) => s.push_str(&format!(
                    "v1 (JAR): verified, {} entries, signer CN={}\n",
                    v1.entries_checked, v1.subject_cn
                )),
                None => s.push_str("v1 (JAR): not present\n"),
            }
            match &report.v2 {
                Some(v2) => s.push_str(&format!(
                    "v2 (APK Sig Block): verified, {} signer(s), algorithms {:?}\n",
                    v2.signers, v2.algorithms
                )),
                None => s.push_str("v2 (APK Sig Block): not present\n"),
            }
            match &report.v3 {
                Some(v3) => s.push_str(&format!(
                    "v3 (APK Sig Block): verified, {} signer(s), SDK {}..={}, algorithms {:?}\n",
                    v3.signers, v3.min_sdk, v3.max_sdk, v3.algorithms
                )),
                None => s.push_str("v3 (APK Sig Block): not present\n"),
            }
            tool_text(s)
        }
        "rv_axml_decode" => {
            let path = arg_str(params, "path")?;
            let data = read_file(&path)?;
            let doc = decode(&data)?;
            tool_text(doc.to_text())
        }
        "rv_resources" => {
            let path = arg_str(params, "path")?;
            let data = read_file(&path)?;
            let table = parse_arsc(&data)?;
            let mut s = format!("{}\n", table.summary());
            for pkg in &table.packages {
                s.push_str(&format!(
                    "package 0x{:x} {}: {} types, {} keys\n",
                    pkg.id,
                    pkg.name,
                    pkg.type_strings.len(),
                    pkg.key_strings.len()
                ));
            }
            tool_text(s)
        }
        other => return Err(RvError::invalid_argument(format!("unknown tool '{other}'"))),
    })
}

impl McpServer {
    pub fn new() -> Self {
        McpServer
    }

    /// Handle one JSON-RPC message; returns the response text, or
    /// None for notifications.
    pub fn handle_message(&self, text: &str) -> Option<String> {
        if text.trim().is_empty() {
            return None;
        }
        let req = match parse_request(text) {
            Ok(r) => r,
            Err(_) => {
                // distinguish parse errors from invalid requests
                if parse_json(text).is_err() {
                    return Some(error_response(None, PARSE_ERROR, "Parse error"));
                }
                return Some(error_response(
                    None,
                    crate::mcp::jsonrpc::INVALID_REQUEST,
                    "Invalid Request",
                ));
            }
        };
        let id = req.id.clone();
        let is_notification = id.is_none();
        let result: std::result::Result<Json, (i64, String)> = (|| match req.method.as_str() {
            "initialize" => Ok(Json::obj(vec![
                ("protocolVersion", Json::str(PROTOCOL_VERSION)),
                (
                    "capabilities",
                    Json::obj(vec![("tools", Json::obj(vec![]))]),
                ),
                (
                    "serverInfo",
                    Json::obj(vec![
                        ("name", Json::str(SERVER_NAME)),
                        ("version", Json::str(SERVER_VERSION)),
                    ]),
                ),
            ])),
            "ping" => Ok(Json::obj(vec![])),
            "tools/list" => Ok(tools_list()),
            "tools/call" => {
                let name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or((-32602i64, "tools/call requires a string 'name'".to_string()))?
                    .to_string();
                let arguments = req.params.get("arguments").cloned().unwrap_or(Json::Null);
                match call_tool(&name, &arguments) {
                    Ok(v) => Ok(v),
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("unknown tool") {
                            Err((INVALID_PARAMS, msg))
                        } else {
                            Ok(tool_error_text(msg))
                        }
                    }
                }
            }
            "notifications/initialized" | "notifications/cancelled" => Ok(Json::Null),
            other => Err((METHOD_NOT_FOUND, format!("Method not found: {other}"))),
        })();
        if is_notification {
            return None;
        }
        match result {
            Ok(v) => Some(success_response(id, v)),
            Err((code, msg)) => Some(error_response(id, code, &msg)),
        }
    }

    /// Serve newline-delimited JSON-RPC over the given reader/writer
    /// until EOF.
    pub fn serve<R: BufRead, W: Write>(&self, reader: R, writer: &mut W) -> Result<()> {
        for line in reader.lines() {
            let line = line?;
            if let Some(response) = self.handle_message(&line) {
                writer.write_all(response.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }
}

impl Default for McpServer {
    fn default() -> Self {
        McpServer::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::jsonrpc::parse_json;

    fn call(server: &McpServer, text: &str) -> Json {
        let resp = server.handle_message(text).expect("expected a response");
        parse_json(&resp).unwrap()
    }

    #[test]
    fn initialize_and_tools_list() {
        let s = McpServer::new();
        let v = call(
            &s,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        );
        assert_eq!(
            v.get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(|p| p.as_str()),
            Some(PROTOCOL_VERSION)
        );
        let v = call(&s, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        let tools = v
            .get("result")
            .and_then(|r| r.get("tools"))
            .cloned()
            .unwrap_or(Json::Null);
        if let Json::Array(items) = &tools {
            let names: Vec<String> = items
                .iter()
                .filter_map(|t| {
                    t.get("name")
                        .and_then(|n| n.as_str())
                        .map(|s| s.to_string())
                })
                .collect();
            assert!(names.contains(&"rv_analyze".to_string()), "{names:?}");
            assert!(
                names.contains(&"rv_decompile_class".to_string()),
                "{names:?}"
            );
            assert_eq!(names.len(), 8);
        } else {
            panic!("tools not an array");
        }
    }

    #[test]
    fn notifications_and_errors() {
        let s = McpServer::new();
        // notification: no response
        assert!(s
            .handle_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none());
        // parse error
        let v = call(&s, "this is not json");
        assert_eq!(
            v.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|c| c.as_i64()),
            Some(PARSE_ERROR)
        );
        // method not found
        let v = call(&s, r#"{"jsonrpc":"2.0","id":9,"method":"nope"}"#);
        assert_eq!(
            v.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|c| c.as_i64()),
            Some(METHOD_NOT_FOUND)
        );
        // unknown tool
        let v = call(
            &s,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope_tool","arguments":{}}}"#,
        );
        assert_eq!(
            v.get("error")
                .and_then(|e| e.get("code"))
                .and_then(|c| c.as_i64()),
            Some(INVALID_PARAMS)
        );
        // tool execution error surfaces as isError result, not RPC error
        let v = call(
            &s,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rv_analyze","arguments":{"path":"/definitely/not/here.bin"}}}"#,
        );
        let result = v.get("result").expect("result");
        assert_eq!(
            result
                .get("isError")
                .and_then(|b| if let Json::Bool(x) = b {
                    Some(*x)
                } else {
                    None
                }),
            Some(true)
        );
    }

    #[test]
    fn ndjson_roundtrip_via_serve() {
        let s = McpServer::new();
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n",
        );
        let mut out: Vec<u8> = Vec::new();
        s.serve(input.as_bytes(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.trim().split('\n').collect();
        assert_eq!(
            lines.len(),
            2,
            "notification must not produce output: {text:?}"
        );
        assert!(lines[0].contains("\"id\":1"));
        assert!(lines[1].contains("\"id\":2"));
    }
}
