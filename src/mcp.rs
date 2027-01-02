//! Stdio tools reach the same bounded reader and canonical response as the command.
use crate::{
    ArtifactSet, Code, ExamResult, Examination, Key, Refusal, SealedArtifact, capabilities,
    examine,
    frontend::{self, Options, Source},
    on_examination_stack, output,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    handler::server::{tool::ToolCallContext, wrapper::Parameters},
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, CustomRequest,
        CustomResult, ErrorCode, ServerCapabilities, ServerConfig,
    },
    schemars::{self, JsonSchema},
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path, sync::Arc};
mod stdio;

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub path: String,
    pub content: Option<String>,
    pub content_base64: Option<String>,
    pub sha256: Option<String>,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operation: String,
    pub entry: String,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub options: Options,
}

// rmcp sends deserialization errors as tool text. Keep the Request schema and
// parser, but never let Serde's rejected value or field name enter a frame.
#[derive(JsonSchema)]
#[schemars(transparent)]
struct ToolRequest(Request);

impl<'de> Deserialize<'de> for ToolRequest {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Request::deserialize(input).map(Self).map_err(|_invalid| {
            serde::de::Error::custom(
                "check critx_cert_evaluate arguments against the inputSchema in tools/list",
            )
        })
    }
}

struct Supplied(BTreeMap<String, Vec<u8>>);
impl Source for Supplied {
    fn read_file(&self, k: &str, max: u64) -> ExamResult<Option<frontend::InputFile>> {
        let b = self.0.get(k);
        if b.is_some_and(|b| b.len() as u64 > max) {
            return Err(Refusal::new(Code::Limit, Some(Key::parse(k)?), "/body"));
        }
        Ok(b.cloned().map(Into::into))
    }
}
#[must_use]
pub fn evaluate(r: Request, root: Option<&Path>) -> (u8, Vec<u8>) {
    let Ok(root) = root.map(frontend::Root::open).transpose() else {
        return frontend::response(Err(examine::invalid("/root")));
    };
    evaluate_root(r, root.as_ref(), true)
}
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: provider messages are not part of the record."
)]
fn evaluate_root(r: Request, root: Option<&frontend::Root>, present: bool) -> (u8, Vec<u8>) {
    let result = (|| {
        let purpose = serde_json::from_value(Value::String(r.operation))
            .map_err(|_| examine::invalid("/operation"))?;
        if r.artifacts.is_empty()
            && let Some(root) = root
        {
            return frontend::evaluate(Some(root), purpose, &r.entry, &r.options);
        }
        let mut files = BTreeMap::new();
        let mut total = 0usize;
        for a in r.artifacts {
            let key = Key::parse(&a.path)?;
            if a.content_base64
                .as_ref()
                .is_some_and(|s| s.len() > 6 * 1024 * 1024)
            {
                return Err(Refusal::new(Code::Limit, Some(key), "/artifacts"));
            }
            let bytes = match (a.content, a.content_base64) {
                (Some(s), None) => s.into_bytes(),
                (None, Some(s)) => STANDARD
                    .decode(s)
                    .map_err(|_| examine::invalid("/content_base64"))?,
                _ => return Err(examine::invalid("/content")),
            };
            total = total.saturating_add(bytes.len());
            if files.len() >= 65536 || total > 64 * 1024 * 1024 || bytes.len() > 4 * 1024 * 1024 {
                return Err(Refusal::new(Code::Limit, Some(key), "/artifacts"));
            }
            if a.sha256.as_deref().is_some_and(|d| {
                d.strip_prefix("sha256:").unwrap_or(d) != critx_wire::sha256_hex(&bytes).as_str()
            }) {
                return Err(Refusal::new(Code::BindingMismatch, Some(key), "/sha256"));
            }
            if files.insert(a.path, bytes).is_some() {
                return Err(examine::invalid("/artifacts"));
            }
        }
        let sealed: Vec<_> = files
            .iter()
            .map(|(key, bytes)| SealedArtifact { key, bytes })
            .collect();
        ArtifactSet::new(&sealed, critx_wire::ArtifactLimits::default())?;
        frontend::evaluate(Some(&Supplied(files)), purpose, &r.entry, &r.options)
    })();
    let pair = if present {
        frontend::present(result, r.options.format.as_deref())
    } else {
        frontend::response(result)
    };
    if pair.1.len() > 64 * 1024 * 1024 {
        frontend::response(Err(Refusal::new(Code::Limit, None, "/output")))
    } else {
        pair
    }
}
#[expect(
    clippy::expect_used,
    reason = "J-FALSE-POSITIVE: both internal response paths supply serialized UTF-8 JSON."
)]
fn project((code, b): (u8, Vec<u8>)) -> CallToolResult {
    let value: Value = serde_json::from_slice(&b).expect("canonical JSON");
    let mut r = if code == 2 {
        CallToolResult::structured_error(value)
    } else {
        CallToolResult::structured(value)
    };
    r.content = vec![ContentBlock::text(
        String::from_utf8(b).expect("canonical JSON"),
    )];
    r
}
#[derive(Clone, Debug)]
pub struct CertMcp {
    root: Option<Arc<frontend::Root>>,
    slots: Arc<tokio::sync::Semaphore>,
}
#[tool_router]
impl CertMcp {
    #[tool(
        name = "critx_cert_evaluate",
        description = "Examine supplied original bytes. One critx.examination/1; no producer or authority.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    #[expect(
        clippy::expect_used,
        reason = "J-FALSE-POSITIVE: project wraps a canonical examination and present returns UTF-8."
    )]
    async fn evaluate(
        &self,
        Parameters(ToolRequest(r)): Parameters<ToolRequest>,
    ) -> CallToolResult {
        let root = self.root.clone();
        let format = r.options.format.clone();
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            return project(frontend::response(Err(Refusal::new(
                Code::Limit,
                None,
                "/concurrency",
            ))));
        };
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            on_examination_stack(|| evaluate_root(r, root.as_deref(), false))
        })
        .await;
        let mut projected =
            project(result.ok().and_then(Result::ok).unwrap_or_else(|| {
                frontend::response(Err(Refusal::new(Code::Limit, None, "/stack")))
            }));
        if !projected.is_error.unwrap_or(false)
            && matches!(format.as_deref(), Some("text" | "junit"))
        {
            let e: Examination = serde_json::from_value(
                projected
                    .structured_content
                    .clone()
                    .expect("project stores the examination as structured content"),
            )
            .expect("examination");
            let (code, b) = frontend::present(Ok(e), format.as_deref());
            if code == 2 || b.len() > 64 * 1024 * 1024 {
                return project(frontend::response(Err(Refusal::new(
                    Code::Limit,
                    None,
                    "/output",
                ))));
            }
            projected.content = vec![ContentBlock::text(
                String::from_utf8(b).expect("present returns UTF-8 text or XML"),
            )];
        }
        projected
    }
    #[tool(
        name = "critx_cert_capabilities",
        description = "List read-only purposes, readers and limits, including ADD graph and citation limits."
    )]
    #[expect(
        clippy::expect_used,
        reason = "J-FALSE-POSITIVE: the built-in capability value is always representable in JSON."
    )]
    #[expect(
        clippy::unused_self,
        reason = "J-INTERFACE: the MCP tool router registers instance methods."
    )]
    fn capabilities(&self) -> CallToolResult {
        project((
            0,
            critx_wire::canonical_json_bytes(&capabilities::record()).expect("capabilities"),
        ))
    }
}
#[expect(
    clippy::unused_async_trait_impl,
    reason = "J-INTERFACE: the MCP handler macro implements asynchronous dispatch."
)]
#[tool_handler]
impl ServerHandler for CertMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            rmcp::model::Implementation::new("critx-cert", env!("CARGO_PKG_VERSION")),
        )
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let call = ToolCallContext::new(self, request, context);
        Self::tool_router().call(call).await.map_err(|mut error| {
            if error.code == ErrorCode::INVALID_PARAMS {
                error.message =
                    "Invalid tools/call parameters; check the name and inputSchema in tools/list"
                        .into();
            }
            error
        })
    }

    async fn on_custom_request(
        &self,
        _request: CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        Err(ErrorData::new(
            ErrorCode::METHOD_NOT_FOUND,
            "Unsupported MCP method; use tools/list to find CERT tools",
            None,
        ))
    }
}

#[must_use]
pub fn run_stdio(args: &[std::ffi::OsString]) -> u8 {
    const PROGRAM: &str = "critx-cert-mcp";
    const HELP: &[u8] = b"Usage: critx-cert-mcp [--root DIRECTORY]\n\
        Serve read-only CERT tools over MCP stdio. Supply inline artifacts or select an absolute directory for rooted requests.\n";
    let root = match args {
        [] => None,
        [flag] if flag == "--help" || flag == "-h" => return output::deliver(PROGRAM, 0, HELP),
        [flag] if flag == "--version" || flag == "-V" => {
            return output::deliver(
                PROGRAM,
                0,
                concat!("critx-cert-mcp ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
            );
        }
        [flag, root] if flag == "--root" => {
            let path = Path::new(root);
            if !path.is_absolute() {
                return output::error(
                    PROGRAM,
                    "--root requires an absolute directory; omit it for inline artifacts",
                );
            }
            match frontend::Root::open(path) {
                Ok(dir) => Some(Arc::new(dir)),
                Err(e) => {
                    return output::error(
                        PROGRAM,
                        format_args!(
                            "cannot open --root ({}); check the directory and access permissions",
                            e.kind()
                        ),
                    );
                }
            }
        }
        _ => {
            return output::error(
                PROGRAM,
                "invalid startup arguments; use --root DIRECTORY or omit it for inline artifacts (see --help)",
            );
        }
    };
    let server = CertMcp {
        root,
        slots: Arc::new(tokio::sync::Semaphore::new(2)),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            return output::error(
                PROGRAM,
                format_args!(
                    "cannot start MCP runtime ({}); check available system resources",
                    e.kind()
                ),
            );
        }
    };
    match rt.block_on(stdio::serve(server)) {
        Ok(()) => 0,
        Err(message) => {
            // Tokio's blocking stdin read cannot be cancelled if the host is still connected.
            rt.shutdown_background();
            output::error(PROGRAM, message)
        }
    }
}
