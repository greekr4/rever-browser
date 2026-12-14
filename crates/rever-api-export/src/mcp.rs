//! The MCP face of a bundle: one tool per endpoint and one resource, `api://map`,
//! served by the official Rust SDK over stdin and stdout. A tool that fails answers `isError`, which the model
//! reads and can act on. Only the name of a tool the server does not have is a
//! protocol error.

use std::future::Future;
use std::sync::Arc;

use rmcp::service::QuitReason;
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        ListResourcesResult, ListToolsResult, PaginatedRequestParams, ReadResourceRequestParams,
        ReadResourceResponse, ReadResourceResult, Resource, ResourceContents, ServerCapabilities,
        ServerConfig, Tool, ToolAnnotations,
    },
    service::{MaybeSendFuture, RequestContext, ServerInitializeError},
    transport::IntoTransport,
};

use rever_cli_spec::cli_spec::describe_cli;

use crate::bundle::{ApiBundle, ToolSpec};
use crate::call::{Credentials, Runner, Transport, flags_for};
use crate::folder::cli_data;

/// The one resource: the whole API as Markdown, which an agent reads once.
pub const MAP_URI: &str = "api://map";
const MARKDOWN: &str = "text/markdown";

/// The bundle as an MCP server.
pub struct ApiServer {
    runner: Arc<Runner>,
    tools: Vec<ToolSpec>,
    /// The version the server names itself with: the rever that serves it.
    version: String,
}

impl ApiServer {
    /// A server of the endpoints selected by [`ApiBundle::tools`].
    pub fn new(bundle: ApiBundle, credentials: Credentials, transport: Arc<dyn Transport>) -> Self {
        Self::with_runner(Runner::new(bundle, credentials, transport))
    }

    /// A server of one runner, made as its caller needs it.
    pub fn with_runner(runner: Runner) -> Self {
        let runner = Arc::new(runner);
        let tools = runner.bundle().tools();
        Self {
            runner,
            tools,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    /// The server named with `version`, the version of the rever binary that runs it
    /// (this crate is not versioned).
    #[must_use]
    pub fn with_version(mut self, version: &str) -> Self {
        version.clone_into(&mut self.version);
        self
    }

    /// The tools the server lists, in bundle order.
    pub fn tools(&self) -> &[ToolSpec] {
        &self.tools
    }
}

impl ServerHandler for ApiServer {
    fn get_info(&self) -> ServerConfig {
        let bundle = self.runner.bundle();
        let writes = if bundle.writes {
            "A tool of a write endpoint changes the site."
        } else {
            "A tool of a write endpoint answers that writes are off, because the bundle does not set \"writes\": true."
        };
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_resources()
                .enable_tools()
                .build(),
        )
            .with_server_info(Implementation::new("rever-api", self.version.clone()))
            .with_instructions(format!(
                "Every tool calls one endpoint of {} and answers with the HTTP status and the body. {writes} The resource {MAP_URI} lists every endpoint.",
                bundle.title
            ))
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, McpError>> + MaybeSendFuture + '_ {
        std::future::ready(Ok(ListToolsResult::with_all_items(
            self.tools.iter().map(tool).collect(),
        )))
    }

    fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListResourcesResult, McpError>> + MaybeSendFuture + '_ {
        let bundle = self.runner.bundle();
        std::future::ready(Ok(ListResourcesResult::with_all_items(vec![
            Resource::new(MAP_URI, "map")
                .with_title(format!("API map of {}", bundle.title))
                .with_description("Every endpoint of the API with its request, effect and flags.")
                .with_mime_type(MARKDOWN),
        ])))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        if request.uri != MAP_URI {
            return Err(McpError::resource_not_found(
                format!("Unknown resource: {}", request.uri),
                None,
            ));
        }
        Ok(ReadResourceResult::new(vec![
            ResourceContents::text(map(self.runner.bundle()), MAP_URI).with_mime_type(MARKDOWN),
        ])
        .into())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        // A tool the server does not have is a protocol error. Calling again
        // with other arguments cannot fix that.
        let Some(tool) = self.tools.iter().find(|tool| tool.name == request.name) else {
            return Err(McpError::invalid_params(
                format!("Unknown tool: {}", request.name),
                None,
            ));
        };
        let endpoint = &self.runner.bundle().endpoints[tool.endpoint];
        let called = match request
            .arguments
            .as_ref()
            .map(|args| flags_for(args, Some(endpoint)))
            .transpose()
        {
            Err(error) => Err(error),
            Ok(arguments) => {
                self.runner
                    .call(endpoint, &arguments.unwrap_or_default())
                    .await
            }
        };
        Ok(match called {
            Ok(answer) => CallToolResult::success(vec![ContentBlock::text(answer)]).into(),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(error.to_string())]).into(),
        })
    }
}

/// `api://map`: every command of the bundle as `describe` lists it, and what a model
/// wrote about the endpoints that have a summary.
pub fn map(bundle: &ApiBundle) -> String {
    let mut text = format!(
        "# API map of {}\n\n{}. {} endpoint(s). Writes are {}.\n\n```\n{}\n```\n",
        bundle.title,
        bundle.base_url,
        bundle.endpoints.len(),
        if bundle.writes { "on" } else { "off" },
        describe_cli(&cli_data(bundle), None),
    );
    let summaries: Vec<String> = bundle
        .endpoints
        .iter()
        .filter_map(|endpoint| {
            let summary = endpoint.summary.as_ref()?;
            Some(format!(
                "- `{}`: {}",
                endpoint.command.name,
                one_line(&summary.purpose)
            ))
        })
        .collect();
    if !summaries.is_empty() {
        text.push_str(&format!("\n## What they do\n\n{}\n", summaries.join("\n")));
    }
    text
}

/// Model-written text on one line, so it cannot open a section of its own.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A tool as `tools/list` shows it.
fn tool(spec: &ToolSpec) -> Tool {
    // The server cannot prove that a write only adds, so a tool that is not a
    // read is marked destructive.
    let mut annotations = ToolAnnotations::default();
    annotations.read_only_hint = spec.read_only.then_some(true);
    annotations.destructive_hint = (!spec.read_only).then_some(true);
    annotations.open_world_hint = Some(true);
    Tool::new(
        spec.name.clone(),
        spec.description.clone(),
        spec.input_schema.as_object().cloned().unwrap_or_default(),
    )
    .with_annotations(annotations)
}

/// Why the server did not start, or stopped without the client closing it.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error(transparent)]
    Start(#[from] Box<ServerInitializeError>),
    #[error("the server task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

impl ServeError {
    /// The client closed the connection before it said which protocol it speaks.
    /// Nothing failed on this side.
    pub fn closed_before_start(&self) -> bool {
        matches!(
            self,
            Self::Start(error) if matches!(error.as_ref(), ServerInitializeError::ConnectionClosed(_))
        )
    }
}

/// Serves `server` on `transport` until the client closes it.
pub async fn serve<T, E, A>(server: ApiServer, transport: T) -> Result<QuitReason, ServeError>
where
    T: IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    let running = server.serve(transport).await.map_err(Box::new)?;
    Ok(running.waiting().await?)
}

#[cfg(test)]
mod tests {
    use rmcp::model::{ClientCapabilities, ClientConfig, ErrorCode, ProtocolVersion};
    use rmcp::service::{ClientLifecycleMode, RunningService};
    use rmcp::{ClientHandler, ClientServiceExt, RoleClient, ServiceError, service::QuitReason};
    use serde_json::json;
    use tokio::io::duplex;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::call::Reply;
    use crate::test_support::{Fake, bundle as fixture, ok};

    type Client = RunningService<RoleClient, ()>;
    type Serving = JoinHandle<Result<QuitReason, ServeError>>;

    /// The server of `bundle` on one end of an in-memory pipe, and what it answers.
    fn serving(bundle: ApiBundle, reply: Reply) -> (tokio::io::DuplexStream, Serving, Arc<Fake>) {
        let (client_side, server_side) = duplex(64 * 1024);
        let fake = Arc::new(Fake::answering(reply));
        let server = tokio::spawn(serve(
            ApiServer::new(bundle, Credentials::None, fake.clone()),
            server_side,
        ));
        (client_side, server, fake)
    }

    /// The server of the fixture with a client on the legacy `initialize` handshake.
    async fn connected(reply: Reply) -> (Client, Serving, Arc<Fake>) {
        let (client_side, server, fake) = serving(fixture(), reply);
        let client = ().serve(client_side).await.expect("the client starts");
        (client, server, fake)
    }

    async fn finish(client: Client, server: Serving) {
        client.cancel().await.expect("the client closes");
        assert!(matches!(
            server.await.expect("the server task"),
            Ok(QuitReason::Closed)
        ));
    }

    fn text(result: &CallToolResult) -> String {
        result
            .content
            .iter()
            .map(|block| match block {
                ContentBlock::Text(text) => text.text.as_str(),
                other => panic!("not text: {other:?}"),
            })
            .collect()
    }

    #[tokio::test]
    async fn tools_list_shows_every_tool_with_its_schema_and_annotations() {
        let (client, server, _) = connected(ok("")).await;
        let listed = client.list_tools(None).await.expect("lists the tools");
        let names: Vec<&str> = listed.tools.iter().map(|tool| tool.name.as_ref()).collect();
        assert_eq!(names, ["get-api-product-id0", "post-api-items"]);

        let (read, write) = (&listed.tools[0], &listed.tools[1]);
        assert_eq!(read.input_schema["required"], json!(["id0"]));
        assert_eq!(
            (
                read.annotations.as_ref().and_then(|a| a.read_only_hint),
                read.annotations.as_ref().and_then(|a| a.destructive_hint),
                write.annotations.as_ref().and_then(|a| a.read_only_hint),
                write.annotations.as_ref().and_then(|a| a.destructive_hint),
            ),
            (Some(true), None, None, Some(true))
        );
        assert_eq!(
            read.description.as_deref(),
            Some(
                "Fetches one product by id. Every request carries a sig query. Read. GET /api/product/{id0}."
            )
        );
        finish(client, server).await;
    }

    #[tokio::test]
    async fn resources_list_shows_the_map() {
        let (client, server, _) = connected(ok("")).await;
        let listed = client
            .list_resources(None)
            .await
            .expect("lists the resources");
        let uris: Vec<(&str, Option<&str>)> = listed
            .resources
            .iter()
            .map(|resource| (resource.uri.as_str(), resource.mime_type.as_deref()))
            .collect();
        assert_eq!(uris, [(MAP_URI, Some(MARKDOWN))]);
        finish(client, server).await;
    }

    #[tokio::test]
    async fn the_map_lists_every_endpoint_as_markdown() {
        let (client, server, _) = connected(ok("")).await;
        let read = client
            .read_resource(ReadResourceRequestParams::new(MAP_URI))
            .await
            .expect("reads the map");
        let text = match read.contents.first() {
            Some(ResourceContents::TextResourceContents { text, .. }) => text.clone(),
            other => panic!("not text: {other:?}"),
        };
        for line in [
            "# API map of",
            "get-api-product-id0",
            "post-api-items",
            "Writes are off.",
        ] {
            assert!(text.contains(line), "{line} is missing from:\n{text}");
        }
        finish(client, server).await;
    }

    #[tokio::test]
    async fn an_unknown_resource_is_a_protocol_error() {
        let (client, server, _) = connected(ok("")).await;
        let error = client
            .read_resource(ReadResourceRequestParams::new("api://other"))
            .await
            .expect_err("refused");
        assert!(error.to_string().contains("Unknown resource"), "{error}");
        finish(client, server).await;
    }

    #[test]
    fn the_map_keeps_a_summary_on_one_line() {
        let mut bundle = fixture();
        bundle.endpoints[1].summary = Some(crate::bundle::Summary {
            purpose: "Adds\n# an item".to_owned(),
            detail: String::new(),
        });
        assert!(map(&bundle).contains("- `post-api-items`: Adds # an item"));
    }

    #[tokio::test]
    async fn a_read_tool_answers_the_status_and_the_body() {
        let (client, server, fake) = connected(ok(r#"{"id":7}"#)).await;
        let arguments = json!({ "id0": "7", "sig": "abc" });
        let result = client
            .call_tool(
                CallToolRequestParams::new("get-api-product-id0")
                    .with_arguments(arguments.as_object().expect("an object").clone()),
            )
            .await
            .expect("the call is answered");
        assert_eq!(
            (result.is_error, text(&result).as_str()),
            (Some(false), "HTTP 200\n{\"id\":7}")
        );
        assert_eq!(
            fake.sent()[0].url,
            "https://api.shop.test/api/product/7?sig=abc"
        );
        finish(client, server).await;
    }

    #[tokio::test]
    async fn a_numbered_file_path_goes_from_the_capture_to_the_call_url() {
        use rever_cli_spec::cli_spec::{CapturedCall, Record};
        use rever_cli_spec::shelf::Shelf;
        let mut shelf = Shelf::default();
        shelf.ingest(
            &[CapturedCall {
                request_id: "1".to_owned(),
                method: "GET".to_owned(),
                url: "https://a.test/records/12.bin".to_owned(),
                resource_type: Some("Fetch".to_owned()),
                status: Some(200),
                ..CapturedCall::default()
            }],
            1000,
        );
        let bundle = ApiBundle::from_site(&shelf.sites()[0], &Record::new());
        let name = bundle.endpoints[0].command.name.clone();
        assert_eq!(bundle.endpoints[0].command.path, "/records/{id0}.bin");
        let (client_side, server, fake) = serving(bundle, ok("x"));
        let client = ().serve(client_side).await.expect("the client starts");
        let result = client
            .call_tool(
                CallToolRequestParams::new(name).with_arguments(
                    json!({ "id0": "7" })
                        .as_object()
                        .expect("an object")
                        .clone(),
                ),
            )
            .await
            .expect("the call is answered");
        assert_eq!(result.is_error, Some(false), "{}", text(&result));
        assert_eq!(fake.sent()[0].url, "https://a.test/records/7.bin");
        finish(client, server).await;
    }

    #[tokio::test]
    async fn a_captured_xhr_mark_goes_out_on_the_call_without_an_argument() {
        use rever_cli_spec::cli_spec::{CapturedCall, Record};
        use rever_cli_spec::shelf::Shelf;
        let mut shelf = Shelf::default();
        let read = |id: &str, value: Option<&str>| CapturedCall {
            request_id: id.to_owned(),
            method: "GET".to_owned(),
            url: format!("https://a.test/{id}"),
            resource_type: Some("Fetch".to_owned()),
            status: Some(200),
            request_headers: value
                .map(|value| [("X-Requested-With".to_owned(), value.to_owned())].into()),
            ..CapturedCall::default()
        };
        shelf.ingest(
            &[read("mark", Some("XMLHttpRequest")), read("plain", None)],
            1000,
        );
        let bundle = ApiBundle::from_site(&shelf.sites()[0], &Record::new());
        let names: Vec<String> = bundle
            .endpoints
            .iter()
            .map(|endpoint| endpoint.command.name.clone())
            .collect();
        // Through the bundle file, as `rever mcp serve` reads it.
        let encoded = serde_json::to_string(&bundle).expect("bundle");
        let bundle = ApiBundle::from_json(&encoded).expect("loads");
        let (client_side, server, fake) = serving(bundle, ok("x"));
        let client = ().serve(client_side).await.expect("the client starts");
        for name in &names {
            let result = client
                .call_tool(CallToolRequestParams::new(name.clone()))
                .await
                .expect("the call is answered");
            assert_eq!(result.is_error, Some(false), "{}", text(&result));
        }
        let sent = fake.sent();
        let mark = |url: &str| {
            sent.iter()
                .find(|request| request.url == url)
                .expect("sent")
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("x-requested-with"))
                .map(|(_, value)| value.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(mark("https://a.test/mark"), ["XMLHttpRequest"]);
        assert!(mark("https://a.test/plain").is_empty());
        finish(client, server).await;
    }

    #[tokio::test]
    async fn a_write_tool_answers_that_writes_are_off() {
        let (client, server, fake) = connected(ok("")).await;
        let result = client
            .call_tool(CallToolRequestParams::new("post-api-items"))
            .await
            .expect("the call is answered");
        assert_eq!(
            (result.is_error, text(&result).as_str()),
            (
                Some(true),
                "writes disabled for this CLI. Set \"writes\": true in the bundle to allow it."
            )
        );
        assert!(fake.sent().is_empty());
        finish(client, server).await;
    }

    #[tokio::test]
    async fn a_missing_path_flag_is_a_tool_error() {
        let (client, server, _) = connected(ok("")).await;
        let result = client
            .call_tool(CallToolRequestParams::new("get-api-product-id0"))
            .await
            .expect("the call is answered");
        assert_eq!(
            (result.is_error, text(&result).as_str()),
            (Some(true), "missing id0")
        );
        finish(client, server).await;
    }

    #[test]
    fn the_server_names_itself_with_the_version_of_its_rever() {
        let server = ApiServer::new(fixture(), Credentials::None, Arc::new(Fake::default()))
            .with_version("0.3.2");
        assert_eq!(server.get_info().server_info.version, "0.3.2");
    }

    #[tokio::test]
    async fn a_client_that_closes_before_it_speaks_is_not_a_failure_of_the_server() {
        let (client_side, server_side) = duplex(1024);
        drop(client_side);
        let error = serve(
            ApiServer::new(fixture(), Credentials::None, Arc::new(Fake::default())),
            server_side,
        )
        .await
        .expect_err("the server does not start");
        assert!(error.closed_before_start(), "{error}");
    }

    #[tokio::test]
    async fn an_unknown_tool_is_a_protocol_error() {
        let (client, server, _) = connected(ok("")).await;
        let error = client
            .call_tool(CallToolRequestParams::new("nope"))
            .await
            .expect_err("no such tool");
        let ServiceError::McpError(error) = &error else {
            panic!("{error:?}");
        };
        assert_eq!(
            (error.code, error.message.as_ref()),
            (ErrorCode::INVALID_PARAMS, "Unknown tool: nope")
        );
        finish(client, server).await;
    }

    #[tokio::test]
    async fn a_client_of_the_2026_07_28_protocol_needs_no_handshake() {
        let (client_side, server, _) = serving(fixture(), ok("{}"));
        #[derive(Clone, Default)]
        struct Stateless;
        impl ClientHandler for Stateless {}
        let client = Stateless
            .serve_with_lifecycle(
                client_side,
                ClientLifecycleMode::Discover {
                    preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                },
            )
            .await
            .expect("the client starts");
        let agreed = client.peer_info().map(|info| info.protocol_version.clone());
        assert_eq!(agreed, Some(ProtocolVersion::V_2026_07_28));
        assert_eq!(client.list_tools(None).await.expect("lists").tools.len(), 2);
        client.cancel().await.expect("the client closes");
        assert!(matches!(
            server.await.expect("the server task"),
            Ok(QuitReason::Closed)
        ));
    }

    #[tokio::test]
    async fn a_client_from_before_the_stateless_protocol_is_served() {
        let (client_side, server, _) = serving(fixture(), ok("{}"));
        /// A client of the 2025-06-18 protocol, which has no `server/discover`.
        #[derive(Clone, Default)]
        struct OldClient;
        impl ClientHandler for OldClient {
            fn get_info(&self) -> ClientConfig {
                ClientConfig::new(
                    ClientCapabilities::default(),
                    Implementation::new("old-client", "1.0"),
                )
                .with_protocol_version(ProtocolVersion::V_2025_06_18)
            }
        }
        let client = OldClient
            .serve(client_side)
            .await
            .expect("the client starts");
        let agreed = client.peer_info().map(|info| info.protocol_version.clone());
        assert_eq!(agreed, Some(ProtocolVersion::V_2025_06_18));
        assert_eq!(client.list_tools(None).await.expect("lists").tools.len(), 2);
        client.cancel().await.expect("the client closes");
        assert!(matches!(
            server.await.expect("the server task"),
            Ok(QuitReason::Closed)
        ));
    }
}
