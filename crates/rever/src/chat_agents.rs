//! Port of `src/main/agent-router.ts` and the part of `agent-probe.ts` the model picker
//! shows: which kind of session runs which agent, which agents can run on this
//! machine, and the picker's host.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use gpui::{App, Task};
use rever_agent::acp_detect::{AgentProbe, detect_agents};
use rever_agent::claude_cli::ClaudeCliFinder;
use rever_agent::grok_login::{TokenResponse, read_grok_login_file, resolve_grok_credential};
use rever_control_server::ToolProfileState;
use rever_ui_chat::model_catalog::{LiveModel, ModelCatalogStore};
use rever_ui_chat::model_picker::{AgentHealth, AgentHealthStatus, KeyProvider, ModelPickerHost};
use rever_ui_state::constants::{ACP_AGENTS, AcpAgentDef, AcpAgentId};

use crate::agent::{AgentSession, ChatAgent};
use crate::agent_acp::AcpSession;
use crate::agent_api::{ApiConfig, ApiSession};
use crate::api_keys::{ApiProvider, api_key, set_api_key};

/// The agent with this id, as the picker and the storage name it.
pub fn agent_by_id(id: &str) -> Option<AcpAgentId> {
    ACP_AGENTS
        .iter()
        .map(|agent| agent.id)
        .find(|agent| agent.as_str() == id)
}

/// The agent's row of [`ACP_AGENTS`].
fn def(agent: AcpAgentId) -> &'static AcpAgentDef {
    ACP_AGENTS
        .iter()
        .find(|def| def.id == agent)
        .expect("ACP_AGENTS has a row for every agent id")
}

/// Where `command` is installed, looked up the way the picker's probe does.
fn binary_path(command: &str) -> Option<String> {
    let probe = AgentProbe {
        command: command.to_owned(),
        fallback_bins: None,
    };
    detect_agents(&[probe]).into_iter().next()?.resolved_path
}

/// An ACP CLI's argv after the binary, the model to set over ACP once the session
/// exists, and any environment on top of `def.env`. OMP takes the model at launch as
/// `--model`; Codex takes it as a `CODEX_CONFIG` session-config override; the rest set
/// it over ACP. `default` keeps the CLI's own model.
fn acp_launch(
    def: &AcpAgentDef,
    model: Option<&str>,
) -> (Vec<String>, Option<String>, Vec<(&'static str, String)>) {
    let model = model.filter(|model| *model != "default");
    let mut args: Vec<String> = def.args.iter().map(|arg| (*arg).to_owned()).collect();
    match (def.id, model) {
        (AcpAgentId::Omp, Some(model)) => {
            args.extend(["--model".to_owned(), model.to_owned()]);
            (args, None, Vec::new())
        }
        // codex-acp applies the Codex session config from `CODEX_CONFIG`, so the chosen
        // model rides in there as the bare id the picker stores. Its `session/set_model`
        // wants `modelId[effort]` and errors on a bare id, and it ignores a `-c model=`
        // arg, so without this the session keeps the ~/.codex/config.toml default.
        (AcpAgentId::Codex, Some(model)) => {
            let config = serde_json::json!({ "model": model }).to_string();
            (args, None, vec![("CODEX_CONFIG", config)])
        }
        (_, model) => (args, model.map(str::to_owned), Vec::new()),
    }
}

/// The xAI credential: a `grok login` subscription first, else the saved API key.
fn grok_key() -> Option<String> {
    let saved = api_key(ApiProvider::Grok);
    let refresh = |request: &rever_agent::grok_login::GrokRefreshRequest| {
        let response = reqwest::blocking::Client::new()
            .post(&request.url)
            .header(
                "Content-Type",
                rever_agent::grok_login::GrokRefreshRequest::CONTENT_TYPE,
            )
            .body(request.body.clone())
            .send()
            .ok()?;
        let body = serde_json::from_str::<serde_json::Value>(&response.text().ok()?).ok()?;
        Some(TokenResponse::from_value(&body))
    };
    Some(resolve_grok_credential(saved.as_deref(), refresh)?.token)
}

/// Start a session with `agent`. `model` is the picker's choice, `None` for the
/// agent's own default; `mcp` is the app's MCP server as (url, Authorization header).
pub fn spawn_agent(
    agent: AcpAgentId,
    model: Option<&str>,
    cwd: &Path,
    mcp: Option<(&str, &str)>,
    profile: Option<Arc<ToolProfileState>>,
    wake: impl Fn() + Send + Sync + 'static,
) -> Result<Box<dyn ChatAgent>, String> {
    let (config, key): (ApiConfig, fn() -> Option<String>) = match agent {
        AcpAgentId::ClaudeCode => {
            // `default` is the picker's name for "whatever the CLI is set to".
            let model = model.filter(|model| *model != "default");
            return Ok(Box::new(AgentSession::spawn(cwd, mcp, model, wake)?));
        }
        AcpAgentId::Codex
        | AcpAgentId::Opencode
        | AcpAgentId::Kimi
        | AcpAgentId::Cursor
        | AcpAgentId::Copilot
        | AcpAgentId::Hermes
        | AcpAgentId::Omp
        | AcpAgentId::Antigravity
        | AcpAgentId::GrokCli => {
            let def = def(agent);
            let command = binary_path(def.command).unwrap_or_else(|| def.command.to_owned());
            let (args, acp_model, extra_env) = acp_launch(def, model);
            let mut env: Vec<(&str, &str)> = def.env.to_vec();
            env.extend(extra_env.iter().map(|(key, value)| (*key, value.as_str())));
            return Ok(Box::new(AcpSession::spawn(
                &command,
                &args,
                &env,
                cwd,
                acp_model.as_deref(),
                wake,
            )?));
        }
        AcpAgentId::Anthropic => (ApiConfig::ANTHROPIC, || api_key(ApiProvider::Anthropic)),
        AcpAgentId::Openai => (ApiConfig::OPENAI, || api_key(ApiProvider::Openai)),
        AcpAgentId::Glm => (ApiConfig::GLM, || api_key(ApiProvider::Glm)),
        AcpAgentId::Deepseek => (ApiConfig::DEEPSEEK, || api_key(ApiProvider::Deepseek)),
        AcpAgentId::Grok => (ApiConfig::GROK, grok_key),
    };
    Ok(Box::new(ApiSession::new(
        config, model, key, mcp, profile, wake,
    )))
}

/// The env that points a Claude Code CLI at Z.ai's Anthropic endpoint, the way a Coding
/// Plan key is meant to be used. `model` is the picker's GLM model; `default` and `None`
/// mean GLM's own default. Every Claude alias, the background one too, maps to it, and
/// the user's Anthropic key is blanked so it is never sent to Z.ai.
pub fn glm_cli_env(key: &str, model: Option<&str>) -> Vec<(&'static str, String)> {
    let model = model
        .filter(|model| *model != "default")
        .unwrap_or(ApiConfig::GLM.default_model);
    vec![
        (
            "ANTHROPIC_BASE_URL",
            "https://api.z.ai/api/anthropic".to_owned(),
        ),
        ("ANTHROPIC_AUTH_TOKEN", key.to_owned()),
        ("ANTHROPIC_API_KEY", String::new()),
        ("ANTHROPIC_MODEL", model.to_owned()),
        ("ANTHROPIC_DEFAULT_OPUS_MODEL", model.to_owned()),
        ("ANTHROPIC_DEFAULT_SONNET_MODEL", model.to_owned()),
        ("ANTHROPIC_DEFAULT_HAIKU_MODEL", model.to_owned()),
    ]
}

/// What stands between this machine and an agent. A missing piece is found by looking
/// for it (a binary, a login file, a key), not by starting the agent.
// shortcut: presence only, so a broken install or a mistyped key reads "ready" until
// the first turn fails; upgrade to the Electron probe's handshake and authenticated GET
// when that shows up as a problem.
fn status(agent: AcpAgentId) -> (AgentHealthStatus, Option<String>) {
    let keyed = |provider| match api_key(provider) {
        Some(_) => (AgentHealthStatus::Ready, None),
        None => (AgentHealthStatus::NeedsKey, None),
    };
    match agent {
        AcpAgentId::Anthropic => keyed(ApiProvider::Anthropic),
        AcpAgentId::Openai => keyed(ApiProvider::Openai),
        AcpAgentId::Glm => keyed(ApiProvider::Glm),
        AcpAgentId::Deepseek => keyed(ApiProvider::Deepseek),
        AcpAgentId::Grok if read_grok_login_file().logged_in => (AgentHealthStatus::Ready, None),
        AcpAgentId::Grok => keyed(ApiProvider::Grok),
        AcpAgentId::ClaudeCode => match ClaudeCliFinder::new().find() {
            Some(path) => (AgentHealthStatus::Ready, Some(path.to_owned())),
            None => (AgentHealthStatus::NotInstalled, None),
        },
        AcpAgentId::Codex => match binary_path(def(agent).command) {
            None => (AgentHealthStatus::NotInstalled, None),
            Some(path) => {
                let signed_in = std::env::home_dir()
                    .is_some_and(|home| home.join(".codex").join("auth.json").is_file());
                let status = if signed_in {
                    AgentHealthStatus::Ready
                } else {
                    AgentHealthStatus::NeedsLogin
                };
                (status, Some(path))
            }
        },
        // shortcut: found reads "ready" and each CLI checks its own sign-in on the first
        // turn; upgrade to an ACP `initialize` handshake when that failure confuses users.
        AcpAgentId::Opencode
        | AcpAgentId::Kimi
        | AcpAgentId::Cursor
        | AcpAgentId::Copilot
        | AcpAgentId::Hermes
        | AcpAgentId::Omp
        | AcpAgentId::Antigravity
        | AcpAgentId::GrokCli => match binary_path(def(agent).command) {
            Some(path) => (AgentHealthStatus::Ready, Some(path)),
            None => (AgentHealthStatus::NotInstalled, None),
        },
    }
}

/// Every agent's health, for the picker. Reads the keychain and the disk: run it off
/// the main thread.
pub fn probe() -> Vec<AgentHealth> {
    ACP_AGENTS
        .iter()
        .map(|agent| {
            let (status, resolved_path) = status(agent.id);
            AgentHealth {
                id: agent.id.as_str().to_owned(),
                status,
                // A CLI's own login covers it: nothing to set up.
                auto: resolved_path.is_some() && status == AgentHealthStatus::Ready,
                resolved_path,
                detail: None,
                plan: None,
            }
        })
        .collect()
}

/// What the model picker asks of the app.
pub struct PickerHost {
    /// The model lists; the app fills in what the CLIs report.
    pub models: Rc<RefCell<ModelCatalogStore>>,
}

impl ModelPickerHost for PickerHost {
    fn probe(&self, cx: &mut App) -> Task<Vec<AgentHealth>> {
        cx.background_executor().spawn(async { probe() })
    }

    fn set_api_key(
        &self,
        provider: KeyProvider,
        key: String,
        cx: &mut App,
    ) -> Task<Result<bool, String>> {
        let provider = match provider {
            KeyProvider::Anthropic => ApiProvider::Anthropic,
            KeyProvider::Openai => ApiProvider::Openai,
            KeyProvider::Grok => ApiProvider::Grok,
            KeyProvider::Glm => ApiProvider::Glm,
            KeyProvider::Deepseek => ApiProvider::Deepseek,
        };
        cx.background_executor()
            .spawn(async move { set_api_key(provider, &key).map(|()| true) })
    }

    fn models(&self, _: &App) -> Vec<LiveModel> {
        self.models.borrow().all_agent_models()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glm_cli_env_points_every_model_at_zai() {
        let env = glm_cli_env("k", Some("glm-5.2"));
        let get = |name| {
            env.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(
            get("ANTHROPIC_BASE_URL"),
            Some("https://api.z.ai/api/anthropic")
        );
        assert_eq!(get("ANTHROPIC_AUTH_TOKEN"), Some("k"));
        assert_eq!(get("ANTHROPIC_API_KEY"), Some(""));
        for name in [
            "ANTHROPIC_MODEL",
            "ANTHROPIC_DEFAULT_OPUS_MODEL",
            "ANTHROPIC_DEFAULT_SONNET_MODEL",
            "ANTHROPIC_DEFAULT_HAIKU_MODEL",
        ] {
            assert_eq!(get(name), Some("glm-5.2"), "{name}");
        }
    }

    #[test]
    fn glm_cli_env_falls_back_to_the_glm_default() {
        for model in [None, Some("default")] {
            let env = glm_cli_env("k", model);
            assert!(env.contains(&("ANTHROPIC_MODEL", "glm-5.3".to_owned())));
        }
    }

    #[test]
    fn finds_agent_by_stored_id() {
        assert_eq!(agent_by_id("codex"), Some(AcpAgentId::Codex));
        assert_eq!(agent_by_id("claude-code"), Some(AcpAgentId::ClaudeCode));
        assert_eq!(agent_by_id("grok-cli"), Some(AcpAgentId::GrokCli));
        assert_eq!(agent_by_id("deepseek"), Some(AcpAgentId::Deepseek));
        assert_eq!(agent_by_id("gemini"), None);
        assert_eq!(agent_by_id(""), None);
    }

    #[test]
    fn probe_result_holds_every_agent_once() {
        let health = probe();
        let ids: Vec<&str> = health.iter().map(|agent| agent.id.as_str()).collect();
        let expected: Vec<&str> = ACP_AGENTS.iter().map(|agent| agent.id.as_str()).collect();
        assert_eq!(ids, expected);
    }

    #[test]
    fn each_acp_cli_launches_with_its_command_args_and_env() {
        type Env = &'static [(&'static str, &'static str)];
        let table: [(AcpAgentId, &str, &[&str], Env); 9] = [
            (AcpAgentId::Codex, "codex-acp", &[], &[]),
            (
                AcpAgentId::Opencode,
                "opencode",
                &["acp"],
                &[
                    ("OPENCODE_CLIENT", "acp"),
                    ("OPENCODE_ENABLE_QUESTION_TOOL", "false"),
                ],
            ),
            (
                AcpAgentId::Kimi,
                "kimi",
                &["acp"],
                &[("KIMI_CODE_NO_AUTO_UPDATE", "1")],
            ),
            (
                AcpAgentId::Cursor,
                "cursor-agent",
                &["--disable-auto-update", "acp"],
                &[],
            ),
            (AcpAgentId::Copilot, "copilot", &["--acp"], &[]),
            (AcpAgentId::Hermes, "hermes", &["acp"], &[]),
            (AcpAgentId::Omp, "omp", &["acp"], &[("PI_NO_PTY", "1")]),
            (AcpAgentId::Antigravity, "agy", &["acp"], &[]),
            (AcpAgentId::GrokCli, "grok", &["agent", "stdio"], &[]),
        ];
        for (id, command, args, env) in table {
            let def = def(id);
            assert_eq!(def.command, command, "{id:?}");
            assert_eq!(def.env, env, "{id:?}");
            assert_eq!(
                acp_launch(def, None),
                (to_strings(args), None, Vec::new()),
                "{id:?}"
            );
        }
    }

    #[test]
    fn omp_and_codex_take_the_chosen_model_at_launch() {
        assert_eq!(
            acp_launch(def(AcpAgentId::Omp), Some("anthropic/claude-opus-5-5")),
            (
                to_strings(&["acp", "--model", "anthropic/claude-opus-5-5"]),
                None,
                Vec::new(),
            )
        );
        // Codex takes the model through CODEX_CONFIG (merged into the Codex session
        // config), since codex-acp ignores a `-c model=` arg and its session/set_model
        // rejects the bare id the picker stores. No arg, no ACP model.
        assert_eq!(
            acp_launch(def(AcpAgentId::Codex), Some("gpt-6-luna")),
            (
                Vec::new(),
                None,
                vec![("CODEX_CONFIG", r#"{"model":"gpt-6-luna"}"#.to_owned())],
            )
        );
        assert_eq!(
            acp_launch(def(AcpAgentId::Kimi), Some("kimi-k3")),
            (to_strings(&["acp"]), Some("kimi-k3".to_owned()), Vec::new())
        );
        // The catalog's `default` row means the CLI's own model, for OMP and Codex as
        // for the rest: nothing rides in, the CLI picks its configured default.
        assert_eq!(
            acp_launch(def(AcpAgentId::Omp), Some("default")),
            (to_strings(&["acp"]), None, Vec::new())
        );
        assert_eq!(
            acp_launch(def(AcpAgentId::Codex), Some("default")),
            (Vec::new(), None, Vec::new())
        );
    }

    #[test]
    fn codex_config_env_is_valid_json_carrying_the_chosen_model() {
        // The form the adapter honours: a live `initialize` + `session/new` with this
        // env set returns the chosen model as the session's currentModelId (verified
        // against @agentclientprotocol/codex-acp 1.0.2).
        let (_, acp_model, env) = acp_launch(def(AcpAgentId::Codex), Some("gpt-5.6-terra"));
        assert_eq!(acp_model, None);
        let (key, value) = env.first().expect("Codex rides the model in via env");
        assert_eq!(*key, "CODEX_CONFIG");
        let parsed: serde_json::Value = serde_json::from_str(value).expect("valid JSON");
        assert_eq!(parsed["model"], "gpt-5.6-terra");
    }

    fn to_strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }
}
