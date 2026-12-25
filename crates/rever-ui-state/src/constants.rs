//! Port of `src/renderer/src/constants.ts` — the agents the picker offers and
//! the models each one routes to.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcpAgentId {
    ClaudeCode,
    Codex,
    Anthropic,
    Openai,
    Grok,
    Glm,
    Deepseek,
    Opencode,
    Kimi,
    Cursor,
    Copilot,
    Hermes,
    Omp,
    Antigravity,
    GrokCli,
}

impl AcpAgentId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Grok => "grok",
            Self::Glm => "glm",
            Self::Deepseek => "deepseek",
            Self::Opencode => "opencode",
            Self::Kimi => "kimi",
            Self::Cursor => "cursor",
            Self::Copilot => "copilot",
            Self::Hermes => "hermes",
            Self::Omp => "omp",
            Self::Antigravity => "antigravity",
            Self::GrokCli => "grok-cli",
        }
    }
}

/// How the agent loop runs. `Acp` spawns an external ACP binary; `Anthropic`,
/// `Openai`, `Grok`, `Glm` and `Deepseek` call their APIs directly in-process and are
/// gated on an API key instead of a PATH binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcpProvider {
    Acp,
    ClaudeCli,
    Anthropic,
    Openai,
    Grok,
    Glm,
    Deepseek,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AcpAgentDef {
    pub id: AcpAgentId,
    pub name: &'static str,
    /// Primary CLI binary to look for on PATH.
    pub command: &'static str,
    /// Drop-in forks tried if `command` isn't on PATH.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_bins: Option<&'static [&'static str]>,
    /// Argv passed to the binary at spawn time.
    pub args: &'static [&'static str],
    /// Environment set on top of the app's own when the binary is spawned.
    #[serde(skip)]
    pub env: &'static [(&'static str, &'static str)],
    /// True if this binary speaks ACP and can drive our tool loop.
    pub acp_supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<AcpProvider>,
    /// Short hint shown in the picker when the binary isn't found.
    pub install_hint: &'static str,
    /// Command that signs the user in, shown when the binary is installed but unauthenticated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_hint: Option<&'static str>,
    /// Single character used in the picker tile.
    pub icon: &'static str,
}

pub const ACP_AGENTS: &[AcpAgentDef] = &[
    AcpAgentDef {
        id: AcpAgentId::Anthropic,
        name: "Claude (API)",
        command: "",
        fallback_bins: None,
        args: &[],
        env: &[],
        acp_supported: true,
        provider: Some(AcpProvider::Anthropic),
        install_hint: "Add an Anthropic API key in settings",
        login_hint: None,
        icon: "A",
    },
    AcpAgentDef {
        id: AcpAgentId::Openai,
        name: "OpenAI (API)",
        command: "",
        fallback_bins: None,
        args: &[],
        env: &[],
        acp_supported: true,
        provider: Some(AcpProvider::Openai),
        install_hint: "Add an OpenAI API key in settings",
        login_hint: None,
        icon: "O",
    },
    AcpAgentDef {
        id: AcpAgentId::Grok,
        name: "Grok (API)",
        command: "",
        fallback_bins: None,
        args: &[],
        env: &[],
        acp_supported: true,
        provider: Some(AcpProvider::Grok),
        install_hint: "Add an xAI API key in settings",
        login_hint: Some("grok login"),
        icon: "G",
    },
    AcpAgentDef {
        id: AcpAgentId::Glm,
        name: "GLM (API)",
        command: "",
        fallback_bins: None,
        args: &[],
        env: &[],
        acp_supported: true,
        provider: Some(AcpProvider::Glm),
        install_hint: "Add a Z.ai API key in settings",
        login_hint: None,
        icon: "Z",
    },
    AcpAgentDef {
        id: AcpAgentId::Deepseek,
        name: "DeepSeek (API)",
        command: "",
        fallback_bins: None,
        args: &[],
        env: &[],
        acp_supported: true,
        provider: Some(AcpProvider::Deepseek),
        install_hint: "Add a DeepSeek API key in settings",
        login_hint: None,
        icon: "D",
    },
    AcpAgentDef {
        id: AcpAgentId::ClaudeCode,
        name: "Claude Code",
        command: "claude",
        fallback_bins: None,
        args: &[],
        env: &[],
        acp_supported: true,
        // Driven directly over stream-json (src/main/providers/claude-cli-provider.ts).
        provider: Some(AcpProvider::ClaudeCli),
        install_hint: "npm i -g @anthropic-ai/claude-code",
        login_hint: Some("claude auth login"),
        icon: "C",
    },
    AcpAgentDef {
        id: AcpAgentId::Codex,
        name: "Codex",
        command: "codex-acp",
        fallback_bins: None,
        args: &[],
        env: &[],
        acp_supported: true,
        provider: None,
        install_hint: "npm i -g @agentclientprotocol/codex-acp",
        login_hint: Some("codex login"),
        icon: "X",
    },
    AcpAgentDef {
        id: AcpAgentId::Opencode,
        name: "OpenCode",
        command: "opencode",
        fallback_bins: None,
        args: &["acp"],
        env: &[
            ("OPENCODE_CLIENT", "acp"),
            ("OPENCODE_ENABLE_QUESTION_TOOL", "false"),
        ],
        acp_supported: true,
        provider: None,
        install_hint: "curl -fsSL https://opencode.ai/install | bash",
        login_hint: Some("opencode auth login"),
        icon: "O",
    },
    AcpAgentDef {
        id: AcpAgentId::Kimi,
        name: "Kimi",
        command: "kimi",
        fallback_bins: None,
        args: &["acp"],
        env: &[("KIMI_CODE_NO_AUTO_UPDATE", "1")],
        acp_supported: true,
        provider: None,
        install_hint: "curl -fsSL https://code.kimi.com/kimi-code/install.sh | bash",
        login_hint: Some("kimi login"),
        icon: "K",
    },
    AcpAgentDef {
        id: AcpAgentId::Cursor,
        name: "Cursor",
        command: "cursor-agent",
        fallback_bins: None,
        args: &["--disable-auto-update", "acp"],
        env: &[],
        acp_supported: true,
        provider: None,
        install_hint: "curl https://cursor.com/install -fsS | bash",
        login_hint: Some("cursor-agent login"),
        icon: "U",
    },
    AcpAgentDef {
        id: AcpAgentId::Copilot,
        name: "Copilot",
        command: "copilot",
        fallback_bins: None,
        args: &["--acp"],
        env: &[],
        acp_supported: true,
        provider: None,
        install_hint: "curl -fsSL https://gh.io/copilot-install | bash",
        login_hint: Some("copilot login"),
        icon: "P",
    },
    AcpAgentDef {
        id: AcpAgentId::Hermes,
        name: "Hermes",
        command: "hermes",
        fallback_bins: None,
        args: &["acp"],
        env: &[],
        acp_supported: true,
        provider: None,
        install_hint: "curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash",
        login_hint: Some("hermes model"),
        icon: "H",
    },
    AcpAgentDef {
        id: AcpAgentId::Omp,
        name: "OMP",
        command: "omp",
        fallback_bins: None,
        args: &["acp"],
        env: &[("PI_NO_PTY", "1")],
        acp_supported: true,
        provider: None,
        install_hint: "https://omp.sh",
        login_hint: None,
        icon: "M",
    },
    AcpAgentDef {
        id: AcpAgentId::Antigravity,
        name: "Antigravity",
        command: "agy",
        fallback_bins: None,
        args: &["acp"],
        env: &[],
        acp_supported: true,
        provider: None,
        install_hint: "https://antigravity.google/docs/cli/install/",
        login_hint: None,
        icon: "V",
    },
    AcpAgentDef {
        id: AcpAgentId::GrokCli,
        name: "Grok CLI",
        command: "grok",
        fallback_bins: None,
        args: &["agent", "stdio"],
        env: &[],
        acp_supported: true,
        provider: None,
        install_hint: "https://x.ai/cli",
        login_hint: Some("grok login"),
        icon: "G",
    },
];

pub const ACP_PERMISSION_TIMEOUT_MS: u64 = 60_000;

/// One selectable model in the unified picker. Each row carries
/// the agent it routes to, so choosing a model implicitly selects the provider.
///
/// For API providers (`anthropic`/`openai`/`grok`) the `model_id` is exact and
/// applied directly. For subscription ACP agents (`claude-code`/`codex`) the real model
/// ids are only known once a session spawns, so `model_id` here is a best-effort
/// default the picker reconciles against the live list by id-or-name match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogModel {
    pub agent_id: AcpAgentId,
    pub model_id: &'static str,
    pub name: &'static str,
}

const fn model(agent_id: AcpAgentId, model_id: &'static str, name: &'static str) -> CatalogModel {
    CatalogModel {
        agent_id,
        model_id,
        name,
    }
}

pub const MODEL_CATALOG: &[CatalogModel] = &[
    // Claude Code — aliases the Claude Code CLI exposes (confirmed live via
    // [acp:newSession] with CLI 2.1.292: default/opus/fable/sonnet/haiku plus
    // version ids). `default` follows the user's own `claude` model setting.
    // Aliases are used instead of version ids so the labels don't drift; the
    // picker reconciles against the live list when the session offers one.
    model(AcpAgentId::ClaudeCode, "default", "Default"),
    model(AcpAgentId::ClaudeCode, "fable", "Fable"),
    model(AcpAgentId::ClaudeCode, "opus", "Opus"),
    model(AcpAgentId::ClaudeCode, "sonnet", "Sonnet"),
    model(AcpAgentId::ClaudeCode, "haiku", "Haiku"),
    // Codex — ids are reconciled against the live ACP list by name; exact ids
    // are confirmed on first spawn (see [acp:newSession] in the dev log).
    model(AcpAgentId::Codex, "gpt-5-codex", "GPT-5 Codex"),
    model(AcpAgentId::Codex, "gpt-5", "GPT-5"),
    // Claude API — exact ids of the current generation.
    model(AcpAgentId::Anthropic, "claude-opus-5-5", "Claude Opus 5.5"),
    model(
        AcpAgentId::Anthropic,
        "claude-sonnet-5-5",
        "Claude Sonnet 5.5",
    ),
    model(
        AcpAgentId::Anthropic,
        "claude-haiku-5-5",
        "Claude Haiku 5.5",
    ),
    model(
        AcpAgentId::Anthropic,
        "claude-fable-5-2",
        "Claude Fable 5.2",
    ),
    // OpenAI API — exact ids (mirror of OPENAI_MODELS in the main process).
    model(AcpAgentId::Openai, "gpt-4o", "GPT-4o"),
    model(AcpAgentId::Openai, "gpt-4o-mini", "GPT-4o mini"),
    model(AcpAgentId::Openai, "o3", "o3"),
    model(AcpAgentId::Openai, "o4-mini", "o4-mini"),
    // Grok — exact ids (mirror of GROK_MODELS). Subscription login fills these in.
    model(AcpAgentId::Grok, "grok-4.7", "Grok 4.7"),
    model(AcpAgentId::Grok, "grok-4.6", "Grok 4.6"),
    model(AcpAgentId::Grok, "grok-4.5", "Grok 4.5"),
    model(AcpAgentId::Grok, "grok-4.3", "Grok 4.3"),
    // GLM (Z.ai) — exact ids (mirror of GLM_MODELS in the main process).
    model(AcpAgentId::Glm, "glm-5.3", "GLM-5.3"),
    model(AcpAgentId::Glm, "glm-5.3-flash", "GLM-5.3 Flash"),
    model(AcpAgentId::Glm, "glm-5.3-flashx", "GLM-5.3 FlashX"),
    model(AcpAgentId::Glm, "glm-5.2", "GLM-5.2"),
    model(AcpAgentId::Glm, "glm-4.6", "GLM-4.6"),
    // DeepSeek — exact ids of its OpenAI-compatible API.
    model(AcpAgentId::Deepseek, "deepseek-chat", "DeepSeek Chat"),
    model(
        AcpAgentId::Deepseek,
        "deepseek-reasoner",
        "DeepSeek Reasoner",
    ),
    // ACP CLIs — one row each so the agent shows; `default` keeps the CLI's own model.
    model(AcpAgentId::Opencode, "default", "Default"),
    model(AcpAgentId::Kimi, "default", "Default"),
    model(AcpAgentId::Cursor, "default", "Default"),
    model(AcpAgentId::Copilot, "default", "Default"),
    model(AcpAgentId::Hermes, "default", "Default"),
    model(AcpAgentId::Omp, "default", "Default"),
    model(AcpAgentId::Antigravity, "default", "Default"),
    model(AcpAgentId::GrokCli, "default", "Default"),
];

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::json;

    use super::*;

    #[test]
    fn agent_ids_serialize_to_same_strings_as_typescript() {
        let ids: Vec<&str> = ACP_AGENTS.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "anthropic",
                "openai",
                "grok",
                "glm",
                "deepseek",
                "claude-code",
                "codex",
                "opencode",
                "kimi",
                "cursor",
                "copilot",
                "hermes",
                "omp",
                "antigravity",
                "grok-cli"
            ]
        );
        for agent in ACP_AGENTS {
            assert_eq!(json!(agent.id), json!(agent.id.as_str()));
            let parsed: AcpAgentId = serde_json::from_value(json!(agent.id.as_str())).unwrap();
            assert_eq!(parsed, agent.id);
        }
        assert!(serde_json::from_value::<AcpAgentId>(json!("gemini")).is_err());
    }

    #[test]
    fn agent_defs_serialize_as_camelcase_and_omit_missing_fields() {
        let claude = ACP_AGENTS
            .iter()
            .find(|a| a.id == AcpAgentId::ClaudeCode)
            .unwrap();
        assert_eq!(
            json!(claude),
            json!({
                "id": "claude-code",
                "name": "Claude Code",
                "command": "claude",
                "args": [],
                "acpSupported": true,
                "provider": "claude-cli",
                "installHint": "npm i -g @anthropic-ai/claude-code",
                "loginHint": "claude auth login",
                "icon": "C"
            })
        );
        // Codex has no `provider` and the API agents no `loginHint`.
        let codex = json!(
            ACP_AGENTS
                .iter()
                .find(|a| a.id == AcpAgentId::Codex)
                .unwrap()
        );
        assert!(codex.get("provider").is_none());
        assert_eq!(codex["command"], "codex-acp");
        let anthropic = json!(ACP_AGENTS.first().unwrap());
        assert!(anthropic.get("loginHint").is_none());
        assert_eq!(anthropic["provider"], "anthropic");
    }

    #[test]
    fn permission_request_timeout_is_60_seconds() {
        assert_eq!(ACP_PERMISSION_TIMEOUT_MS, 60_000);
    }

    #[test]
    fn model_catalog_keeps_per_agent_model_count_and_order() {
        let count = |id| MODEL_CATALOG.iter().filter(|m| m.agent_id == id).count();
        assert_eq!(MODEL_CATALOG.len(), 34);
        assert_eq!(count(AcpAgentId::ClaudeCode), 5);
        assert_eq!(count(AcpAgentId::Codex), 2);
        assert_eq!(count(AcpAgentId::Anthropic), 4);
        assert_eq!(count(AcpAgentId::Openai), 4);
        assert_eq!(count(AcpAgentId::Grok), 4);
        assert_eq!(count(AcpAgentId::Glm), 5);
        assert_eq!(count(AcpAgentId::Deepseek), 2);
        for cli in ACP_AGENTS.iter().filter(|a| !a.args.is_empty()) {
            assert_eq!(count(cli.id), 1, "{}", cli.name);
        }
        assert_eq!(
            json!(MODEL_CATALOG.first().unwrap()),
            json!({ "agentId": "claude-code", "modelId": "default", "name": "Default" })
        );
        assert_eq!(MODEL_CATALOG.last().unwrap().agent_id, AcpAgentId::GrokCli);
    }

    #[test]
    fn both_tables_match_typescript_json_character_for_character() {
        // JSON.stringify(ACP_AGENTS) and JSON.stringify(MODEL_CATALOG) from
        // constants.ts: one wrong id, name or field order anywhere fails this.
        assert_eq!(
            serde_json::to_string(ACP_AGENTS).unwrap(),
            concat!(
                r#"[{"id":"anthropic","name":"Claude (API)","command":"","args":[],"acpSupported":true,"provider":"anthropic","installHint":"Add an Anthropic API key in settings","icon":"A"},"#,
                r#"{"id":"openai","name":"OpenAI (API)","command":"","args":[],"acpSupported":true,"provider":"openai","installHint":"Add an OpenAI API key in settings","icon":"O"},"#,
                r#"{"id":"grok","name":"Grok (API)","command":"","args":[],"acpSupported":true,"provider":"grok","installHint":"Add an xAI API key in settings","loginHint":"grok login","icon":"G"},"#,
                r#"{"id":"glm","name":"GLM (API)","command":"","args":[],"acpSupported":true,"provider":"glm","installHint":"Add a Z.ai API key in settings","icon":"Z"},"#,
                r#"{"id":"deepseek","name":"DeepSeek (API)","command":"","args":[],"acpSupported":true,"provider":"deepseek","installHint":"Add a DeepSeek API key in settings","icon":"D"},"#,
                r#"{"id":"claude-code","name":"Claude Code","command":"claude","args":[],"acpSupported":true,"provider":"claude-cli","installHint":"npm i -g @anthropic-ai/claude-code","loginHint":"claude auth login","icon":"C"},"#,
                r#"{"id":"codex","name":"Codex","command":"codex-acp","args":[],"acpSupported":true,"installHint":"npm i -g @agentclientprotocol/codex-acp","loginHint":"codex login","icon":"X"},"#,
                r#"{"id":"opencode","name":"OpenCode","command":"opencode","args":["acp"],"acpSupported":true,"installHint":"curl -fsSL https://opencode.ai/install | bash","loginHint":"opencode auth login","icon":"O"},"#,
                r#"{"id":"kimi","name":"Kimi","command":"kimi","args":["acp"],"acpSupported":true,"installHint":"curl -fsSL https://code.kimi.com/kimi-code/install.sh | bash","loginHint":"kimi login","icon":"K"},"#,
                r#"{"id":"cursor","name":"Cursor","command":"cursor-agent","args":["--disable-auto-update","acp"],"acpSupported":true,"installHint":"curl https://cursor.com/install -fsS | bash","loginHint":"cursor-agent login","icon":"U"},"#,
                r#"{"id":"copilot","name":"Copilot","command":"copilot","args":["--acp"],"acpSupported":true,"installHint":"curl -fsSL https://gh.io/copilot-install | bash","loginHint":"copilot login","icon":"P"},"#,
                r#"{"id":"hermes","name":"Hermes","command":"hermes","args":["acp"],"acpSupported":true,"installHint":"curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash","loginHint":"hermes model","icon":"H"},"#,
                r#"{"id":"omp","name":"OMP","command":"omp","args":["acp"],"acpSupported":true,"installHint":"https://omp.sh","icon":"M"},"#,
                r#"{"id":"antigravity","name":"Antigravity","command":"agy","args":["acp"],"acpSupported":true,"installHint":"https://antigravity.google/docs/cli/install/","icon":"V"},"#,
                r#"{"id":"grok-cli","name":"Grok CLI","command":"grok","args":["agent","stdio"],"acpSupported":true,"installHint":"https://x.ai/cli","loginHint":"grok login","icon":"G"}]"#,
            )
        );
        assert_eq!(
            serde_json::to_string(MODEL_CATALOG).unwrap(),
            concat!(
                r#"[{"agentId":"claude-code","modelId":"default","name":"Default"},{"agentId":"claude-code","modelId":"fable","name":"Fable"},"#,
                r#"{"agentId":"claude-code","modelId":"opus","name":"Opus"},{"agentId":"claude-code","modelId":"sonnet","name":"Sonnet"},"#,
                r#"{"agentId":"claude-code","modelId":"haiku","name":"Haiku"},{"agentId":"codex","modelId":"gpt-5-codex","name":"GPT-5 Codex"},"#,
                r#"{"agentId":"codex","modelId":"gpt-5","name":"GPT-5"},{"agentId":"anthropic","modelId":"claude-opus-5-5","name":"Claude Opus 5.5"},"#,
                r#"{"agentId":"anthropic","modelId":"claude-sonnet-5-5","name":"Claude Sonnet 5.5"},{"agentId":"anthropic","modelId":"claude-haiku-5-5","name":"Claude Haiku 5.5"},"#,
                r#"{"agentId":"anthropic","modelId":"claude-fable-5-2","name":"Claude Fable 5.2"},{"agentId":"openai","modelId":"gpt-4o","name":"GPT-4o"},"#,
                r#"{"agentId":"openai","modelId":"gpt-4o-mini","name":"GPT-4o mini"},{"agentId":"openai","modelId":"o3","name":"o3"},"#,
                r#"{"agentId":"openai","modelId":"o4-mini","name":"o4-mini"},{"agentId":"grok","modelId":"grok-4.7","name":"Grok 4.7"},"#,
                r#"{"agentId":"grok","modelId":"grok-4.6","name":"Grok 4.6"},{"agentId":"grok","modelId":"grok-4.5","name":"Grok 4.5"},"#,
                r#"{"agentId":"grok","modelId":"grok-4.3","name":"Grok 4.3"},{"agentId":"glm","modelId":"glm-5.3","name":"GLM-5.3"},"#,
                r#"{"agentId":"glm","modelId":"glm-5.3-flash","name":"GLM-5.3 Flash"},{"agentId":"glm","modelId":"glm-5.3-flashx","name":"GLM-5.3 FlashX"},"#,
                r#"{"agentId":"glm","modelId":"glm-5.2","name":"GLM-5.2"},{"agentId":"glm","modelId":"glm-4.6","name":"GLM-4.6"},"#,
                r#"{"agentId":"deepseek","modelId":"deepseek-chat","name":"DeepSeek Chat"},{"agentId":"deepseek","modelId":"deepseek-reasoner","name":"DeepSeek Reasoner"},"#,
                r#"{"agentId":"opencode","modelId":"default","name":"Default"},{"agentId":"kimi","modelId":"default","name":"Default"},"#,
                r#"{"agentId":"cursor","modelId":"default","name":"Default"},{"agentId":"copilot","modelId":"default","name":"Default"},"#,
                r#"{"agentId":"hermes","modelId":"default","name":"Default"},{"agentId":"omp","modelId":"default","name":"Default"},"#,
                r#"{"agentId":"antigravity","modelId":"default","name":"Default"},{"agentId":"grok-cli","modelId":"default","name":"Default"}]"#,
            )
        );
    }

    #[test]
    fn every_catalog_model_points_to_defined_agent_without_duplicates() {
        let mut seen = HashSet::new();
        for m in MODEL_CATALOG {
            assert!(ACP_AGENTS.iter().any(|a| a.id == m.agent_id));
            assert!(seen.insert((m.agent_id, m.model_id)), "{}", m.model_id);
        }
    }
}
