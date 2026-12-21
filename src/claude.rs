//! The optional call to the Claude API. Only built with the `claude-api` feature.
//!
//! One request, one answer. The request carries no tools, so the reviewer can only
//! write text; that text goes through `review::parse_suggestions` like any other
//! untrusted input. The key is read from `ANTHROPIC_API_KEY` only and never printed.

use crate::review::Prompt;
use anthropic::Client;
use anthropic::types::beta::messages::{
    BetaContentBlock, BetaEffortLevel, BetaFallbacksParam, BetaMessageParam, BetaOutputConfig,
    BetaStopReason, MessageCreateParams,
};

/// Room for the answer. A list of suggestions is short; this leaves space to think.
const MAX_TOKENS: i64 = 16_000;

/// Sends the prompt and returns the reviewer's text.
pub fn ask(prompt: &Prompt, model: &str) -> Result<String, String> {
    let key = std::env::var("ANTHROPIC_API_KEY")
        .map_err(|_| "ANTHROPIC_API_KEY is not set".to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start: {e}"))?;
    runtime.block_on(async {
        let client = Client::new(key).map_err(|e| format!("cannot set up the client: {e}"))?;
        // No `tools` field: the reviewer has nothing it could call.
        // If the model declines, the API may let another model answer instead.
        let params = MessageCreateParams::new(
            model.to_string(),
            [BetaMessageParam::user(prompt.user.clone())],
            MAX_TOKENS,
        )
        .system(prompt.system.clone())
        .output_config(BetaOutputConfig::new().effort(BetaEffortLevel::High))
        .add_beta("server-side-fallback-2026-07-01")
        .fallbacks(BetaFallbacksParam::Default);
        let message = client
            .beta()
            .messages()
            .create(params)
            .await
            .map_err(|e| format!("the Claude API call failed: {e}"))?;
        match message.stop_reason {
            Some(BetaStopReason::Refusal) => {
                return Err("the model declined to review this change".into());
            }
            Some(BetaStopReason::MaxTokens) => {
                return Err("the answer was cut off before it was complete".into());
            }
            _ => {}
        }
        // Text before a `fallback` block came from a model that declined; skip it.
        let start = message
            .content
            .iter()
            .rposition(|b| b.kind() == "fallback")
            .map_or(0, |i| i + 1);
        let text: String = message.content[start..]
            .iter()
            .filter_map(|b| match b {
                BetaContentBlock::Text(t) => Some(t.text.as_str()),
                _ => None,
            })
            .collect();
        Ok(text)
    })
}
