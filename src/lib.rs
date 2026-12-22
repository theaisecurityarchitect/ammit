//! Ammit weighs every change against the project's threat model.
//!
//! The model lives in the repository (`threats/model.toml`). Code and tests carry
//! comment markers that point to the threats they mitigate or verify. The check is
//! deterministic: it does not depend on an AI model and gives the same answer on
//! every run.

pub mod check;
mod child;
pub mod claude_cli;
pub mod context;
pub mod date;
pub mod diff;
pub mod draft;
pub mod git;
pub mod model;
pub mod openai_api;
pub mod output;
pub mod report;
pub mod review;
pub mod scan;

/// The starter model written by `ammit init`.
pub const STARTER_MODEL: &str = include_str!("starter.toml");
