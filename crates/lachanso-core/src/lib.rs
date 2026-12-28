pub mod detector;
pub mod kill_chain;
pub mod semantic_ai;
pub mod state;

pub use detector::{
    analyze_link, analyze_url, check_navigation_url, deobfuscate_chat_text, evaluate,
    evaluate_with_kill_chain, fold_vietnamese, redact_sensitive, resolve_target_href,
    EvaluateOptions, EvaluationResult, LayerBreakdown, LinkAnalysis, NavigationGateResult, Signal,
    UrlAnalysis,
};
pub use kill_chain::{KillChainState, KillChainTracker};
pub use semantic_ai::{SemanticError, SemanticModel, SemanticPrediction, TokenAttribution};
pub use state::{AlertLogEntry, AppStateData, FlaggedHostEntry, StateStore};
