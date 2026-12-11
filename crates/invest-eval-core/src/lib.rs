//! crypto-invest-eval: a benchmark for AI agents that investigate blockchain activity.
//!
//! - [`generate`] builds seeded ground-truth scenarios (laundering typologies plus noise) and cases.
//! - [`world`] is the deterministic tool API an agent investigates through.
//! - [`score`] scores answers on ten dimensions; [`report`] aggregates them into a report with
//!   confusion matrices and a reproducibility digest.
pub mod baseline;
pub mod generate;
pub mod html;
pub mod model;
pub mod report;
pub mod rng;
pub mod score;
pub mod world;
