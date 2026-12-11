//! `crypto-invest-eval`: generate the benchmark, run baselines, score answers, render reports.
use clap::{Parser, Subcommand};
use crypto_invest_eval::generate::{GenOptions, generate};
use crypto_invest_eval::model::{Answer, Dataset};
use crypto_invest_eval::{baseline, html, report, score, world};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "crypto-invest-eval", version, about = "Benchmark for AI agents investigating blockchain activity")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate the dataset (scenarios + cases) from a seed.
    Generate {
        #[arg(long, default_value_t = 2026)]
        seed: u64,
        #[arg(long, default_value_t = 5)]
        per_typology: usize,
        #[arg(long, default_value = "1.0.0")]
        version: String,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Write ground-truth answers (should score 1.0) as JSONL.
    Oracle {
        dataset: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Run the heuristic tool-using baseline agent; answers as JSONL.
    Baseline {
        dataset: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Score one or more runs (JSONL answer files) and write the report.
    Score {
        dataset: PathBuf,
        /// Answer files, one per run (two or more enable reproducibility scoring).
        #[arg(required = true)]
        runs: Vec<PathBuf>,
        #[arg(long, default_value = "agent")]
        agent: String,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        html: Option<PathBuf>,
        /// Exit 1 if the overall score is below this threshold (CI gate).
        #[arg(long)]
        min_score: Option<f64>,
    },
    /// Render a report JSON as standalone HTML.
    Html {
        report: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Print the tool definitions (JSON Schema) agents receive.
    Tools,
    /// Call a world tool directly (debugging): <dataset> <case-id> <tool> '<json args>'
    Call { dataset: PathBuf, case: String, tool: String, args: String },
}

type R<T> = Result<T, String>;

fn read_dataset(p: &Path) -> R<Dataset> {
    serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?)
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn read_answers(p: &Path) -> R<Vec<Answer>> {
    let f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    std::io::BufReader::new(f)
        .lines()
        .enumerate()
        .filter(|(_, l)| l.as_ref().map(|l| !l.trim().is_empty()).unwrap_or(true))
        .map(|(i, l)| {
            let l = l.map_err(|e| e.to_string())?;
            serde_json::from_str(&l).map_err(|e| format!("{}:{}: {e}", p.display(), i + 1))
        })
        .collect()
}

fn write_jsonl(p: &Path, answers: &[Answer]) -> R<()> {
    let mut f = std::io::BufWriter::new(std::fs::File::create(p).map_err(|e| e.to_string())?);
    for a in answers {
        writeln!(f, "{}", serde_json::to_string(a).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn run(cli: Cli) -> R<ExitCode> {
    match cli.cmd {
        Cmd::Generate { seed, per_typology, version, out } => {
            let d = generate(&GenOptions { seed, per_typology, version });
            std::fs::write(&out, serde_json::to_string_pretty(&d).map_err(|e| e.to_string())? + "\n")
                .map_err(|e| e.to_string())?;
            eprintln!("{} scenarios, {} cases -> {}", d.scenarios.len(), d.cases.len(), out.display());
        }
        Cmd::Oracle { dataset, out } => {
            let d = read_dataset(&dataset)?;
            let a: Vec<Answer> = d
                .cases
                .iter()
                .map(|c| score::oracle_answer(c, d.scenario(&c.scenario_id).expect("scenario")))
                .collect();
            write_jsonl(&out, &a)?;
        }
        Cmd::Baseline { dataset, out } => {
            let d = read_dataset(&dataset)?;
            write_jsonl(&out, &baseline::run(&d))?;
        }
        Cmd::Score { dataset, runs, agent, out, html: html_out, min_score } => {
            let d = read_dataset(&dataset)?;
            let runs = runs.iter().map(|p| read_answers(p)).collect::<R<Vec<_>>>()?;
            let r = report::build_report(&d, &agent, &runs).map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&r).map_err(|e| e.to_string())? + "\n";
            match out {
                Some(p) => std::fs::write(p, json).map_err(|e| e.to_string())?,
                None => print!("{json}"),
            }
            if let Some(p) = html_out {
                std::fs::write(p, html::render(&r)).map_err(|e| e.to_string())?;
            }
            eprintln!("overall {:.3} over {} cases x {} run(s); digest {}", r.overall, r.cases, r.runs, r.digest);
            for (dim, s) in &r.dimensions {
                eprintln!("  {:<20} {:.3}", serde_json::to_value(dim).unwrap().as_str().unwrap_or_default(), s.mean);
            }
            if min_score.is_some_and(|m| r.overall < m) {
                eprintln!("FAIL: overall {:.3} below --min-score {}", r.overall, min_score.unwrap());
                return Ok(ExitCode::from(1));
            }
        }
        Cmd::Html { report, out } => {
            let r: report::Report = serde_json::from_str(&std::fs::read_to_string(&report).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            std::fs::write(out, html::render(&r)).map_err(|e| e.to_string())?;
        }
        Cmd::Tools => println!("{}", serde_json::to_string_pretty(&world::tool_defs()).map_err(|e| e.to_string())?),
        Cmd::Call { dataset, case, tool, args } => {
            let d = read_dataset(&dataset)?;
            let c = d.cases.iter().find(|c| c.id == case).ok_or_else(|| format!("no case {case}"))?;
            let args: serde_json::Value = serde_json::from_str(&args).map_err(|e| e.to_string())?;
            let v =
                world::call(d.scenario(&c.scenario_id).expect("scenario"), &tool, &args).map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
