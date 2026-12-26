use clap::{Parser, Subcommand};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use talven_freeav::*;
#[cfg(feature = "gui")]
mod gui;
#[derive(Parser)]
#[command(
    version,
    about = "Local on-demand second opinion scanner; no real-time protection"
)]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Scan {
        path: PathBuf,
        #[arg(long)]
        hashes: Option<PathBuf>,
        #[arg(long)]
        no_clam: bool,
        #[arg(long)]
        no_indicators: bool,
        #[arg(long)]
        no_hashes: bool,
        #[arg(long)]
        engine: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Quarantine {
        file: PathBuf,
        #[arg(long)]
        sha256: String,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    List {
        #[arg(long)]
        store: Option<PathBuf>,
    },
    Restore {
        id: String,
        destination: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    Gui,
}
fn main() -> std::process::ExitCode {
    let a = Args::parse();
    let result = (|| -> Result<u8, String> {
        match a.cmd {
            Cmd::Scan {
                path,
                hashes,
                no_clam,
                no_indicators,
                no_hashes,
                engine,
                json,
            } => {
                let o = Options {
                    root: path,
                    hashes,
                    use_hash: !no_hashes,
                    indicators: !no_indicators,
                    use_clam: !no_clam,
                    engine,
                };
                let c = Arc::new(AtomicBool::new(false));
                let cc = c.clone();
                let _ = ctrlc::set_handler(move || cc.store(true, Ordering::Relaxed));
                let r = scan(&o, &c, |_| {})?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&r).unwrap())
                } else {
                    println!(
                        "Inspected {}, skipped {}, findings {}, engine errors {}, partial {}",
                        r.inspected,
                        r.skipped,
                        r.findings.len(),
                        r.clam_errors,
                        r.partial
                    );
                    for f in &r.findings {
                        println!("{}: {} — {}", f.level, f.path, f.message)
                    }
                    for n in &r.notes {
                        println!("Note: {n}")
                    }
                }
                return Ok(if r.cancelled {
                    130
                } else if !r.findings.is_empty() {
                    1
                } else if r.partial {
                    2
                } else {
                    0
                });
            }
            Cmd::Quarantine {
                file,
                sha256,
                store,
            } => println!("{}", quarantine(&file, &sha256, store.as_deref())?),
            Cmd::List { store } => println!(
                "{}",
                serde_json::to_string_pretty(&list(store.as_deref())?).unwrap()
            ),
            Cmd::Restore {
                id,
                destination,
                store,
            } => restore(&id, &destination, store.as_deref())?,
            Cmd::Gui => {
                #[cfg(feature = "gui")]
                gui::start().map_err(|_| "Unable to open native GUI")?;
                #[cfg(not(feature = "gui"))]
                return Err("Build with --features gui".into());
            }
        }
        Ok(0)
    })();
    match result {
        Ok(n) => n.into(),
        Err(e) => {
            eprintln!("{e}");
            2.into()
        }
    }
}
