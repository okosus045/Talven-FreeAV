use eframe::egui;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
};
use talven_freeav::*;
enum Event {
    Progress(u64, u64, usize),
    Done(Result<Report, String>),
}
struct App {
    path: String,
    hashpath: String,
    engine: String,
    use_hash: bool,
    indicators: bool,
    use_clam: bool,
    trust_engine: bool,
    status: String,
    report: Option<Report>,
    worker: Option<(Arc<AtomicBool>, mpsc::Receiver<Event>)>,
    history: Vec<String>,
}
impl Default for App {
    fn default() -> Self {
        Self {
            path: String::new(),
            hashpath: String::new(),
            engine: String::new(),
            use_hash: true,
            indicators: true,
            use_clam: false,
            trust_engine: false,
            status: "Choose a local file or folder.".into(),
            report: None,
            worker: None,
            history: vec![],
        }
    }
}
impl Drop for App {
    fn drop(&mut self) {
        if let Some((c, _)) = &self.worker {
            c.store(true, Ordering::Relaxed)
        }
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let mut done = false;
        if let Some((_, rx)) = &self.worker {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    Event::Progress(a, b, n) => {
                        self.status = format!("Inspected {a} · skipped {b} · findings {n}")
                    }
                    Event::Done(r) => {
                        done = true;
                        self.status = match r {
                            Ok(r) => {
                                let s=format!("Finished · {} inspected · {} findings · {} engine errors · partial {}",r.inspected,r.findings.len(),r.clam_errors,r.partial);
                                self.report = Some(r);
                                self.history.push(s.clone());
                                if self.history.len() > 20 {
                                    self.history.remove(0);
                                }
                                s
                            }
                            Err(e) => e,
                        }
                    }
                }
            }
        }
        if done {
            self.worker = None;
        }
        egui::CentralPanel::default().show(ctx,|ui|{ui.heading("TALVEN / FREEAV");ui.colored_label(egui::Color32::LIGHT_RED,"On-demand second opinion only. Keep real-time antivirus enabled.");ui.label("No malware execution or automatic removal. No absence-of-malware guarantee.");ui.separator();ui.add_enabled_ui(self.worker.is_none(),|ui|{ui.label("Selected local file or directory");ui.text_edit_singleline(&mut self.path);ui.checkbox(&mut self.use_hash,"Local SHA-256 signatures (EICAR test hash only, optional user database)");ui.text_edit_singleline(&mut self.hashpath);ui.checkbox(&mut self.indicators,"Filename / PE header indicators (not malware verdicts)");ui.checkbox(&mut self.use_clam,"Optional ClamAV");ui.label("Explicit absolute path to trusted clamscan binary");ui.text_edit_singleline(&mut self.engine);ui.checkbox(&mut self.trust_engine,"I reviewed and trust this installed engine");if ui.add_enabled(!self.path.is_empty()&&(!self.use_clam||self.trust_engine&&!self.engine.is_empty()),egui::Button::new("Scan selected location")).clicked(){let o=Options{root:self.path.clone().into(),hashes:(!self.hashpath.is_empty()).then(||PathBuf::from(&self.hashpath)),use_hash:self.use_hash,indicators:self.indicators,use_clam:self.use_clam,engine:(!self.engine.is_empty()).then(||PathBuf::from(&self.engine))};let c=Arc::new(AtomicBool::new(false));let cc=c.clone();let(tx,rx)=mpsc::channel();std::thread::spawn(move||{let mut last=std::time::Instant::now();let r=scan(&o,&cc,|r|{if last.elapsed().as_millis()>80{let _=tx.send(Event::Progress(r.inspected,r.skipped,r.findings.len()));last=std::time::Instant::now();}});let _=tx.send(Event::Done(r));});self.worker=Some((c,rx));self.report=None;self.status="Scanning…".into();self.trust_engine=false;}});if let Some((c,_))=&self.worker{if ui.button("Cancel").clicked(){c.store(true,Ordering::Relaxed);}ctx.request_repaint_after(std::time::Duration::from_millis(80));}
 ui.separator();ui.label(&self.status);if let Some(r)=&self.report{egui::ScrollArea::vertical().max_height(280.).show(ui,|ui|{for f in &r.findings{ui.collapsing(format!("{} · {}",f.level,f.path),|ui|{ui.label(&f.message);ui.monospace(&f.sha256);});}for n in &r.notes{ui.label(n);}});ui.label("Explicit hash-verified quarantine / restore are available via CLI only; never automatic.");}ui.collapsing("Session history",|ui|for s in &self.history{ui.label(s);});
 });
    }
}
pub fn start() -> eframe::Result {
    eframe::run_native(
        "Talven FreeAV",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([900., 720.]),
            ..Default::default()
        },
        Box::new(|_| Ok(Box::new(App::default()))),
    )
}
