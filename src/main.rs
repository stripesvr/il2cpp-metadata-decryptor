#![windows_subsystem = "windows"]

mod backend;
mod code;
mod csharp;
mod engine;
mod fallback;
mod layouts;
mod units;

use backend::{steps, Event, Options, Outcome};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Margin, Pos2, Rect, RichText, Sense, Stroke,
    StrokeKind, Vec2,
};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

// ---------- palette ----------
const BG: Color32 = Color32::from_rgb(0x12, 0x13, 0x18);
const CARD: Color32 = Color32::from_rgb(0x1c, 0x1e, 0x26);
const CARD_HI: Color32 = Color32::from_rgb(0x24, 0x27, 0x32);
const LINE: Color32 = Color32::from_rgb(0x2e, 0x31, 0x3d);
const TEXT: Color32 = Color32::from_rgb(0xe8, 0xea, 0xf0);
const SUB: Color32 = Color32::from_rgb(0x8d, 0x92, 0xa3);
const ACCENT: Color32 = Color32::from_rgb(0x7c, 0x9c, 0xff);
const ACCENT_DIM: Color32 = Color32::from_rgb(0x2c, 0x36, 0x5c);
const OK: Color32 = Color32::from_rgb(0x5c, 0xd6, 0x9a);
const WARN: Color32 = Color32::from_rgb(0xff, 0xb4, 0x5c);
const BAD: Color32 = Color32::from_rgb(0xff, 0x6b, 0x7a);

const W: f32 = 500.0;
const H: f32 = 700.0;
const RADIUS: u8 = 18;

#[derive(Clone, Copy, PartialEq)]
enum Screen {
    Ready,
    Working,
    Done,
    Error,
}

struct App {
    screen: Screen,
    demo: bool,
    apk: Option<PathBuf>,
    rx: Option<Receiver<Event>>,
    progress: f32,
    status: String,
    step: usize,
    outcome: Option<Outcome>,
    opts: Options,
    steps: Vec<&'static str>,
    error: String,
    /// What the decompile option is missing (looked up once, when the option is first shown).
    tools: Option<Option<String>>,
    // screenshot harness
    shot: Option<PathBuf>,
    frames: u32,
    shot_sent: bool,
}

impl App {
    fn new(demo: bool, shot: Option<PathBuf>, force: Option<String>, auto: Option<PathBuf>, cs: bool, code: bool) -> Self {
        let mut a = App {
            screen: Screen::Ready,
            demo,
            apk: None,
            rx: None,
            progress: 0.0,
            status: String::new(),
            step: 0,
            outcome: None,
            opts: Options { code: true, ..Options::default() },
            steps: steps(false, false),
            error: String::new(),
            tools: None,
            shot,
            frames: 0,
            shot_sent: false,
        };
        // --screen <name> fakes a state so every screen can be screenshotted.
        if let Some(s) = force {
            let apk = PathBuf::from(r"C:\Users\you\Downloads\Gilla-462973.apk");
            match s.as_str() {
                "ready" => a.screen = Screen::Ready,
                "ready_on" => {
                    a.screen = Screen::Ready;
                    a.opts = Options { csharp: true, scripts: false, code: true };
                }
                "working" | "working_cs" | "working_code" => {
                    a.opts.csharp = s != "working";
                    a.opts.code = s == "working_code";
                    a.steps = steps(a.opts.csharp, a.opts.code);
                    a.screen = Screen::Working;
                    a.apk = Some(apk);
                    a.step = if a.opts.code { 8 } else if a.opts.csharp { 7 } else { 2 };
                    a.progress = if a.opts.code { 0.47 } else if a.opts.csharp { 0.62 } else { 0.34 };
                    a.status = if a.opts.code { "Ghidra is analysing the game's code · 23 min so far".into() } else if a.opts.csharp { "Writing dump.cs".into() } else { a.steps[2].into() };
                }
                "done" | "done_cs" | "done_code" | "done_warn" | "done_warn_code" => {
                    a.screen = Screen::Done;
                    a.apk = Some(apk);
                    let dir = backend::output_dir().join("Gilla-462973");
                    a.outcome = Some(Outcome {
                        meta: dir.join("global-metadata.dat"),
                        cs: (s == "done_cs" || s == "done_code" || s == "done_warn_code").then(|| csharp::CsInfo {
                            dump: dir.join("C#").join("dump.cs"),
                            dir: dir.join("C#"),
                            types: 18089,
                            assemblies: 103,
                            size_mb: 42.5,
                            lib: None,
                            aux: dir.join("C#"),
                            stage: None,
                            code: (s == "done_code").then(|| code::CodeInfo { dir: dir.join("C#").join("Code"), files: 2113, methods: 26709, missing: 12 }),
                        }),
                        warn: if s == "done_warn" { Some("Couldn't find the game's code tables automatically; the library is probably protected.".to_string()) } else if s == "done_warn_code" { Some("Ghidra ran out of memory on this game.".to_string()) } else { None },
                        warn_code: s == "done_warn_code",
                    });
                }
                "error" => {
                    a.screen = Screen::Error;
                    a.apk = Some(apk);
                    a.error = "Couldn't find the decryption routine in libil2cpp.so.".into();
                }
                _ => {}
            }
        }
        if let Some(p) = auto {
            a.opts.csharp = cs;
            a.opts.code = code;
            a.start_decrypt(p);
        }
        a
    }

    fn start_decrypt(&mut self, apk: PathBuf) {
        let (tx, rx) = channel();
        backend::decrypt_apk(apk.clone(), self.opts, tx, self.demo);
        self.steps = steps(self.opts.csharp, self.opts.code);
        self.apk = Some(apk);
        self.rx = Some(rx);
        self.progress = 0.0;
        self.step = 0;
        self.status = self.steps[0].into();
        self.screen = Screen::Working;
    }

    fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        let mut finished = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                Event::Progress(p, s) => {
                    self.progress = p;
                    self.status = s;
                }
                Event::StepStarted(i) => self.step = i,
                Event::Done(o) => {
                    self.outcome = Some(o);
                    self.screen = Screen::Done;
                    finished = true;
                }
                Event::Failed(e) => {
                    self.error = e;
                    self.screen = Screen::Error;
                    finished = true;
                }
            }
        }
        if finished {
            self.rx = None;
        }
    }
}

// ---------- small widgets ----------

fn card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(CARD)
        .corner_radius(CornerRadius::same(14))
        .stroke(Stroke::new(1.0, LINE))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
}

/// Full-width pill button. Returns true when clicked.
fn big_button(ui: &mut egui::Ui, label: &str, primary: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 48.0), Sense::click());
    let (fill, fg) = if primary {
        (if resp.hovered() { Color32::from_rgb(0x95, 0xb0, 0xff) } else { ACCENT }, Color32::from_rgb(0x0e, 0x12, 0x22))
    } else {
        (if resp.hovered() { CARD_HI } else { CARD }, TEXT)
    };
    let p = ui.painter();
    p.rect(rect, CornerRadius::same(24), fill, if primary { Stroke::NONE } else { Stroke::new(1.0, LINE) }, StrokeKind::Inside);
    p.text(rect.center(), Align2::CENTER_CENTER, label, FontId::proportional(15.5), fg);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

fn progress_bar(ui: &mut egui::Ui, f: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 8.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(4), ACCENT_DIM);
    let mut fill = rect;
    fill.set_width((rect.width() * f.clamp(0.0, 1.0)).max(8.0));
    p.rect_filled(fill, CornerRadius::same(4), ACCENT);
}

/// Round icon badge with a glyph drawn from shapes.
fn badge(ui: &mut egui::Ui, color: Color32, kind: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(64.0), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    p.circle_filled(c, 32.0, color.gamma_multiply(0.18));
    p.circle_stroke(c, 32.0, Stroke::new(1.5, color.gamma_multiply(0.6)));
    let s = Stroke::new(3.0, color);
    match kind {
        "check" => {
            p.line_segment([c + Vec2::new(-12.0, 1.0), c + Vec2::new(-3.0, 10.0)], s);
            p.line_segment([c + Vec2::new(-3.0, 10.0), c + Vec2::new(13.0, -9.0)], s);
        }
        "cross" => {
            p.line_segment([c + Vec2::new(-10.0, -10.0), c + Vec2::new(10.0, 10.0)], s);
            p.line_segment([c + Vec2::new(10.0, -10.0), c + Vec2::new(-10.0, 10.0)], s);
        }
        "warn" => {
            p.line_segment([c + Vec2::new(0.0, -13.0), c + Vec2::new(0.0, 4.0)], s);
            p.circle_filled(c + Vec2::new(0.0, 12.0), 2.2, color);
        }
        _ => {
            // padlock
            let body = Rect::from_center_size(c + Vec2::new(0.0, 5.0), Vec2::new(26.0, 20.0));
            p.rect_stroke(body, CornerRadius::same(4), s, StrokeKind::Middle);
            let shackle: Vec<Pos2> = (0..=16)
                .map(|i| {
                    let a = std::f32::consts::PI * (i as f32 / 16.0);
                    c + Vec2::new(-8.0 * a.cos(), -5.0 - 9.0 * a.sin())
                })
                .collect();
            p.add(egui::Shape::line(shackle, s));
            p.circle_filled(body.center(), 2.5, color);
        }
    }
}

fn centered_text(ui: &mut egui::Ui, t: &str, size: f32, color: Color32, strong: bool) {
    ui.vertical_centered(|ui| {
        let mut r = RichText::new(t).size(size).color(color);
        if strong {
            r = r.strong();
        }
        ui.add(egui::Label::new(r).wrap());
    });
}

fn file_name(p: &Option<PathBuf>) -> String {
    p.as_ref()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

// ---------- app ----------

impl eframe::App for App {
    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        [0.0; 4]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        if self.rx.is_some() {
            ctx.request_repaint();
        }

        // Dropped APKs
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if let Some(p) = dropped.into_iter().next() {
            if matches!(self.screen, Screen::Ready | Screen::Done | Screen::Error) {
                if p.extension().is_some_and(|e| backend::INPUTS.iter().any(|x| e.eq_ignore_ascii_case(x))) {
                    self.start_decrypt(p);
                } else {
                    self.error = "That isn't an APK or an app bundle (.apk, .xapk, .apks, .apkm).".into();
                    self.screen = Screen::Error;
                }
            }
        }

        let panel = egui::Frame::new()
            .fill(BG)
            .corner_radius(CornerRadius::same(RADIUS))
            .stroke(Stroke::new(1.0, LINE))
            .inner_margin(Margin { left: 26, right: 26, top: 12, bottom: 24 });

        egui::CentralPanel::default().frame(panel).show(ctx, |ui| {
            self.title_bar(ui, ctx);
            ui.add_space(10.0);
            match self.screen {
                Screen::Ready => self.ready(ui, hovering),
                Screen::Working => self.working(ui),
                Screen::Done => self.done(ui),
                Screen::Error => self.error_screen(ui),
            }
        });

        // Screenshot harness: --shot <png>
        if let Some(path) = self.shot.clone() {
            self.frames += 1;
            if self.frames >= 6 && !self.shot_sent && self.rx.is_none() {
                self.shot_sent = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
            let img = ctx.input(|i| {
                i.raw.events.iter().find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
            });
            if let Some(img) = img {
                let [w, h] = img.size;
                let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
                if let Some(buf) = image::RgbaImage::from_raw(w as u32, h as u32, bytes) {
                    let _ = buf.save(&path);
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ctx.request_repaint();
        }
    }
}

impl App {
    /// Thin drag strip with app name and window buttons (no OS title bar).
    fn title_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click_and_drag());
        if resp.drag_started() {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        let p = ui.painter();
        p.circle_filled(Pos2::new(rect.left() + 5.0, rect.center().y), 4.0, ACCENT);
        p.text(
            Pos2::new(rect.left() + 16.0, rect.center().y),
            Align2::LEFT_CENTER,
            "Metadata Decryptor",
            FontId::proportional(13.0),
            SUB,
        );

        // close + minimise
        let close = Rect::from_center_size(Pos2::new(rect.right() - 12.0, rect.center().y), Vec2::splat(24.0));
        let min = close.translate(Vec2::new(-32.0, 0.0));
        for (r, is_close) in [(close, true), (min, false)] {
            let id = ui.id().with(("winbtn", is_close));
            let b = ui.interact(r, id, Sense::click());
            let col = if b.hovered() { if is_close { BAD } else { TEXT } } else { SUB };
            if b.hovered() {
                ui.painter().circle_filled(r.center(), 12.0, CARD_HI);
            }
            let c = r.center();
            let s = Stroke::new(1.6, col);
            if is_close {
                ui.painter().line_segment([c + Vec2::new(-4.5, -4.5), c + Vec2::new(4.5, 4.5)], s);
                ui.painter().line_segment([c + Vec2::new(4.5, -4.5), c + Vec2::new(-4.5, 4.5)], s);
                if b.clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            } else {
                ui.painter().line_segment([c + Vec2::new(-5.0, 0.0), c + Vec2::new(5.0, 0.0)], s);
                if b.clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }
            }
        }
    }

    fn ready(&mut self, ui: &mut egui::Ui, hovering: bool) {
        ui.add_space(4.0);
        // Drop zone
        let h = 320.0;
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::click());
        let hot = hovering || resp.hovered();
        let p = ui.painter();
        p.rect(rect, CornerRadius::same(16), if hot { CARD_HI } else { CARD }, Stroke::NONE, StrokeKind::Inside);
        dashed_rect(p, rect.shrink(1.0), if hot { ACCENT } else { LINE });
        let c = rect.center();
        // APK glyph: a box with a down arrow
        let box_r = Rect::from_center_size(c + Vec2::new(0.0, -40.0), Vec2::new(54.0, 54.0));
        p.rect_filled(box_r, CornerRadius::same(14), if hot { ACCENT } else { ACCENT_DIM });
        let fg = if hot { Color32::from_rgb(0x0e, 0x12, 0x22) } else { ACCENT };
        let a = box_r.center();
        let s = Stroke::new(2.6, fg);
        p.line_segment([a + Vec2::new(0.0, -12.0), a + Vec2::new(0.0, 9.0)], s);
        p.line_segment([a + Vec2::new(-8.0, 2.0), a + Vec2::new(0.0, 10.0)], s);
        p.line_segment([a + Vec2::new(8.0, 2.0), a + Vec2::new(0.0, 10.0)], s);
        p.text(c + Vec2::new(0.0, 20.0), Align2::CENTER_CENTER,
            if hovering { "Let go to start" } else { "Drop an APK here" },
            FontId::proportional(20.0), TEXT);
        p.text(c + Vec2::new(0.0, 46.0), Align2::CENTER_CENTER, "or click to choose one", FontId::proportional(14.0), SUB);
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if resp.clicked() {
            if let Some(f) = rfd::FileDialog::new().add_filter("Android app", &backend::INPUTS).pick_file() {
                self.start_decrypt(f);
            }
        }

        ui.add_space(14.0);
        card(ui, |ui| {
            option_row(ui, "Extract the C# code", "Writes dump.cs and the DLLs next to the metadata", &mut self.opts.csharp);
            if self.opts.csharp {
                ui.add_space(4.0);
                divider(ui);
                ui.add_space(4.0);
                let missing = self.tools.get_or_insert_with(code::missing_tools).is_some();
                let sub = if missing { "Needs Ghidra and a Java JDK 21+, which weren't found" } else { "Rebuilds what every method does, one file per class · slow" };
                option_row(ui, "Method bodies", sub, &mut self.opts.code);
                ui.add_space(4.0);
                divider(ui);
                ui.add_space(4.0);
                option_row(ui, "IDA / Ghidra files", "Adds script.json and il2cpp.h (100+ MB)", &mut self.opts.scripts);
            }
            ui.add_space(4.0);
            divider(ui);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Saves to").size(14.0).color(SUB));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let out = backend::output_dir();
                    let link = ui.add(egui::Label::new(RichText::new(short_path(&out)).size(13.0).color(ACCENT)).sense(Sense::click()))
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(format!("{}\nClick to choose another folder", out.display()));
                    if link.clicked() {
                        if let Some(d) = rfd::FileDialog::new().set_directory(&out).pick_folder() {
                            if let Err(e) = backend::set_output_dir(&d) {
                                self.error = format!("Couldn't remember that folder: {e}");
                                self.screen = Screen::Error;
                            }
                        }
                    }
                });
            });
        });
    }

    fn working(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            ui.label(RichText::new(file_name(&self.apk)).size(16.0).color(TEXT).strong());
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(&self.status).size(13.0).color(SUB));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(format!("{:.0}%", self.progress * 100.0)).size(13.0).color(ACCENT).strong());
                });
            });
            ui.add_space(10.0);
            progress_bar(ui, self.progress);
        });
        ui.add_space(14.0);
        card(ui, |ui| {
            let t = ui.input(|i| i.time) as f32;
            for (i, name) in self.steps.iter().enumerate() {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::hover());
                let p = ui.painter();
                let dot = Pos2::new(rect.left() + 11.0, rect.center().y);
                let (col, txt) = if i < self.step {
                    (OK, TEXT)
                } else if i == self.step {
                    (ACCENT, TEXT)
                } else {
                    (LINE, SUB)
                };
                if i < self.step {
                    p.circle_filled(dot, 10.0, OK.gamma_multiply(0.2));
                    let s = Stroke::new(2.0, OK);
                    p.line_segment([dot + Vec2::new(-4.5, 0.5), dot + Vec2::new(-1.0, 4.0)], s);
                    p.line_segment([dot + Vec2::new(-1.0, 4.0), dot + Vec2::new(5.0, -3.5)], s);
                } else if i == self.step {
                    // spinner arc
                    let pts: Vec<Pos2> = (0..=20)
                        .map(|k| {
                            let a = t * 5.0 + k as f32 / 20.0 * 4.4;
                            dot + Vec2::new(a.cos(), a.sin()) * 8.0
                        })
                        .collect();
                    p.add(egui::Shape::line(pts, Stroke::new(2.4, ACCENT)));
                } else {
                    p.circle_stroke(dot, 8.0, Stroke::new(1.5, col));
                }
                p.text(Pos2::new(rect.left() + 32.0, rect.center().y), Align2::LEFT_CENTER, *name, FontId::proportional(14.5), txt);
            }
        });
    }

    fn done(&mut self, ui: &mut egui::Ui) {
        let Some(o) = &self.outcome else { return };
        let folder = o.meta.parent().map(|p| p.to_path_buf()).unwrap_or_else(backend::output_dir);
        let has_cs = o.cs.is_some();
        ui.add_space(22.0);
        ui.vertical_centered(|ui| badge(ui, OK, "check"));
        ui.add_space(16.0);
        centered_text(ui, if has_cs { "Decrypted and extracted" } else { "Metadata decrypted" }, 22.0, TEXT, true);
        ui.add_space(6.0);
        centered_text(ui, &file_name(&self.apk), 14.0, SUB, false);
        ui.add_space(20.0);
        card(ui, |ui| {
            row(ui, "Metadata", &file_name(&Some(o.meta.clone())));
            if let Some(cs) = &o.cs {
                ui.add_space(8.0);
                row(ui, "C# code", &format!("dump.cs · {:.0} MB", cs.size_mb));
                ui.add_space(8.0);
                row(ui, "Contents", &format!("{} types · {} assemblies", fmt_n(cs.types), fmt_n(cs.assemblies)));
                if let Some(c) = &cs.code {
                    ui.add_space(8.0);
                    row(ui, "Method bodies", &format!("{} methods · {} class files", fmt_n(c.methods), fmt_n(c.files)));
                }
            }
            ui.add_space(8.0);
            row(ui, "Folder", &short_path(&folder));
        });
        if let Some(w) = &o.warn {
            ui.add_space(12.0);
            egui::Frame::new()
                .fill(WARN.gamma_multiply(0.10))
                .stroke(Stroke::new(1.0, WARN.gamma_multiply(0.5)))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(if o.warn_code { "The method bodies weren't rebuilt" } else { "C# wasn't extracted" }).size(14.0).color(WARN).strong());
                    ui.add_space(2.0);
                    ui.add(egui::Label::new(RichText::new(w).size(13.0).color(TEXT)).wrap());
                });
        }
        let cs_dump = o.cs.as_ref().map(|c| c.dump.clone());
        let code_dir = o.cs.as_ref().and_then(|c| c.code.as_ref()).map(|c| c.dir.clone());
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
            if big_button(ui, "Decrypt another APK", false) {
                self.screen = Screen::Ready;
            }
            if let Some(d) = &code_dir {
                ui.add_space(10.0);
                if big_button(ui, "Open the class files", false) {
                    let _ = std::process::Command::new("explorer").arg(d).spawn();
                }
            } else if let Some(d) = &cs_dump {
                ui.add_space(10.0);
                if big_button(ui, "Show dump.cs", false) {
                    let _ = std::process::Command::new("explorer").arg(format!("/select,{}", d.display())).spawn();
                }
            }
            ui.add_space(10.0);
            if big_button(ui, "Open folder", true) {
                let _ = std::process::Command::new("explorer").arg(&folder).spawn();
            }
        });
    }

    fn error_screen(&mut self, ui: &mut egui::Ui) {
        ui.add_space(40.0);
        ui.vertical_centered(|ui| badge(ui, BAD, "cross"));
        ui.add_space(18.0);
        centered_text(ui, "Couldn't decrypt this one", 22.0, TEXT, true);
        ui.add_space(8.0);
        centered_text(ui, &file_name(&self.apk), 14.0, SUB, false);
        ui.add_space(24.0);
        card(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(&self.error).size(14.0).color(TEXT)).wrap());
        });
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
            if big_button(ui, "Try another APK", true) {
                self.error.clear();
                self.screen = Screen::Ready;
            }
        });
    }
}

/// Settings row: title, small description, switch on the right. The whole row is clickable.
fn option_row(ui: &mut egui::Ui, title: &str, sub: &str, on: &mut bool) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 46.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let t = ui.ctx().animate_bool(resp.id, *on);
    let p = ui.painter();
    p.text(rect.left_top() + Vec2::new(0.0, 12.0), Align2::LEFT_CENTER, title, FontId::proportional(14.5), TEXT);
    p.text(rect.left_top() + Vec2::new(0.0, 32.0), Align2::LEFT_CENTER, sub, FontId::proportional(12.0), SUB);
    let sw = Rect::from_center_size(Pos2::new(rect.right() - 21.0, rect.center().y), Vec2::new(42.0, 24.0));
    let off_col = Color32::from_rgb(0x33, 0x37, 0x45);
    let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t) as u8;
    let col = Color32::from_rgb(mix(off_col.r(), ACCENT.r()), mix(off_col.g(), ACCENT.g()), mix(off_col.b(), ACCENT.b()));
    p.rect_filled(sw, CornerRadius::same(12), col);
    let kx = sw.left() + 12.0 + 18.0 * t;
    p.circle_filled(Pos2::new(kx, sw.center().y), 9.0, if *on { Color32::from_rgb(0x0e, 0x12, 0x22) } else { TEXT });
}

fn divider(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::ZERO, LINE);
}

/// 18089 -> "18,089"
fn fmt_n(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn row(ui: &mut egui::Ui, k: &str, v: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(k).size(14.0).color(SUB));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(v).size(13.0).color(TEXT));
        });
    });
}

/// Replace the home folder with ~ and keep only the end of long paths so they fit on one line.
fn short_path(p: &std::path::Path) -> String {
    let mut s = p.display().to_string();
    if let Some(h) = dirs::home_dir() {
        if let Some(rest) = s.strip_prefix(&h.display().to_string()) {
            s = format!("~{rest}");
        }
    }
    let n = s.chars().count();
    if n > 46 {
        s = format!("…{}", s.chars().skip(n - 45).collect::<String>());
    }
    s
}

fn dashed_rect(p: &egui::Painter, r: Rect, col: Color32) {
    // dashes along a rounded-ish rectangle (inset corners)
    let s = Stroke::new(1.5, col);
    let inset = 16.0;
    let sides = [
        (r.left_top() + Vec2::new(inset, 0.0), r.right_top() + Vec2::new(-inset, 0.0)),
        (r.right_top() + Vec2::new(0.0, inset), r.right_bottom() + Vec2::new(0.0, -inset)),
        (r.right_bottom() + Vec2::new(-inset, 0.0), r.left_bottom() + Vec2::new(inset, 0.0)),
        (r.left_bottom() + Vec2::new(0.0, -inset), r.left_top() + Vec2::new(0.0, inset)),
    ];
    for (a, b) in sides {
        p.extend(egui::Shape::dashed_line(&[a, b], s, 8.0, 6.0));
    }
    // corner arcs
    let corners = [
        (r.left_top() + Vec2::splat(inset), std::f32::consts::PI),
        (r.right_top() + Vec2::new(-inset, inset), 1.5 * std::f32::consts::PI),
        (r.right_bottom() - Vec2::splat(inset), 0.0),
        (r.left_bottom() + Vec2::new(inset, -inset), 0.5 * std::f32::consts::PI),
    ];
    for (c, start) in corners {
        let pts: Vec<Pos2> = (0..=8)
            .map(|k| {
                let a = start + k as f32 / 8.0 * std::f32::consts::FRAC_PI_2;
                c + Vec2::new(a.cos(), a.sin()) * inset
            })
            .collect();
        p.add(egui::Shape::line(pts, s));
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    // Test switch: --cli <apk> <out folder> [--cs] [--scripts]  (no window; writes cli_result.txt in <out>)
    if let Some(i) = args.iter().position(|a| a == "--cli") {
        let apk = PathBuf::from(&args[i + 1]);
        let out = PathBuf::from(&args[i + 2]);
        let opts = Options { csharp: args.iter().any(|a| a == "--cs"), scripts: args.iter().any(|a| a == "--scripts"), code: args.iter().any(|a| a == "--code") };
        let t0 = std::time::Instant::now();
        let r = backend::run_to(&apk, &out, opts, &|s, f, t| {
            let _ = std::fs::OpenOptions::new().create(true).append(true).open(out.join("cli_log.txt")).and_then(|mut fh| {
                use std::io::Write;
                writeln!(fh, "{s} {f:.2} {t}")
            });
        });
        let msg = match r {
            Ok(o) => format!(
                "OK {} in {:.1}s | cs: {} | warn: {}",
                o.meta.display(),
                t0.elapsed().as_secs_f32(),
                o.cs.map(|c| format!("{} types, {} assemblies, {:.0} MB, code: {}", c.types, c.assemblies, c.size_mb, c.code.map(|k| format!("{} methods in {} files, {} missing", k.methods, k.files, k.missing)).unwrap_or_else(|| "none".into()))).unwrap_or_else(|| "none".into()),
                o.warn.unwrap_or_else(|| "none".into())
            ),
            Err(e) => format!("ERR {e}"),
        };
        let _ = std::fs::write(out.join("cli_result.txt"), msg);
        return Ok(());
    }
    // Test switches for the two halves of the code stage (no window, no Ghidra):
    //   --layouts <dumper output> <out folder> <metadata version>
    //   --units <dumper output> <ghidra script output> <libil2cpp.so> <out folder>
    for sw in ["--layouts", "--units"] {
        if let Some(i) = args.iter().position(|a| a == sw) {
            let dir = PathBuf::from(&args[i + 1]);
            let src = std::fs::read_to_string(dir.join("dump.cs")).unwrap_or_default().replace("\r\n", "\n");
            let dump = layouts::parse_dump(&src);
            let game = dump.ranges(&["Assembly-CSharp.dll", "Assembly-CSharp-firstpass.dll"]);
            let t0 = std::time::Instant::now();
            let (out, msg) = if sw == "--layouts" {
                let out = PathBuf::from(&args[i + 2]);
                let v: u32 = args[i + 3].parse().unwrap_or(0);
                let r = layouts::build(&dump, &game, &dir.join("il2cpp.h"), &dir.join("script.json"), &out, v >= 104, &|_| {});
                (out, r.map(|b| format!("{} methods, {} structs", b.methods, b.structs)))
            } else {
                let out = PathBuf::from(&args[i + 4]);
                let r = units::write(&dump, &game, &PathBuf::from(&args[i + 2]), &PathBuf::from(&args[i + 3]), &out.join("Code"), &|_, _| {});
                (out, r.map(|w| format!("{} files, {} methods, {} missing", w.files, w.methods, w.missing)))
            };
            let msg = match msg { Ok(m) => format!("OK {m} in {:.1}s", t0.elapsed().as_secs_f32()), Err(e) => format!("ERR {e}") };
            let _ = std::fs::write(out.join("test_result.txt"), msg);
            return Ok(());
        }
    }
    let demo = args.iter().any(|a| a == "--demo");
    let shot = flag("--shot").map(PathBuf::from);
    let screen = flag("--screen");
    let auto = flag("--apk").map(PathBuf::from);

    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([W, H])
            .with_min_inner_size([W, H])
            .with_resizable(false)
            .with_decorations(false)
            .with_transparent(true)
            .with_title("Metadata Decryptor")
            .with_drag_and_drop(true),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Metadata Decryptor",
        opts,
        Box::new(move |cc| {
            let mut v = egui::Visuals::dark();
            v.panel_fill = BG;
            v.override_text_color = Some(TEXT);
            cc.egui_ctx.set_visuals(v);
            Ok(Box::new(App::new(demo, shot, screen, auto, args.iter().any(|a| a == "--cs"), args.iter().any(|a| a == "--code"))))
        }),
    )
}
