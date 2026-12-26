use crate::App;
use eframe::egui::{self, *};
use std::{env, fs, path::PathBuf};

const WHITE: Color32 = Color32::from_rgb(244, 244, 244);
pub(crate) const MUTED: Color32 = Color32::from_rgb(167, 167, 171);
const LINE: Color32 = Color32::from_gray(49);
const BLUE: Color32 = Color32::from_rgb(9, 111, 226);
pub(crate) const GREEN: Color32 = Color32::from_rgb(35, 198, 104);
pub(crate) const AMBER: Color32 = Color32::from_rgb(235, 181, 84);
const ANIM: f32 = 0.4;

fn ease(ctx: &Context, id: Id, on: bool) -> f32 {
    ease_for(ctx, id, on, ANIM)
}

fn ease_for(ctx: &Context, id: Id, on: bool, time: f32) -> f32 {
    ctx.animate_bool_with_time_and_easing(id, on, time, emath::easing::cubic_out)
}

fn fade_color(color: Color32, alpha: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(
        color.r(),
        color.g(),
        color.b(),
        (color.a() as f32 * alpha.clamp(0., 1.)) as u8,
    )
}

fn mix_color(from: Color32, to: Color32, t: f32) -> Color32 {
    let t = t.clamp(0., 1.);
    let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t) as u8;
    Color32::from_rgb(
        mix(from.r(), to.r()),
        mix(from.g(), to.g()),
        mix(from.b(), to.b()),
    )
}

#[derive(Clone)]
struct Fade<T: Clone> {
    current: T,
    previous: Option<T>,
    started: f64,
}

fn fade_value<T: Clone + PartialEq + Send + Sync + 'static>(
    ctx: &Context,
    id: Id,
    current: T,
) -> (T, Option<T>, f32) {
    let now = ctx.input(|input| input.time);
    let mut state = ctx
        .data(|data| data.get_temp::<Fade<T>>(id))
        .unwrap_or(Fade {
            current: current.clone(),
            previous: None,
            started: now,
        });
    if state.current != current {
        state.previous = Some(state.current.clone());
        state.current = current.clone();
        state.started = now;
    }
    let t = if state.previous.is_some() {
        let progress = ((now - state.started) / ANIM as f64) as f32;
        if progress >= 1. {
            state.previous = None;
            1.
        } else {
            ctx.request_repaint();
            emath::easing::cubic_out(progress.clamp(0., 1.))
        }
    } else {
        1.
    };
    let previous = state.previous.clone();
    let shown = state.current.clone();
    ctx.data_mut(|data| data.insert_temp(id, state));
    (shown, previous, t)
}

#[derive(Clone, PartialEq)]
struct StatusFace {
    heading: String,
    detail: String,
    dot: [u8; 3],
    starting: bool,
}

#[derive(Clone)]
struct JournalFade {
    initialized: bool,
    last: Option<(String, String)>,
    births: Vec<f64>,
}

pub fn setup(ctx: &Context) {
    ctx.set_visuals(Visuals::dark());
    let mut fonts = FontDefinitions::default();
    let dir = PathBuf::from(env::var_os("SystemRoot").unwrap_or_default()).join("Fonts");
    for (name, filename, family) in [
        ("Segoe UI", "segoeui.ttf", FontFamily::Proportional),
        ("Consolas", "consola.ttf", FontFamily::Monospace),
        (
            "Segoe Semibold",
            "seguisb.ttf",
            FontFamily::Name("heading".into()),
        ),
        (
            "Segoe Icons",
            "segmdl2.ttf",
            FontFamily::Name("icons".into()),
        ),
    ] {
        let fallback = fonts.families[&FontFamily::Proportional].clone();
        let family_fonts = fonts.families.entry(family).or_insert(fallback);
        if let Ok(bytes) = fs::read(dir.join(filename)) {
            fonts
                .font_data
                .insert(name.into(), FontData::from_owned(bytes).into());
            family_fonts.insert(0, name.into());
        }
    }
    ctx.set_fonts(fonts);
}

pub fn app_icon() -> IconData {
    let image = image::load_from_memory_with_format(
        include_bytes!("../assets/telegram-desktop-fix.ico"),
        image::ImageFormat::Ico,
    )
    .expect("bundled application icon")
    .into_rgba8();
    IconData {
        width: image.width(),
        height: image.height(),
        rgba: image.into_raw(),
    }
}

struct Layout {
    origin: Pos2,
    scale: f32,
}
impl Layout {
    fn pos(&self, x: f32, y: f32) -> Pos2 {
        self.origin + vec2(x, y) * self.scale
    }
    fn rect(&self, x: f32, y: f32, w: f32, h: f32) -> Rect {
        Rect::from_min_size(self.pos(x, y), vec2(w, h) * self.scale)
    }
    fn centered_rect(&self, y: f32, w: f32, h: f32) -> Rect {
        self.rect((1000. - w) / 2., y, w, h)
    }
    fn text(
        &self,
        ui: &Ui,
        x: f32,
        y: f32,
        align: Align2,
        text: &str,
        size: f32,
        bold: bool,
        color: Color32,
    ) {
        self.text_alpha(ui, x, y, align, text, size, bold, color, 1.);
    }
    fn text_alpha(
        &self,
        ui: &Ui,
        x: f32,
        y: f32,
        align: Align2,
        text: &str,
        size: f32,
        bold: bool,
        color: Color32,
        alpha: f32,
    ) {
        if alpha <= 0.02 {
            return;
        }
        let family = if bold {
            FontFamily::Name("heading".into())
        } else {
            FontFamily::Proportional
        };
        ui.painter().text(
            self.pos(x, y),
            align,
            text,
            FontId::new(size * self.scale, family),
            fade_color(color, alpha),
        );
    }
    fn icon(&self, ui: &Ui, x: f32, y: f32, text: &str, size: f32) {
        ui.painter().text(
            self.pos(x, y),
            Align2::CENTER_CENTER,
            text,
            FontId::new(size * self.scale, FontFamily::Name("icons".into())),
            MUTED,
        );
    }
    fn footer_button(&self, ui: &mut Ui, rect: Rect, glyph: &str, label: &str) -> bool {
        let response = ui.interact(rect, ui.make_persistent_id(label), Sense::click());
        let hover = ease_for(
            ui.ctx(),
            response.id.with("hover"),
            response.hovered() || response.has_focus(),
            0.18,
        );
        let press = ease_for(
            ui.ctx(),
            response.id.with("press"),
            response.is_pointer_button_down_on(),
            0.12,
        );
        let fill = mix_color(Color32::from_gray(21), Color32::from_gray(35), press);
        ui.painter().rect(
            rect,
            (8. * self.scale) as u8,
            fade_color(fill, hover),
            Stroke::new(self.scale, fade_color(LINE, hover * 0.8)),
            StrokeKind::Inside,
        );
        let mut job = egui::text::LayoutJob::default();
        for (text, family, size) in [
            (glyph, FontFamily::Name("icons".into()), 17.),
            ("  ", FontFamily::Proportional, 15.),
            (label, FontFamily::Proportional, 16.),
        ] {
            job.append(
                text,
                0.,
                TextFormat {
                    font_id: FontId::new(size * self.scale, family),
                    color: mix_color(WHITE, Color32::from_gray(207), press),
                    ..Default::default()
                },
            );
        }
        let galley = ui.painter().layout_job(job);
        let position = rect.center() - galley.size() / 2. + vec2(0., press * self.scale);
        ui.painter().galley(position, galley, WHITE);
        response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, ui.is_enabled(), label));
        response.on_hover_cursor(CursorIcon::PointingHand).clicked()
    }
    fn button_fade(
        &self,
        ui: &mut Ui,
        rect: Rect,
        glyph: &str,
        previous: Option<&str>,
        label: &str,
        t: f32,
        primary: bool,
    ) -> bool {
        let size = if primary { 22. } else { 16. };
        let mut job = egui::text::LayoutJob::default();
        for (text, family, font) in [
            (
                glyph,
                FontFamily::Name("icons".into()),
                if primary { 22. } else { 17. },
            ),
            ("  ", FontFamily::Proportional, 15.),
            (label, FontFamily::Proportional, size),
        ] {
            job.append(
                text,
                0.,
                TextFormat {
                    font_id: FontId::new(font * self.scale, family),
                    color: fade_color(WHITE, if std::ptr::eq(text, label) { t } else { 1. }),
                    ..Default::default()
                },
            );
        }
        let button = Button::new(job).corner_radius((14. * self.scale) as u8);
        let button = if primary {
            button
                .fill(BLUE)
                .stroke(Stroke::new(1.3f32, Color32::from_rgb(48, 151, 248)))
        } else {
            button.frame(false)
        };
        let clicked = ui
            .put(rect, button)
            .on_hover_cursor(CursorIcon::PointingHand)
            .clicked();
        if let Some(previous) = previous {
            if t < 0.98 {
                let mut old = egui::text::LayoutJob::default();
                for (text, family, font) in [
                    (
                        glyph,
                        FontFamily::Name("icons".into()),
                        if primary { 22. } else { 17. },
                    ),
                    ("  ", FontFamily::Proportional, 15.),
                    (previous, FontFamily::Proportional, size),
                ] {
                    old.append(
                        text,
                        0.,
                        TextFormat {
                            font_id: FontId::new(font * self.scale, family),
                            color: if std::ptr::eq(text, previous) {
                                fade_color(WHITE, 1. - t)
                            } else {
                                Color32::TRANSPARENT
                            },
                            ..Default::default()
                        },
                    );
                }
                let galley = ui.painter().layout_job(old);
                let origin = rect.center() - galley.size() / 2.;
                ui.painter()
                    .galley(origin, galley, fade_color(WHITE, 1. - t));
            }
        }
        clicked
    }
}

pub fn screen(app: &mut App, ctx: &Context) {
    CentralPanel::default()
        .frame(Frame::NONE.fill(Color32::from_gray(5)))
        .show(ctx, |ui| {
            let area = ui.max_rect();
            let scale = (area.width() / 1000.).min(area.height() / 646.).min(1.45);
            let room = if app.show_log {
                (area.height() / scale - 646.).clamp(0., 164.)
            } else {
                0.
            };
            let l = Layout {
                origin: area.center() - vec2(500., (646. + room) / 2.) * scale,
                scale,
            };
            let shift = if app.show_log {
                (1. - room / 164.) * 65.
            } else {
                0.
            };
            let logo = l.centered_rect(40. - shift * 0.43, 122., 118.);
            ui.painter().rect(
                logo,
                24,
                Color32::from_gray(17),
                Stroke::new(1.4_f32, LINE),
                StrokeKind::Inside,
            );
            ui.painter().image(
                app.logo.id(),
                logo.shrink(16. * scale),
                Rect::from_min_max(pos2(0., 0.), pos2(1., 1.)),
                WHITE,
            );
            l.text(
                ui,
                500.,
                201. - shift * 0.66,
                Align2::CENTER_CENTER,
                "Telegram Desktop Fix",
                48.,
                true,
                WHITE,
            );
            l.text(
                ui,
                500.,
                253. - shift * 0.80,
                Align2::CENTER_CENTER,
                "Локальная утилита для восстановления соединения Telegram",
                21.,
                false,
                MUTED,
            );
            let card = l.centered_rect(311. - shift, 864., 138.);
            ui.painter().rect(
                card,
                16,
                Color32::from_gray(9),
                Stroke::new(1.3_f32, LINE),
                StrokeKind::Inside,
            );
            let active = app.active();
            let (heading, detail, dot) = if let Some(error) = &app.error {
                ("Ошибка запуска", error.as_str(), AMBER)
            } else if app.starting {
                (
                    if app.stop.is_none() {
                        "Останавливаем прокси…"
                    } else {
                        "Запускаем прокси…"
                    },
                    "Подготавливаем локальное соединение.",
                    BLUE,
                )
            } else if active > 0 {
                (
                    "Telegram подключён",
                    "Соединение с дата-центром установлено.",
                    GREEN,
                )
            } else if app.port.is_some() {
                (
                    "Прокси включён",
                    "Ожидаем подключения Telegram Desktop.",
                    GREEN,
                )
            } else {
                (
                    "Готово к настройке",
                    "Запустите локальный прокси для Telegram Desktop.",
                    MUTED,
                )
            };
            let (status, previous_status, status_t) = fade_value(
                ctx,
                Id::new("main-status"),
                StatusFace {
                    heading: heading.into(),
                    detail: detail.into(),
                    dot: [dot.r(), dot.g(), dot.b()],
                    starting: app.starting,
                },
            );
            let paint_status = |ui: &Ui, face: &StatusFace, alpha: f32| {
                if alpha <= 0.02 {
                    return;
                }
                let face_dot = Color32::from_rgb(face.dot[0], face.dot[1], face.dot[2]);
                if face.starting {
                    ui.ctx().request_repaint();
                    Spinner::new()
                        .size(20. * scale)
                        .color(fade_color(BLUE, alpha))
                        .paint_at(ui, l.rect(103., 356. - shift, 20., 20.));
                } else {
                    ui.painter().circle_filled(
                        l.pos(116., 370. - shift),
                        8. * scale,
                        fade_color(face_dot, alpha),
                    );
                }
                let mut title = egui::text::LayoutJob::simple(
                    face.heading.clone(),
                    FontId::new(25. * scale, FontFamily::Name("heading".into())),
                    fade_color(WHITE, alpha),
                    475. * scale,
                );
                title.wrap.max_rows = 1;
                let title = ui.painter().layout_job(title);
                ui.painter().galley(
                    l.pos(150., 367. - shift) - vec2(0., title.size().y / 2.),
                    title,
                    fade_color(WHITE, alpha),
                );
                let summary = ui.painter().layout(
                    face.detail.clone(),
                    FontId::proportional(17. * scale),
                    fade_color(MUTED, alpha),
                    475. * scale,
                );
                ui.painter()
                    .galley(l.pos(150., 389. - shift), summary, fade_color(MUTED, alpha));
            };
            if let Some(previous) = &previous_status {
                paint_status(ui, previous, 1. - status_t);
            }
            paint_status(ui, &status, status_t);
            ui.painter().line_segment(
                [l.pos(654., 330. - shift), l.pos(654., 430. - shift)],
                Stroke::new(1.0_f32, LINE),
            );
            l.icon(ui, 709., 350. - shift, "\u{eda2}", 24.);
            l.icon(ui, 709., 405. - shift, "\u{e968}", 24.);
            l.text(
                ui,
                747.,
                335. - shift,
                Align2::LEFT_CENTER,
                "Локальный прокси",
                15.,
                false,
                MUTED,
            );
            let address = app
                .port
                .map(|p| format!("127.0.0.1:{p}"))
                .unwrap_or_else(|| "Не запущен".into());
            let (address, previous_address, address_t) =
                fade_value(ctx, Id::new("main-address"), address);
            if let Some(previous) = &previous_address {
                l.text_alpha(
                    ui,
                    747.,
                    357. - shift,
                    Align2::LEFT_CENTER,
                    previous,
                    18.,
                    true,
                    WHITE,
                    1. - address_t,
                );
            }
            l.text_alpha(
                ui,
                747.,
                357. - shift,
                Align2::LEFT_CENTER,
                &address,
                18.,
                true,
                WHITE,
                address_t,
            );
            l.text(
                ui,
                747.,
                392. - shift,
                Align2::LEFT_CENTER,
                "Соединения",
                15.,
                false,
                MUTED,
            );
            let (connections, previous_connections, connections_t) =
                fade_value(ctx, Id::new("main-connections"), active.to_string());
            if let Some(previous) = &previous_connections {
                l.text_alpha(
                    ui,
                    747.,
                    414. - shift,
                    Align2::LEFT_CENTER,
                    previous,
                    19.,
                    true,
                    WHITE,
                    1. - connections_t,
                );
            }
            l.text_alpha(
                ui,
                747.,
                414. - shift,
                Align2::LEFT_CENTER,
                &connections,
                19.,
                true,
                WHITE,
                connections_t,
            );
            let y = if app.show_log {
                475. - shift * 1.35
            } else {
                489.
            };
            let label = if app.starting {
                if app.stop.is_none() {
                    "Останавливаем…"
                } else {
                    "Запускаем…"
                }
            } else if app.port.is_some() {
                "Фикс включён"
            } else {
                "Включить фикс"
            };
            let (label, previous_label, label_t) =
                fade_value(ctx, Id::new("main-action"), label.to_string());
            ui.add_enabled_ui(!app.starting && app.port.is_none(), |ui| {
                if l.button_fade(
                    ui,
                    l.centered_rect(y, 426., 65.),
                    "\u{e72c}",
                    previous_label.as_deref(),
                    &label,
                    label_t,
                    true,
                ) {
                    app.start(ctx);
                }
            });
            let footer = (area.bottom() - l.origin.y) / scale - 37.;
            l.icon(ui, 49., footer, "\u{e946}", 20.);
            l.text(
                ui,
                76.,
                footer,
                Align2::LEFT_CENTER,
                "При сбоях сбросьте маршруты в настройках.",
                14.,
                false,
                MUTED,
            );
            if app.port.is_some()
                && l.footer_button(
                    ui,
                    l.rect(670., footer - 19., 145., 38.),
                    "\u{e7e8}",
                    "Отключить",
                )
            {
                app.disable();
            }
            if l.footer_button(
                ui,
                l.rect(831., footer - 19., 147., 38.),
                "\u{e713}",
                "Настройки",
            ) {
                app.settings = true;
            }
            if app.show_log {
                let journal = Rect::from_min_max(l.pos(68., y + 86.), l.pos(932., footer - 34.));
                if journal.height() > 20. {
                    ui.painter().rect(
                        journal,
                        14,
                        Color32::from_gray(13),
                        Stroke::new(1.0_f32, LINE),
                        StrokeKind::Inside,
                    );
                    let content = journal.shrink(10. * scale);
                    ui.scope_builder(UiBuilder::new().max_rect(content), |ui| {
                        ui.set_clip_rect(content.intersect(ui.clip_rect()));
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Журнал операций")
                                    .size(17. * scale)
                                    .strong()
                                    .color(WHITE),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(
                                        Button::new(
                                            RichText::new("Очистить")
                                                .size(14. * scale)
                                                .color(MUTED),
                                        )
                                        .frame(false),
                                    )
                                    .clicked()
                                {
                                    if let Ok(mut logs) = app.stats.logs.lock() {
                                        logs.clear();
                                    }
                                }
                                if ui
                                    .add(
                                        Button::new(
                                            RichText::new("Скопировать")
                                                .size(14. * scale)
                                                .color(MUTED),
                                        )
                                        .frame(false),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    let text = app
                                        .stats
                                        .logs
                                        .lock()
                                        .map(|logs| {
                                            logs.iter()
                                                .map(|entry| {
                                                    format!("{} {}", entry.timestamp, entry.message)
                                                })
                                                .collect::<Vec<_>>()
                                                .join("\n")
                                        })
                                        .unwrap_or_default();
                                    ctx.copy_text(text);
                                }
                            });
                        });
                        ui.add_space(2. * scale);
                        ui.separator();
                        let logs = app
                            .stats
                            .logs
                            .lock()
                            .map(|logs| logs.clone())
                            .unwrap_or_default();
                        let now = ui.input(|input| input.time);
                        let mut journal = ui
                            .ctx()
                            .data(|data| data.get_temp::<JournalFade>(Id::new("journal-fade")))
                            .unwrap_or(JournalFade {
                                initialized: false,
                                last: None,
                                births: Vec::new(),
                            });
                        let last = logs
                            .back()
                            .map(|entry| (entry.timestamp.clone(), entry.message.clone()));
                        if !journal.initialized {
                            journal.births = vec![now - ANIM as f64; logs.len()];
                            journal.initialized = true;
                        } else if logs.is_empty() {
                            journal.births.clear();
                        } else if let Some(previous) = &journal.last {
                            if let Some(index) = logs.iter().rposition(|entry| {
                                entry.timestamp == previous.0 && entry.message == previous.1
                            }) {
                                let kept = index + 1;
                                if journal.births.len() > kept {
                                    let drop = journal.births.len() - kept;
                                    journal.births.drain(0..drop);
                                }
                                journal.births.truncate(kept);
                                journal.births.resize(logs.len(), now);
                            } else {
                                journal.births = vec![now; logs.len()];
                            }
                        } else {
                            journal.births = vec![now; logs.len()];
                        }
                        journal.last = last;
                        let births = journal.births.clone();
                        ui.ctx()
                            .data_mut(|data| data.insert_temp(Id::new("journal-fade"), journal));
                        let row_height = 18. * scale;
                        let spacing = ui.spacing().item_spacing.y;
                        let stride = row_height + spacing;
                        let visible_height = (((ui.available_height() + spacing) / stride).floor()
                            * stride
                            - spacing)
                            .max(0.);
                        ScrollArea::vertical()
                            .auto_shrink([false, true])
                            .min_scrolled_height(0.)
                            .max_height(visible_height)
                            .stick_to_bottom(true)
                            .show_rows(ui, 18. * scale, logs.len(), |ui, rows| {
                                for index in rows {
                                    let entry = &logs[index];
                                    let age = births
                                        .get(index)
                                        .map(|birth| ((now - birth) / ANIM as f64) as f32)
                                        .unwrap_or(1.);
                                    let alpha = if age >= 1. {
                                        1.
                                    } else {
                                        ui.ctx().request_repaint();
                                        emath::easing::cubic_out(age.clamp(0., 1.))
                                    };
                                    let color = match entry.level {
                                        crate::proxy::Level::Info => MUTED,
                                        crate::proxy::Level::Success => GREEN,
                                        crate::proxy::Level::Warning => AMBER,
                                    };
                                    ui.horizontal(|ui| {
                                        ui.add_sized(
                                            vec2(78. * scale, 18. * scale),
                                            Label::new(
                                                RichText::new(&entry.timestamp)
                                                    .monospace()
                                                    .size(13. * scale)
                                                    .color(fade_color(
                                                        Color32::from_gray(115),
                                                        alpha,
                                                    )),
                                            ),
                                        );
                                        ui.add(
                                            Label::new(
                                                RichText::new(&entry.message)
                                                    .size(15. * scale)
                                                    .color(fade_color(color, alpha)),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&entry.message);
                                    });
                                }
                            });
                    });
                }
            }
        });
    let settings_t = ease_for(ctx, Id::new("settings-open"), app.settings, 0.22);
    if app.settings || settings_t > 0.01 {
        settings(app, ctx, settings_t);
    }
}

fn section_fade(margin: i8, fade: f32) -> Frame {
    Frame::NONE
        .fill(fade_color(Color32::from_gray(14), fade))
        .stroke(Stroke::new(1.0_f32, fade_color(LINE, fade)))
        .corner_radius(12)
        .inner_margin(margin)
}

fn animated_checkbox(ui: &mut Ui, value: &mut bool, label: &str) -> bool {
    let id = ui.make_persistent_id(label);
    let t = ease(ui.ctx(), id.with("on"), *value);
    let font = FontId::proportional(14.);
    let galley = ui.painter().layout_no_wrap(label.into(), font, WHITE);
    let height = ui.spacing().interact_size.y.max(20.);
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
    let box_size = 16.;
    let box_rect = Rect::from_center_size(
        pos2(rect.left() + box_size / 2. + 1., rect.center().y),
        vec2(box_size, box_size),
    );
    let fill = mix_color(Color32::from_gray(24), BLUE, t);
    let stroke = mix_color(LINE, Color32::from_rgb(48, 151, 248), t);
    ui.painter().rect(
        box_rect,
        4,
        fill,
        Stroke::new(1.0_f32, stroke),
        StrokeKind::Inside,
    );
    if t > 0.02 {
        let p1 = box_rect.lerp_inside(vec2(0.22, 0.52));
        let p2 = box_rect.lerp_inside(vec2(0.42, 0.72));
        let p3 = box_rect.lerp_inside(vec2(0.78, 0.30));
        let mark = Stroke::new(1.7_f32, fade_color(WHITE, t));
        ui.painter().line_segment([p1, p2], mark);
        ui.painter().line_segment([p2, p3], mark);
    }
    ui.painter().galley(
        pos2(
            box_rect.right() + 8.,
            rect.center().y - galley.size().y / 2.,
        ),
        galley,
        WHITE,
    );
    let mut changed = false;
    if response.clicked() {
        *value = !*value;
        changed = true;
    }
    response.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, true, *value, label));
    if response.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    changed
}

fn routes_reset_button(ui: &mut Ui, busy: bool) -> bool {
    let ready = ease(ui.ctx(), Id::new("routes-reset-ready"), !busy);
    let clickable = !busy && ready >= 0.98;
    let (rect, response) = ui.allocate_exact_size(
        vec2(ui.available_width(), 36.),
        if clickable {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let fill = Color32::from_gray((10.0 + 14.0 * ready) as u8);
    let stroke = Color32::from_gray((28.0 + 21.0 * ready) as u8);
    ui.painter().rect(
        rect,
        8,
        fill,
        Stroke::new(1.0_f32, stroke),
        StrokeKind::Inside,
    );
    response.widget_info(|| {
        WidgetInfo::labeled(
            WidgetType::Button,
            clickable,
            if busy {
                "Ищем новые маршруты…"
            } else {
                "Очистить маршруты и перезапустить фикс"
            },
        )
    });
    let spinner_alpha = 1.0 - ready;
    if spinner_alpha > 0.02 {
        ui.ctx().request_repaint();
        let spinner_rect =
            Rect::from_center_size(pos2(rect.left() + 22., rect.center().y), vec2(16., 16.));
        Spinner::new()
            .size(16.)
            .color(BLUE.gamma_multiply(spinner_alpha))
            .paint_at(ui, spinner_rect);
    }
    let busy_alpha = ((1.0 - ready) * 255.0) as u8;
    let ready_alpha = (ready * 255.0) as u8;
    if busy_alpha > 4 {
        ui.painter().text(
            pos2(rect.center().x + 8., rect.center().y),
            Align2::CENTER_CENTER,
            "Ищем новые маршруты…",
            FontId::proportional(15.),
            Color32::from_rgba_unmultiplied(244, 244, 244, busy_alpha),
        );
    }
    if ready_alpha > 4 {
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            "Очистить маршруты и перезапустить фикс",
            FontId::proportional(15.),
            Color32::from_rgba_unmultiplied(244, 244, 244, ready_alpha),
        );
    }
    if clickable {
        response.on_hover_cursor(CursorIcon::PointingHand).clicked()
    } else {
        false
    }
}

fn settings_action(ui: &mut Ui, label: &str, primary: bool) -> egui::Response {
    let fill = if primary {
        BLUE
    } else {
        Color32::from_gray(24)
    };
    let stroke = if primary {
        Stroke::new(1.0_f32, Color32::from_rgb(48, 151, 248))
    } else {
        Stroke::new(1.0_f32, LINE)
    };
    ui.add(
        Button::new(RichText::new(label).size(15.).color(WHITE))
            .min_size(vec2(ui.available_width(), 36.))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(8),
    )
    .on_hover_cursor(CursorIcon::PointingHand)
}
fn settings(app: &mut App, ctx: &Context, fade: f32) {
    let live = app.settings;
    let result = Modal::new(Id::new("settings"))
        .frame(section_fade(20, fade))
        .backdrop_color(Color32::from_black_alpha((100.0 * fade) as u8))
        .show(ctx, |ui| {
            ui.set_opacity(fade);
            ui.set_width(468.);
            ui.label(RichText::new("Настройки").size(24.).strong().color(WHITE));
            ui.add_space(14.);

            let mut visible = app.show_log;
            if animated_checkbox(ui, &mut visible, "Показывать журнал операций") && live
            {
                app.set_log(visible, ctx);
            }
            ui.add_space(2.);
            let mut autostart = app.autostart;
            if animated_checkbox(ui, &mut autostart, "Запускать вместе с Windows") && live
            {
                app.set_autostart(autostart);
            }
            ui.add_space(4.);
            ui.label(
                RichText::new("Закрытие окна сворачивает программу в трей.")
                    .size(13.)
                    .color(MUTED),
            );
            if let Some(error) = &app.settings_error {
                ui.add_space(4.);
                ui.label(RichText::new(error).color(AMBER));
            }

            ui.add_space(14.);
            ui.separator();
            ui.add_space(12.);
            ui.label(RichText::new("Подключение").size(16.).strong().color(WHITE));
            ui.add_space(6.);
            if let Some(port) = app.port {
                ui.label(
                    RichText::new(format!("Локальный прокси: 127.0.0.1:{port}"))
                        .size(13.)
                        .color(MUTED),
                );
                ui.add_space(8.);
                if settings_action(ui, "Открыть Telegram и добавить прокси", true).clicked() && live
                {
                    app.open_telegram(ctx);
                }
                ui.add_space(6.);
                if settings_action(ui, "Скопировать ссылку подключения", false).clicked() && live
                {
                    if let Some(link) = app.link() {
                        ctx.copy_text(link);
                        app.stats.log("Ссылка подключения скопирована.");
                        ui.ctx()
                            .data_mut(|data| data.insert_temp(Id::new("link-copied"), true));
                    }
                }
                let copied = ui.ctx().data(|data| {
                    data.get_temp::<bool>(Id::new("link-copied"))
                        .unwrap_or(false)
                });
                let copied_t = ease(ui.ctx(), Id::new("link-copied-fade"), copied);
                if copied_t > 0.02 {
                    ui.add_space(6. * copied_t);
                    ui.label(
                        RichText::new("Ссылка скопирована. Её можно вставить в Telegram.")
                            .color(fade_color(GREEN, copied_t)),
                    );
                }
            } else {
                ui.label(
                    RichText::new("Включите фикс, чтобы открыть Telegram или скопировать ссылку.")
                        .size(13.)
                        .color(MUTED),
                );
            }

            ui.add_space(14.);
            ui.separator();
            ui.add_space(12.);
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), 24.),
                egui::Layout::left_to_right(Align::Center),
                |ui| {
                    ui.label(RichText::new("Маршруты").size(16.).strong().color(WHITE));
                    ui.add_space(6.);
                    if ui
                        .add(
                            Button::new(RichText::new("Папка").size(13.).color(MUTED))
                                .min_size(vec2(68., 24.))
                                .fill(Color32::from_gray(24))
                                .stroke(Stroke::new(1.0_f32, LINE))
                                .corner_radius(6),
                        )
                        .on_hover_text("Открыть папку с маршрутами")
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .clicked()
                        && live
                    {
                        app.open_routes_folder();
                    }
                },
            );
            ui.add_space(6.);
            ui.label(
                RichText::new("Сбросьте сохранённые пути, если соединение стало медленным.")
                    .size(13.)
                    .color(MUTED),
            );
            ui.add_space(8.);
            if routes_reset_button(ui, app.routes_reset_busy) && live {
                app.reset_routes(ui.ctx());
            }

            ui.add_space(16.);
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), 34.),
                egui::Layout::right_to_left(Align::Center),
                |ui| {
                    if ui
                        .add(
                            Button::new(RichText::new("Готово").size(15.))
                                .min_size(vec2(105., 34.))
                                .fill(Color32::from_gray(24))
                                .stroke(Stroke::new(1.0_f32, LINE))
                                .corner_radius(8),
                        )
                        .clicked()
                        && live
                    {
                        app.settings = false;
                    }
                },
            );
        });
    if app.settings && result.should_close() {
        app.settings = false;
    }
}
