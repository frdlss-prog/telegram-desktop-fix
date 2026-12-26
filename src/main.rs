#![windows_subsystem = "windows"]
mod autostart;
mod protocol;
mod proxy;
mod tray;
mod view;

use eframe::egui;
use rand::{rngs::OsRng, RngCore};
use std::{
    path::PathBuf,
    sync::{atomic::Ordering, mpsc, Arc},
    time::Duration,
};
use tokio::sync::watch;

const WINDOW_TITLE: &str = "Telegram Desktop Fix";

struct App {
    tray: Option<tray::Tray>,
    exiting: bool,
    hide_on_start: bool,
    autostart: bool,
    settings_error: Option<String>,
    logo: egui::TextureHandle,
    data: PathBuf,
    secret: [u8; 16],
    stats: Arc<proxy::Stats>,
    stop: Option<watch::Sender<bool>>,
    worker: Option<std::thread::JoinHandle<()>>,
    open_on_ready: bool,
    preferred_port: u16,
    had_saved_port: bool,
    proxy_linked: bool,
    await_telegram_until: Option<std::time::Instant>,
    client_handshakes_at_start: u64,
    restart_pending: bool,
    routes_reset_busy: bool,
    _instance: std::fs::File,
    ready: Option<mpsc::Receiver<Result<u16, String>>>,
    port: Option<u16>,
    starting: bool,
    settings: bool,
    show_log: bool,
    error: Option<String>,
}
fn save_setting(path: &std::path::Path, value: &[u8]) -> std::io::Result<()> {
    let mut temporary = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    std::io::Write::write_all(&mut temporary, value)?;
    temporary.persist(path)?;
    Ok(())
}

fn secret(data: &PathBuf) -> std::io::Result<[u8; 16]> {
    std::fs::create_dir_all(data)?;
    let path = data.join("secret");
    if let Ok(s) = std::fs::read(&path) {
        if let Ok(s) = s.try_into() {
            return Ok(s);
        }
    }
    let mut secret = [0; 16];
    OsRng.fill_bytes(&mut secret);
    let mut file = tempfile::NamedTempFile::new_in(data)?;
    std::io::Write::write_all(&mut file, &secret)?;
    file.persist(path)?;
    Ok(secret)
}
impl App {
    fn active(&self) -> usize {
        self.stats.active.load(Ordering::Relaxed)
    }
    fn link(&self) -> Option<String> {
        self.port.map(|port| {
            format!(
                "tg://proxy?server=127.0.0.1&port={port}&secret=dd{}",
                hex::encode(self.secret)
            )
        })
    }
    fn mark_proxy_linked(&mut self) {
        if self.proxy_linked {
            return;
        }
        self.proxy_linked = true;
        self.had_saved_port = true;
        if let Some(port) = self.port {
            let _ = save_setting(&self.data.join("proxy-linked"), port.to_string().as_bytes());
        }
    }
    fn open_routes_folder(&mut self) {
        if let Err(error) = std::fs::create_dir_all(&self.data) {
            self.settings_error = Some(format!("Не удалось открыть папку с маршрутами: {error}"));
            return;
        }
        let routes = self.data.join("routes");
        let opened = if routes.is_file() {
            std::process::Command::new("explorer")
                .arg(format!("/select,{}", routes.display()))
                .spawn()
        } else {
            std::process::Command::new("explorer")
                .arg(self.data.as_os_str())
                .spawn()
        };
        if let Err(error) = opened {
            self.settings_error = Some(format!("Не удалось открыть папку с маршрутами: {error}"));
        } else {
            self.settings_error = None;
        }
    }
    fn open_telegram(&self, ctx: &egui::Context) {
        if let Some(link) = self.link() {
            let wide: Vec<u16> = link.encode_utf16().chain(Some(0)).collect();
            let verb: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
            let status = unsafe {
                ShellExecuteW(
                    0,
                    verb.as_ptr(),
                    wide.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                )
            };
            if status <= 32 {
                ctx.copy_text(link);
                self.stats
                    .log("Не удалось открыть Telegram. Ссылка подключения скопирована.");
            }
        }
    }
    fn start(&mut self, ctx: &egui::Context) {
        if self.starting || self.port.is_some() || self.worker.is_some() {
            return;
        }
        self.error = None;
        self.open_on_ready = true;
        self.client_handshakes_at_start = self.stats.client_handshakes.load(Ordering::Relaxed);
        self.starting = true;
        self.stats.log("Запускаем локальный прокси.");
        let (stop, rx) = watch::channel(false);
        let (tx, ready) = mpsc::channel();
        self.stop = Some(stop);
        self.ready = Some(ready);
        let stats = self.stats.clone();
        let secret = self.secret;
        let preferred_port = self.preferred_port;
        let data = self.data.clone();
        let ctx = ctx.clone();
        self.worker = Some(std::thread::spawn(move || {
            match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(4)
                .build()
            {
                Ok(rt) => rt.block_on(proxy::run(preferred_port, secret, rx, stats, tx, data)),
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                }
            }
            ctx.request_repaint();
        }));
    }
    fn save_enabled(&self, enabled: bool) {
        if let Err(error) = save_setting(
            &self.data.join("fix-enabled"),
            if enabled { b"1" } else { b"0" },
        ) {
            self.stats
                .warning(format!("Не удалось сохранить состояние фикса: {error}"));
        }
    }

    fn disable(&mut self) {
        self.save_enabled(false);
        self.stats
            .log("Фикс отключён пользователем. Автоматическое восстановление отключено.");
        self.stop();
    }

    fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(true);
        }
        self.port = None;
        self.starting = self.worker.is_some();
        self.ready = None;
        self.await_telegram_until = None;
    }
    fn set_autostart(&mut self, enabled: bool) {
        match autostart::set(enabled) {
            Ok(()) => {
                self.autostart = enabled;
                self.settings_error = None;
                self.stats.log(if enabled {
                    "Автозапуск Windows включён (HKCU Run, запуск в трее)."
                } else {
                    "Автозапуск Windows отключён."
                });
            }
            Err(error) => {
                self.settings_error = Some(format!("Не удалось изменить автозапуск: {error}"))
            }
        }
    }

    fn reset_routes(&mut self, ctx: &egui::Context) {
        if let Err(error) = self.stats.clear_saved_routes(&self.data.join("routes")) {
            self.settings_error = Some(format!("Не удалось очистить маршруты: {error}"));
            return;
        }
        self.settings_error = None;
        self.stats
            .log("Сохранённые маршруты очищены. Ищем пути заново.");
        self.routes_reset_busy = true;
        if self.port.is_some() || self.starting || self.worker.is_some() {
            self.restart_pending = true;
            self.stop();
        } else {
            self.start(ctx);
        }
    }

    fn routes_reset_settled(&self) -> bool {
        if self.restart_pending || self.starting || self.port.is_none() {
            return false;
        }
        if self.stats.probing.load(Ordering::Relaxed) {
            return false;
        }
        self.active() > 0 || self.await_telegram_until.is_none()
    }

    fn set_log(&mut self, visible: bool, ctx: &egui::Context) {
        if let Err(error) = save_setting(
            &self.data.join("show-log"),
            if visible { b"1" } else { b"0" },
        ) {
            self.settings_error = Some(format!("Не удалось сохранить настройку журнала: {error}"));
            return;
        }
        self.show_log = visible;
        self.stats.log(if visible {
            "Журнал операций включён. Настройка сохранена."
        } else {
            "Журнал операций отключён. Настройка сохранена."
        });
        if let Some(size) = ctx.input(|i| i.viewport().inner_rect.map(|r| r.size())) {
            let height = if visible {
                size.y + 150.
            } else {
                (size.y - 150.).max(450.)
            };
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(size.x, height)));
        }
    }
}
impl Drop for App {
    fn drop(&mut self) {
        self.stop();
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if self.hide_on_start && tray::hide_window() {
            self.hide_on_start = false;
        }
        while let Some(command) = self.tray.as_ref().and_then(tray::Tray::next) {
            match command {
                tray::Command::Open => {
                    tray::show_window();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                tray::Command::Exit => {
                    self.exiting = true;
                    self.stop();
                }
            }
        }
        if ctx.input(|i| i.viewport().close_requested()) && !self.exiting && self.tray.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            tray::hide_window();
            self.settings = false;
        }
        if self.exiting {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if let Some(ready) = &self.ready {
            match ready.try_recv() {
                Ok(Ok(port)) => {
                    self.port = Some(port);
                    let port_unchanged = self.preferred_port == port;
                    if !port_unchanged {
                        self.stats.warning(format!("Предыдущий порт {} занят. Новый порт: {port}. Подключите Telegram по новой ссылке.",self.preferred_port));
                        self.proxy_linked = false;
                    }
                    self.preferred_port = port;
                    self.save_enabled(true);
                    if let Err(error) =
                        save_setting(&self.data.join("proxy-port"), port.to_string().as_bytes())
                    {
                        self.stats
                            .warning(format!("Не удалось сохранить порт: {error}"));
                    }
                    self.starting = false;
                    self.ready = None;
                    let already_setup = self.proxy_linked || self.had_saved_port;
                    if self.open_on_ready && already_setup && port_unchanged {
                        self.await_telegram_until =
                            Some(std::time::Instant::now() + Duration::from_secs(12));
                        self.stats.log(
                            "Прокси уже добавлялся в Telegram. Ждём автоматическое подключение.",
                        );
                    } else if self.open_on_ready {
                        self.open_telegram(ctx);
                    }
                }
                Ok(Err(e)) => {
                    self.error = Some(e);
                    self.stop();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.error = Some("Прокси завершился при запуске".into());
                    self.stop();
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if self
            .worker
            .as_ref()
            .is_some_and(|thread| thread.is_finished())
        {
            let unexpectedly_stopped = self.port.is_some() && self.stop.is_some();
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
            self.stop();
            if self.restart_pending {
                self.restart_pending = false;
                self.start(ctx);
            } else if unexpectedly_stopped {
                self.start(ctx);
                self.open_on_ready = false;
                self.stats.log("Перезапуск локального прокси после сбоя.");
            }
        }
        if self.active() > 0 {
            self.mark_proxy_linked();
            self.await_telegram_until = None;
        } else if self.stats.client_handshakes.load(Ordering::Relaxed)
            > self.client_handshakes_at_start
        {
            self.await_telegram_until = None;
        } else if let Some(until) = self.await_telegram_until {
            if std::time::Instant::now() >= until {
                self.await_telegram_until = None;
                self.stats
                    .log("Telegram не подключился сам. Открываем окно добавления прокси.");
                self.open_telegram(ctx);
            }
        }
        if self.routes_reset_busy && self.routes_reset_settled() {
            self.routes_reset_busy = false;
        }
        // Idle windows have no timer; the proxy runs independently of the GUI.
        if self.starting || self.await_telegram_until.is_some() || self.routes_reset_busy {
            ctx.request_repaint_after(Duration::from_millis(50));
        } else if self.worker.is_some() && tray::window_visible() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        view::screen(self, ctx);
    }
}
fn main() -> eframe::Result<()> {
    let launched_at_login = std::env::args_os().any(|arg| arg == "--autostart");
    let data = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("TelegramDesktopFix");
    std::fs::create_dir_all(&data).expect("Папка локальных данных");
    let instance = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data.join("instance.lock"))
        .expect("Файл блокировки");
    if instance.try_lock().is_err() {
        if !launched_at_login {
            tray::show_window();
        }
        return Ok(());
    }
    let secret = secret(&data);
    let show_log = std::fs::read(data.join("show-log")).is_ok_and(|v| v == b"1");
    let restore = std::fs::read(data.join("fix-enabled")).map_or(launched_at_login, |v| v == b"1");
    let saved_port = std::fs::read_to_string(data.join("proxy-port"))
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|p| *p > 0);
    let had_saved_port = saved_port.is_some();
    let preferred_port = saved_port.unwrap_or(1443);
    let proxy_linked = std::fs::read_to_string(data.join("proxy-linked"))
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        == Some(preferred_port);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(WINDOW_TITLE)
            .with_inner_size([900., if show_log { 740. } else { 590. }])
            .with_min_inner_size([660., 450.])
            .with_icon(view::app_icon()),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        WINDOW_TITLE,
        options,
        Box::new(move |cc| {
            view::setup(&cc.egui_ctx);
            let icon = view::app_icon();
            let logo = cc.egui_ctx.load_texture(
                "logo",
                egui::ColorImage::from_rgba_unmultiplied(
                    [icon.width as usize, icon.height as usize],
                    &icon.rgba,
                ),
                egui::TextureOptions::LINEAR,
            );
            let (secret, error) = match secret {
                Ok(secret) => (secret, None),
                Err(e) => ([0; 16], Some(e.to_string())),
            };
            if secret == [0; 16] {
                return Err("Не удалось сохранить секрет прокси".into());
            }
            let (tray, settings_error) = match tray::Tray::new(&cc.egui_ctx) {
                Ok(tray) => (Some(tray), None),
                Err(error) => (None, Some(format!("Системный трей недоступен: {error}"))),
            };
            let (autostart, settings_error) = match autostart::enabled() {
                Ok(enabled) => (enabled, settings_error),
                Err(error) => (
                    false,
                    Some(format!("Не удалось прочитать автозапуск: {error}")),
                ),
            };
            let hide_on_start = launched_at_login && tray.is_some();
            let mut app = App {
                tray,
                exiting: false,
                hide_on_start,
                autostart,
                settings_error,
                logo,
                data,
                secret,
                stats: Arc::default(),
                stop: None,
                worker: None,
                open_on_ready: false,
                preferred_port,
                had_saved_port,
                proxy_linked,
                await_telegram_until: None,
                client_handshakes_at_start: 0,
                restart_pending: false,
                routes_reset_busy: false,
                _instance: instance,
                ready: None,
                port: None,
                starting: false,
                settings: false,
                show_log,
                error,
            };
            app.stats.log(if launched_at_login {
                "Приложение запущено Windows через HKCU Run."
            } else {
                "Приложение открыто вручную."
            });
            app.stats.log(if app.show_log {
                "Журнал операций включён (сохранённая настройка)."
            } else {
                "Журнал операций выключен."
            });
            app.stats.log(if app.autostart {
                "Автозапуск Windows включён (HKCU Run)."
            } else {
                "Автозапуск Windows выключен."
            });
            if restore {
                app.stats
                    .log("Восстанавливаем сохранённое состояние фикса.");
                app.start(&cc.egui_ctx);
                app.open_on_ready = false;
            }
            Ok(Box::new(app))
        }),
    )
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        operation: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
    ) -> isize;
}
