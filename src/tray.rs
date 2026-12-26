use eframe::egui;
use std::sync::mpsc::{self, Receiver};
use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem},
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, IsIconic, IsWindowVisible, SetForegroundWindow, ShowWindowAsync, SW_HIDE,
    SW_RESTORE, SW_SHOW,
};

#[derive(Clone, Copy)]
pub enum Command {
    Open,
    Exit,
}

pub fn window_visible() -> bool {
    let title: Vec<u16> = crate::WINDOW_TITLE.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let window = FindWindowW(std::ptr::null(), title.as_ptr());
        !window.is_null() && IsWindowVisible(window) != 0 && IsIconic(window) == 0
    }
}

pub fn hide_window() -> bool {
    let title: Vec<u16> = crate::WINDOW_TITLE.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let window = FindWindowW(std::ptr::null(), title.as_ptr());
        if window.is_null() {
            return false;
        }
        ShowWindowAsync(window, SW_HIDE);
        true
    }
}

pub fn show_window() {
    let title: Vec<u16> = crate::WINDOW_TITLE.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let window = FindWindowW(std::ptr::null(), title.as_ptr());
        if !window.is_null() {
            ShowWindowAsync(
                window,
                if IsIconic(window) != 0 {
                    SW_RESTORE
                } else {
                    SW_SHOW
                },
            );
            SetForegroundWindow(window);
        }
    }
}

pub struct Tray {
    _icon: TrayIcon,
    commands: Receiver<Command>,
}

impl Tray {
    pub fn new(ctx: &egui::Context) -> Result<Self, Box<dyn std::error::Error>> {
        let menu = Menu::new();
        let open = MenuItem::new("Открыть Telegram Desktop Fix", true, None);
        let exit = MenuItem::new("Выход", true, None);
        menu.append_items(&[&open, &exit])?;

        let source = crate::view::app_icon();
        let icon = Icon::from_rgba(source.rgba, source.width, source.height)?;
        let tray = TrayIconBuilder::new()
            .with_tooltip(crate::WINDOW_TITLE)
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_icon(icon)
            .build()?;
        let (tx, commands) = mpsc::channel();

        let open_id = open.id().clone();
        let exit_id = exit.id().clone();
        let menu_tx = tx.clone();
        let menu_ctx = ctx.clone();
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let command = if event.id == open_id {
                Command::Open
            } else if event.id == exit_id {
                Command::Exit
            } else {
                return;
            };
            let _ = menu_tx.send(command);
            // A hidden viewport may not receive redraws until Windows exposes it.
            show_window();
            menu_ctx.request_repaint();
        }));

        let tray_id = tray.id().clone();
        let click_ctx = ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if matches!(event, TrayIconEvent::Click { ref id, button: MouseButton::Left, button_state: MouseButtonState::Up, .. } if *id == tray_id)
            {
                let _ = tx.send(Command::Open);
                show_window();
                click_ctx.request_repaint();
            }
        }));
        Ok(Self {
            _icon: tray,
            commands,
        })
    }

    pub fn next(&self) -> Option<Command> {
        self.commands.try_recv().ok()
    }
}
