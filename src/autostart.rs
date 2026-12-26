use std::{io, path::Path};
use winreg::{enums::HKEY_CURRENT_USER, RegKey};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const NAME: &str = "TelegramDesktopFix";

fn command(exe: &Path) -> String {
    format!("\"{}\" --autostart", exe.display())
}

pub fn enabled() -> io::Result<bool> {
    let user = RegKey::predef(HKEY_CURRENT_USER);
    let key = match user.open_subkey(RUN_KEY) {
        Ok(key) => key,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    match key.get_value::<String, _>(NAME) {
        Ok(value) => Ok(value == command(&std::env::current_exe()?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn set(enabled: bool) -> io::Result<()> {
    let user = RegKey::predef(HKEY_CURRENT_USER);
    if enabled {
        let (key, _) = user.create_subkey(RUN_KEY)?;
        key.set_value(NAME, &command(&std::env::current_exe()?))
    } else {
        let key = match user.open_subkey_with_flags(RUN_KEY, winreg::enums::KEY_SET_VALUE) {
            Ok(key) => key,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        match key.delete_value(NAME) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quotes_paths_with_spaces() {
        assert_eq!(
            command(Path::new(
                r"C:\Telegram Desktop Fix\telegram-desktop-fix.exe"
            )),
            "\"C:\\Telegram Desktop Fix\\telegram-desktop-fix.exe\" --autostart"
        );
    }
}
