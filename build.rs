fn main() {
    println!("cargo:rerun-if-changed=assets/telegram-desktop-fix.ico");
    winresource::WindowsResource::new()
        .set_icon("assets/telegram-desktop-fix.ico")
        .set("FileDescription", "Telegram Desktop Fix")
        .set("ProductName", "Telegram Desktop Fix")
        .compile()
        .expect("Windows SDK resource compiler");
}
