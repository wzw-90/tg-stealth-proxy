#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod autostart;
mod clipboard;
mod proxy;
mod tray;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::WindowBuilder;
use tokio::sync::watch;
use wry::WebViewBuilder;

#[cfg(target_os = "windows")]
use std::ffi::OsStr;
#[cfg(target_os = "windows")]
use std::os::windows::ffi::OsStrExt;
#[cfg(target_os = "windows")]
use tao::platform::windows::WindowExtWindows;
#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Threading::GetCurrentProcess;
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, SetForegroundWindow, ShowWindow, MB_ICONINFORMATION, MB_OK, SW_RESTORE,
    WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP,
};

#[cfg(target_os = "windows")]
const WM_POWERBROADCAST: u32 = 0x0218;
#[cfg(target_os = "windows")]
const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
#[cfg(target_os = "windows")]
const PBT_APMRESUMESUSPEND: usize = 0x0007;
#[cfg(target_os = "windows")]
const PBT_APMSUSPEND: usize = 0x0004;

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct AppConfig {
    pub port: u16,
    pub sni: String,
    pub use_fake_tls: bool,
    pub logging: bool,
    #[serde(default)]
    pub no_secure: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            port: 1443,
            sni: "cloudflare.com".to_string(),
            use_fake_tls: true,
            logging: false,
            no_secure: false,
        }
    }
}

fn get_app_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = env::var_os("HOME") {
            let dir = PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("tg-stealth-proxy");
            let _ = fs::create_dir_all(&dir);
            return dir;
        }
    }
    if let Ok(mut exe) = env::current_exe() {
        exe.pop();
        return exe;
    }
    PathBuf::from(".")
}

fn get_config_path() -> PathBuf {
    get_app_data_dir().join("config.json")
}

impl AppConfig {
    pub fn load() -> Self {
        let path = get_config_path();
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(cfg) = serde_json::from_str::<AppConfig>(&content) {
                return cfg;
            }
        }
        let def = Self::default();
        def.save();
        def
    }

    pub fn save(&self) {
        let path = get_config_path();
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(path, json);
        }
    }
}

#[derive(Debug)]
enum CustomEvent {
    Tick,
    Ipc(String),
    RestoreWindow,
    #[cfg(target_os = "macos")]
    TrayAction(tray::TrayAction),
}

#[derive(serde::Deserialize)]
struct IpcMessage {
    cmd: String,
    port: Option<u16>,
    sni: Option<String>,
    use_fake_tls: Option<bool>,
    no_secure: Option<bool>,
    enabled: Option<bool>,
    url: Option<String>,
}

const ICON_DARK_BYTES: &[u8] = include_bytes!("../icon.ico");
const ICON_GREEN_BYTES: &[u8] = include_bytes!("../icon_active.ico");

#[cfg(target_os = "windows")]
fn setup_process_job_object() {
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if !job.is_null() {
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let res = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if res != 0 {
                AssignProcessToJobObject(job, GetCurrentProcess());
            }
        }
    }
}

struct AppShared {
    #[cfg(target_os = "windows")]
    hwnd: HWND,
    event_proxy: EventLoopProxy<CustomEvent>,
    is_running: Arc<AtomicBool>,
    balloon_shown: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
    stats: Arc<proxy::Stats>,
    logger: Arc<proxy::AppLogger>,
    tokio_rt: Arc<tokio::runtime::Runtime>,
    port: Arc<Mutex<u16>>,
    sni: Arc<Mutex<String>>,
    use_fake_tls: Arc<AtomicBool>,
    no_secure: Arc<AtomicBool>,
    tray: Arc<Mutex<Option<tray::TrayIcon>>>,
    #[cfg(target_os = "windows")]
    hicon_dark: windows_sys::Win32::UI::WindowsAndMessaging::HICON,
    #[cfg(target_os = "windows")]
    hicon_green: windows_sys::Win32::UI::WindowsAndMessaging::HICON,
}

impl AppShared {
    fn save_config(&self) {
        let p = *self.port.lock().unwrap();
        let s = self.sni.lock().unwrap().clone();
        let tls = self.use_fake_tls.load(Ordering::Relaxed);
        let no_sec = self.no_secure.load(Ordering::Relaxed);
        let log = self.logger.is_enabled();
        let cfg = AppConfig {
            port: p,
            sni: s,
            use_fake_tls: tls,
            logging: log,
            no_secure: no_sec,
        };
        cfg.save();
    }
}

static mut GLOBAL_SHARED: *mut AppShared = std::ptr::null_mut();

#[cfg(target_os = "windows")]
fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn copy_link_to_clipboard(shared: &AppShared, link: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        clipboard::copy_to_clipboard(shared.hwnd, link)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = shared;
        clipboard::copy_to_clipboard(link)
    }
}

fn remove_tray(shared: &AppShared) {
    #[allow(unused_mut)]
    if let Ok(mut guard) = shared.tray.lock() {
        #[cfg(target_os = "windows")]
        if let Some(t) = guard.as_ref() {
            t.remove();
        }
        #[cfg(not(target_os = "windows"))]
        let _ = guard.take();
    }
}

fn compute_proxy_link(port: u16, sni: &str, fake_tls: bool) -> String {
    let host = "127.0.0.1";
    let secret_hex = "aa6a5bc1c399a42ba92d4448e91df797";
    if fake_tls && !sni.is_empty() {
        format!(
            "tg://proxy?server={host}&port={port}&secret=ee{}{}",
            secret_hex,
            hex::encode(sni.as_bytes())
        )
    } else {
        format!("tg://proxy?server={host}&port={port}&secret=dd{secret_hex}")
    }
}

fn start_proxy_task(shared: &AppShared) {
    if shared.is_running.load(Ordering::SeqCst) {
        return;
    }

    let port = *shared.port.lock().unwrap();
    let sni = shared.sni.lock().unwrap().clone();
    let use_fake_tls = shared.use_fake_tls.load(Ordering::Relaxed);
    let no_secure = shared.no_secure.load(Ordering::Relaxed);

    let mut cfg = proxy::Config::default_gui();
    cfg.port = port;
    cfg.no_secure = no_secure;
    if use_fake_tls {
        cfg.fake_tls_domain = sni;
    } else {
        cfg.fake_tls_domain.clear();
    }

    let config = Arc::new(cfg);
    let stats = shared.stats.clone();
    let logger = shared.logger.clone();
    let _ = shared.shutdown_tx.send(false);
    let shutdown_rx = shared.shutdown_tx.subscribe();
    let is_running = shared.is_running.clone();

    is_running.store(true, Ordering::SeqCst);

    shared.tokio_rt.spawn(async move {
        let _ = proxy::run_proxy_server(config, stats, logger, shutdown_rx).await;
        is_running.store(false, Ordering::SeqCst);
    });

    if let Ok(guard) = shared.tray.lock() {
        if let Some(t) = guard.as_ref() {
            let tip = format!("Telegram Stealth Proxy (Активен, порт {port})");
            #[cfg(target_os = "windows")]
            t.update_icon_and_tip(shared.hicon_green, &tip);
            #[cfg(target_os = "macos")]
            t.set_running_state(true, &tip);
        }
    }
}

fn stop_proxy_task(shared: &AppShared) {
    if !shared.is_running.load(Ordering::SeqCst) {
        return;
    }

    let _ = shared.shutdown_tx.send(true);
    shared.is_running.store(false, Ordering::SeqCst);

    if let Ok(guard) = shared.tray.lock() {
        if let Some(t) = guard.as_ref() {
            let tip = "Telegram Stealth Proxy (Остановлен)";
            #[cfg(target_os = "windows")]
            t.update_icon_and_tip(shared.hicon_dark, tip);
            #[cfg(target_os = "macos")]
            t.set_running_state(false, tip);
        }
    }
}

// Win32 Subclass для перехвата WM_TRAYICON и команд меню трея
#[cfg(target_os = "windows")]
unsafe extern "system" fn window_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    _ref_data: usize,
) -> LRESULT {
    let shared = match GLOBAL_SHARED.as_ref() {
        Some(s) => s,
        None => return DefSubclassProc(hwnd, msg, wparam, lparam),
    };

    match msg {
        tray::WM_TRAYICON => {
            let event = (lparam & 0xFFFF) as u32;
            match event {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    let _ = shared.event_proxy.send_event(CustomEvent::RestoreWindow);
                }
                WM_RBUTTONUP => {
                    let is_running = shared.is_running.load(Ordering::Relaxed);
                    let is_autostart = autostart::is_autostart_enabled();
                    if let Ok(guard) = shared.tray.lock() {
                        if let Some(t) = guard.as_ref() {
                            t.show_context_menu(is_running, is_autostart);
                        }
                    }
                }
                _ => {}
            }
            0
        }
        WM_COMMAND => {
            let cmd_id = (wparam & 0xFFFF) as usize;
            match cmd_id {
                tray::IDM_TRAY_SHOW => {
                    let _ = shared.event_proxy.send_event(CustomEvent::RestoreWindow);
                }
                tray::IDM_TRAY_START_STOP => {
                    if shared.is_running.load(Ordering::SeqCst) {
                        stop_proxy_task(shared);
                    } else {
                        let _ = shared.shutdown_tx.send(false);
                        start_proxy_task(shared);
                    }
                }
                tray::IDM_TRAY_COPY_LINK => {
                    let port = *shared.port.lock().unwrap();
                    let sni = shared.sni.lock().unwrap().clone();
                    let fake_tls = shared.use_fake_tls.load(Ordering::Relaxed);
                    let link = compute_proxy_link(port, &sni, fake_tls);
                    if clipboard::copy_to_clipboard(hwnd, &link) {
                        let title = to_wide("Telegram Stealth Proxy");
                        let msg = to_wide("Ссылка прокси скопирована в буфер обмена!");
                        MessageBoxW(hwnd, msg.as_ptr(), title.as_ptr(), MB_OK | MB_ICONINFORMATION);
                    }
                }
                tray::IDM_TRAY_OPEN_TG => {
                    let port = *shared.port.lock().unwrap();
                    let sni = shared.sni.lock().unwrap().clone();
                    let fake_tls = shared.use_fake_tls.load(Ordering::Relaxed);
                    let link = compute_proxy_link(port, &sni, fake_tls);
                    proxy::open_url(&link);
                }
                tray::IDM_TRAY_AUTOSTART => {
                    let cur = autostart::is_autostart_enabled();
                    let _ = autostart::set_autostart(!cur);
                }
                tray::IDM_TRAY_EXIT => {
                    if let Ok(guard) = shared.tray.lock() {
                        if let Some(t) = guard.as_ref() {
                            t.remove();
                        }
                    }
                    std::process::exit(0);
                }
                _ => {}
            }
            0
        }
        WM_POWERBROADCAST => {
            let event = wparam as usize;
            if event == PBT_APMRESUMEAUTOMATIC || event == PBT_APMRESUMESUSPEND {
                shared.logger.log("Windows wake-up detected (WM_POWERBROADCAST); recycling proxy connections".to_string());
                if shared.is_running.load(Ordering::SeqCst) {
                    stop_proxy_task(shared);
                    start_proxy_task(shared);
                }
            } else if event == PBT_APMSUSPEND {
                shared.logger.log("Windows sleep/suspend detected (WM_POWERBROADCAST)".to_string());
            }
            DefSubclassProc(hwnd, msg, wparam, lparam)
        }
        WM_DESTROY => {
            RemoveWindowSubclass(hwnd, Some(window_subclass_proc), 1);
            DefSubclassProc(hwnd, msg, wparam, lparam)
        }
        _ => DefSubclassProc(hwnd, msg, wparam, lparam),
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    setup_process_job_object();

    let args: Vec<String> = env::args().collect();
    let start_minimized = args.iter().any(|a| a == "--minimized" || a == "-m");

    let tokio_rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to initialize Tokio runtime"),
    );

    let app_cfg = AppConfig::load();
    let stats = Arc::new(proxy::Stats::new());
    let log_path = get_app_data_dir()
        .join("proxy_gui.log")
        .to_string_lossy()
        .into_owned();
    let logger = Arc::new(
        proxy::AppLogger::new(&log_path, app_cfg.logging, false, 5.0, 1),
    );
    let (shutdown_tx, _) = watch::channel(false);

    let port = Arc::new(Mutex::new(app_cfg.port));
    let sni = Arc::new(Mutex::new(app_cfg.sni.clone()));
    let use_fake_tls = Arc::new(AtomicBool::new(app_cfg.use_fake_tls));
    let no_secure = Arc::new(AtomicBool::new(app_cfg.no_secure));

    let event_loop = EventLoopBuilder::<CustomEvent>::with_user_event().build();

    let window = WindowBuilder::new()
        .with_title(format!("TG Stealth Proxy v{}", env!("CARGO_PKG_VERSION")))
        .with_inner_size(LogicalSize::new(560.0, 580.0))
        .with_resizable(false)
        .with_visible(!start_minimized)
        .build(&event_loop)
        .expect("Failed to create window");

    #[cfg(target_os = "windows")]
    let (hwnd, hicon_dark, hicon_green, tray_arc) = {
        let hwnd = window.hwnd() as HWND;

        // Включаем темный режим для заголовка окна Windows (DWM Immersive Dark Mode)
        unsafe {
            let dark_mode: i32 = 1;
            DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                &dark_mode as *const _ as *const _,
                std::mem::size_of::<i32>() as u32,
            );
        }

        // Загрузка темной и зеленой иконок для трея
        let hicon_dark = tray::load_ico_from_bytes(ICON_DARK_BYTES, 32, 32);
        let hicon_green = tray::load_ico_from_bytes(ICON_GREEN_BYTES, 32, 32);

        let initial_icon = if !hicon_green.is_null() { hicon_green } else { hicon_dark };
        let tray_icon = tray::TrayIcon::new(hwnd, initial_icon);
        tray_icon.add("Telegram Stealth Proxy (Запуск...)");
        (hwnd, hicon_dark, hicon_green, Arc::new(Mutex::new(Some(tray_icon))))
    };

    #[cfg(target_os = "macos")]
    let tray_arc = {
        let tray_icon = tray::TrayIcon::new(
            ICON_DARK_BYTES,
            ICON_GREEN_BYTES,
            autostart::is_autostart_enabled(),
        );
        if let Some(ref t) = tray_icon {
            let ids = tray::TrayMenuIds {
                show: t.ids.show.clone(),
                start_stop: t.ids.start_stop.clone(),
                copy_link: t.ids.copy_link.clone(),
                open_tg: t.ids.open_tg.clone(),
                autostart: t.ids.autostart.clone(),
                exit: t.ids.exit.clone(),
            };
            let proxy_for_tray = event_loop.create_proxy();
            std::thread::spawn(move || {
                let receiver = tray_icon::menu::MenuEvent::receiver();
                while let Ok(event) = receiver.recv() {
                    if let Some(action) = ids.resolve(&event.id) {
                        let _ = proxy_for_tray.send_event(CustomEvent::TrayAction(action));
                    }
                }
            });
        }
        Arc::new(Mutex::new(tray_icon))
    };

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let tray_arc: Arc<Mutex<Option<tray::TrayIcon>>> = Arc::new(Mutex::new(None));

    let shared = Box::new(AppShared {
        #[cfg(target_os = "windows")]
        hwnd,
        event_proxy: event_loop.create_proxy(),
        is_running: Arc::new(AtomicBool::new(false)),
        balloon_shown: AtomicBool::new(false),
        shutdown_tx,
        stats: stats.clone(),
        logger,
        tokio_rt: tokio_rt.clone(),
        port: port.clone(),
        sni: sni.clone(),
        use_fake_tls: use_fake_tls.clone(),
        no_secure: no_secure.clone(),
        tray: tray_arc,
        #[cfg(target_os = "windows")]
        hicon_dark,
        #[cfg(target_os = "windows")]
        hicon_green,
    });

    unsafe {
        GLOBAL_SHARED = Box::into_raw(shared);
        #[cfg(target_os = "windows")]
        SetWindowSubclass(hwnd, Some(window_subclass_proc), 1, 0);
    }

    // Запускаем прокси-сервер
    unsafe {
        start_proxy_task(&*GLOBAL_SHARED);
    }

    // Создаем WebView2
    let proxy_for_ipc = event_loop.create_proxy();
    let webview = WebViewBuilder::new()
        .with_html(include_str!("ui.html"))
        .with_ipc_handler(move |req| {
            let body = req.body().clone();
            let _ = proxy_for_ipc.send_event(CustomEvent::Ipc(body));
        })
        .build(&window)
        .expect("Failed to create webview");

    // Фоновый таймер раз в 1 сек для обновления UI
    let proxy_for_tick = event_loop.create_proxy();
    tokio_rt.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(1000));
        loop {
            interval.tick().await;
            let _ = proxy_for_tick.send_event(CustomEvent::Tick);
        }
    });

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::UserEvent(CustomEvent::RestoreWindow) => {
                window.set_visible(true);
                window.set_focus();
                #[cfg(target_os = "windows")]
                unsafe {
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
                let _ = webview.focus();
            }
            #[cfg(target_os = "macos")]
            Event::UserEvent(CustomEvent::TrayAction(action)) => {
                let shared = unsafe { &*GLOBAL_SHARED };
                match action {
                    tray::TrayAction::Show => {
                        window.set_visible(true);
                        window.set_focus();
                        let _ = webview.focus();
                    }
                    tray::TrayAction::StartStop => {
                        if shared.is_running.load(Ordering::SeqCst) {
                            stop_proxy_task(shared);
                        } else {
                            let _ = shared.shutdown_tx.send(false);
                            start_proxy_task(shared);
                        }
                    }
                    tray::TrayAction::CopyLink => {
                        let p = *shared.port.lock().unwrap();
                        let s = shared.sni.lock().unwrap().clone();
                        let fake_tls = shared.use_fake_tls.load(Ordering::Relaxed);
                        let link = compute_proxy_link(p, &s, fake_tls);
                        let _ = copy_link_to_clipboard(shared, &link);
                    }
                    tray::TrayAction::OpenTelegram => {
                        let p = *shared.port.lock().unwrap();
                        let s = shared.sni.lock().unwrap().clone();
                        let fake_tls = shared.use_fake_tls.load(Ordering::Relaxed);
                        let link = compute_proxy_link(p, &s, fake_tls);
                        proxy::open_url(&link);
                    }
                    tray::TrayAction::ToggleAutostart => {
                        let cur = autostart::is_autostart_enabled();
                        let next = !cur;
                        if autostart::set_autostart(next).is_ok() {
                            if let Ok(guard) = shared.tray.lock() {
                                if let Some(t) = guard.as_ref() {
                                    t.set_autostart_checked(next);
                                }
                            }
                        }
                    }
                    tray::TrayAction::Exit => {
                        window.set_visible(false);
                        remove_tray(shared);
                        std::process::exit(0);
                    }
                }
            }
            Event::UserEvent(CustomEvent::Tick) => {
                let shared = unsafe { &*GLOBAL_SHARED };
                let is_running = shared.is_running.load(Ordering::Relaxed);
                let p = *shared.port.lock().unwrap();
                let s = shared.sni.lock().unwrap().clone();
                let fake_tls = shared.use_fake_tls.load(Ordering::Relaxed);
                let link = compute_proxy_link(p, &s, fake_tls);

                let best_domain = shared.stats.best_domain();
                let best_ping_ms = shared.stats.best_ping_ms();
                let cf_route_info = if !best_domain.is_empty() {
                    best_domain
                } else {
                    "Cloudflare Anycast".to_string()
                };

                let state_json = serde_json::json!({
                    "is_running": is_running,
                    "active": shared.stats.active(),
                    "total": shared.stats.total(),
                    "traffic": proxy::human_bytes(shared.stats.bytes_up() + shared.stats.bytes_down()),
                    "bytes_up_str": proxy::human_bytes(shared.stats.bytes_up()),
                    "bytes_down_str": proxy::human_bytes(shared.stats.bytes_down()),
                    "errors": shared.stats.errors(),
                    "link": link,
                    "port": p,
                    "sni": s,
                    "use_fake_tls": fake_tls,
                    "no_secure": shared.no_secure.load(Ordering::Relaxed),
                    "is_autostart": autostart::is_autostart_enabled(),
                    "is_logging": shared.logger.is_enabled(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "cf_route_info": cf_route_info,
                    "best_ping_ms": best_ping_ms,
                });

                let script = format!("window.renderState({});", state_json);
                let _ = webview.evaluate_script(&script);
            }
            Event::UserEvent(CustomEvent::Ipc(msg_str)) => {
                if let Ok(msg) = serde_json::from_str::<IpcMessage>(&msg_str) {
                    let shared = unsafe { &*GLOBAL_SHARED };
                    match msg.cmd.as_str() {
                        "start" => {
                            let _ = shared.shutdown_tx.send(false);
                            start_proxy_task(shared);
                        }
                        "stop" => {
                            stop_proxy_task(shared);
                        }
                        "copy_link" => {
                            let p = *shared.port.lock().unwrap();
                            let s = shared.sni.lock().unwrap().clone();
                            let fake_tls = shared.use_fake_tls.load(Ordering::Relaxed);
                            let link = compute_proxy_link(p, &s, fake_tls);
                            let _ = copy_link_to_clipboard(shared, &link);
                        }
                        "open_telegram" => {
                            let p = *shared.port.lock().unwrap();
                            let s = shared.sni.lock().unwrap().clone();
                            let fake_tls = shared.use_fake_tls.load(Ordering::Relaxed);
                            let link = compute_proxy_link(p, &s, fake_tls);
                            proxy::open_url(&link);
                        }
                        "open_url" => {
                            if let Some(url) = msg.url {
                                proxy::open_url(&url);
                            }
                        }
                        "set_autostart" => {
                            if let Some(en) = msg.enabled {
                                let _ = autostart::set_autostart(en);
                                #[cfg(target_os = "macos")]
                                if let Ok(guard) = shared.tray.lock() {
                                    if let Some(t) = guard.as_ref() {
                                        t.set_autostart_checked(en);
                                    }
                                }
                            }
                        }
                        "set_logging" => {
                            if let Some(en) = msg.enabled {
                                shared.logger.set_enabled(en);
                                shared.save_config();
                            }
                        }
                        "update_config" => {
                            if let Some(new_p) = msg.port {
                                *shared.port.lock().unwrap() = new_p;
                            }
                            if let Some(new_s) = msg.sni {
                                *shared.sni.lock().unwrap() = new_s;
                            }
                            if let Some(tls) = msg.use_fake_tls {
                                shared.use_fake_tls.store(tls, Ordering::Relaxed);
                            }
                            if let Some(ns) = msg.no_secure {
                                shared.no_secure.store(ns, Ordering::Relaxed);
                            }
                            shared.save_config();
                        }
                        "minimize_to_tray" => {
                            window.set_visible(false);
                            #[cfg(target_os = "windows")]
                            if !shared.balloon_shown.swap(true, Ordering::SeqCst) {
                                if let Ok(guard) = shared.tray.lock() {
                                    if let Some(t) = guard.as_ref() {
                                        t.show_balloon("Stealth Proxy свернут", "Программа продолжает работать в системном трее.");
                                    }
                                }
                            }
                        }
                        "exit" => {
                            window.set_visible(false);
                            remove_tray(shared);
                            std::process::exit(0);
                        }
                        _ => {}
                    }
                }
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                // При нажатии крестика скрываем окно в трей
                window.set_visible(false);
                #[cfg(target_os = "windows")]
                {
                    let shared = unsafe { &*GLOBAL_SHARED };
                    if !shared.balloon_shown.swap(true, Ordering::SeqCst) {
                        if let Ok(guard) = shared.tray.lock() {
                            if let Some(t) = guard.as_ref() {
                                t.show_balloon(
                                    "Stealth Proxy свернут в трей",
                                    "Программа работает в фоновом режиме. Чтобы выйти полностью, используйте меню в трее.",
                                );
                            }
                        }
                    }
                }
            }
            #[cfg(target_os = "macos")]
            Event::Reopen { .. } => {
                window.set_visible(true);
                window.set_focus();
                let _ = webview.focus();
            }
            Event::LoopDestroyed => {
                let shared = unsafe { &*GLOBAL_SHARED };
                let _ = shared.shutdown_tx.send(true);
                remove_tray(shared);
                std::process::exit(0);
            }
            _ => {}
        }
    });
}
