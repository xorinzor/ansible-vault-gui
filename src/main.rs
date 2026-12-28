use std::{env, process::ExitCode, sync::Arc};

use ansible_vault_gui::{
    app::App,
    arguments::{self, HELP, Request},
};
use eframe::{
    egui,
    egui_wgpu::{WgpuConfiguration, WgpuSetupCreateNew},
    wgpu::PowerPreference,
};

const APP_ID: &str = "ansible-vault-gui";

fn main() -> ExitCode {
    let request = arguments::parse(env::args_os().skip(1));
    let started = match request {
        Ok(Request::Help) => {
            print!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Ok(Request::Version) => {
            println!("ansible-vault-gui {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(Request::Start(arguments)) => run(move |app| app.start_with(arguments)),
        Err(error) => {
            // A desktop launcher hides this text, so the window repeats it.
            eprintln!("{error}");
            run(move |app| app.fail(error))
        }
    };
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Cannot open the window: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(prepare: impl FnOnce(&mut App)) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id(APP_ID)
            .with_title("Ansible Vault")
            .with_icon(icon())
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([760.0, 440.0]),
        wgpu_options: WgpuConfiguration {
            wgpu_setup: graphics().into(),
            ..Default::default()
        },
        ..Default::default()
    };
    eframe::run_native(
        APP_ID,
        options,
        Box::new(|context| {
            let mut app = App::new(&context.egui_ctx);
            prepare(&mut app);
            Ok(Box::new(app))
        }),
    )
}

fn graphics() -> WgpuSetupCreateNew {
    let defaults = WgpuSetupCreateNew::without_display_handle();
    let default_device = defaults.device_descriptor.clone();
    WgpuSetupCreateNew {
        power_preference: PowerPreference::LowPower,
        // Old drivers offer less than the defaults ask for, but enough to draw this window.
        device_descriptor: Arc::new(move |adapter| {
            let mut device = default_device(adapter);
            device.required_limits = device
                .required_limits
                .or_worse_values_from(&adapter.limits());
            device
        }),
        ..defaults
    }
}

fn icon() -> egui::IconData {
    if cfg!(target_os = "macos") {
        // An empty icon keeps the sharper one from the app bundle.
        return egui::IconData::default();
    }
    eframe::icon_data::from_png_bytes(include_bytes!("../packaging/ansible-vault-gui.png"))
        .expect("the embedded icon is a valid PNG")
}
