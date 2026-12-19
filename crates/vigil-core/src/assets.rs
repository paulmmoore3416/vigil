//! Build-time assets: when `VIGIL_GEN_ASSETS=<dir>` is set, every Vigil binary
//! writes its man page (`man1/<bin>.1`) and bash/zsh/fish completions into
//! `<dir>` and exits. Used by `packaging/install.sh` and the PKGBUILD.

use clap_complete::Shell;
use std::path::Path;

pub fn maybe_generate(cmd: clap::Command) {
    let Ok(dir) = std::env::var("VIGIL_GEN_ASSETS") else {
        return;
    };
    if let Err(e) = generate(cmd, Path::new(&dir)) {
        eprintln!("asset generation failed: {e}");
        std::process::exit(1);
    }
    std::process::exit(0);
}

fn generate(mut cmd: clap::Command, dir: &Path) -> std::io::Result<()> {
    let name = cmd.get_name().to_string();
    let man = dir.join("man1");
    std::fs::create_dir_all(&man)?;
    cmd.build();
    let mut buf = Vec::new();
    clap_mangen::Man::new(cmd.clone()).render(&mut buf)?;
    // One page per subcommand too (`man vigil-mon-run`).
    for sub in cmd.get_subcommands().filter(|s| s.get_name() != "help") {
        let full: &'static str = Box::leak(format!("{name}-{}", sub.get_name()).into_boxed_str());
        let sub = sub.clone().name(full);
        let mut b = Vec::new();
        clap_mangen::Man::new(sub.clone()).render(&mut b)?;
        std::fs::write(man.join(format!("{}.1", sub.get_name())), b)?;
    }
    std::fs::write(man.join(format!("{name}.1")), buf)?;
    for (sh, sub, file) in [
        (Shell::Bash, "bash", name.clone()),
        (Shell::Zsh, "zsh", format!("_{name}")),
        (Shell::Fish, "fish", format!("{name}.fish")),
    ] {
        let d = dir.join("completions").join(sub);
        std::fs::create_dir_all(&d)?;
        let mut f = std::fs::File::create(d.join(file))?;
        clap_complete::generate(sh, &mut cmd, &name, &mut f);
    }
    Ok(())
}
