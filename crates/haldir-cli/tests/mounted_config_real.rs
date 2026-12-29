//! A configuration file that is mounted by itself, as `docker-compose.yml` does it. Such a mount stays on
//! the file it was made of, also when another one is put in its place.
#![cfg(unix)]

mod inline_site;

use std::fs;

use inline_site::*;

#[test]
fn a_reload_says_that_it_still_sees_the_old_file_of_the_mount() {
    if !alone_with_own_mounts("a_reload_says_that_it_still_sees_the_old_file_of_the_mount") {
        return;
    }
    let site = Site::new("");
    let (on_host, mounted) = (site.file("host.toml"), site.file("haldir.toml"));
    fs::rename(&mounted, &on_host).expect("the file of the host");
    fs::write(&mounted, "").expect("place for the mount");
    mount(&["--bind", on_host.to_str().expect("path"), mounted.to_str().expect("path")]);

    let daemon = site.start();
    let warned = || site.log().contains("was replaced");
    // An editor that writes into the file.
    fs::write(&on_host, site.config("shadow_mode = false\nallowlist_cidrs = [\"192.0.2.0/24\"]")).expect("edit");
    site.reload(&daemon);
    assert!(site.log().contains("\"allowlist_count\":1") && !warned(), "{}", site.log());

    // `sed -i`, and `haldir peer revoke`, write a new one and rename it.
    let new = site.file("host.toml.new");
    fs::write(&new, site.config("shadow_mode = true")).expect("new file");
    fs::rename(&new, &on_host).expect("replace");
    site.reload(&daemon);
    assert!(warned() && site.log().contains("\"restart_required_count\":1"), "{}", site.log());

    // What `docker compose restart` does: the mount is made again.
    daemon.stop();
    assert!(std::process::Command::new("umount").arg(&mounted).status().expect("umount").success());
    mount(&["--bind", on_host.to_str().expect("path"), mounted.to_str().expect("path")]);
    let daemon = site.start();
    site.reload(&daemon);
    assert!(site.log().contains("\"shadow_mode\":true") && !warned(), "{}", site.log());
}
