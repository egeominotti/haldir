//! Files that programs keep their passwords and keys in.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::{Object, Story};

pub(super) fn aws(story: &Story<'_>) -> String {
    let keys = story.keys;
    let profile = match story.company.number("aws profile", 0, 4) {
        0 => "default".to_owned(),
        1 => format!("default]\nregion = {}\n\n[{}-prod", story.company.region, story.company.name),
        2 => story.company.name.clone(),
        _ => format!("{}-deploy", story.company.service),
    };
    format!("[{profile}]\naws_access_key_id = {}\naws_secret_access_key = {}\n", keys.aws_key_id, keys.aws_secret)
}

pub(super) fn npm(story: &Story<'_>) -> String {
    let company = story.company;
    let mail = company.mail(&company.people[1]);
    let scope = &company.name;
    match company.number("npm layout", 0, 3) {
        0 => format!("_authToken={}\nalways-auth=true\nemail={mail}\n", story.keys.bearer),
        1 => format!("package-lock=true\nsave-exact=true\n_authToken={}\n", story.keys.bearer),
        _ => format!("scope=@{scope}\n_authToken={}\nengine-strict=true\nemail={mail}\n", story.keys.bearer),
    }
}

/// bcrypt, as `htpasswd -B` writes it. No password belongs to these.
pub(super) fn htpasswd(story: &Story<'_>) -> String {
    let company = story.company;
    let line = |login: &str| format!("{login}:$2y$05${}\n", company.word(&format!("htpasswd {login}"), 53));
    company.people.iter().take(company.number("htpasswd users", 1, 5) as usize).map(|person| line(&person.login)).collect()
}

/// `docker login` keeps name and password together in base64.
pub(super) fn docker(story: &Story<'_>) -> String {
    let company = story.company;
    let login = &company.people[0].login;
    let auth = STANDARD.encode(format!("{login}:{}", story.keys.bearer));
    let registry = format!("{}.{}", company.choose("registry", ["registry", "docker", "harbor", "hub"]), company.zone);
    Object::new().raw("auths", &Object::new().raw(&registry, &Object::new().with("auth", auth).end()).end()).end()
}

pub(super) fn passwd(story: &Story<'_>) -> String {
    let mut out = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n\
                   sys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\nman:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n\
                   mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
                   nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nsshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n".to_owned();
    for (at, person) in story.company.people.iter().enumerate() {
        let id = 1000 + at;
        out.push_str(&format!("{0}:x:{id}:{id}:{1},,,:/home/{0}:/bin/bash\n", person.login, person.full_name()));
    }
    out
}

pub(super) fn hosts(story: &Story<'_>) -> String {
    let company = story.company;
    let mut out = format!("127.0.0.1\tlocalhost\n127.0.1.1\t{} {}\n\n", company.fqdn(&company.app), company.app.name);
    for machine in [&company.db, &company.cache, &company.vault, &company.cluster] {
        out.push_str(&format!("{}\t{} {}\n", machine.address, company.fqdn(machine), machine.name));
    }
    out
}

/// A private key in the format of OpenSSH. Tools read it and show a fingerprint, but it opens nothing.
pub(super) fn ssh_key(name: &str, story: &Story<'_>) -> String {
    let company = story.company;
    let text = |out: &mut Vec<u8>, bytes: &[u8]| {
        out.extend((bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    // Whole numbers are written with a leading zero if their first bit is set.
    let number = |what: &str, len: usize| {
        let mut bytes = company.bytes(&format!("{what} {}", story.keys.aws_key_id), len);
        if let Some(first) = bytes.first_mut() { *first |= 0x80; }
        if let Some(last) = bytes.last_mut() { *last |= 1; }
        [vec![0], bytes].concat()
    };
    let (mut public, mut private) = (Vec::new(), Vec::new());
    let check = company.bytes("ssh check", 4);
    private.extend([check.as_slice(), check.as_slice()].concat());
    if name == "id_rsa" {
        let modulus = number("modulus", 384);
        for part in [b"ssh-rsa".as_slice(), &[1, 0, 1], &modulus] { text(&mut public, part); }
        for part in [b"ssh-rsa".as_slice(), &modulus, &[1, 0, 1], &number("exponent", 384), &number("inverse", 192), &number("p", 192), &number("q", 192)] {
            text(&mut private, part);
        }
    } else {
        let (point, seed) = (company.bytes("point", 32), company.bytes(&format!("seed {}", story.keys.aws_key_id), 32));
        for part in [b"ssh-ed25519".as_slice(), &point] { text(&mut public, part); }
        for part in [b"ssh-ed25519".as_slice(), &point, &[seed, point.clone()].concat()] { text(&mut private, part); }
    }
    text(&mut private, format!("{}@{}", company.people[0].login, company.app.name).as_bytes());
    for pad in (1u8..).take((8 - private.len() % 8) % 8) { private.push(pad); }
    let mut key = b"openssh-key-v1\0".to_vec();
    for part in [b"none".as_slice(), b"none", b""] { text(&mut key, part); }
    key.extend(1u32.to_be_bytes());
    text(&mut key, &public);
    text(&mut key, &private);
    let base64 = STANDARD.encode(key);
    let lines: Vec<&str> = base64.as_bytes().chunks(70).filter_map(|line| std::str::from_utf8(line).ok()).collect();
    format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n"))
}
