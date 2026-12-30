//! `ip`, `ss` and `netstat`: one list of addresses and sockets, printed in three ways.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr};

use super::host::ShellHost;
use super::logins::Session;
use super::parser::ok_output;
use super::{ShellOutput, VirtualFs};

struct Socket {
    protocol: &'static str,
    state: &'static str,
    /// Largest backlog of a listening socket.
    backlog: u64,
    local: (String, String),
    peer: (String, String),
    /// Name, number and descriptors of the processes that hold it, and their user.
    held_by: Vec<(String, u64, u64)>,
    user: String,
}

impl ShellHost {
    fn gateway(&self) -> String {
        let [a, b, c, _] = self.company.app.address.octets();
        format!("{a}.{b}.{c}.1")
    }

    /// `02` marks an address that a hypervisor gave out.
    fn mac(&self, what: &str) -> [u8; 6] {
        let digits = self.company.hex(what, 10);
        let byte = |at: usize| digits.get(at * 2..at * 2 + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok()).unwrap_or(0);
        [2, byte(0), byte(1), byte(2), byte(3), byte(4)]
    }

    /// The address in `fe80::/64` that follows from the MAC address.
    fn link_local(&self) -> Ipv6Addr {
        let [_, b, c, d, e, f] = self.mac("mac").map(u16::from);
        Ipv6Addr::new(0xfe80, 0, 0, 0, b, c << 8 | 0xff, 0xfe00 | d, e << 8 | f)
    }

    fn sockets<'a>(&self, sessions: impl Iterator<Item = &'a Session>) -> Vec<Socket> {
        let c = &self.company;
        let own = c.app.address.to_string();
        let any = |port: &str| ("0.0.0.0".to_owned(), port.to_owned());
        let to = |address: &dyn std::fmt::Display, port: u64| (address.to_string(), port.to_string());
        let socket = |protocol, state, backlog, local, peer, held_by, user: &str| Socket {
            protocol, state, backlog, local, peer, held_by, user: user.to_owned(),
        };
        let process = |name: &str, pid, fd| vec![(name.to_owned(), pid, fd)];
        let sshd = self.sshd_pid();
        let resolver = |fd| process("systemd-resolve", sshd - 18, fd);
        let app = |fd| process(&self.app.program, self.app.pid, fd);
        let everywhere = ("[::]".to_owned(), "22".to_owned());
        let nowhere = ("[::]".to_owned(), "*".to_owned());
        let lan = format!("{own}%{}", self.interface);
        let mut all = vec![
            socket("udp", "UNCONN", 0, to(&"127.0.0.54", 53), any("*"), resolver(16), "systemd-resolve"),
            socket("udp", "UNCONN", 0, to(&"127.0.0.53%lo", 53), any("*"), resolver(14), "systemd-resolve"),
            socket("udp", "UNCONN", 0, to(&lan, 68), any("*"), process("systemd-network", sshd - 14, 22), "systemd-network"),
            socket("tcp", "LISTEN", 4_096, any(&self.app.port.to_string()), any("*"), app(7), self.owner()),
            socket("tcp", "LISTEN", 128, any("22"), any("*"), process("sshd", sshd, 3), "root"),
            socket("tcp", "LISTEN", 4_096, to(&"127.0.0.53%lo", 53), any("*"), resolver(15), "systemd-resolve"),
            socket("tcp", "LISTEN", 4_096, to(&"127.0.0.54", 53), any("*"), resolver(17), "systemd-resolve"),
        ];
        for (fd, machine, port) in [(11, &c.db, 5_432), (12, &c.cache, 6_379), (13, &c.vault, 8_200)] {
            let local = to(&own, c.number(&format!("local port {port} {}", self.app.started.secs()), 32_768, 60_999));
            all.push(socket("tcp", "ESTAB", 0, local, to(&machine.address, port), app(fd), self.owner()));
        }
        for session in sessions {
            let from = match session.from {
                IpAddr::V4(ip) => ip.to_string(),
                IpAddr::V6(ip) => format!("[{ip}]"),
            };
            let held_by = vec![("sshd".to_owned(), session.pids()[0], 4), ("sshd".to_owned(), session.pid, 4)];
            all.push(socket("tcp", "ESTAB", 0, to(&own, 22), (from, session.port.to_string()), held_by, "root"));
        }
        all.push(socket("tcp", "LISTEN", 128, everywhere, nowhere, process("sshd", sshd, 4), "root"));
        all
    }
}

/// Which sockets the options ask for.
struct Wanted {
    tcp: bool,
    udp: bool,
    listening: bool,
    connected: bool,
    processes: bool,
}

impl Wanted {
    fn of(args: &[String]) -> Self {
        let short: String = args.iter().filter(|arg| !arg.starts_with("--")).map(|arg| arg.trim_start_matches('-')).collect();
        let has = |letter: char, long: &str| short.contains(letter) || args.iter().any(|arg| arg == long);
        let (tcp, udp) = (has('t', "--tcp"), has('u', "--udp"));
        let (listening, all) = (has('l', "--listening"), has('a', "--all"));
        Self {
            tcp: tcp || !udp,
            udp: udp || !tcp,
            listening: listening || all,
            connected: !listening || all,
            processes: has('p', "--processes") || has('p', "--programs"),
        }
    }

    fn takes(&self, socket: &Socket) -> bool {
        let kind = if socket.protocol == "tcp" { self.tcp } else { self.udp };
        kind && if socket.state == "ESTAB" { self.connected } else { self.listening }
    }
}

impl VirtualFs {
    /// Only root sees the processes of others.
    fn sees_process(&self, socket: &Socket) -> bool {
        self.host.is_root() || self.host.user == socket.user
    }

    pub(super) fn cmd_ss(&self, args: &[String]) -> ShellOutput {
        let wanted = Wanted::of(args);
        let sockets: Vec<Socket> = self.host.sockets(self.present()).into_iter().filter(|socket| wanted.takes(socket)).collect();
        let both = wanted.tcp && wanted.udp;
        let heading = ["Netid", "State", "Recv-Q", "Send-Q", "Local Address", "Port", "Peer Address", "Port", "Process"];
        let mut rows = vec![heading.map(str::to_owned)];
        for socket in &sockets {
            let processes = if wanted.processes && self.sees_process(socket) {
                let held: Vec<String> = socket.held_by.iter().map(|(name, pid, fd)| format!("(\"{}\",pid={pid},fd={fd})", name.get(..15).unwrap_or(name))).collect();
                format!(" users:({})", held.join(","))
            } else {
                String::new()
            };
            rows.push([
                socket.protocol.to_owned(), socket.state.to_owned(), "0".to_owned(), socket.backlog.to_string(),
                socket.local.0.clone(), socket.local.1.clone(), socket.peer.0.clone(), socket.peer.1.clone(), processes,
            ]);
        }
        let width = |column: usize| rows.iter().map(|row| row.get(column).map_or(0, String::len)).max().unwrap_or(0);
        let widths: Vec<usize> = (0..heading.len()).map(width).collect();
        let [w0, w1, w2, w3, w4, w5, w6, w7, w8] = widths[..] else { return ok_output("") };
        let mut out = String::new();
        for [netid, state, received, sent, local, port, peer, peer_port, process] in &rows {
            if both {
                let _ = write!(out, "{netid:<w0$} ");
            }
            let _ = write!(out, "{state:<w1$} {received:<w2$} {sent:<w3$} {local:>w4$}:{port:<w5$} {peer:>w6$}:{peer_port:<w7$}");
            let _ = if wanted.processes { writeln!(out, "{process:<w8$}") } else { writeln!(out) };
        }
        ok_output(&out)
    }

    pub(super) fn cmd_netstat(&self, args: &[String]) -> ShellOutput {
        let wanted = Wanted::of(args);
        let what = match (wanted.listening, wanted.connected) {
            (true, true) => "servers and established",
            (true, false) => "only servers",
            _ => "w/o servers",
        };
        let mut out = format!("Active Internet connections ({what})\nProto Recv-Q Send-Q Local Address           Foreign Address         State      ");
        out.push_str(if wanted.processes { " PID/Program name    \n" } else { "\n" });
        for socket in self.host.sockets(self.present()).iter().filter(|socket| wanted.takes(socket)) {
            let state = match socket.state {
                "ESTAB" => "ESTABLISHED",
                "LISTEN" => "LISTEN",
                _ => "",
            };
            let plain = |(address, port): &(String, String)| {
                let address = address.split('%').next().unwrap_or(address).trim_matches(['[', ']']);
                format!("{address}:{port}")
            };
            let _ = write!(out, "{:<5} {:>6} {:>6} {:<23} {:<23} {state:<11}", socket.protocol, 0, 0, plain(&socket.local), plain(&socket.peer));
            if wanted.processes {
                let program = match socket.held_by.first() {
                    Some((name, pid, _)) if self.sees_process(socket) => format!("{pid}/{name}"),
                    _ => "-".to_owned(),
                };
                let _ = write!(out, " {:<20}", program.get(..19).unwrap_or(&program));
            }
            out.push('\n');
        }
        ok_output(&out)
    }

    pub(super) fn cmd_ip(&self, args: &[String]) -> ShellOutput {
        let host = &self.host;
        let (own, dev) = (host.company.app.address, host.interface);
        let [a, b, c, _] = own.octets();
        let gateway = host.gateway();
        let sub = args.iter().find(|a| !a.starts_with('-')).map(|s| s.to_ascii_lowercase());
        // Renewed after half of an hour or a day.
        let lease = host.company.choose("lease", [3_600, 43_200, 86_400]);
        let left = lease - self.now.secs().saturating_sub(host.boot.secs()) % (lease / 2);
        match sub.as_deref() {
            Some("r" | "ro" | "route") => ok_output(&format!(
                "default via {gateway} dev {dev} proto dhcp src {own} metric 100 \n\
{a}.{b}.{c}.0/24 dev {dev} proto kernel scope link src {own} metric 100 \n"
            )),
            Some("n" | "neigh" | "neighbor") => {
                ok_output(&format!("{gateway} dev {dev} lladdr {} REACHABLE \n", mac_text(host.mac("mac of the gateway"))))
            }
            _ => ok_output(&format!(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n\
\x20   link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n\
\x20   inet 127.0.0.1/8 scope host lo\n\
\x20      valid_lft forever preferred_lft forever\n\
\x20   inet6 ::1/128 scope host noprefixroute \n\
\x20      valid_lft forever preferred_lft forever\n\
2: {dev}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n\
\x20   link/ether {} brd ff:ff:ff:ff:ff:ff\n\
\x20   inet {own}/24 metric 100 brd {a}.{b}.{c}.255 scope global dynamic {dev}\n\
\x20      valid_lft {left}sec preferred_lft {left}sec\n\
\x20   inet6 {}/64 scope link \n\
\x20      valid_lft forever preferred_lft forever\n",
                mac_text(host.mac("mac")), host.link_local(),
            )),
        }
    }
}

fn mac_text(mac: [u8; 6]) -> String {
    mac.map(|byte| format!("{byte:02x}")).join(":")
}
