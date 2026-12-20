/// Approved Cyberpunk ASCII Logo #1 (exact 75-column alignment).
pub const HALDIR_BANNER: &str = concat!(
    " ╔═══════════════════════════════════════════════════════════════════════════╗\n",
    " ║  ██╗  ██╗  █████╗  ██╗      ██████╗  ██╗ ██████╗    // ACTIVE DECEPTION   ║\n",
    " ║  ██║  ██║ ██╔══██╗ ██║      ██╔══██╗ ██║ ██╔══██╗   // ANTI-AI HONEYPOT   ║\n",
    " ║  ███████║ ███████║ ██║      ██║  ██║ ██║ ██████╔╝   // COGNITIVE TARPIT   ║\n",
    " ║  ██╔══██║ ██╔══██║ ██║      ██║  ██║ ██║ ██╔══██╗   // PQ-CRYPTO · eBPF   ║\n",
    " ║  ██║  ██║ ██║  ██║ ███████╗ ██████╔╝ ██║ ██║  ██║   // TETRAGON · PROXY   ║\n",
    " ║  ╚═╝  ╚═╝ ╚═╝  ╚═╝ ╚══════╝ ╚═════╝  ╚═╝ ╚═╝  ╚═╝   // TLA+ · KANI · DST  ║\n",
    " ╠═══════════════════════════════════════════════════════════════════════════╣\n",
    " ║  [>] GUARDIAN OF THE PERIMETER  ::  TRAP AI AGENTS  ::  DROP WIRE-SPEED   ║\n",
    " ╚═══════════════════════════════════════════════════════════════════════════╝\n",
);

/// Prints the Haldir ASCII banner to stdout unless suppressed.
pub fn print_banner(quiet: bool) {
    if !quiet {
        print!("{HALDIR_BANNER}");
    }
}
