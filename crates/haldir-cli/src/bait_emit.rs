use std::fs;
use std::path::Path;

use clap::ValueEnum;
use haldir_core::{
    HaldirConfig, derive_stealth_bait_prefix, format_stealth_bait_path,
    format_stealth_html_comment, format_stealth_link_header, stealth_anchor_label, stealth_hidden_style, stealth_link_rel,
};

use crate::error::CliError;
use crate::wp_plugin::{derive_wp_semantic_token_and_secret, render_wp_mu_plugin_with};

const DEFAULT_STEALTH_PREFIX: &str = "/assets/v2/manifest";
const DEFAULT_ANCHOR_LABEL: &str = "manifest";

/// Target backend stack / proxy format for `haldir emit-bait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BaitFormat {
    /// Raw HTML `<link>`, neutral comment, and off-screen aria-hidden anchor.
    Html,
    /// Nginx `sub_filter` + `add_header Link` drop-in (works for ANY backend without app code).
    Nginx,
    /// Caddy 2.x client-response `header +Link` snippet.
    Caddy,
    /// WordPress zero-dependency `mu-plugin` (`wp-content/mu-plugins/haldir-canary-comment.php`).
    Wordpress,
    /// Laravel PHP middleware appending RFC 8288 `Link` and neutral HTML footer comment.
    Laravel,
    /// Node.js Express / Connect / NestJS middleware.
    Express,
    /// Next.js App Router `middleware.ts` + root layout comment snippet.
    Nextjs,
    /// Python FastAPI / Starlette ASGI middleware.
    Fastapi,
    /// Python Django middleware.
    Django,
    /// Go `net/http` (also compatible with Gin/Echo/Chi) middleware.
    Go,
    /// Java Spring Boot `OncePerRequestFilter`.
    Spring,
    /// C# ASP.NET Core minimal middleware (`Program.cs`).
    Aspnet,
    /// Ruby on Rails Rack middleware.
    Rails,
    /// `robots.txt` `Disallow` directive for the node-derived stealth bait prefix.
    Robots,
    /// Passive `@haldir/beacon` `<script defer>` + ARIA-hidden DOM honeypot snippet.
    Beacon,
}

impl BaitFormat {
    /// All supported universal backend formats.
    pub const ALL: [Self; 15] = [
        Self::Html,
        Self::Nginx,
        Self::Caddy,
        Self::Wordpress,
        Self::Laravel,
        Self::Express,
        Self::Nextjs,
        Self::Fastapi,
        Self::Django,
        Self::Go,
        Self::Spring,
        Self::Aspnet,
        Self::Rails,
        Self::Robots,
        Self::Beacon,
    ];
}

/// How the bait of a node reads. The daemon uses the same words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaitText { pub path: String, pub comment: String, pub label: &'static str, pub rel: &'static str, pub style: &'static str }

impl BaitText {
    pub fn of(node_secret: &[u8; 32], cfg: &HaldirConfig, token: &str) -> Self {
        let path = format_stealth_bait_path(&derive_stealth_bait_prefix(node_secret, cfg.http.bait_path_prefix.as_deref()), token);
        Self {
            comment: format_stealth_html_comment(node_secret, token, &path), path,
            label: stealth_anchor_label(node_secret), rel: stealth_link_rel(node_secret), style: stealth_hidden_style(node_secret),
        }
    }

    /// For an example that belongs to no node.
    pub fn example(token: &str) -> Self {
        let path = format_stealth_bait_path(DEFAULT_STEALTH_PREFIX, token);
        Self { comment: format!("<!-- v:{token} ref:{path} -->"), path, label: DEFAULT_ANCHOR_LABEL, rel: "describedby", style: "display:none" }
    }

    pub fn link_header(&self) -> String { format_stealth_link_header(self.rel, &self.path) }

    /// Node-derived stealth prefix without the trailing canary token segment.
    pub fn prefix(&self) -> &str {
        self.path
            .rsplit_once('/')
            .map(|(prefix, _)| prefix)
            .filter(|prefix| !prefix.is_empty())
            .unwrap_or(DEFAULT_STEALTH_PREFIX)
    }
}

/// Renders a strictly passive, zero-dependency canary bait snippet for `format` using `token`
/// and neutral default stealth framing.
pub fn render_bait_snippet(format: BaitFormat, token: &str) -> String {
    render_bait_snippet_with(format, &BaitText::example(token))
}

/// Renders a strictly passive, zero-dependency canary bait snippet for `format` using
/// node-derived stealth path, neutral HTML comment, and off-screen anchor label.
pub fn render_bait_snippet_with(format: BaitFormat, bait: &BaitText) -> String {
    let BaitText { path: stealth_path, comment, label: anchor_label, rel, style } = bait;
    let link_value = bait.link_header();
    let link_escaped = link_value.replace('"', "\\\"");
    match format {
        BaitFormat::Wordpress => render_wp_mu_plugin_with(bait),
        BaitFormat::Html => format!(
            "<link rel=\"{rel}\" href=\"{stealth_path}\">\n{comment}\n<span hidden><a href=\"{stealth_path}\" rel=\"nofollow\" aria-hidden=\"true\" tabindex=\"-1\" style=\"{style}\">{anchor_label}</a></span>\n"
        ),
        BaitFormat::Nginx => format!(
            "# Include in the `location` block that has `proxy_pass` (works for ANY backend without app code).\n\
# This location then ignores every `proxy_set_header` and `add_header` of the `server` and `http`\n\
# blocks: repeat those lines (Host, X-Forwarded-For, HSTS, CSP, ...) here, next to the include.\n\
proxy_set_header Accept-Encoding \"\";\n\
sub_filter_once on;\n\
sub_filter '</body>' '{comment}</body>';\n\
add_header Link '{link_value}' always;\n"
        ),
        BaitFormat::Caddy => format!(
            "# Add inside your Caddy site block after forward_auth (works for ANY backend)\n\
header +Link `{link_value}`\n\
# Optional passive HTML comment for templates:\n\
# {comment}\n"
        ),
        BaitFormat::Laravel => format!(
            "<?php\n\
// Register in bootstrap/app.php (or app/Http/Kernel.php) for any Laravel app\n\
namespace App\\Http\\Middleware;\n\
use Closure;\n\
use Illuminate\\Http\\Request;\n\
class HaldirBaitMiddleware {{\n\
    public function handle(Request $request, Closure $next) {{\n\
        $response = $next($request);\n\
        $response->headers->set('Link', '{link_value}', false);\n\
        $ct = (string) $response->headers->get('Content-Type', '');\n\
        if (str_contains($ct, 'text/html') && is_string($body = $response->getContent())) {{\n\
            $response->setContent(str_replace('</body>', \"\\n{comment}\\n</body>\", $body));\n\
        }}\n\
        return $response;\n\
    }}\n\
}}\n"
        ),
        BaitFormat::Express => format!(
            "// Express / Connect / NestJS middleware (zero dependencies)\n\
// The HTML comment needs Express (`res.send`); plain Connect gets the Link header only.\n\
export function haldirBaitMiddleware(_req, res, next) {{\n\
  res.appendHeader('Link', '{link_value}');\n\
  if (typeof res.send !== 'function') return next();\n\
  const origSend = res.send.bind(res);\n\
  res.send = (body) => {{\n\
    // Express sets the type of a string body inside the original `send`.\n\
    const ct = String(res.getHeader('content-type') || (typeof body === 'string' ? 'text/html' : ''));\n\
    if (typeof body === 'string' && ct.includes('text/html')) {{\n\
      return origSend(body.replace('</body>', '\\n{comment}\\n</body>'));\n\
    }}\n\
    return origSend(body);\n\
  }};\n\
  next();\n\
}}\n"
        ),
        BaitFormat::Nextjs => format!(
            "// 1. middleware.ts — append RFC 8288 Link header on all public routes\n\
import {{ NextResponse }} from 'next/server';\n\
export function middleware() {{\n\
  const res = NextResponse.next();\n\
  res.headers.append('Link', '{link_value}');\n\
  return res;\n\
}}\n\
// 2. Optional passive HTML comment inside app/layout.tsx:\n\
// <div hidden dangerouslySetInnerHTML={{{{ __html: `{comment}` }}}} />\n"
        ),
        BaitFormat::Fastapi => format!(
            r#"# FastAPI / Starlette ASGI middleware
from starlette.middleware.base import BaseHTTPMiddleware
class HaldirBaitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers.append('Link', '{link_value}')
        return response
# Optional HTML footer comment for Jinja2/SSR templates:
# {comment}
"#
        ),
        BaitFormat::Django => format!(
            r#"# Django middleware (add to MIDDLEWARE in settings.py)
class HaldirBaitMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
    def __call__(self, request):
        response = self.get_response(request)
        link = '{link_value}'
        existing = response.headers.get('Link')
        response.headers['Link'] = f'{{existing}}, {{link}}' if existing else link
        if 'text/html' in response.get('Content-Type', '') and not response.streaming:
            response.content = response.content.replace(b'</body>', b'\n{comment}\n</body>', 1)
            if response.has_header('Content-Length'):
                response.headers['Content-Length'] = str(len(response.content))
        return response
"#
        ),
        BaitFormat::Go => format!(
            "// Go net/http middleware (works with stdlib, Chi, Gin, Echo)\n\
func HaldirBait(next http.Handler) http.Handler {{\n\
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {{\n\
\t\tw.Header().Add(\"Link\", `{link_value}`)\n\
\t\tnext.ServeHTTP(w, r)\n\
\t}})\n\
}}\n\
// Optional passive HTML comment for html/template:\n\
// {comment}\n"
        ),
        BaitFormat::Spring => format!(
            "// Spring Boot OncePerRequestFilter (Java 17+)\n\
@Component\n\
public class HaldirBaitFilter extends OncePerRequestFilter {{\n\
    @Override\n\
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)\n\
            throws ServletException, IOException {{\n\
        res.addHeader(\"Link\", \"{link_escaped}\");\n\
        chain.doFilter(req, res);\n\
    }}\n\
}}\n\
// Optional passive HTML comment for Thymeleaf/JSP templates:\n\
// {comment}\n"
        ),
        BaitFormat::Aspnet => format!(
            "// ASP.NET Core minimal middleware (Program.cs)\n\
app.Use(async (ctx, next) => {{\n\
    ctx.Response.Headers.Append(\"Link\", \"{link_escaped}\");\n\
    await next();\n\
}});\n\
// Optional passive HTML comment for Razor _Layout.cshtml:\n\
// {comment}\n"
        ),
        BaitFormat::Rails => format!(
            "# Ruby on Rails Rack middleware (config.middleware.use HaldirBaitMiddleware)\n\
class HaldirBaitMiddleware\n\
  def initialize(app); @app = app; end\n\
  def call(env)\n\
    status, headers, body = @app.call(env)\n\
    link = '{link_value}'\n\
    existing = headers['Link'] || headers['link']\n\
    headers['Link'] = existing ? \"#{{existing}}, #{{link}}\" : link\n\
    [status, headers, body]\n\
  end\n\
end\n\
# Optional passive HTML comment for app/views/layouts/application.html.erb:\n\
# {comment}\n"
        ),
        BaitFormat::Robots => {
            let prefix = bait.prefix();
            format!(
                "# Add inside EVERY `User-agent:` group of your /robots.txt so compliant crawlers\n\
# (Googlebot, Bingbot, etc.) never follow the passive canary bait path.\n\
Disallow: {prefix}/\n"
            )
        }
        BaitFormat::Beacon => haldir_core::format_beacon_html_snippet(haldir_core::DEFAULT_BEACON_PATH_PREFIX),
    }
}

/// Derives the deterministic semantic canary token and node stealth framing from `cfg`,
/// renders the requested backend snippet, and optionally writes it to `output`.
pub fn emit_bait(
    config_path: &Path,
    cfg: &HaldirConfig,
    format: BaitFormat,
    output: Option<&Path>,
) -> Result<String, CliError> {
    let (token, node_secret) = derive_wp_semantic_token_and_secret(config_path, cfg)?;
    let rendered = render_bait_snippet_with(format, &BaitText::of(&node_secret, cfg, &token));
    if let Some(out_path) = output {
        if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|err| CliError::io(parent, err))?;
        }
        fs::write(out_path, &rendered).map_err(|err| CliError::io(out_path, err))?;
    }
    Ok(rendered)
}
