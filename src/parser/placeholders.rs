//! `{{...}}` placeholder substitution.
//!
//! Supported forms (inner spaces allowed, may be embedded in a larger string):
//!
//! * `{{server.PATH}}`: dotted lookup in the server `settings` object, with
//!   the legacy aliases used by existing eggs:
//!   `server.build.default.ip` → `allocations.default.ip`,
//!   `server.build.default.port` → `allocations.default.port`,
//!   `server.build.memory` → `build.memory_limit`,
//!   `server.build.env.NAME` → `environment.NAME`,
//!   `server.build.{cpu,disk,io}` → `build.{cpu_limit,disk_space,io_weight}`
//!   (only when the direct key does not exist).
//! * `{{env.NAME}}`: `environment.NAME` of the server.
//! * `{{config.PATH}}`: dotted lookup in the daemon configuration, with
//!   `config.docker.interface` → `docker.network.interface`.
//!
//! Numeric path segments index arrays. Scalars are rendered without quotes,
//! objects/arrays as compact JSON, null and unresolvable placeholders as an
//! empty string. `{{...}}` expressions with another root are left untouched.

use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde_json::Value;

use super::{Context, value_to_text};

/// `{{ root.path }}` with root `server`, `config` or `env`. The path cannot
/// contain braces or whitespace; capture 1 is the expression without braces.
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\{\{\s*((?:server|config|env)\.[^{}\s]+)\s*\}\}").expect("placeholder regex is valid")
});

/// Replaces every placeholder of `template`. When `escape_dollar` is set the
/// inserted values have `$` doubled so that a later regex expansion keeps
/// them literal.
pub(crate) fn substitute(template: &str, ctx: &Context<'_>, escape_dollar: bool) -> String {
    PLACEHOLDER
        .replace_all(template, |caps: &Captures<'_>| {
            let expr = &caps[1];
            let value = match resolve(expr, ctx) {
                Some(value) => value_to_text(value),
                None => {
                    tracing::debug!(placeholder = expr, "unresolved configuration placeholder, using an empty string");
                    String::new()
                }
            };
            if escape_dollar { value.replace('$', "$$") } else { value }
        })
        .into_owned()
}

/// Resolves a placeholder expression (without braces).
pub(crate) fn resolve<'v>(expr: &str, ctx: &Context<'v>) -> Option<&'v Value> {
    if let Some(rest) = expr.strip_prefix("server.") {
        resolve_server(rest, ctx.server)
    } else if let Some(name) = expr.strip_prefix("env.") {
        environment(ctx.server, name)
    } else if let Some(rest) = expr.strip_prefix("config.") {
        match rest {
            "docker.interface" => lookup(ctx.config, "docker.network.interface"),
            _ => lookup(ctx.config, rest),
        }
    } else {
        None
    }
}

/// Resolves `server.<rest>`. The `build.default.{ip,port}`, `build.memory` and
/// `build.env.*` aliases always win; the short `build.{cpu,disk,io}` names
/// are only tried when the direct lookup fails.
fn resolve_server<'v>(rest: &str, server: &'v Value) -> Option<&'v Value> {
    match rest {
        "build.default.ip" => return lookup(server, "allocations.default.ip"),
        "build.default.port" => return lookup(server, "allocations.default.port"),
        "build.memory" => return lookup(server, "build.memory_limit"),
        _ => {}
    }
    if let Some(name) = rest.strip_prefix("build.env.") {
        return environment(server, name);
    }
    lookup(server, rest).or_else(|| {
        let alias = match rest.strip_prefix("build.")? {
            "cpu" => "cpu_limit",
            "disk" => "disk_space",
            "io" => "io_weight",
            _ => return None,
        };
        server.get("build")?.get(alias)
    })
}

fn environment<'v>(server: &'v Value, name: &str) -> Option<&'v Value> {
    server.get("environment")?.get(name)
}

/// Dotted lookup: object keys, numeric segments index arrays.
pub(crate) fn lookup<'v>(root: &'v Value, path: &str) -> Option<&'v Value> {
    path.split('.').try_fold(root, |node, segment| match node {
        Value::Object(map) => map.get(segment),
        Value::Array(items) => segment.parse::<usize>().ok().and_then(|i| items.get(i)),
        _ => None,
    })
}
