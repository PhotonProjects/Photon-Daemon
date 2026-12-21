use serde_json::{Value, json};

use super::path::{self, Segment};
use super::{Context, apply, placeholders, typed_value};
use crate::server::config::ConfigurationFileReplacement;

fn server() -> Value {
    json!({
        "uuid": "d3aac109-e5a0-4331-b03e-3454f7e136dc",
        "meta": { "name": "Survival", "description": "" },
        "environment": {
            "SESSION_NAME": "My ARK Server",
            "RCON_PORT": 27021,
            "MAX_PLAYERS": "32",
            "PASSWORD": "pa$$word"
        },
        "allocations": {
            "force_outgoing_ip": false,
            "default": { "ip": "10.0.0.5", "port": 25577 },
            "mappings": { "10.0.0.5": [25577, 25578] }
        },
        "build": {
            "memory_limit": 2048,
            "swap": 0,
            "io_weight": 500,
            "cpu_limit": 200,
            "threads": "",
            "disk_space": 10240,
            "oom_disabled": true
        },
        "mounts": [{ "source": "/srv/shared", "target": "/shared", "read_only": true }]
    })
}

fn config() -> Value {
    json!({
        "app_name": "Photon",
        "api": { "host": "0.0.0.0", "port": 8080 },
        "docker": { "network": { "interface": "172.18.0.1", "name": "photon_nw" } }
    })
}

fn rep(m: &str, value: Value) -> ConfigurationFileReplacement {
    ConfigurationFileReplacement { match_: m.into(), if_value: None, replace_with: value }
}

fn rep_if(m: &str, if_value: &str, value: Value) -> ConfigurationFileReplacement {
    ConfigurationFileReplacement { match_: m.into(), if_value: Some(if_value.into()), replace_with: value }
}

fn run_bytes(parser: &str, content: Option<&[u8]>, reps: &[ConfigurationFileReplacement]) -> anyhow::Result<Vec<u8>> {
    let (server, config) = (server(), config());
    apply(parser, content, reps, &Context { server: &server, config: &config })
}

fn run(parser: &str, content: Option<&str>, reps: &[ConfigurationFileReplacement]) -> String {
    let out = run_bytes(parser, content.map(str::as_bytes), reps).expect("apply succeeds");
    String::from_utf8(out).expect("UTF-8 output")
}

const LOCALHOST_REGEX: &str = r"regex:^(127\.0\.0\.1|localhost)(:\d{1,5})?$";

// ---------------------------------------------------------------------------
// Placeholders
// ---------------------------------------------------------------------------

fn substitute(template: &str) -> String {
    let (server, config) = (server(), config());
    placeholders::substitute(template, &Context { server: &server, config: &config }, false)
}

#[test]
fn placeholder_aliases() {
    assert_eq!(substitute("{{server.build.default.port}}"), "25577");
    assert_eq!(substitute("{{server.build.default.ip}}"), "10.0.0.5");
    assert_eq!(substitute("{{server.build.memory}}"), "2048");
    assert_eq!(substitute("{{server.build.env.SESSION_NAME}}"), "My ARK Server");
    assert_eq!(substitute("{{env.RCON_PORT}}"), "27021");
    assert_eq!(substitute("{{server.build.cpu_limit}}"), "200");
    assert_eq!(substitute("{{server.build.oom_disabled}}"), "true");
    // Legacy short names only used when the direct key does not exist.
    assert_eq!(substitute("{{server.build.cpu}}/{{server.build.disk}}/{{server.build.io}}"), "200/10240/500");
    assert_eq!(substitute("{{config.docker.interface}}"), "172.18.0.1");
    assert_eq!(substitute("{{config.docker.network.name}}"), "photon_nw");
    assert_eq!(substitute("{{config.api.port}}"), "8080");
    assert_eq!(substitute("{{server.uuid}}"), "d3aac109-e5a0-4331-b03e-3454f7e136dc");
    assert_eq!(substitute("{{server.allocations.default.port}}"), "25577");
    assert_eq!(substitute("{{server.mounts.0.source}}"), "/srv/shared");
}

#[test]
fn placeholder_embedding_spaces_and_unresolved() {
    assert_eq!(substitute("0.0.0.0:{{server.build.default.port}}"), "0.0.0.0:25577");
    assert_eq!(substitute("{{ server.build.default.ip }}:{{  server.build.default.port  }}"), "10.0.0.5:25577");
    assert_eq!(substitute("-Xmx{{server.build.memory}}M -Xms128M"), "-Xmx2048M -Xms128M");
    assert_eq!(substitute("[{{server.nope.missing}}]"), "[]");
    assert_eq!(substitute("[{{env.UNKNOWN}}]"), "[]");
    assert_eq!(substitute("[{{config.docker.nope}}]"), "[]");
    assert_eq!(substitute("[{{server.build.memory.deeper}}]"), "[]");
    // Other roots are not placeholders.
    assert_eq!(substitute("{{player.name}} {{server}}"), "{{player.name}} {{server}}");
    assert_eq!(substitute("no placeholder"), "no placeholder");
}

// ---------------------------------------------------------------------------
// Typing and paths
// ---------------------------------------------------------------------------

#[test]
fn typed_values() {
    assert_eq!(typed_value("25565"), json!(25565));
    assert_eq!(typed_value("-3"), json!(-3));
    assert_eq!(typed_value("0"), json!(0));
    assert_eq!(typed_value("18446744073709551615"), json!(18446744073709551615u64));
    assert_eq!(typed_value("1.5"), json!(1.5));
    assert_eq!(typed_value("true"), json!(true));
    assert_eq!(typed_value("false"), json!(false));
    // Ambiguous or lossy conversions stay strings.
    assert_eq!(typed_value("007"), json!("007"));
    assert_eq!(typed_value("1.50"), json!("1.50"));
    assert_eq!(typed_value("1.20"), json!("1.20"));
    assert_eq!(typed_value("99999999999999999999999"), json!("99999999999999999999999"));
    assert_eq!(typed_value("0.0.0.0"), json!("0.0.0.0"));
    assert_eq!(typed_value("1e5"), json!("1e5"));
    assert_eq!(typed_value("True"), json!("True"));
    assert_eq!(typed_value(""), json!(""));
    assert_eq!(typed_value("25565 "), json!("25565 "));
}

#[test]
fn path_parsing() {
    use Segment::{Index, Key, Wildcard};
    let key = |s: &str| Key(s.to_owned());
    assert_eq!(path::parse("listeners[0].host"), vec![key("listeners"), Index(0), key("host")]);
    assert_eq!(path::parse("servers.*.address"), vec![key("servers"), Wildcard, key("address")]);
    assert_eq!(path::parse("a.0.b"), vec![key("a"), key("0"), key("b")]);
    assert_eq!(path::parse(r"forced_hosts.pvp\.md-5\.net"), vec![key("forced_hosts"), key("pvp.md-5.net")]);
    assert_eq!(path::parse("a[*][2]"), vec![key("a"), Wildcard, Index(2)]);
    assert_eq!(path::parse("[1].name"), vec![Index(1), key("name")]);
    assert_eq!(path::parse("a['b.c'].d"), vec![key("a"), key("b.c"), key("d")]);
    assert_eq!(path::parse(r"a.\*"), vec![key("a"), key("*")]);
    assert_eq!(path::parse("a..b"), vec![key("a"), key("b")]);
    assert_eq!(path::parse("a[0"), vec![key("a[0")]);
}

// ---------------------------------------------------------------------------
// Dispatch and errors
// ---------------------------------------------------------------------------

#[test]
fn unknown_parser_is_an_error() {
    let err = run_bytes("toml", Some(b"a = 1"), &[rep("a", json!("2"))]).unwrap_err();
    assert!(err.to_string().contains("toml"), "{err}");
}

#[test]
fn parser_names_are_case_insensitive_and_yml_is_accepted() {
    let out = run("YML", Some("a: 1\n"), &[rep("a", json!("2"))]);
    assert_eq!(out, "a: 2\n");
    let out = run(" Properties ", Some("a=1\n"), &[rep("a", json!("2"))]);
    assert_eq!(out, "a=2\n");
}

#[test]
fn malformed_documents_return_errors() {
    let reps = [rep("a.b", json!("1"))];
    assert!(run_bytes("json", Some(b"{\"a\": "), &reps).is_err());
    assert!(run_bytes("json", Some(b"{\"a\": 1,}"), &reps).is_err());
    assert!(run_bytes("yaml", Some(b"a: [1, 2\nb: {"), &reps).is_err());
    assert!(run_bytes("yaml", Some(b"a: 1\na: 2\n"), &reps).is_err());
    assert!(run_bytes("xml", Some(b"<a><b></a>"), &reps).is_err());
    assert!(run_bytes("xml", Some(b"<a><b>"), &reps).is_err());
    assert!(run_bytes("xml", Some(b"</a>"), &reps).is_err());
    assert!(run_bytes("xml", Some(b"<a attr=></a>"), &reps).is_err());
    assert!(run_bytes("json", Some(b"\xff\xfe{}"), &reps).is_err());
    let deep = "<a>".repeat(10_000);
    assert!(run_bytes("xml", Some(deep.as_bytes()), &reps).is_err());
}

#[test]
fn line_based_parsers_tolerate_garbage() {
    let garbage = "\\\n=\n:::\n[\n[]\n= =\n\\u12\n\u{0}\n";
    for parser in ["properties", "ini", "file"] {
        run(parser, Some(garbage), &[rep("x.y", json!("1")), rep("[", json!("2")), rep("=", json!("3"))]);
    }
}

#[test]
fn empty_match_and_invalid_regex_are_ignored() {
    let out = run(
        "properties",
        Some("a=1\nb=2\n"),
        &[rep("", json!("x")), rep_if("a", "regex:([", json!("x")), rep("b", json!("3"))],
    );
    assert_eq!(out, "a=1\nb=3\n");
}

// ---------------------------------------------------------------------------
// properties
// ---------------------------------------------------------------------------

const SERVER_PROPERTIES: &str = "\
#Minecraft server properties
#Mon Dec 21 10:00:00 UTC 2026
enable-jmx-monitoring=false
rcon.port=25575
level-seed=
gamemode=survival
enable-query=true
motd=A Minecraft Server
query.port=25565
server-ip=
server-port=25565
";

#[test]
fn minecraft_server_properties() {
    let out = run(
        "properties",
        Some(SERVER_PROPERTIES),
        &[
            rep("server-ip", json!("0.0.0.0")),
            rep("server-port", json!("{{server.build.default.port}}")),
            rep("query.port", json!("{{ server.build.default.port }}")),
            rep("enable-query", json!(true)),
            rep("motd", json!("A Minecraft Server: {{server.meta.name}}")),
            rep("max-players", json!(20)),
        ],
    );
    assert_eq!(
        out,
        "\
#Minecraft server properties
#Mon Dec 21 10:00:00 UTC 2026
enable-jmx-monitoring=false
rcon.port=25575
level-seed=
gamemode=survival
enable-query=true
motd=A Minecraft Server: Survival
query.port=25577
server-ip=0.0.0.0
server-port=25577
max-players=20
"
    );
}

#[test]
fn properties_preserve_separators_comments_and_escapes() {
    let input = "\
! bang comment
# hash comment

spaced = old
colon:old
  indented=old
whitespace old
bare
empty-sep =
my\\:key=old
multi=first \\
    second
after=keep";
    let out = run(
        "properties",
        Some(input),
        &[
            rep("spaced", json!("new")),
            rep("colon", json!("new")),
            rep("indented", json!("new")),
            rep("whitespace", json!("new")),
            rep("bare", json!("new")),
            rep("empty-sep", json!("new")),
            rep("my:key", json!("C:\\path with spaces")),
            rep("multi", json!("single")),
            rep("new key:x", json!("line1\nline2")),
        ],
    );
    assert_eq!(
        out,
        "\
! bang comment
# hash comment

spaced = new
colon:new
  indented=new
whitespace new
bare=new
empty-sep =new
my\\:key=C:\\path with spaces
multi=single
after=keep
new\\ key\\:x=line1\\nline2
"
    );
}

#[test]
fn properties_update_every_duplicate_and_unicode_escaped_keys() {
    let out = run("properties", Some("a=1\nb=2\na=3\n\\u0063=4\n"), &[rep("a", json!("9")), rep("c", json!("5"))]);
    assert_eq!(out, "a=9\nb=2\na=9\n\\u0063=5\n");
}

#[test]
fn properties_if_value_plain() {
    let input = "server-ip=127.0.0.1\nquery.host=10.0.0.1\n";
    let out = run(
        "properties",
        Some(input),
        &[
            rep_if("server-ip", "127.0.0.1", json!("{{config.docker.interface}}")),
            rep_if("query.host", "127.0.0.1", json!("{{config.docker.interface}}")),
            // Missing keys are not created by conditional replacements.
            rep_if("rcon.host", "127.0.0.1", json!("0.0.0.0")),
        ],
    );
    assert_eq!(out, "server-ip=172.18.0.1\nquery.host=10.0.0.1\n");
}

#[test]
fn properties_if_value_regex_with_groups() {
    let input = "address=localhost:25565\nother=203.0.113.9:25565\nsecret=old\n";
    let out = run(
        "properties",
        Some(input),
        &[
            rep_if("address", LOCALHOST_REGEX, json!("{{config.docker.interface}}$2")),
            rep_if("other", LOCALHOST_REGEX, json!("{{config.docker.interface}}$2")),
            // `$` coming from a placeholder value stays literal.
            rep_if("secret", "regex:^(?P<previous>.+)$", json!("{{env.PASSWORD}}-${previous}")),
        ],
    );
    assert_eq!(out, "address=172.18.0.1:25565\nother=203.0.113.9:25565\nsecret=pa$$word-old\n");
}

#[test]
fn properties_crlf_and_bom_are_preserved() {
    let input = b"\xEF\xBB\xBFmotd=hello\r\nserver-port=1\r\nlast=x";
    let out = run_bytes(
        "properties",
        Some(input),
        &[rep("server-port", json!("{{server.build.default.port}}")), rep("added", json!("y"))],
    )
    .unwrap();
    assert_eq!(out, b"\xEF\xBB\xBFmotd=hello\r\nserver-port=25577\r\nlast=x\r\nadded=y\r\n");
}

#[test]
fn properties_latin1_bytes_are_kept() {
    let input = b"motd=Caf\xe9\nserver-port=1\n";
    let out = run_bytes("properties", Some(input), &[rep("server-port", json!("2"))]).unwrap();
    assert_eq!(out, b"motd=Caf\xe9\nserver-port=2\n");
}

#[test]
fn properties_missing_file() {
    let out = run(
        "properties",
        None,
        &[rep("server-port", json!("{{server.build.default.port}}")), rep_if("server-ip", "", json!("0.0.0.0"))],
    );
    assert_eq!(out, "server-port=25577\n");
}

// ---------------------------------------------------------------------------
// yaml
// ---------------------------------------------------------------------------

const BUNGEE_CONFIG: &str = "\
server_connect_timeout: 5000
listeners:
- query_port: 25577
  motd: '&1Another Bungee server'
  tab_list: GLOBAL_PING
  query_enabled: false
  forced_hosts:
    pvp.md-5.net: pvp
  priorities:
  - lobby
  host: 0.0.0.0:25577
  max_players: 1
ip_forward: false
servers:
  lobby:
    motd: '&1Just another BungeeCord - Forced Host'
    address: localhost:25565
    restricted: false
  minigames:
    motd: Minigames
    address: 127.0.0.1:25566
    restricted: false
  remote:
    motd: Remote
    address: 203.0.113.7:25565
    restricted: false
  broken:
    motd: no address
";

#[test]
fn bungeecord_config_yml() {
    let out = run(
        "yaml",
        Some(BUNGEE_CONFIG),
        &[
            rep("listeners[0].host", json!("0.0.0.0:{{server.build.default.port}}")),
            rep("listeners[0].query_port", json!("{{server.build.default.port}}")),
            rep_if("servers.*.address", LOCALHOST_REGEX, json!("{{config.docker.interface}}$2")),
            rep("ip_forward", json!("true")),
            rep(r"listeners.0.forced_hosts.pvp\.md-5\.net", json!("minigames")),
        ],
    );
    let doc: serde_yaml::Value = serde_yaml::from_str(&out).unwrap();
    let listener = &doc["listeners"][0];
    assert_eq!(listener["host"], serde_yaml::Value::from("0.0.0.0:25577"));
    assert_eq!(listener["query_port"], serde_yaml::Value::from(25577));
    assert_eq!(listener["forced_hosts"]["pvp.md-5.net"], serde_yaml::Value::from("minigames"));
    assert_eq!(listener["motd"], serde_yaml::Value::from("&1Another Bungee server"));
    assert_eq!(doc["ip_forward"], serde_yaml::Value::Bool(true));
    assert_eq!(doc["servers"]["lobby"]["address"], serde_yaml::Value::from("172.18.0.1:25565"));
    assert_eq!(doc["servers"]["minigames"]["address"], serde_yaml::Value::from("172.18.0.1:25566"));
    assert_eq!(doc["servers"]["remote"]["address"], serde_yaml::Value::from("203.0.113.7:25565"));
    // Wildcards and conditions never create keys.
    assert!(doc["servers"]["broken"].get("address").is_none());
    // Key order is preserved.
    let keys: Vec<_> = doc.as_mapping().unwrap().keys().map(|k| k.as_str().unwrap().to_owned()).collect();
    assert_eq!(keys, ["server_connect_timeout", "listeners", "ip_forward", "servers"]);
    let servers: Vec<_> = doc["servers"].as_mapping().unwrap().keys().map(|k| k.as_str().unwrap().to_owned()).collect();
    assert_eq!(servers, ["lobby", "minigames", "remote", "broken"]);
    assert!(out.contains("host: 0.0.0.0:25577\n"), "{out}");
    assert!(out.contains("query_port: 25577\n"), "{out}");
}

#[test]
fn yaml_plain_if_value_and_typed_values() {
    let input = "a: localhost\nb: 10.0.0.1\nnum: 1\nkeep_string: '25565'\n";
    let out = run(
        "yaml",
        Some(input),
        &[
            rep_if("a", "localhost", json!("{{config.docker.interface}}")),
            rep_if("b", "localhost", json!("{{config.docker.interface}}")),
            rep_if("num", "1", json!("{{server.build.memory}}")),
            rep_if("missing", "x", json!("y")),
            rep("float", json!("1.5")),
            rep("version", json!("1.20")),
            rep("raw_number", json!(42)),
            rep("nothing", Value::Null),
        ],
    );
    assert_eq!(
        out,
        "a: 172.18.0.1\nb: 10.0.0.1\nnum: 2048\nkeep_string: '25565'\nfloat: 1.5\nversion: '1.20'\nraw_number: 42\nnothing: null\n"
    );
}

#[test]
fn yaml_numeric_keys_and_tagged_values() {
    let input = "levels:\n  1: easy\n  2: hard\nports: !custom\n  game: 1\n";
    let out = run(
        "yaml",
        Some(input),
        &[rep("levels.2", json!("extreme")), rep("ports.game", json!("{{server.build.default.port}}"))],
    );
    assert_eq!(out, "levels:\n  1: easy\n  2: extreme\nports: !custom\n  game: 25577\n");
}

#[test]
fn yaml_missing_file_and_comment_only_file() {
    let reps = [
        rep("listeners[0].host", json!("0.0.0.0:{{server.build.default.port}}")),
        rep("listeners[0].query_port", json!("{{server.build.default.port}}")),
        rep("settings.memory", json!("{{server.build.memory}}")),
        rep_if("servers.*.address", LOCALHOST_REGEX, json!("x")),
    ];
    let expected = "listeners:\n- host: 0.0.0.0:25577\n  query_port: 25577\nsettings:\n  memory: 2048\n";
    assert_eq!(run("yaml", None, &reps), expected);
    assert_eq!(run("yaml", Some("# nothing yet\n"), &reps), expected);
}

#[test]
fn yaml_crlf_is_preserved() {
    let out = run("yaml", Some("a: 1\r\nb:\r\n  c: 2\r\n"), &[rep("b.c", json!("3"))]);
    assert_eq!(out, "a: 1\r\nb:\r\n  c: 3\r\n");
}

// ---------------------------------------------------------------------------
// json
// ---------------------------------------------------------------------------

#[test]
fn json_nested_objects_and_arrays() {
    let input = r#"{
  "server": { "name": "My Server", "port": 7777, "bind": "127.0.0.1" },
  "listeners": [
    { "host": "localhost", "port": 1 },
    { "host": "10.1.1.1", "port": 2 }
  ],
  "limits": { "memory": "1G" },
  "plugins": ["a", "b"]
}
"#;
    let out = run(
        "json",
        Some(input),
        &[
            rep("server.port", json!("{{server.build.default.port}}")),
            rep("server.bind", json!("{{server.build.default.ip}}")),
            rep_if("listeners.*.host", "localhost", json!("{{config.docker.interface}}")),
            rep("listeners[1].port", json!(9999)),
            rep("limits.memory", json!("{{server.build.memory}}M")),
            rep("plugins.1", json!("c")),
            rep("new.nested.flag", json!("true")),
            rep(r"dotted\.key", json!("x")),
            rep("listeners[2].host", json!("appended")),
            rep("listeners[5].host", json!("too far")),
        ],
    );
    assert_eq!(
        out,
        r#"{
    "server": {
        "name": "My Server",
        "port": 25577,
        "bind": "10.0.0.5"
    },
    "listeners": [
        {
            "host": "172.18.0.1",
            "port": 1
        },
        {
            "host": "10.1.1.1",
            "port": 9999
        },
        {
            "host": "appended"
        }
    ],
    "limits": {
        "memory": "2048M"
    },
    "plugins": [
        "a",
        "c"
    ],
    "new": {
        "nested": {
            "flag": true
        }
    },
    "dotted.key": "x"
}
"#
    );
}

#[test]
fn json_root_array_and_scalars_are_not_clobbered() {
    let out = run(
        "json",
        Some(r#"[{"port": 1}, {"port": 2}]"#),
        &[rep("*.port", json!("3")), rep("[0].port.deeper", json!("4"))],
    );
    assert_eq!(out, "[\n    {\n        \"port\": 3\n    },\n    {\n        \"port\": 3\n    }\n]");
}

#[test]
fn json_missing_file_crlf_and_bom() {
    let out = run("json", None, &[rep("a.b", json!("{{server.build.default.port}}")), rep_if("c", "x", json!("y"))]);
    assert_eq!(out, "{\n    \"a\": {\n        \"b\": 25577\n    }\n}\n");

    let out = run_bytes("json", Some(b"\xEF\xBB\xBF{\r\n  \"a\": 1\r\n}\r\n"), &[rep("a", json!("2"))]).unwrap();
    assert_eq!(out, b"\xEF\xBB\xBF{\r\n    \"a\": 2\r\n}\r\n");
}

// ---------------------------------------------------------------------------
// ini
// ---------------------------------------------------------------------------

const GAME_USER_SETTINGS: &str = "\
[ServerSettings]
ServerPassword=
RCONEnabled=True
RCONPort=27020
ServerAdminPassword=secret

[SessionSettings]
SessionName=ARK #123456
Port=7777
QueryPort=27015

[/Script/Engine.GameSession]
MaxPlayers=70

[/Script/ShooterGame.ShooterGameMode]
bDisableStructurePlacementCollision=True
";

#[test]
fn ark_game_user_settings_ini() {
    let out = run(
        "ini",
        Some(GAME_USER_SETTINGS),
        &[
            rep("ServerSettings.RCONPort", json!("{{server.build.env.RCON_PORT}}")),
            rep("SessionSettings.SessionName", json!("{{server.build.env.SESSION_NAME}}")),
            rep("SessionSettings.Port", json!("{{server.build.default.port}}")),
            rep("/Script/Engine.GameSession.MaxPlayers", json!("{{env.MAX_PLAYERS}}")),
            rep("[/Script/ShooterGame.ShooterGameMode].bAllowFlyerCarryPvE", json!("True")),
            rep("ServerSettings.ActiveMods", json!("731604991")),
            rep("MessageOfTheDay.Message", json!("Welcome to {{server.meta.name}}")),
            rep_if("ServerSettings.ServerPassword", "", json!("changeme")),
            rep_if("ServerSettings.ServerAdminPassword", "", json!("changeme")),
            rep_if("ServerSettings.SpectatorPassword", "", json!("changeme")),
        ],
    );
    assert_eq!(
        out,
        "\
[ServerSettings]
ServerPassword=changeme
RCONEnabled=True
RCONPort=27021
ServerAdminPassword=secret
ActiveMods=731604991

[SessionSettings]
SessionName=My ARK Server
Port=25577
QueryPort=27015

[/Script/Engine.GameSession]
MaxPlayers=32

[/Script/ShooterGame.ShooterGameMode]
bDisableStructurePlacementCollision=True
bAllowFlyerCarryPvE=True

[MessageOfTheDay]
Message=Welcome to Survival
"
    );
}

#[test]
fn ini_spacing_comments_and_top_level_keys() {
    let input = "\
; global settings
name = old

# network section
[network]
port = 1000 ; not an inline comment for us
  host=0.0.0.0
; trailing comment of network

[other]
port=5
";
    let out = run(
        "ini",
        Some(input),
        &[
            rep("name", json!("new")),
            rep("version", json!("2")),
            rep("network.port", json!("{{server.build.default.port}}")),
            rep("network.host", json!("{{server.build.default.ip}}")),
            rep("network.ipv6", json!("false")),
            rep("other.port", json!("6")),
            rep_if("network.host", "10.0.0.5", json!("{{config.docker.interface}}")),
        ],
    );
    assert_eq!(
        out,
        "\
; global settings
name = new
version = 2

# network section
[network]
port = 25577
  host=172.18.0.1
ipv6 = false
; trailing comment of network

[other]
port=6
"
    );
}

#[test]
fn ini_top_level_key_without_existing_top_level_entries() {
    let out = run("ini", Some("[a]\nx=1\n"), &[rep("top", json!("1"))]);
    assert_eq!(out, "top=1\n[a]\nx=1\n");
    let out = run("ini", Some("; only a comment"), &[rep("top", json!("1"))]);
    assert_eq!(out, "; only a comment\ntop=1\n");
}

#[test]
fn ini_crlf_and_missing_file() {
    let out =
        run("ini", Some("[s]\r\na = 1\r\n"), &[rep("s.a", json!("2")), rep("s.b", json!("3")), rep("t.c", json!("4"))]);
    assert_eq!(out, "[s]\r\na = 2\r\nb = 3\r\n\r\n[t]\r\nc = 4\r\n");

    let out =
        run("ini", None, &[rep("ServerSettings.RCONPort", json!("{{env.RCON_PORT}}")), rep_if("X.y", "1", json!("2"))]);
    assert_eq!(out, "[ServerSettings]\nRCONPort=27021\n");
}

// ---------------------------------------------------------------------------
// xml
// ---------------------------------------------------------------------------

const SPACE_ENGINEERS: &str = r#"<?xml version="1.0"?>
<MyConfigDedicated xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <!-- Dedicated server configuration -->
  <SessionSettings>
    <GameMode>Survival</GameMode>
    <MaxPlayers>4</MaxPlayers>
    <EnableRemoteApi />
  </SessionSettings>
  <LoadWorld />
  <IP>0.0.0.0</IP>
  <SteamPort>8766</SteamPort>
  <ServerPort>27016</ServerPort>
  <Plugins>
    <Plugin enabled='false' name="Essentials">1.0</Plugin>
    <Plugin enabled="true" name="Concealment">2.0</Plugin>
  </Plugins>
  <ServerName>SE &amp; Friends</ServerName>
</MyConfigDedicated>
"#;

#[test]
fn space_engineers_xml() {
    let out = run(
        "xml",
        Some(SPACE_ENGINEERS),
        &[
            rep("MyConfigDedicated/ServerPort", json!("{{server.build.default.port}}")),
            rep("/MyConfigDedicated/IP", json!("{{server.build.default.ip}}")),
            rep("MyConfigDedicated.SessionSettings.MaxPlayers", json!("{{env.MAX_PLAYERS}}")),
            rep("./MyConfigDedicated/SessionSettings/EnableRemoteApi", json!(true)),
            rep("MyConfigDedicated/Plugins/Plugin[@name='Essentials']/@enabled", json!("true")),
            rep("MyConfigDedicated/Plugins/Plugin[2]@port", json!("{{server.build.default.port}}")),
            rep("MyConfigDedicated/RemoteApiPort", json!("{{config.api.port}}")),
            rep("MyConfigDedicated/Network/Bind/@address", json!("{{config.docker.interface}}")),
            rep("MyConfigDedicated/ServerName", json!("SE <Test> & Co")),
            rep_if("MyConfigDedicated/SteamPort", "1234", json!("1")),
            rep_if("MyConfigDedicated/SessionSettings/GameMode", "regex:^(Surv)ival$", json!("${1}ivalHard")),
        ],
    );
    assert_eq!(
        out,
        r#"<?xml version="1.0"?>
<MyConfigDedicated xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <!-- Dedicated server configuration -->
  <SessionSettings>
    <GameMode>SurvivalHard</GameMode>
    <MaxPlayers>32</MaxPlayers>
    <EnableRemoteApi>true</EnableRemoteApi>
  </SessionSettings>
  <LoadWorld />
  <IP>10.0.0.5</IP>
  <SteamPort>8766</SteamPort>
  <ServerPort>25577</ServerPort>
  <Plugins>
    <Plugin enabled='true' name="Essentials">1.0</Plugin>
    <Plugin enabled="true" name="Concealment" port="25577">2.0</Plugin>
  </Plugins>
  <ServerName>SE &lt;Test&gt; &amp; Co</ServerName>
  <RemoteApiPort>8080</RemoteApiPort>
  <Network>
    <Bind address="172.18.0.1"/>
  </Network>
</MyConfigDedicated>
"#
    );
}

#[test]
fn xml_without_changes_is_byte_identical() {
    let input = "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<!DOCTYPE config>\r\n<?app mode=\"x\"?>\r\n<config a = \"1\"\tb='&quot;'>\r\n\t<value><![CDATA[<raw>]]></value>\r\n\t<e>&#65;&amp;B</e>\r\n</config>\r\n";
    let out = run_bytes("xml", Some(input.as_bytes()), &[rep("config/missing[@x='y']", json!("1"))]).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), input);
}

#[test]
fn xml_wildcards_conditions_and_namespaces() {
    let input = "<root xmlns:s=\"urn:x\">\n  <a><host>localhost</host></a>\n  <b><host>10.0.0.1</host></b>\n  <s:c><host>127.0.0.1:80</host></s:c>\n  <d host=\"localhost\"/>\n  <v><![CDATA[old]]></v>\n</root>";
    let out = run(
        "xml",
        Some(input),
        &[
            rep_if("root/*/host", LOCALHOST_REGEX, json!("{{config.docker.interface}}$2")),
            rep_if("root/d/@host", "localhost", json!("{{config.docker.interface}}")),
            rep_if("root/*/missing", "x", json!("y")),
            rep_if("root/v", "old", json!("new")),
            rep("root/c/host/@checked", json!("yes")),
        ],
    );
    assert_eq!(
        out,
        "<root xmlns:s=\"urn:x\">\n  <a><host>172.18.0.1</host></a>\n  <b><host>10.0.0.1</host></b>\n  <s:c><host checked=\"yes\">172.18.0.1:80</host></s:c>\n  <d host=\"172.18.0.1\"/>\n  <v>new</v>\n</root>"
    );
}

#[test]
fn xml_does_not_create_through_wildcards_or_a_second_root() {
    let input = "<root>\n</root>\n";
    let out = run(
        "xml",
        Some(input),
        &[rep("root/*/port", json!("1")), rep("other/port", json!("2")), rep("root/a[@x='1']/b", json!("3"))],
    );
    assert_eq!(out, input);
}

#[test]
fn xml_missing_file_and_crlf_creation() {
    let out = run(
        "xml",
        None,
        &[
            rep("Root/Port", json!("{{server.build.default.port}}")),
            rep("Root/Port/@ip", json!("{{server.build.default.ip}}")),
        ],
    );
    assert_eq!(
        out,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Root>\n  <Port ip=\"10.0.0.5\">25577</Port>\n</Root>\n"
    );

    let input = "<Root>\r\n\t<A>1</A>\r\n</Root>\r\n";
    let out = run("xml", Some(input), &[rep("Root/B/C", json!("2"))]);
    assert_eq!(out, "<Root>\r\n\t<A>1</A>\r\n\t<B>\r\n\t\t<C>2</C>\r\n\t</B>\r\n</Root>\r\n");
}

#[test]
fn xml_invalid_paths_are_ignored() {
    let input = "<root><a>1</a></root>";
    let out = run(
        "xml",
        Some(input),
        &[rep("root/a[name()='x']", json!("2")), rep("@attr", json!("3")), rep("root/@x/a", json!("4"))],
    );
    assert_eq!(out, input);
}

// ---------------------------------------------------------------------------
// file
// ---------------------------------------------------------------------------

#[test]
fn file_parser_replaces_prefixed_lines() {
    let input = "# launch options\nSERVER_PORT=1234\nSERVER_IP=1.2.3.4\n  SERVER_PORT=indented\nSERVER_PORT=again";
    let out = run(
        "file",
        Some(input),
        &[
            rep("SERVER_PORT=", json!("SERVER_PORT={{server.build.default.port}}")),
            rep("MISSING=", json!("MISSING=1")),
            rep_if("SERVER_IP=", "SERVER_IP=1.2.3.4", json!("SERVER_IP={{server.build.default.ip}}")),
        ],
    );
    assert_eq!(
        out,
        "# launch options\nSERVER_PORT=25577\nSERVER_IP=10.0.0.5\n  SERVER_PORT=indented\nSERVER_PORT=25577"
    );
}

#[test]
fn file_parser_regex_crlf_and_missing_file() {
    let out = run(
        "file",
        Some("bind 127.0.0.1:7777\r\nbind 10.0.0.1:1\r\n"),
        &[rep_if("bind ", r"regex:^bind 127\.0\.0\.1(:\d+)$", json!("bind {{config.docker.interface}}$1"))],
    );
    assert_eq!(out, "bind 172.18.0.1:7777\r\nbind 10.0.0.1:1\r\n");

    assert_eq!(run("file", None, &[rep("a", json!("b"))]), "");
}
