//! Config-level test that DNS groups are built, validated and addressable as routing targets.

use anovex_option::Config;
use anovex_runtime::Runtime;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(listen_port: u16) -> String {
    format!(
        r#"
[log]
level = "warn"

[dns]
listen = "127.0.0.1"
listen_port = {listen_port}

[[dns.servers]]
tag = "dns-a"
address = "127.0.0.1"
server_port = 9

[[dns.servers]]
tag = "dns-b"
address = "127.0.0.1"
server_port = 9

[[dns.groups]]
tag = "work"
servers = ["dns-a", "dns-b"]
cache_capacity = 256

[[dns.rules]]
domain_suffix = ["work.example"]
server = "work"

[route]
final = "direct"

[[outbounds]]
tag = "direct"
type = "direct"
"#
    )
}

#[tokio::test]
async fn group_is_registered_and_routable() {
    let cfg = Config::parse_str(&config(free_port())).expect("config parses");
    cfg.validate().expect("group config validates");
    let runtime = Runtime::start(&cfg).await.expect("runtime starts");
    let engine = runtime.dns_engine().expect("dns engine built");
    let group = engine.router().server("work").expect("group is registered");
    assert_eq!(group.kind(), "group");
    assert_eq!(group.tag(), "work");

    let query = anovex_dns::Message::new_query(
        1,
        anovex_dns::Name::parse("work.example").unwrap(),
        anovex_dns::RecordType::A,
    );
    let target = engine
        .router()
        .route(&query, &anovex_dns::router::DnsQueryMeta::default());
    match target {
        anovex_dns::router::DnsTarget::Server(tag) => assert_eq!(tag, "work"),
        other => panic!("expected group route, got {other:?}"),
    }
    runtime.shutdown();
    runtime.wait().await;
}

#[test]
fn group_validation_rejects_unknown_member() {
    let text = config(5353).replace(
        "servers = [\"dns-a\", \"dns-b\"]",
        "servers = [\"missing\"]",
    );
    let err = Config::parse_str(&text).expect_err("unknown member must be rejected");
    assert!(format!("{err}").contains("missing"));
}
