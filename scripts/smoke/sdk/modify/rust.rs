//! Public Rust builder/patch boundary used by run.py.
use microsandbox::{Sandbox, SandboxModificationPatch};
use std::io::Read;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let request: serde_json::Value = serde_json::from_str(&input)?;
    let name = request["name"].as_str().unwrap();
    let patch: SandboxModificationPatch = serde_json::from_value(request["patch"].clone())?;
    let sandbox = if request["connected"].as_bool().unwrap_or(false) {
        Sandbox::get_running(name).await?
    } else {
        Sandbox::get(name).await?
    };
    let mut builder = sandbox.modify();
    if let Some(v) = patch.cpus {
        builder = builder.cpus(v);
    }
    if let Some(v) = patch.max_cpus {
        builder = builder.max_cpus(v);
    }
    if let Some(v) = patch.memory_mib {
        builder = builder.memory(v);
    }
    if let Some(v) = patch.max_memory_mib {
        builder = builder.max_memory(v);
    }
    if let Some(v) = patch.root_disk_size_mib {
        builder = builder.root_disk_size(v);
    }
    for v in patch.env {
        builder = builder.env(v.key, v.value);
    }
    for v in patch.env_remove {
        builder = builder.remove_env(v);
    }
    for (key, value) in patch.labels {
        builder = builder.label(key, value);
    }
    for v in patch.labels_remove {
        builder = builder.remove_label(v);
    }
    if let Some(v) = patch.workdir {
        builder = builder.workdir(v);
    }
    for v in patch.ports {
        builder = builder.port_mapping(v);
    }
    for v in patch.ports_remove {
        builder = builder.remove_port(v);
    }
    for v in patch.secrets {
        builder = builder.secret(|mut secret| {
            secret = secret.env(v.name);
            if !v.value.is_empty() {
                secret = secret.value(v.value.to_string());
            }
            if let Some(source) = v.source {
                secret = secret.source(source);
            }
            if let Some(placeholder) = v.placeholder {
                secret = secret.placeholder(placeholder);
            }
            for host in v.allowed_hosts {
                secret = secret.allow(host);
            }
            secret
        });
    }
    for v in patch.secrets_remove {
        builder = builder.remove_secret(v);
    }
    if let Some(mut p) = patch.network {
        builder = builder.network(|mut network| {
            if let Some(v) = p.replace.take() {
                network = network.replace_policy(
                    serde_json::from_value(serde_json::to_value(v).unwrap()).unwrap(),
                );
            }
            if let Some(v) = p.rules_replace.take() {
                network = network.replace_rules(
                    v.into_iter()
                        .map(|r| serde_json::from_value(serde_json::to_value(r).unwrap()).unwrap())
                        .collect::<Vec<_>>(),
                );
            }
            for v in std::mem::take(&mut p.rules_add) {
                network = network
                    .add_rule(serde_json::from_value(serde_json::to_value(v).unwrap()).unwrap());
            }
            for v in std::mem::take(&mut p.rules_prepend) {
                network = network.prepend_rule(
                    serde_json::from_value(serde_json::to_value(v).unwrap()).unwrap(),
                );
            }
            for v in std::mem::take(&mut p.rules_remove) {
                network = network
                    .remove_rule(serde_json::from_value(serde_json::to_value(v).unwrap()).unwrap());
            }
            if let Some(v) = p.default_egress.take() {
                network = network.default_egress(
                    serde_json::from_value(serde_json::to_value(v).unwrap()).unwrap(),
                );
            }
            if let Some(v) = p.default_ingress.take() {
                network = network.default_ingress(
                    serde_json::from_value(serde_json::to_value(v).unwrap()).unwrap(),
                );
            }
            if let Some(v) = p.ports_replace.take() {
                network = network.replace_ports(v);
            }
            if let Some(v) = p.ports_add.take() {
                for port in v {
                    network = network.add_port(port);
                }
            }
            if let Some(v) = p.ports_remove.take() {
                for port in v {
                    network = network.remove_port(port);
                }
            }
            if let Some(v) = p.enabled {
                network = network.enabled(v);
            }
            if let Some(v) = p.strict {
                network = network.strict(v);
            }
            if let Some(v) = p.trust_host_cas {
                network = network.trust_host_cas(v);
            }
            if let Some(v) = p.nat64_prefixes {
                network = network.nat64_prefixes(v);
            }
            if let Some(v) = p.secret_violation_action {
                network = network.secret_violation_action(v);
            }
            if let Some(v) = p.max_tcp_connections {
                network = match v {
                    Some(v) => network.max_tcp_connections(v),
                    None => network.clear_max_tcp_connections(),
                };
            }
            if let Some(v) = p.max_inbound_tcp_connections {
                network = match v {
                    Some(v) => network.max_inbound_tcp_connections(v),
                    None => network.clear_max_inbound_tcp_connections(),
                };
            }
            if let Some(v) = p.max_udp_connections {
                network = match v {
                    Some(v) => network.max_udp_connections(v),
                    None => network.clear_max_udp_connections(),
                };
            }
            if let Some(v) = p.tcp_accept_queue_size {
                network = match v {
                    Some(v) => network.tcp_accept_queue_size(v),
                    None => network.clear_tcp_accept_queue_size(),
                };
            }
            if let Some(v) = p.outbound_proxy {
                network = match v {
                    Some(v) => network.outbound_proxy(v),
                    None => network.clear_outbound_proxy(),
                };
            }
            if let Some(v) = p.rate_limiter {
                network = match v {
                    Some(v) => network.rate_limiter(|_| v),
                    None => network.clear_rate_limiter(),
                };
            }
            if let Some(v) = p.interface {
                network = network.interface(|_| v);
            }
            if let Some(v) = p.dns {
                network = network.dns(|_| v);
            }
            if let Some(v) = p.tls {
                network = network.tls(|_| v);
            }
            if let Some(v) = p.http {
                network = network.http(|_| v);
            }
            network
        });
    }
    let builder = match request["policy"].as_str().unwrap_or("no_restart") {
        "restart" => builder.restart(),
        "next_start" => builder.next_start(),
        _ => builder,
    };
    let plan = if request["dry_run"].as_bool().unwrap_or(false) {
        builder.dry_run().await?
    } else {
        builder.apply().await?
    };
    println!("{}", serde_json::to_string(&plan)?);
    Ok(())
}
