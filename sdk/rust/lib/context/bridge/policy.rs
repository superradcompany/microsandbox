//! Portable policy decoding shared by native and web bridges.

use microsandbox_network::policy::{
    Action, DestinationGroup, Direction, NetworkPolicy, Protocol, RuleBuilder,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum Destination {
    #[default]
    Any,
    Ip {
        ip: String,
    },
    Cidr {
        cidr: String,
    },
    Domain {
        domain: String,
    },
    #[serde(alias = "domain_suffix")]
    DomainSuffix {
        suffix: String,
    },
    Group {
        group: Group,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum Group {
    Private,
    Loopback,
    #[serde(alias = "link-local", alias = "link_local")]
    LinkLocal,
    #[serde(alias = "meta")]
    Metadata,
    Multicast,
    Host,
    Public,
    Local,
}

struct ParsedPolicyRule {
    direction: Direction,
    action: Action,
    protocols: Vec<Protocol>,
    ports: Vec<(u16, u16)>,
    destination: Destination,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate and parse a portable JSON [`NetworkPolicy`] specification using the
/// real `microsandbox-network` policy builder (RFC 2181 DNS validation, CIDR/IP
/// parsing, port-range ordering, ICMP direction checks).
pub fn parse_portable_network_policy(value: &Value) -> MicrosandboxResult<NetworkPolicy> {
    if !value.is_object() {
        return Err(MicrosandboxError::InvalidConfig(
            "network policy must be a JSON object".to_owned(),
        ));
    }

    let mut builder = NetworkPolicy::builder();

    if let Some(raw_egress) = value.get("defaultEgress").filter(|v| !v.is_null()) {
        let action = raw_egress.as_str().ok_or_else(|| {
            MicrosandboxError::InvalidConfig(
                "network policy `defaultEgress` must be a string".to_owned(),
            )
        })?;
        builder = builder.default_egress(parse_policy_action(action)?);
    }

    if let Some(raw_ingress) = value.get("defaultIngress").filter(|v| !v.is_null()) {
        let action = raw_ingress.as_str().ok_or_else(|| {
            MicrosandboxError::InvalidConfig(
                "network policy `defaultIngress` must be a string".to_owned(),
            )
        })?;
        builder = builder.default_ingress(parse_policy_action(action)?);
    }

    if let Some(raw_rules) = value.get("rules").filter(|v| !v.is_null()) {
        let rules = raw_rules.as_array().ok_or_else(|| {
            MicrosandboxError::InvalidConfig("network policy `rules` must be an array".to_owned())
        })?;
        let mut parsed = Vec::with_capacity(rules.len());
        for (index, rule) in rules.iter().enumerate() {
            parsed.push(parse_policy_rule(rule).map_err(|err| {
                MicrosandboxError::InvalidConfig(format!("rules[{index}]: {err}"))
            })?);
        }
        builder = builder.rules(parsed, apply_parsed_policy_rule);
    }

    builder.build().map_err(MicrosandboxError::NetworkBuilder)
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn parse_policy_rule(rule: &Value) -> MicrosandboxResult<ParsedPolicyRule> {
    if !rule.is_object() {
        return Err(MicrosandboxError::InvalidConfig(
            "network policy rule must be a JSON object".to_owned(),
        ));
    }

    let direction = match rule.get("direction").filter(|v| !v.is_null()) {
        None => Direction::Egress,
        Some(raw) => match raw.as_str() {
            Some("egress") => Direction::Egress,
            Some("ingress") => Direction::Ingress,
            Some("any") => Direction::Any,
            Some(other) => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "invalid network policy direction `{other}`"
                )));
            }
            None => {
                return Err(MicrosandboxError::InvalidConfig(
                    "network policy rule `direction` must be a string".to_owned(),
                ));
            }
        },
    };

    let action = match rule.get("action").filter(|v| !v.is_null()) {
        None => Action::Allow,
        Some(raw) => match raw.as_str() {
            Some("allow") => Action::Allow,
            Some("deny") => Action::Deny,
            Some(other) => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "invalid network policy action `{other}`"
                )));
            }
            None => {
                return Err(MicrosandboxError::InvalidConfig(
                    "network policy rule `action` must be a string".to_owned(),
                ));
            }
        },
    };

    let protocols = parse_policy_protocols(rule)?;
    let ports = parse_policy_ports(rule)?;

    let destination = rule
        .get("destination")
        .filter(|value| !value.is_null())
        .map(|value| {
            Destination::deserialize(value).map_err(|err| {
                MicrosandboxError::InvalidConfig(format!(
                    "invalid network policy destination: {err}"
                ))
            })
        })
        .transpose()?
        .unwrap_or_default();

    Ok(ParsedPolicyRule {
        direction,
        action,
        protocols,
        ports,
        destination,
    })
}

fn parse_policy_protocols(rule: &Value) -> MicrosandboxResult<Vec<Protocol>> {
    let Some(raw_protocols) = rule.get("protocols") else {
        return Ok(Vec::new());
    };
    let arr = raw_protocols.as_array().ok_or_else(|| {
        MicrosandboxError::InvalidConfig(
            "network policy rule `protocols` must be an array".to_owned(),
        )
    })?;

    let mut protocols = Vec::with_capacity(arr.len());
    for item in arr {
        let proto = item.as_str().ok_or_else(|| {
            MicrosandboxError::InvalidConfig("network policy protocol must be a string".to_owned())
        })?;
        match proto {
            "tcp" => protocols.push(Protocol::Tcp),
            "udp" => protocols.push(Protocol::Udp),
            "icmpv4" => protocols.push(Protocol::Icmpv4),
            "icmpv6" => protocols.push(Protocol::Icmpv6),
            other => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "invalid network policy protocol `{other}`"
                )));
            }
        }
    }

    Ok(protocols)
}

fn parse_policy_ports(rule: &Value) -> MicrosandboxResult<Vec<(u16, u16)>> {
    let Some(raw_ports) = rule.get("ports") else {
        return Ok(Vec::new());
    };
    let arr = raw_ports.as_array().ok_or_else(|| {
        MicrosandboxError::InvalidConfig("network policy rule `ports` must be an array".to_owned())
    })?;

    let mut ports = Vec::with_capacity(arr.len());
    for p in arr {
        let start = p
            .get("start")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| {
                MicrosandboxError::InvalidConfig(
                    "network policy port `start` must be a valid u16".to_owned(),
                )
            })?;
        let end = p
            .get("end")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| {
                MicrosandboxError::InvalidConfig(
                    "network policy port `end` must be a valid u16".to_owned(),
                )
            })?;
        if start == 0 || end == 0 || start > end {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "invalid network policy port range {start}..={end}"
            )));
        }
        ports.push((start, end));
    }

    Ok(ports)
}

fn apply_parsed_policy_rule<'a>(
    r: &'a mut RuleBuilder,
    parsed: &ParsedPolicyRule,
) -> &'a mut RuleBuilder {
    match parsed.direction {
        Direction::Ingress => {
            r.ingress();
        }
        Direction::Any => {
            r.any();
        }
        Direction::Egress => {
            r.egress();
        }
    }

    for &proto in &parsed.protocols {
        match proto {
            Protocol::Tcp => {
                r.tcp();
            }
            Protocol::Udp => {
                r.udp();
            }
            Protocol::Icmpv4 => {
                r.icmpv4();
            }
            Protocol::Icmpv6 => {
                r.icmpv6();
            }
        }
    }

    for &(start, end) in &parsed.ports {
        if start == end {
            r.port(start);
        } else {
            r.port_range(start, end);
        }
    }

    if matches!(
        parsed.destination,
        Destination::Group {
            group: Group::Local
        }
    ) {
        return match parsed.action {
            Action::Allow => r.allow_local(),
            Action::Deny => r.deny_local(),
        };
    }
    let d = match parsed.action {
        Action::Allow => r.allow(),
        Action::Deny => r.deny(),
    };
    match &parsed.destination {
        Destination::Any => d.any(),
        Destination::Ip { ip } => d.ip(ip),
        Destination::Cidr { cidr } => d.cidr(cidr),
        Destination::Domain { domain } => d.domain(domain),
        Destination::DomainSuffix { suffix } => d.domain_suffix(suffix),
        Destination::Group { group } => d.group(match group {
            Group::Private => DestinationGroup::Private,
            Group::Loopback => DestinationGroup::Loopback,
            Group::LinkLocal => DestinationGroup::LinkLocal,
            Group::Metadata => DestinationGroup::Metadata,
            Group::Multicast => DestinationGroup::Multicast,
            Group::Host => DestinationGroup::Host,
            Group::Public => DestinationGroup::Public,
            Group::Local => unreachable!("handled before selecting the action"),
        }),
    }
}

fn parse_policy_action(raw: &str) -> MicrosandboxResult<Action> {
    match raw {
        "allow" => Ok(Action::Allow),
        "deny" => Ok(Action::Deny),
        other => Err(MicrosandboxError::InvalidConfig(format!(
            "invalid network policy action `{other}`"
        ))),
    }
}
