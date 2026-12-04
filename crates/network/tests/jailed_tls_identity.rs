//! The serialized jailed payload must not grant the parent CA key to a fork.

#![cfg(feature = "host-resources")]

use microsandbox_network::host_resources::{
    JailedInterceptCa, PreparedInterceptCa, PreparedNetworkResources,
};
use microsandbox_network::identity::generate_dedicated_ca;
use microsandbox_protocol::wire::{decode_record, encode};

fn captured(certificate: &[u8], key: &[u8]) -> PreparedNetworkResources {
    PreparedNetworkResources {
        routes: Default::default(),
        nameservers: Vec::new(),
        native_roots: Vec::new(),
        extra_roots: Default::default(),
        intercept_ca: Some(PreparedInterceptCa {
            certificate: certificate.to_vec(),
            key: key.to_vec(),
        }),
    }
}

#[test]
fn fork_preserves_public_chain_but_not_the_private_key_or_parent_binding() {
    let (certificate, key) = generate_dedicated_ca().unwrap();
    let (intermediate, _) = generate_dedicated_ca().unwrap();
    let source_bundle = [
        certificate.as_bytes(),
        key.as_bytes(),
        intermediate.as_bytes(),
    ]
    .concat();
    let (parent, signer) = captured(&source_bundle, key.as_bytes())
        .split_for_jail([1; 16])
        .unwrap();
    let (child, child_signer) = captured(&source_bundle, key.as_bytes())
        .split_for_jail([2; 16])
        .unwrap();
    let blob = encode(&child).unwrap();
    let key_der = pem::parse(key.as_bytes()).unwrap();
    for secret in [key.as_bytes(), key_der.contents()] {
        assert!(!blob.windows(secret.len()).any(|window| window == secret));
    }
    for cert in [certificate, intermediate] {
        let der = pem::parse(cert.as_bytes()).unwrap();
        assert!(
            blob.windows(der.contents().len())
                .any(|window| window == der.contents())
        );
    }
    let copied: PreparedNetworkResources<JailedInterceptCa> = decode_record(&blob).unwrap();
    let child_ca = copied.intercept_ca.as_ref().unwrap();
    child_signer.unwrap().verify_binding(child_ca).unwrap();
    let signer = signer.unwrap();
    signer
        .verify_binding(parent.intercept_ca.as_ref().unwrap())
        .unwrap();
    assert!(signer.verify_binding(child_ca).is_err());
}

#[test]
fn wrong_key_zero_boot_and_old_secret_bearing_payload_are_rejected() {
    let (cert, key) = generate_dedicated_ca().unwrap();
    let (_, other_key) = generate_dedicated_ca().unwrap();
    assert!(
        captured(cert.as_bytes(), other_key.as_bytes())
            .split_for_jail([1; 16])
            .is_err()
    );
    assert!(
        captured(cert.as_bytes(), key.as_bytes())
            .split_for_jail([0; 16])
            .is_err()
    );
    let old = encode(&captured(cert.as_bytes(), key.as_bytes())).unwrap();
    assert!(decode_record::<PreparedNetworkResources<JailedInterceptCa>>(&old).is_err());
}
