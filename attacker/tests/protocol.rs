use fef071_reviewer_attacker::{
    data_columns_by_root_rpc_request, data_columns_by_root_ssz, status_v2_ssz,
    validate_loopback_target,
};
use std::io::Read;

#[test]
fn maximal_duplicate_request_has_exact_ssz_layout() {
    let root = [0x42; 32];
    let encoded = data_columns_by_root_ssz(root, 9, 128, 128).unwrap();

    assert_eq!(encoded.len(), 136_192);
    assert_eq!(&encoded[..4], &512u32.to_le_bytes());
    assert_eq!(&encoded[4..8], &(512u32 + 1_060).to_le_bytes());
    assert_eq!(&encoded[512..544], &root);
    assert_eq!(&encoded[544..548], &36u32.to_le_bytes());
    assert_eq!(&encoded[548..556], &9u64.to_le_bytes());
    assert_eq!(&encoded[136_184..], &9u64.to_le_bytes());
}

#[test]
fn maximal_duplicate_request_is_length_delimited_framed_snappy() {
    let request = data_columns_by_root_rpc_request([0x24; 32], 9).unwrap();
    let (length, cursor) = take_uvarint(&request);
    let mut decoded = vec![];
    snap::read::FrameDecoder::new(&request[cursor..])
        .read_to_end(&mut decoded)
        .unwrap();

    assert_eq!(length, 136_192);
    assert_eq!(decoded.len(), length);
    assert_eq!(
        decoded,
        data_columns_by_root_ssz([0x24; 32], 9, 128, 128).unwrap()
    );
}

#[test]
fn status_v2_contains_fork_finality_and_head() {
    let encoded = status_v2_ssz([0x3b, 0xc6, 0x2c, 0x53], [0x24; 32], 2, [0x42; 32], 78);

    assert_eq!(encoded.len(), 92);
    assert_eq!(&encoded[..4], &[0x3b, 0xc6, 0x2c, 0x53]);
    assert_eq!(&encoded[4..36], &[0x24; 32]);
    assert_eq!(&encoded[36..44], &2u64.to_le_bytes());
    assert_eq!(&encoded[44..76], &[0x42; 32]);
    assert_eq!(&encoded[76..84], &78u64.to_le_bytes());
    assert_eq!(&encoded[84..92], &0u64.to_le_bytes());
}

#[test]
fn attacker_accepts_only_direct_loopback_multiaddrs() {
    assert!(
        validate_loopback_target(
            "/ip4/127.0.0.1/tcp/32773/p2p/16Uiu2HAky6uo4BWacariBpEcCfCG72UDrDNg5nXw4NDZHthFh8sA"
        )
        .is_ok()
    );
    assert!(
        validate_loopback_target(
            "/ip4/192.0.2.10/tcp/9000/p2p/16Uiu2HAky6uo4BWacariBpEcCfCG72UDrDNg5nXw4NDZHthFh8sA"
        )
        .is_err()
    );
    assert!(validate_loopback_target(
        "/dns4/example.invalid/tcp/9000/p2p/16Uiu2HAky6uo4BWacariBpEcCfCG72UDrDNg5nXw4NDZHthFh8sA"
    )
    .is_err());
}

fn take_uvarint(input: &[u8]) -> (usize, usize) {
    let mut value = 0usize;
    let mut shift = 0usize;
    let mut cursor = 0usize;
    loop {
        let byte = input[cursor];
        cursor += 1;
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return (value, cursor);
        }
        shift += 7;
    }
}
