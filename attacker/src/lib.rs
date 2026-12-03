use snap::write::FrameEncoder;
use std::{io, io::Write as _, net::IpAddr};

pub fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub fn validate_loopback_target(value: &str) -> Result<(), io::Error> {
    let fields = value.split('/').collect::<Vec<_>>();
    let mut direct_ip = None;
    for pair in fields.windows(2) {
        if pair[0] == "ip4" || pair[0] == "ip6" {
            direct_ip = Some(
                pair[1]
                    .parse::<IpAddr>()
                    .map_err(|_| invalid_input("target contains an invalid IP address"))?,
            );
            break;
        }
    }
    match direct_ip {
        Some(ip) if ip.is_loopback() => Ok(()),
        _ => Err(invalid_input(
            "target must use a direct loopback IP address; DNS and remote targets are refused",
        )),
    }
}

pub fn parse_root(value: &str) -> Result<[u8; 32], io::Error> {
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.len() != 64 {
        return Err(invalid_input("root must contain exactly 32 bytes"));
    }
    let mut root = [0; 32];
    for (index, byte) in root.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid_input("root is not hexadecimal"))?;
    }
    Ok(root)
}

pub fn fork_digest_from_topic(topic: &str) -> Result<[u8; 4], io::Error> {
    let digest = topic
        .strip_prefix("/eth2/")
        .and_then(|tail| tail.split('/').next())
        .ok_or_else(|| invalid_input("topic has no fork digest"))?;
    if digest.len() != 8 {
        return Err(invalid_input(
            "topic fork digest must be eight hexadecimal characters",
        ));
    }
    let mut bytes = [0; 4];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid_input("topic fork digest is not hexadecimal"))?;
    }
    Ok(bytes)
}

pub fn status_v2_ssz(
    fork_digest: [u8; 4],
    finalized_root: [u8; 32],
    finalized_epoch: u64,
    head_root: [u8; 32],
    head_slot: u64,
) -> [u8; 92] {
    let mut status = [0; 92];
    status[..4].copy_from_slice(&fork_digest);
    status[4..36].copy_from_slice(&finalized_root);
    status[36..44].copy_from_slice(&finalized_epoch.to_le_bytes());
    status[44..76].copy_from_slice(&head_root);
    status[76..84].copy_from_slice(&head_slot.to_le_bytes());
    // Earliest-available slot remains zero in bytes 84..92.
    status
}

pub fn status_v2_rpc_request(
    fork_digest: [u8; 4],
    finalized_root: [u8; 32],
    finalized_epoch: u64,
    head_root: [u8; 32],
    head_slot: u64,
) -> Result<Vec<u8>, io::Error> {
    let status = status_v2_ssz(
        fork_digest,
        finalized_root,
        finalized_epoch,
        head_root,
        head_slot,
    );
    let mut writer = FrameEncoder::new(Vec::new());
    writer.write_all(&status)?;
    writer.flush()?;
    let mut request = Vec::with_capacity(1 + writer.get_ref().len());
    request.push(status.len() as u8);
    request.extend_from_slice(writer.get_ref());
    Ok(request)
}

pub fn status_v2_rpc_response(
    fork_digest: [u8; 4],
    finalized_root: [u8; 32],
    finalized_epoch: u64,
    head_root: [u8; 32],
    head_slot: u64,
) -> Result<Vec<u8>, io::Error> {
    let request = status_v2_rpc_request(
        fork_digest,
        finalized_root,
        finalized_epoch,
        head_root,
        head_slot,
    )?;
    let mut response = Vec::with_capacity(request.len() + 1);
    response.push(0);
    response.extend_from_slice(&request);
    Ok(response)
}

pub fn success_rpc_response(payload: &[u8]) -> Result<Vec<u8>, io::Error> {
    let mut writer = FrameEncoder::new(Vec::new());
    writer.write_all(payload)?;
    writer.flush()?;
    let mut response = Vec::with_capacity(2 + writer.get_ref().len());
    response.push(0);
    push_uvarint(payload.len(), &mut response);
    response.extend_from_slice(writer.get_ref());
    Ok(response)
}

pub fn ping_v1_rpc_response(sequence_number: u64) -> Result<Vec<u8>, io::Error> {
    success_rpc_response(&sequence_number.to_le_bytes())
}

pub fn metadata_v3_rpc_response(
    sequence_number: u64,
    custody_group_count: u64,
) -> Result<Vec<u8>, io::Error> {
    let mut metadata = [0; 25];
    metadata[..8].copy_from_slice(&sequence_number.to_le_bytes());
    metadata[17..].copy_from_slice(&custody_group_count.to_le_bytes());
    success_rpc_response(&metadata)
}

pub fn data_columns_by_root_ssz(
    block_root: [u8; 32],
    column_index: u64,
    identifier_count: usize,
    columns_per_identifier: usize,
) -> Result<Vec<u8>, io::Error> {
    if identifier_count == 0 || identifier_count > 128 {
        return Err(invalid_input("identifier count must be in 1..=128"));
    }
    if columns_per_identifier == 0 || columns_per_identifier > 128 {
        return Err(invalid_input("columns per identifier must be in 1..=128"));
    }
    if column_index >= 128 {
        return Err(invalid_input("column index must be in 0..128"));
    }

    let item_len = 36usize
        .checked_add(
            columns_per_identifier
                .checked_mul(8)
                .ok_or_else(|| invalid_input("column list length overflow"))?,
        )
        .ok_or_else(|| invalid_input("identifier length overflow"))?;
    let fixed_len = identifier_count
        .checked_mul(4)
        .ok_or_else(|| invalid_input("request fixed section overflow"))?;
    let total_len = fixed_len
        .checked_add(
            identifier_count
                .checked_mul(item_len)
                .ok_or_else(|| invalid_input("request variable section overflow"))?,
        )
        .ok_or_else(|| invalid_input("request length overflow"))?;
    let mut encoded = Vec::with_capacity(total_len);

    for identifier in 0..identifier_count {
        let offset = fixed_len + identifier * item_len;
        encoded.extend_from_slice(
            &u32::try_from(offset)
                .map_err(|_| invalid_input("request offset exceeds u32"))?
                .to_le_bytes(),
        );
    }
    for _ in 0..identifier_count {
        encoded.extend_from_slice(&block_root);
        encoded.extend_from_slice(&36u32.to_le_bytes());
        for _ in 0..columns_per_identifier {
            encoded.extend_from_slice(&column_index.to_le_bytes());
        }
    }
    debug_assert_eq!(encoded.len(), total_len);
    Ok(encoded)
}

pub fn data_columns_by_root_rpc_request(
    block_root: [u8; 32],
    column_index: u64,
) -> Result<Vec<u8>, io::Error> {
    let payload = data_columns_by_root_ssz(block_root, column_index, 128, 128)?;
    let mut writer = FrameEncoder::new(Vec::new());
    writer.write_all(&payload)?;
    writer.flush()?;
    let mut request = Vec::with_capacity(4 + writer.get_ref().len());
    push_uvarint(payload.len(), &mut request);
    request.extend_from_slice(writer.get_ref());
    Ok(request)
}

pub fn data_columns_by_range_rpc_request(
    start_slot: u64,
    column_index: u64,
) -> Result<Vec<u8>, io::Error> {
    if column_index >= 128 {
        return Err(invalid_input("column index must be in 0..128"));
    }
    // 128 slots x 128 repeated indices declares the protocol maximum of 16,384.
    // Only available slots actually generate response chunks.
    let mut payload = Vec::with_capacity(20 + 128 * 8);
    payload.extend_from_slice(&start_slot.to_le_bytes());
    payload.extend_from_slice(&128u64.to_le_bytes());
    payload.extend_from_slice(&20u32.to_le_bytes());
    for _ in 0..128 {
        payload.extend_from_slice(&column_index.to_le_bytes());
    }
    let mut writer = FrameEncoder::new(Vec::new());
    writer.write_all(&payload)?;
    writer.flush()?;
    let mut request = Vec::with_capacity(4 + writer.get_ref().len());
    push_uvarint(payload.len(), &mut request);
    request.extend_from_slice(writer.get_ref());
    Ok(request)
}

pub fn push_uvarint(mut value: usize, output: &mut Vec<u8>) {
    while value >= 0x80 {
        output.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}
