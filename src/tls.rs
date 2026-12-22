//! TLS ClientHello 및 SNI 파싱 모듈

/// 주어진 바이트 버퍼가 TLS ClientHello 레코드인지 확인합니다.
pub fn is_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01
}

/// TLS Handshake 레코드 헤더에서 전체 레코드 길이(5 + payload_len)를 반환합니다.
#[allow(dead_code)]
pub fn tls_record_total_len(buf: &[u8]) -> Option<usize> {
    if buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 {
        let payload_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        Some(5 + payload_len)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniParseState {
    Found(usize, usize),
    Truncated {
        skip_in_next_seg: usize,
        remaining_ext_bytes: usize,
        partial_hdr: [u8; 4],
        partial_hdr_len: usize,
    },
    NotFound,
}

fn parse_sni_extension_data(ext_data: &[u8], base_offset: usize) -> Option<(usize, usize)> {
    if ext_data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
    let mut list_cursor = 2usize;
    let list_end = (list_cursor + list_len).min(ext_data.len());

    while list_cursor + 3 <= list_end {
        let name_type = ext_data[list_cursor];
        let name_len =
            u16::from_be_bytes([ext_data[list_cursor + 1], ext_data[list_cursor + 2]]) as usize;
        list_cursor += 3;

        if list_cursor + name_len > list_end {
            return None;
        }

        if name_type == 0 {
            return Some((base_offset + list_cursor, name_len));
        }
        list_cursor += name_len;
    }
    None
}

/// ClientHello 내에서 SNI 호스트명 위치를 찾거나,
/// ML-KEM768 등으로 1번째 세그먼트에서 잘린 경우 다음 세그먼트 이어읽기 상태를 반환합니다.
pub fn find_sni_or_continuation(buf: &[u8]) -> SniParseState {
    if !is_client_hello(buf) {
        return SniParseState::NotFound;
    }

    // TLS Record Header: 5, Handshake Header: 4, ClientVersion: 2, Random: 32
    let mut cursor = 5 + 4 + 2 + 32;
    if cursor >= buf.len() {
        return SniParseState::NotFound;
    }

    let Some(&sid_len) = buf.get(cursor) else {
        return SniParseState::NotFound;
    };
    cursor += 1 + (sid_len as usize);
    if cursor + 2 > buf.len() {
        return SniParseState::NotFound;
    }

    let cipher_suites_len = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]) as usize;
    cursor += 2 + cipher_suites_len;
    if cursor >= buf.len() {
        return SniParseState::NotFound;
    }

    let Some(&comp_len) = buf.get(cursor) else {
        return SniParseState::NotFound;
    };
    cursor += 1 + (comp_len as usize);
    if cursor + 2 > buf.len() {
        return SniParseState::NotFound;
    }

    let extensions_len = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]) as usize;
    cursor += 2;
    let extensions_end_full = cursor + extensions_len;

    while cursor < buf.len() && cursor < extensions_end_full {
        if cursor + 4 > buf.len() {
            let avail = buf.len() - cursor;
            let mut partial_hdr = [0u8; 4];
            partial_hdr[..avail].copy_from_slice(&buf[cursor..buf.len()]);
            return SniParseState::Truncated {
                skip_in_next_seg: 0,
                remaining_ext_bytes: extensions_end_full.saturating_sub(buf.len()),
                partial_hdr,
                partial_hdr_len: avail,
            };
        }

        let ext_type = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
        let ext_len = u16::from_be_bytes([buf[cursor + 2], buf[cursor + 3]]) as usize;
        cursor += 4;

        let ext_end = cursor + ext_len;
        if ext_end > buf.len() {
            if ext_type == 0 {
                // SNI extension itself straddles segment boundary
                if let Some((off, len)) = parse_sni_extension_data(&buf[cursor..], cursor) {
                    return SniParseState::Found(off, len);
                }
                return SniParseState::Truncated {
                    skip_in_next_seg: 0,
                    remaining_ext_bytes: extensions_end_full.saturating_sub(buf.len()),
                    partial_hdr: [0; 4],
                    partial_hdr_len: 0,
                };
            }
            return SniParseState::Truncated {
                skip_in_next_seg: ext_end - buf.len(),
                remaining_ext_bytes: extensions_end_full.saturating_sub(buf.len()),
                partial_hdr: [0; 4],
                partial_hdr_len: 0,
            };
        }

        if ext_type == 0 {
            if let Some((off, len)) = parse_sni_extension_data(&buf[cursor..ext_end], cursor) {
                return SniParseState::Found(off, len);
            }
            return SniParseState::NotFound;
        }

        cursor = ext_end;
    }

    SniParseState::NotFound
}

/// 1번째 세그먼트에서 이어진 2번째 TCP 세그먼트(`seg2`) 내부에서 SNI `(offset, length)`를 찾습니다.
pub fn find_sni_in_continuation(
    seg2: &[u8],
    skip_in_next_seg: usize,
    remaining_ext_bytes: usize,
    partial_hdr: [u8; 4],
    partial_hdr_len: usize,
) -> Option<(usize, usize)> {
    let limit = remaining_ext_bytes.min(seg2.len());
    let mut cursor = skip_in_next_seg;

    if partial_hdr_len > 0 && partial_hdr_len < 4 {
        let need = 4 - partial_hdr_len;
        if cursor + need > limit {
            return None;
        }
        let mut hdr = partial_hdr;
        hdr[partial_hdr_len..4].copy_from_slice(&seg2[cursor..cursor + need]);
        cursor += need;

        let ext_type = u16::from_be_bytes([hdr[0], hdr[1]]);
        let ext_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let ext_end = cursor + ext_len;
        if ext_end > limit {
            if ext_type == 0 {
                return parse_sni_extension_data(&seg2[cursor..limit], cursor);
            }
            return None;
        }
        if ext_type == 0 {
            return parse_sni_extension_data(&seg2[cursor..ext_end], cursor);
        }
        cursor = ext_end;
    }

    while cursor + 4 <= limit {
        let ext_type = u16::from_be_bytes([seg2[cursor], seg2[cursor + 1]]);
        let ext_len = u16::from_be_bytes([seg2[cursor + 2], seg2[cursor + 3]]) as usize;
        cursor += 4;
        let ext_end = (cursor + ext_len).min(limit);

        if ext_type == 0 {
            return parse_sni_extension_data(&seg2[cursor..ext_end], cursor);
        }
        if cursor + ext_len > limit {
            return None;
        }
        cursor = ext_end;
    }

    None
}

/// ClientHello 내에서 Server Name Indication (SNI) 호스트명 바이트의
/// 시작 오프셋과 길이 `(offset, length)`를 찾습니다.
pub fn find_sni_range(buf: &[u8]) -> Option<(usize, usize)> {
    match find_sni_or_continuation(buf) {
        SniParseState::Found(off, len) => Some((off, len)),
        _ => None,
    }
}

pub fn extract_sni_from_range(buf: &[u8], offset: usize, len: usize) -> Option<String> {
    let bytes = buf.get(offset..offset + len)?;
    std::str::from_utf8(bytes)
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
}

/// ClientHello에서 SNI 호스트명을 소문자 문자열로 추출합니다.
#[allow(dead_code)]
pub fn extract_sni(buf: &[u8]) -> Option<String> {
    let (offset, len) = find_sni_range(buf)?;
    extract_sni_from_range(buf, offset, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_client_hello_sni() {
        let mut sample = Vec::new();
        sample.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00]);
        sample.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        sample.extend_from_slice(&[0x03, 0x03]);
        sample.extend_from_slice(&[0xaa; 32]);
        sample.push(0x00);
        sample.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        sample.extend_from_slice(&[0x01, 0x00]);

        let host = b"Example.COM";
        let mut ext_data = Vec::new();
        let list_len = (3 + host.len()) as u16;
        ext_data.extend_from_slice(&list_len.to_be_bytes());
        ext_data.push(0x00);
        ext_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext_data.extend_from_slice(host);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&[0x00, 0x00]);
        extensions.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ext_data);

        sample.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        sample.extend_from_slice(&extensions);

        let hs_len = (sample.len() - 5 - 4) as u32;
        sample[6] = (hs_len >> 16) as u8;
        sample[7] = (hs_len >> 8) as u8;
        sample[8] = hs_len as u8;

        let rec_len = (sample.len() - 5) as u16;
        sample[3] = (rec_len >> 8) as u8;
        sample[4] = rec_len as u8;

        assert!(is_client_hello(&sample));
        assert_eq!(tls_record_total_len(&sample), Some(sample.len()));
        let (offset, len) = find_sni_range(&sample).expect("SNI should be found");
        assert_eq!(&sample[offset..offset + len], b"Example.COM");
        assert_eq!(extract_sni(&sample), Some("example.com".to_string()));
    }

    #[test]
    fn test_corrupted_packets() {
        assert!(!is_client_hello(&[]));
        assert!(!is_client_hello(b"GET / HTTP/1.1\r\n\r\n"));
        assert_eq!(find_sni_range(&[0x16, 0x03, 0x01, 0x00]), None);
        assert_eq!(extract_sni(&[]), None);
    }

    #[test]
    fn test_mlkem768_multi_segment_sni_continuation() {
        let mut extensions = Vec::new();
        // Large key_share extension (0x0033) of 1420 bytes before SNI
        extensions.extend_from_slice(&[0x00, 0x33]);
        extensions.extend_from_slice(&(1420u16).to_be_bytes());
        extensions.extend_from_slice(&vec![0xAB; 1420]);

        let host = b"blocked.example.com";
        let mut sni_data = Vec::new();
        sni_data.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        sni_data.push(0x00);
        sni_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(host);

        extensions.extend_from_slice(&[0x00, 0x00]);
        extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_data);

        let mut sample = Vec::new();
        sample.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x00]);
        sample.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        sample.extend_from_slice(&[0x03, 0x03]);
        sample.extend_from_slice(&[0xaa; 32]);
        sample.push(0x00);
        sample.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        sample.extend_from_slice(&[0x01, 0x00]);
        sample.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        sample.extend_from_slice(&extensions);

        let hs_len = (sample.len() - 9) as u32;
        sample[6] = (hs_len >> 16) as u8;
        sample[7] = (hs_len >> 8) as u8;
        sample[8] = hs_len as u8;
        let rec_len = (sample.len() - 5) as u16;
        sample[3..5].copy_from_slice(&rec_len.to_be_bytes());

        // Split at 1460 bytes (typical TCP MSS) -> SNI is in seg2
        let (seg1, seg2) = sample.split_at(1460);
        match find_sni_or_continuation(seg1) {
            SniParseState::Truncated {
                skip_in_next_seg,
                remaining_ext_bytes,
                partial_hdr,
                partial_hdr_len,
            } => {
                let (off, len) = find_sni_in_continuation(
                    seg2,
                    skip_in_next_seg,
                    remaining_ext_bytes,
                    partial_hdr,
                    partial_hdr_len,
                )
                .expect("should find SNI in seg2");
                assert_eq!(
                    extract_sni_from_range(seg2, off, len).as_deref(),
                    Some("blocked.example.com")
                );
            }
            other => panic!("expected Truncated, got {:?}", other),
        }

        // Also test splitting right in the middle of the 4-byte SNI extension header
        let sni_hdr_pos = sample.len() - sni_data.len() - 4;
        let (seg1_split_hdr, seg2_split_hdr) = sample.split_at(sni_hdr_pos + 2);
        match find_sni_or_continuation(seg1_split_hdr) {
            SniParseState::Truncated {
                skip_in_next_seg,
                remaining_ext_bytes,
                partial_hdr,
                partial_hdr_len,
            } => {
                assert_eq!(partial_hdr_len, 2);
                let (off, len) = find_sni_in_continuation(
                    seg2_split_hdr,
                    skip_in_next_seg,
                    remaining_ext_bytes,
                    partial_hdr,
                    partial_hdr_len,
                )
                .expect("should find SNI across split 4-byte header");
                assert_eq!(
                    extract_sni_from_range(seg2_split_hdr, off, len).as_deref(),
                    Some("blocked.example.com")
                );
            }
            other => panic!("expected Truncated with partial_hdr, got {:?}", other),
        }
    }
}
