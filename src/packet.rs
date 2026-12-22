//! Pure IPv4/IPv6 TCP/UDP packet parsing, splitting, and DNS response synthesis

use crate::tls;

pub const MAX_TCP_SEG_PAYLOAD: usize = 1200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTcp {
    pub is_ipv6: bool,
    pub ip_hdr_len: usize,
    pub tcp_hdr_len: usize,
    pub payload_offset: usize,
    pub dst_ip_v4: Option<[u8; 4]>,
    pub dst_ip_v6: Option<[u8; 16]>,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedUdp {
    pub is_ipv6: bool,
    pub ip_hdr_len: usize,
    pub payload_offset: usize,
    pub dst_port: u16,
}

pub fn is_doh_server_v4(ip: [u8; 4]) -> bool {
    matches!(
        ip,
        [1, 1, 1, 1]
            | [1, 0, 0, 1]
            | [8, 8, 8, 8]
            | [8, 8, 4, 4]
            | [9, 9, 9, 9]
            | [149, 112, 112, 112]
    )
}

pub fn is_doh_server_v6(ip: [u8; 16]) -> bool {
    matches!(
        ip,
        [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]
            | [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x01]
            | [0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88]
            | [0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x44]
            | [0x26, 0x20, 0x00, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0xfe]
            | [0x26, 0x20, 0x00, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x09]
    )
}

pub fn parse_tcp_packet(pkt: &[u8]) -> Option<ParsedTcp> {
    if pkt.is_empty() {
        return None;
    }
    let version = pkt[0] >> 4;
    let (is_ipv6, ip_hdr_len, dst_ip_v4, dst_ip_v6) = match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 || pkt[9] != 6 {
                return None;
            }
            let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
            (false, ihl, Some(dst), None)
        }
        6 => {
            if pkt.len() < 40 + 20 || pkt[6] != 6 {
                return None;
            }
            let mut dst6 = [0u8; 16];
            dst6.copy_from_slice(&pkt[24..40]);
            (true, 40, None, Some(dst6))
        }
        _ => return None,
    };

    let tcp = &pkt[ip_hdr_len..];
    let tcp_hdr_len = ((tcp[12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || ip_hdr_len + tcp_hdr_len > pkt.len() {
        return None;
    }

    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);

    Some(ParsedTcp {
        is_ipv6,
        ip_hdr_len,
        tcp_hdr_len,
        payload_offset: ip_hdr_len + tcp_hdr_len,
        dst_ip_v4,
        dst_ip_v6,
        src_port,
        dst_port,
        seq,
        ack,
    })
}

pub fn parse_udp_packet(pkt: &[u8]) -> Option<ParsedUdp> {
    if pkt.is_empty() {
        return None;
    }
    let version = pkt[0] >> 4;
    let (is_ipv6, ip_hdr_len) = match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
                return None;
            }
            (false, ihl)
        }
        6 => {
            if pkt.len() < 40 + 8 || pkt[6] != 17 {
                return None;
            }
            (true, 40)
        }
        _ => return None,
    };

    let udp = &pkt[ip_hdr_len..];
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    Some(ParsedUdp {
        is_ipv6,
        ip_hdr_len,
        payload_offset: ip_hdr_len + 8,
        dst_port,
    })
}

pub fn split_tcp_packet(pkt: &[u8], split_payload_offset: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let parsed = parse_tcp_packet(pkt)?;
    let payload_len = pkt.len().checked_sub(parsed.payload_offset)?;
    if split_payload_offset == 0 || split_payload_offset >= payload_len {
        return None;
    }

    let hdr_len = parsed.payload_offset;
    let payload = &pkt[hdr_len..];
    let part1 = &payload[..split_payload_offset];
    let part2 = &payload[split_payload_offset..];

    let mut pkt1 = Vec::with_capacity(hdr_len + part1.len());
    pkt1.extend_from_slice(&pkt[..hdr_len]);
    pkt1.extend_from_slice(part1);

    let mut pkt2 = Vec::with_capacity(hdr_len + part2.len());
    pkt2.extend_from_slice(&pkt[..hdr_len]);
    pkt2.extend_from_slice(part2);

    if parsed.is_ipv6 {
        let len1 = (parsed.tcp_hdr_len + part1.len()) as u16;
        let len2 = (parsed.tcp_hdr_len + part2.len()) as u16;
        pkt1[4..6].copy_from_slice(&len1.to_be_bytes());
        pkt2[4..6].copy_from_slice(&len2.to_be_bytes());
    } else {
        let len1 = pkt1.len() as u16;
        let len2 = pkt2.len() as u16;
        pkt1[2..4].copy_from_slice(&len1.to_be_bytes());
        pkt2[2..4].copy_from_slice(&len2.to_be_bytes());

        let id = u16::from_be_bytes([pkt2[4], pkt2[5]]).wrapping_add(1);
        pkt2[4..6].copy_from_slice(&id.to_be_bytes());
    }

    let next_seq = parsed.seq.wrapping_add(split_payload_offset as u32);
    let tcp2_seq_off = parsed.ip_hdr_len + 4;
    pkt2[tcp2_seq_off..tcp2_seq_off + 4].copy_from_slice(&next_seq.to_be_bytes());

    Some((pkt1, pkt2))
}

pub fn build_decoy_client_hello_payload(hostname: &[u8]) -> Vec<u8> {
    let mut sni_ext_data = Vec::with_capacity(5 + hostname.len());
    let list_len = (3 + hostname.len()) as u16;
    sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
    sni_ext_data.push(0x00); // host_name
    sni_ext_data.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
    sni_ext_data.extend_from_slice(hostname);

    let mut extensions = Vec::with_capacity(4 + sni_ext_data.len() + 7);
    // server_name (0x0000)
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext_data);
    // supported_versions (0x002b): TLS 1.3 (0x0304)
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut body = Vec::with_capacity(44 + extensions.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
    body.extend_from_slice(&[0x4f; 32]); // Random
    body.push(0x00); // legacy_session_id len
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len() as u32;
    let rec_len = (4 + body.len()) as u16;

    let mut out = Vec::with_capacity(5 + 4 + body.len());
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&rec_len.to_be_bytes());
    out.push(0x01); // ClientHello
    out.push((hs_len >> 16) as u8);
    out.push((hs_len >> 8) as u8);
    out.push(hs_len as u8);
    out.extend_from_slice(&body);
    out
}

pub fn build_fake_client_hello_packet(pkt: &[u8], ttl: u8) -> Option<Vec<u8>> {
    let parsed = parse_tcp_packet(pkt)?;
    let payload = &pkt[parsed.payload_offset..];
    if !tls::is_client_hello(payload) || payload.len() <= 6 {
        return None;
    }

    let decoy_host = b"www.google.com";
    let mut fake = if let Some((sni_off, sni_len)) =
        tls::find_sni_range(payload).filter(|(_, len)| *len > 0)
    {
        let mut out = pkt.to_vec();
        let abs_sni = parsed.payload_offset + sni_off;
        for i in 0..sni_len {
            out[abs_sni + i] = decoy_host[i % decoy_host.len()];
        }
        out
    } else {
        // ML-KEM768 Seg 1 where SNI is pushed to Seg 2: synthesize a complete valid decoy ClientHello
        let decoy_payload = build_decoy_client_hello_payload(decoy_host);
        let mut out = Vec::with_capacity(parsed.payload_offset + decoy_payload.len());
        out.extend_from_slice(&pkt[..parsed.payload_offset]);
        out.extend_from_slice(&decoy_payload);
        if parsed.is_ipv6 {
            let plen = (parsed.tcp_hdr_len + decoy_payload.len()) as u16;
            out[4..6].copy_from_slice(&plen.to_be_bytes());
        } else {
            let tot = out.len() as u16;
            out[2..4].copy_from_slice(&tot.to_be_bytes());
        }
        out
    };

    if ttl > 0 {
        if parsed.is_ipv6 {
            fake[7] = ttl;
        } else {
            fake[8] = ttl;
        }
    }

    Some(fake)
}

pub fn apply_bad_tcp_ack(pkt: &mut [u8]) -> bool {
    let Some(parsed) = parse_tcp_packet(pkt) else {
        return false;
    };
    let ack_off = parsed.ip_hdr_len + 8;
    if ack_off + 4 > pkt.len() {
        return false;
    }
    let orig_ack = u32::from_be_bytes([
        pkt[ack_off],
        pkt[ack_off + 1],
        pkt[ack_off + 2],
        pkt[ack_off + 3],
    ]);
    let bad_ack = orig_ack.wrapping_sub(66000);
    pkt[ack_off..ack_off + 4].copy_from_slice(&bad_ack.to_be_bytes());
    true
}

pub fn corrupt_tcp_checksum(pkt: &mut [u8]) -> bool {
    let Some(parsed) = parse_tcp_packet(pkt) else {
        return false;
    };
    let csum_off = parsed.ip_hdr_len + 16;
    if csum_off + 2 > pkt.len() {
        return false;
    }
    pkt[csum_off] ^= 0xFF;
    pkt[csum_off + 1] ^= 0xFF;
    true
}

#[inline]
fn ones_comp_add16(a: u16, b: u16) -> u16 {
    let s = (a as u32) + (b as u32);
    ((s & 0xFFFF) + (s >> 16)) as u16
}

#[inline]
fn update_tcp_csum_u32(pkt: &mut [u8], ip_hdr_len: usize, old_val: u32, new_val: u32) {
    let csum_off = ip_hdr_len + 16;
    if csum_off + 2 > pkt.len() {
        return;
    }
    let hc = u16::from_be_bytes([pkt[csum_off], pkt[csum_off + 1]]);
    let old_hi = (old_val >> 16) as u16;
    let old_lo = (old_val & 0xFFFF) as u16;
    let new_hi = (new_val >> 16) as u16;
    let new_lo = (new_val & 0xFFFF) as u16;
    let mut inv = !hc;
    inv = ones_comp_add16(inv, !old_hi);
    inv = ones_comp_add16(inv, new_hi);
    inv = ones_comp_add16(inv, !old_lo);
    inv = ones_comp_add16(inv, new_lo);
    let new_csum = !inv;
    pkt[csum_off..csum_off + 2].copy_from_slice(&new_csum.to_be_bytes());
}

#[inline]
pub fn tcp_checksum_value(pkt: &[u8], parsed: &ParsedTcp) -> u16 {
    let csum_off = parsed.ip_hdr_len + 16;
    if csum_off + 2 > pkt.len() {
        return 0;
    }
    u16::from_be_bytes([pkt[csum_off], pkt[csum_off + 1]])
}

/// Shift TCP sequence number by `delta` (bytes) in-place, optionally updating TCP checksum via RFC 1624.
#[inline]
pub fn adjust_tcp_seq_incremental(
    pkt: &mut [u8],
    parsed: &ParsedTcp,
    delta: i32,
    update_csum: bool,
) {
    let seq_off = parsed.ip_hdr_len + 4;
    if seq_off + 4 > pkt.len() {
        return;
    }
    let new_seq = parsed.seq.wrapping_add(delta as u32);
    pkt[seq_off..seq_off + 4].copy_from_slice(&new_seq.to_be_bytes());
    if update_csum {
        update_tcp_csum_u32(pkt, parsed.ip_hdr_len, parsed.seq, new_seq);
    }
}

/// Shift TCP acknowledgement number by `delta` (bytes) in-place, optionally updating TCP checksum via RFC 1624.
#[inline]
pub fn adjust_tcp_ack_incremental(
    pkt: &mut [u8],
    parsed: &ParsedTcp,
    delta: i32,
    update_csum: bool,
) {
    let ack_off = parsed.ip_hdr_len + 8;
    if ack_off + 4 > pkt.len() {
        return;
    }
    let orig_ack = u32::from_be_bytes([
        pkt[ack_off],
        pkt[ack_off + 1],
        pkt[ack_off + 2],
        pkt[ack_off + 3],
    ]);
    let new_ack = orig_ack.wrapping_add(delta as u32);
    pkt[ack_off..ack_off + 4].copy_from_slice(&new_ack.to_be_bytes());
    if update_csum {
        update_tcp_csum_u32(pkt, parsed.ip_hdr_len, orig_ack, new_ack);
    }
}

/// Fragment a TLS ClientHello record (`0x16 0x03 ...`) into two valid TLS Handshake records.
///
/// Always preserves every ClientHello handshake byte verbatim (protecting TLS 1.2/1.3 `Finished`
/// `Transcript-Hash`) and emits two valid TLS records with `seq_delta = +5`.
pub fn build_tls_record_frag_packets(pkt: &[u8], cut_hint: Option<usize>) -> Option<(Vec<Vec<u8>>, i32)> {
    let parsed = parse_tcp_packet(pkt)?;
    let payload = &pkt[parsed.payload_offset..];
    if payload.len() < 11 || !tls::is_client_hello(payload) {
        return None;
    }

    let ver1 = payload[1];
    let ver2 = payload[2];
    let orig_rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let body = &payload[5..];
    if orig_rec_len < 6 || body.len() < 6 {
        return None;
    }

    // Choose cut point inside the TLS record body (1..body.len()).
    // Prefer SNI midpoint when it lies inside this segment; otherwise cut at byte 5.
    let cut = match cut_hint {
        Some(c) if c > 5 && c < payload.len() && (c - 5) < orig_rec_len => c - 5,
        _ => 5.min(body.len() - 1).min(orig_rec_len - 1),
    };
    if cut == 0 || cut >= orig_rec_len || cut > body.len() {
        return None;
    }

    let rec1_len = cut;
    let rec2_len = orig_rec_len - cut;
    let mut stream = Vec::with_capacity(payload.len() + 5);
    // Record 1 header + first fragment
    stream.push(0x16);
    stream.push(ver1);
    stream.push(ver2);
    stream.extend_from_slice(&(rec1_len as u16).to_be_bytes());
    stream.extend_from_slice(&body[..cut]);
    // Record 2 header + remaining fragment (may continue in TCP Segment-2)
    stream.push(0x16);
    stream.push(ver1);
    stream.push(ver2);
    stream.extend_from_slice(&(rec2_len as u16).to_be_bytes());
    stream.extend_from_slice(&body[cut..]);
    let seq_delta = 5i32;

    // Packetize into TCP segments respecting MAX_TCP_SEG_PAYLOAD (LSO safety).
    // Always place the first TCP boundary right after Record 1 so DPI boxes see two distinct
    // TLS record packets back-to-back.
    let rec1_wire_len = 5 + rec1_len;
    let mut bounds = Vec::with_capacity(4);
    bounds.push(0usize);
    let mut cur = 0usize;
    while rec1_wire_len - cur > MAX_TCP_SEG_PAYLOAD {
        cur += MAX_TCP_SEG_PAYLOAD;
        bounds.push(cur);
    }
    if rec1_wire_len < stream.len() {
        bounds.push(rec1_wire_len);
        cur = rec1_wire_len;
    }
    while stream.len() - cur > MAX_TCP_SEG_PAYLOAD {
        cur += MAX_TCP_SEG_PAYLOAD;
        bounds.push(cur);
    }
    bounds.push(stream.len());

    let hdr_len = parsed.payload_offset;
    let total_segs = bounds.len() - 1;
    let flags_off = parsed.ip_hdr_len + 13;
    let orig_flags = pkt[flags_off];
    let tcp_seq_off = parsed.ip_hdr_len + 4;

    let mut segments = Vec::with_capacity(total_segs);
    for (idx, win) in bounds.windows(2).enumerate() {
        let start = win[0];
        let end = win[1];
        let chunk = &stream[start..end];
        let mut seg = Vec::with_capacity(hdr_len + chunk.len());
        seg.extend_from_slice(&pkt[..hdr_len]);
        seg.extend_from_slice(chunk);

        if parsed.is_ipv6 {
            let plen = (parsed.tcp_hdr_len + chunk.len()) as u16;
            seg[4..6].copy_from_slice(&plen.to_be_bytes());
        } else {
            let tot = seg.len() as u16;
            seg[2..4].copy_from_slice(&tot.to_be_bytes());
            let id = u16::from_be_bytes([seg[4], seg[5]]).wrapping_add(idx as u16);
            seg[4..6].copy_from_slice(&id.to_be_bytes());
        }

        // Only the final segment retains PSH
        if idx + 1 < total_segs {
            seg[flags_off] = orig_flags & !0x08;
        } else {
            seg[flags_off] = orig_flags;
        }

        let seq = parsed.seq.wrapping_add(start as u32);
        seg[tcp_seq_off..tcp_seq_off + 4].copy_from_slice(&seq.to_be_bytes());
        segments.push(seg);
    }

    Some((segments, seq_delta))
}

pub fn split_tcp_packet_multi(pkt: &[u8], cuts: &[usize]) -> Option<Vec<Vec<u8>>> {
    let parsed = parse_tcp_packet(pkt)?;
    let payload_len = pkt.len().checked_sub(parsed.payload_offset)?;
    if payload_len < 2 {
        return None;
    }

    let mut valid_cuts: Vec<usize> = cuts
        .iter()
        .copied()
        .filter(|&c| c > 0 && c < payload_len)
        .collect();
    valid_cuts.sort_unstable();
    valid_cuts.dedup();
    if valid_cuts.is_empty() && payload_len <= MAX_TCP_SEG_PAYLOAD {
        return None;
    }

    // Build initial boundaries, then enforce MAX_TCP_SEG_PAYLOAD on every span (LSO safety)
    let mut raw_bounds = Vec::with_capacity(valid_cuts.len() + 2);
    raw_bounds.push(0);
    raw_bounds.extend_from_slice(&valid_cuts);
    raw_bounds.push(payload_len);

    let mut bounds = Vec::with_capacity(raw_bounds.len() + 2);
    bounds.push(0);
    for win in raw_bounds.windows(2) {
        let mut cur = win[0];
        let end = win[1];
        while end - cur > MAX_TCP_SEG_PAYLOAD {
            cur += MAX_TCP_SEG_PAYLOAD;
            bounds.push(cur);
        }
        bounds.push(end);
    }

    let hdr_len = parsed.payload_offset;
    let payload = &pkt[hdr_len..];
    let total_segs = bounds.len() - 1;
    let flags_off = parsed.ip_hdr_len + 13;
    let orig_flags = pkt[flags_off];

    let mut segments = Vec::with_capacity(total_segs);
    for (idx, win) in bounds.windows(2).enumerate() {
        let start = win[0];
        let end = win[1];
        let chunk = &payload[start..end];
        let mut seg = Vec::with_capacity(hdr_len + chunk.len());
        seg.extend_from_slice(&pkt[..hdr_len]);
        seg.extend_from_slice(chunk);

        if parsed.is_ipv6 {
            let plen = (parsed.tcp_hdr_len + chunk.len()) as u16;
            seg[4..6].copy_from_slice(&plen.to_be_bytes());
        } else {
            let tot = seg.len() as u16;
            seg[2..4].copy_from_slice(&tot.to_be_bytes());
            let id = u16::from_be_bytes([seg[4], seg[5]]).wrapping_add(idx as u16);
            seg[4..6].copy_from_slice(&id.to_be_bytes());
        }

        // Only the final segment retains the original PSH flag (0x08)
        if idx + 1 < total_segs {
            seg[flags_off] = orig_flags & !0x08;
        } else {
            seg[flags_off] = orig_flags;
        }

        let seq = parsed.seq.wrapping_add(start as u32);
        let tcp_seq_off = parsed.ip_hdr_len + 4;
        seg[tcp_seq_off..tcp_seq_off + 4].copy_from_slice(&seq.to_be_bytes());
        segments.push(seg);
    }

    Some(segments)
}

pub fn extract_http_host_range(payload: &[u8]) -> Option<(usize, usize, String)> {
    let header_end = payload
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(payload.len().min(2048));
    let hdr = &payload[..header_end];

    let mut pos = 0usize;
    while pos + 7 < hdr.len() {
        if let Some(rel) = hdr[pos..].windows(2).position(|w| w == b"\r\n") {
            let line_start = pos + rel + 2;
            if line_start >= hdr.len() {
                break;
            }
            let line_end = hdr[line_start..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .map(|r| line_start + r)
                .unwrap_or(hdr.len());
            let line = &hdr[line_start..line_end];
            if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
                let mut val_start = line_start + 5;
                while val_start < line_end && hdr[val_start] == b' ' {
                    val_start += 1;
                }
                let mut val_end = line_end;
                while val_end > val_start && hdr[val_end - 1] == b' ' {
                    val_end -= 1;
                }
                if val_end > val_start {
                    if let Ok(raw_host) = std::str::from_utf8(&hdr[val_start..val_end]) {
                        let clean = raw_host
                            .split(':')
                            .next()
                            .unwrap_or(raw_host)
                            .trim()
                            .to_ascii_lowercase();
                        if !clean.is_empty() {
                            return Some((val_start, val_end - val_start, clean));
                        }
                    }
                }
            }
            pos = line_end;
        } else {
            break;
        }
    }
    None
}

pub fn split_http_host_packet(pkt: &[u8]) -> Option<(Vec<u8>, Vec<u8>, String)> {
    let parsed = parse_tcp_packet(pkt)?;
    let payload = &pkt[parsed.payload_offset..];
    let (host_off, host_len, host) = extract_http_host_range(payload)?;
    let cut = if host_len > 1 {
        host_off + (host_len / 2)
    } else {
        host_off.max(1)
    };
    let (p1, p2) = split_tcp_packet(pkt, cut)?;
    Some((p1, p2, host))
}

#[allow(dead_code)]
pub fn is_quic_initial(udp_payload: &[u8]) -> bool {
    udp_payload.len() >= 1200 && (udp_payload[0] & 0x80) != 0
}

#[allow(dead_code)]
pub fn build_icmp_port_unreachable(orig_udp_pkt: &[u8]) -> Option<Vec<u8>> {
    let parsed = parse_udp_packet(orig_udp_pkt)?;
    let quote_len = (parsed.ip_hdr_len + 8).min(orig_udp_pkt.len());

    if parsed.is_ipv6 {
        let icmp_len = 8 + quote_len;
        let mut resp = vec![0u8; 40 + icmp_len];
        resp[0] = 0x60; // IPv6
        resp[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
        resp[6] = 58; // ICMPv6
        resp[7] = 64; // Hop Limit
        resp[8..24].copy_from_slice(&orig_udp_pkt[24..40]); // swap src <- orig dst
        resp[24..40].copy_from_slice(&orig_udp_pkt[8..24]); // swap dst <- orig src
        resp[40] = 1; // Destination Unreachable
        resp[41] = 4; // Port Unreachable
        resp[48..48 + quote_len].copy_from_slice(&orig_udp_pkt[..quote_len]);
        Some(resp)
    } else {
        let total_len = 20 + 8 + quote_len;
        let mut resp = vec![0u8; total_len];
        resp[0] = 0x45; // IPv4, IHL=5
        resp[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        resp[8] = 64; // TTL
        resp[9] = 1; // ICMP
        resp[12..16].copy_from_slice(&orig_udp_pkt[16..20]); // swap src <- orig dst
        resp[16..20].copy_from_slice(&orig_udp_pkt[12..16]); // swap dst <- orig src
        resp[20] = 3; // Destination Unreachable
        resp[21] = 3; // Port Unreachable
        resp[28..28 + quote_len].copy_from_slice(&orig_udp_pkt[..quote_len]);
        Some(resp)
    }
}

fn skip_dns_name(buf: &[u8], mut off: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while off < buf.len() && jumps < 64 {
        jumps += 1;
        let len = buf[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if off + 2 <= buf.len() {
                Some(off + 2)
            } else {
                None
            };
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        off += 1 + (len as usize);
    }
    None
}

pub fn extract_dns_min_ttl(dns_resp: &[u8]) -> Option<u32> {
    if dns_resp.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns_resp[4], dns_resp[5]]) as usize;
    let ancount = u16::from_be_bytes([dns_resp[6], dns_resp[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(dns_resp, off)?;
        if off + 4 > dns_resp.len() {
            return None;
        }
        off += 4;
    }

    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        off = skip_dns_name(dns_resp, off)?;
        if off + 10 > dns_resp.len() {
            break;
        }
        let ttl = u32::from_be_bytes([
            dns_resp[off + 4],
            dns_resp[off + 5],
            dns_resp[off + 6],
            dns_resp[off + 7],
        ]);
        let rdlen = u16::from_be_bytes([dns_resp[off + 8], dns_resp[off + 9]]) as usize;
        off += 10;
        if off + rdlen > dns_resp.len() {
            break;
        }
        min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
        off += rdlen;
    }

    min_ttl
}

pub fn extract_dns_qname(dns_payload: &[u8]) -> Option<String> {
    if dns_payload.len() < 14 {
        return None;
    }
    let mut cursor = 12usize;
    let mut labels = Vec::new();
    let mut steps = 0usize;

    while cursor < dns_payload.len() && steps < 64 {
        steps += 1;
        let len = dns_payload[cursor] as usize;
        if len == 0 {
            break;
        }
        // Compression pointer is unexpected in first query, bail safely
        if len >= 0xC0 || cursor + 1 + len > dns_payload.len() {
            return None;
        }
        let label = std::str::from_utf8(&dns_payload[cursor + 1..cursor + 1 + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        cursor += 1 + len;
    }

    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

pub fn build_udp_response_packet(orig_pkt: &[u8], resp_payload: &[u8]) -> Option<Vec<u8>> {
    let parsed = parse_udp_packet(orig_pkt)?;
    let total_len = parsed.payload_offset + resp_payload.len();
    if total_len > u16::MAX as usize {
        return None;
    }

    let mut resp = Vec::with_capacity(total_len);
    resp.extend_from_slice(&orig_pkt[..parsed.payload_offset]);
    resp.extend_from_slice(resp_payload);

    if parsed.is_ipv6 {
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&orig_pkt[8..24]);
        dst.copy_from_slice(&orig_pkt[24..40]);
        resp[8..24].copy_from_slice(&dst);
        resp[24..40].copy_from_slice(&src);
        let plen = (8 + resp_payload.len()) as u16;
        resp[4..6].copy_from_slice(&plen.to_be_bytes());
    } else {
        let mut src = [0u8; 4];
        let mut dst = [0u8; 4];
        src.copy_from_slice(&orig_pkt[12..16]);
        dst.copy_from_slice(&orig_pkt[16..20]);
        resp[12..16].copy_from_slice(&dst);
        resp[16..20].copy_from_slice(&src);
        resp[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        resp[8] = 64; // fresh TTL
    }

    let u = parsed.ip_hdr_len;
    let src_port = orig_pkt[u..u + 2].to_vec();
    let dst_port = orig_pkt[u + 2..u + 4].to_vec();
    resp[u..u + 2].copy_from_slice(&dst_port);
    resp[u + 2..u + 4].copy_from_slice(&src_port);
    let udp_len = (8 + resp_payload.len()) as u16;
    resp[u + 4..u + 6].copy_from_slice(&udp_len.to_be_bytes());
    resp[u + 6] = 0;
    resp[u + 7] = 0;

    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_tcp_packet(payload: &[u8]) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&100u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        // TCP
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[32] = 0x50; // 20 bytes
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn test_split_ipv4_tcp_packet() {
        let pkt = make_ipv4_tcp_packet(b"0123456789");
        let (p1, p2) = split_tcp_packet(&pkt, 4).expect("split should work");
        assert_eq!(p1.len(), 44);
        assert_eq!(p2.len(), 46);
        assert_eq!(&p1[40..], b"0123");
        assert_eq!(&p2[40..], b"456789");
        assert_eq!(u16::from_be_bytes([p1[2], p1[3]]), 44);
        assert_eq!(u16::from_be_bytes([p2[2], p2[3]]), 46);
        assert_eq!(u16::from_be_bytes([p2[4], p2[5]]), 101);
        assert_eq!(u32::from_be_bytes([p2[24], p2[25], p2[26], p2[27]]), 1004);
    }

    #[test]
    fn test_extract_dns_qname_and_udp_response() {
        let mut dns_q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        dns_q.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        dns_q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(extract_dns_qname(&dns_q), Some("example.com".to_string()));

        let mut udp_pkt = vec![0u8; 20 + 8 + dns_q.len()];
        udp_pkt[0] = 0x45;
        let tot = udp_pkt.len() as u16;
        udp_pkt[2..4].copy_from_slice(&tot.to_be_bytes());
        udp_pkt[9] = 17;
        udp_pkt[12..16].copy_from_slice(&[10, 0, 0, 5]);
        udp_pkt[16..20].copy_from_slice(&[192, 168, 1, 1]);
        udp_pkt[20..22].copy_from_slice(&55123u16.to_be_bytes());
        udp_pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        let ulen = (8 + dns_q.len()) as u16;
        udp_pkt[24..26].copy_from_slice(&ulen.to_be_bytes());
        udp_pkt[28..].copy_from_slice(&dns_q);

        let resp_body = vec![0x12, 0x34, 0x81, 0x80];
        let resp = build_udp_response_packet(&udp_pkt, &resp_body).unwrap();
        assert_eq!(&resp[12..16], &[192, 168, 1, 1]);
        assert_eq!(&resp[16..20], &[10, 0, 0, 5]);
        assert_eq!(u16::from_be_bytes([resp[20], resp[21]]), 53);
        assert_eq!(u16::from_be_bytes([resp[22], resp[23]]), 55123);
        assert_eq!(&resp[28..], resp_body.as_slice());
    }

    #[test]
    fn test_ipv6_doh_and_truncated_client_hello_fake() {
        assert!(is_doh_server_v6([
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11
        ]));
        assert!(!is_doh_server_v6([
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x22, 0x22
        ]));

        // Truncated ClientHello (like segment 1 of ML-KEM768) with no SNI extension yet
        let truncated_ch = [0x16, 0x03, 0x01, 0x06, 0x00, 0x01, 0x00, 0x05, 0xFC, 0x03, 0x03, 0xaa, 0xbb, 0xcc];
        let mut pkt = make_ipv4_tcp_packet(&truncated_ch);
        let fake = build_fake_client_hello_packet(&pkt, 0).expect("should synthesize decoy ClientHello");
        assert_eq!(fake[8], 64); // ttl == 0 preserves original TTL for badsum
        assert_eq!(tls::extract_sni(&fake[40..]).as_deref(), Some("www.google.com"));
        assert_eq!(u16::from_be_bytes([fake[2], fake[3]]) as usize, fake.len());

        pkt[36] = 0x12;
        pkt[37] = 0x34;
        assert!(corrupt_tcp_checksum(&mut pkt));
        assert_eq!((pkt[36], pkt[37]), (0xED, 0xCB));

        pkt[28..32].copy_from_slice(&100_000u32.to_be_bytes());
        assert!(apply_bad_tcp_ack(&mut pkt));
        assert_eq!(
            u32::from_be_bytes([pkt[28], pkt[29], pkt[30], pkt[31]]),
            34_000
        );
        assert_eq!(parse_tcp_packet(&pkt).unwrap().src_port, 50000);
    }

    #[test]
    fn test_multi_split_http_host_icmp_and_dns_ttl() {
        let pkt = make_ipv4_tcp_packet(b"0123456789abcdef");
        let segs = split_tcp_packet_multi(&pkt, &[2, 7]).expect("3-way split");
        assert_eq!(segs.len(), 3);
        assert_eq!(&segs[0][40..], b"01");
        assert_eq!(&segs[1][40..], b"23456");
        assert_eq!(&segs[2][40..], b"789abcdef");
        assert_eq!(u32::from_be_bytes([segs[1][24], segs[1][25], segs[1][26], segs[1][27]]), 1002);
        assert_eq!(u32::from_be_bytes([segs[2][24], segs[2][25], segs[2][26], segs[2][27]]), 1007);

        let http_pkt = make_ipv4_tcp_packet(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let (h1, h2, host) = split_http_host_packet(&http_pkt).expect("http host split");
        assert_eq!(host, "example.com");
        assert!(h1.len() > 40 && h2.len() > 40);

        let mut quic_pkt = vec![0u8; 20 + 8 + 1200];
        let qlen = quic_pkt.len() as u16;
        quic_pkt[0] = 0x45;
        quic_pkt[2..4].copy_from_slice(&qlen.to_be_bytes());
        quic_pkt[9] = 17;
        quic_pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        quic_pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        quic_pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        quic_pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        quic_pkt[28] = 0xC0; // Long header
        assert!(is_quic_initial(&quic_pkt[28..]));
        let icmp = build_icmp_port_unreachable(&quic_pkt).expect("icmp unreachable");
        assert_eq!(icmp[9], 1);
        assert_eq!(icmp[20], 3);
        assert_eq!(icmp[21], 3);
        assert_eq!(&icmp[12..16], &[1, 1, 1, 1]);
        assert_eq!(&icmp[16..20], &[192, 168, 1, 10]);

        // DNS response with 1 question + 1 answer (TTL = 300)
        let mut dns = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        dns.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        dns.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        dns.extend_from_slice(&300u32.to_be_bytes());
        dns.extend_from_slice(&[0x00, 0x04, 93, 184, 216, 34]);
        assert_eq!(extract_dns_min_ttl(&dns), Some(300));
    }

    #[test]
    fn test_lso_oversized_client_hello_mtu_chunking() {
        let orig_payload: Vec<u8> = (0..1850).map(|i| (i % 251) as u8).collect();
        let mut pkt = make_ipv4_tcp_packet(&orig_payload);
        pkt[33] = 0x18; // ACK + PSH

        let segs = split_tcp_packet_multi(&pkt, &[2, 1600]).expect("LSO MTU chunking");
        assert!(segs.len() >= 3);

        let mut reassembled = Vec::new();
        let mut expected_seq = 1000u32;
        for (i, seg) in segs.iter().enumerate() {
            assert!(seg.len() <= 40 + MAX_TCP_SEG_PAYLOAD);
            let seq = u32::from_be_bytes([seg[24], seg[25], seg[26], seg[27]]);
            assert_eq!(seq, expected_seq);
            let psh = seg[33] & 0x08;
            if i + 1 < segs.len() {
                assert_eq!(psh, 0);
            } else {
                assert_eq!(psh, 0x08);
            }
            reassembled.extend_from_slice(&seg[40..]);
            expected_seq = expected_seq.wrapping_add((seg.len() - 40) as u32);
        }
        assert_eq!(reassembled, orig_payload);
    }

    #[test]
    fn test_tls_record_frag_single_and_multi_segment() {
        // 1. Single-segment ClientHello with SNI cut
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x03];
        ch.extend_from_slice(&[0xaa; 32]);
        let body_len = ch.len() - 5;
        ch[3..5].copy_from_slice(&(body_len as u16).to_be_bytes());
        let mut pkt = vec![0u8; 40 + ch.len()];
        pkt[0] = 0x45;
        let tot = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&tot.to_be_bytes());
        pkt[9] = 6;
        pkt[24..28].copy_from_slice(&100u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x18;
        pkt[40..].copy_from_slice(&ch);

        let (segs, delta) =
            build_tls_record_frag_packets(&pkt, Some(20)).expect("should fragment");
        assert_eq!(delta, 5);
        assert_eq!(segs.len(), 2);
        // Verify seq progression and two valid TLS handshake record headers
        let r1 = &segs[0][40..];
        let r2 = &segs[1][40..];
        assert_eq!(&r1[0..3], &[0x16, 0x03, 0x01]);
        assert_eq!(&r2[0..3], &[0x16, 0x03, 0x01]);
        let l1 = u16::from_be_bytes([r1[3], r1[4]]) as usize;
        let l2 = u16::from_be_bytes([r2[3], r2[4]]) as usize;
        assert_eq!(l1 + l2, body_len);
        assert_eq!(l1, 15);
        assert_eq!(r1.len(), 5 + l1);
        assert_eq!(r2.len(), 5 + l2);
        let seq1 = u32::from_be_bytes([segs[0][24], segs[0][25], segs[0][26], segs[0][27]]);
        let seq2 = u32::from_be_bytes([segs[1][24], segs[1][25], segs[1][26], segs[1][27]]);
        assert_eq!(seq1, 100);
        assert_eq!(seq2, 100 + r1.len() as u32);
        // Reassembled body equals original body verbatim
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&r1[5..]);
        reassembled.extend_from_slice(&r2[5..]);
        assert_eq!(reassembled, &ch[5..]);

        // 2. Multi-segment ML-KEM768 ClientHello where orig_rec_len > segment payload
        let mut mlkem_seg1 = vec![0x16, 0x03, 0x01, 0x06, 0x00, 0x01, 0x00, 0x05, 0xfc];
        mlkem_seg1.extend_from_slice(&[0xbb; 100]);
        let mut pkt2 = vec![0u8; 40 + mlkem_seg1.len()];
        pkt2[0] = 0x45;
        let tot2 = pkt2.len() as u16;
        pkt2[2..4].copy_from_slice(&tot2.to_be_bytes());
        pkt2[9] = 6;
        pkt2[24..28].copy_from_slice(&500u32.to_be_bytes());
        pkt2[32] = 0x50;
        pkt2[33] = 0x10;
        pkt2[40..].copy_from_slice(&mlkem_seg1);

        let (segs2, delta2) =
            build_tls_record_frag_packets(&pkt2, None).expect("should fragment truncated CH");
        assert_eq!(delta2, 5);
        assert_eq!(segs2.len(), 2);
        let a = &segs2[0][40..];
        let b = &segs2[1][40..];
        assert_eq!(u16::from_be_bytes([a[3], a[4]]), 5);
        assert_eq!(u16::from_be_bytes([b[3], b[4]]), 0x0600 - 5);
        assert_eq!(a.len() + b.len(), mlkem_seg1.len() + 5);
    }

    fn ref_tcp_checksum(pkt: &[u8], parsed: &ParsedTcp) -> u16 {
        let tcp_seg = &pkt[parsed.ip_hdr_len..];
        let mut sum: u32 = 0;
        if parsed.is_ipv6 {
            for i in (8..40).step_by(2) {
                sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
            }
            sum += (tcp_seg.len() as u32) & 0xFFFF;
            sum += 6u32;
        } else {
            for i in (12..20).step_by(2) {
                sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
            }
            sum += 6u32;
            sum += tcp_seg.len() as u32;
        }
        let mut i = 0;
        while i + 1 < tcp_seg.len() {
            if i != 16 {
                sum += u16::from_be_bytes([tcp_seg[i], tcp_seg[i + 1]]) as u32;
            }
            i += 2;
        }
        if i < tcp_seg.len() {
            sum += (tcp_seg[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn test_incremental_tcp_checksum_ipv4_and_ipv6() {
        // IPv4 wrap-around seq +5 and ack -5
        let mut pkt4 = vec![0u8; 45];
        pkt4[0] = 0x45;
        pkt4[2..4].copy_from_slice(&45u16.to_be_bytes());
        pkt4[9] = 6;
        pkt4[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt4[16..20].copy_from_slice(&[3, 168, 178, 15]);
        pkt4[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt4[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt4[24..28].copy_from_slice(&0xFFFF_FFFDu32.to_be_bytes());
        pkt4[28..32].copy_from_slice(&0x0000_0002u32.to_be_bytes());
        pkt4[32] = 0x50;
        pkt4[33] = 0x10;
        pkt4[40..45].copy_from_slice(b"hello");
        let parsed4 = parse_tcp_packet(&pkt4).unwrap();
        let c0 = ref_tcp_checksum(&pkt4, &parsed4);
        pkt4[36..38].copy_from_slice(&c0.to_be_bytes());

        adjust_tcp_seq_incremental(&mut pkt4, &parsed4, 5, true);
        let parsed4_after = parse_tcp_packet(&pkt4).unwrap();
        assert_eq!(parsed4_after.seq, 2);
        assert_eq!(tcp_checksum_value(&pkt4, &parsed4_after), ref_tcp_checksum(&pkt4, &parsed4_after));

        adjust_tcp_ack_incremental(&mut pkt4, &parsed4_after, -5, true);
        assert_eq!(tcp_checksum_value(&pkt4, &parsed4_after), ref_tcp_checksum(&pkt4, &parsed4_after));

        // IPv6
        let mut pkt6 = vec![0u8; 64];
        pkt6[0] = 0x60;
        pkt6[4..6].copy_from_slice(&24u16.to_be_bytes());
        pkt6[6] = 6;
        pkt6[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt6[24..40].copy_from_slice(&[0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt6[44..48].copy_from_slice(&123456u32.to_be_bytes());
        pkt6[48..52].copy_from_slice(&654321u32.to_be_bytes());
        pkt6[52] = 0x50;
        pkt6[53] = 0x10;
        pkt6[60..64].copy_from_slice(b"test");
        let parsed6 = parse_tcp_packet(&pkt6).unwrap();
        let c6 = ref_tcp_checksum(&pkt6, &parsed6);
        pkt6[56..58].copy_from_slice(&c6.to_be_bytes());

        adjust_tcp_ack_incremental(&mut pkt6, &parsed6, -5, true);
        assert_eq!(tcp_checksum_value(&pkt6, &parsed6), ref_tcp_checksum(&pkt6, &parsed6));
    }
}
