use crate::proto::PSK_LEN;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use std::cell::RefCell;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

const MASK_LEN: usize = 2048;

thread_local! {
    static SEND_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(64 * 1024));
}

/// Derive a deterministic 2048-byte obfuscation keystream from the 32-byte PSK.
/// Confidentiality & integrity are still provided by QUIC TLS 1.3 AES-128-GCM;
/// this layer only strips plaintext QUIC v1 header/Initial DPI fingerprints.
fn derive_mask(psk: &[u8; PSK_LEN]) -> [u8; MASK_LEN] {
    let mut s = [0u64; 4];
    for i in 0..4 {
        s[i] = u64::from_le_bytes(psk[i * 8..(i + 1) * 8].try_into().unwrap())
            ^ (0x9e37_79b9_7f4a_7c15u64.wrapping_mul((i as u64) + 1));
    }
    let mut out = [0u8; MASK_LEN];
    let mut off = 0usize;
    let mut ctr = 0u64;
    while off < MASK_LEN {
        ctr = ctr.wrapping_add(1);
        let mut x = s[(ctr as usize) & 3]
            .wrapping_add(ctr.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        s[(ctr as usize) & 3] = s[(ctr as usize) & 3].rotate_left(13) ^ x;
        out[off..off + 8].copy_from_slice(&x.to_le_bytes());
        off += 8;
    }
    out
}

#[inline]
fn xor_body_with_tag(body: &mut [u8], mask: &[u8; MASK_LEN], tag: [u8; 4]) {
    let tag8 = u64::from_ne_bytes([
        tag[0], tag[1], tag[2], tag[3], tag[0], tag[1], tag[2], tag[3],
    ]);
    let mut off = 0usize;
    let len = body.len();
    while off + 8 <= len {
        let m_off = off & (MASK_LEN - 1);
        let m8 = u64::from_ne_bytes(mask[m_off..m_off + 8].try_into().unwrap());
        let p8 = u64::from_ne_bytes(body[off..off + 8].try_into().unwrap());
        body[off..off + 8].copy_from_slice(&(p8 ^ m8 ^ tag8).to_ne_bytes());
        off += 8;
    }
    for i in off..len {
        body[i] ^= mask[i & (MASK_LEN - 1)] ^ tag[i & 3];
    }
}

/// In-place per-datagram obfuscation with AEAD-tag feedback (zero byte overhead).
/// Every QUIC datagram (>= 20 bytes) ends with a 16-byte AEAD tag whose last 4 bytes
/// are cryptographically random per packet; mixing them into the header ensures even
/// retransmitted QUIC Initial packets have fresh, unidentifiable prefixes.
#[inline]
pub fn obfs_packet(pkt: &mut [u8], mask: &[u8; MASK_LEN]) {
    let n = pkt.len();
    if n >= 20 {
        let tag = [pkt[n - 4], pkt[n - 3], pkt[n - 2], pkt[n - 1]];
        let body = n - 4;
        xor_body_with_tag(&mut pkt[..body], mask, tag);
        for i in body..n {
            pkt[i] ^= mask[i & (MASK_LEN - 1)];
        }
    } else {
        for (i, b) in pkt.iter_mut().enumerate() {
            *b ^= mask[i & (MASK_LEN - 1)];
        }
    }
}

/// Exact inverse of `obfs_packet`.
#[inline]
pub fn deobfs_packet(pkt: &mut [u8], mask: &[u8; MASK_LEN]) {
    let n = pkt.len();
    if n >= 20 {
        let body = n - 4;
        for i in body..n {
            pkt[i] ^= mask[i & (MASK_LEN - 1)];
        }
        let tag = [pkt[n - 4], pkt[n - 3], pkt[n - 2], pkt[n - 1]];
        xor_body_with_tag(&mut pkt[..body], mask, tag);
    } else {
        for (i, b) in pkt.iter_mut().enumerate() {
            *b ^= mask[i & (MASK_LEN - 1)];
        }
    }
}

pub struct ObfsUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    mask: [u8; MASK_LEN],
}

impl fmt::Debug for ObfsUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObfsUdpSocket")
            .field("inner", &self.inner)
            .finish()
    }
}

impl ObfsUdpSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, psk: &[u8; PSK_LEN]) -> Self {
        Self {
            inner,
            mask: derive_mask(psk),
        }
    }
}

impl AsyncUdpSocket for ObfsUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        SEND_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            buf.clear();
            buf.extend_from_slice(transmit.contents);
            if let Some(seg) = transmit.segment_size {
                if seg > 0 {
                    for chunk in buf.chunks_mut(seg) {
                        obfs_packet(chunk, &self.mask);
                    }
                } else {
                    obfs_packet(&mut buf, &self.mask);
                }
            } else {
                obfs_packet(&mut buf, &self.mask);
            }
            let masked = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &buf,
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&masked)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for i in 0..n {
            let len = meta[i].len.min(bufs[i].len());
            let stride = meta[i].stride;
            let slice = &mut bufs[i][..len];
            if stride > 0 && stride < len {
                for chunk in slice.chunks_mut(stride) {
                    deobfs_packet(chunk, &self.mask);
                }
            } else {
                deobfs_packet(slice, &self.mask);
            }
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

pub fn wrap_udp_socket(
    udp_sock: std::net::UdpSocket,
    runtime: &Arc<dyn Runtime>,
    obfs_psk: Option<&[u8; PSK_LEN]>,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let base = runtime.wrap_udp_socket(udp_sock)?;
    match obfs_psk {
        Some(psk) => Ok(Arc::new(ObfsUdpSocket::new(base, psk))),
        None => Ok(base),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_various_lengths_and_gso_chunks() {
        let psk = [0x42u8; PSK_LEN];
        let mask = derive_mask(&psk);

        for len in [0usize, 1, 19, 20, 21, 64, 1200, 1420, 2048, 2500] {
            let orig: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
            let mut buf = orig.clone();
            obfs_packet(&mut buf, &mask);
            if len >= 20 {
                assert_ne!(buf, orig, "obfuscation must alter payload for len={}", len);
            }
            deobfs_packet(&mut buf, &mask);
            assert_eq!(buf, orig, "roundtrip mismatch for len={}", len);
        }
    }

    #[test]
    fn different_tail_tags_produce_different_prefixes() {
        let psk = [0xabu8; PSK_LEN];
        let mask = derive_mask(&psk);

        let mut p1 = vec![0xc3, 0x00, 0x00, 0x00, 0x01];
        p1.extend_from_slice(&[0x11; 30]);
        p1.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);

        let mut p2 = p1.clone();
        p2[35..39].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);

        obfs_packet(&mut p1, &mask);
        obfs_packet(&mut p2, &mask);
        assert_ne!(&p1[..5], &p2[..5], "identical QUIC Initial header must map to distinct wire bytes");

        deobfs_packet(&mut p1, &mask);
        deobfs_packet(&mut p2, &mask);
        assert_eq!(&p1[..5], &[0xc3, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(&p2[..5], &[0xc3, 0x00, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn word_xor_matches_byte_reference_bit_for_bit() {
        let psk = [0x9du8; PSK_LEN];
        let mask = derive_mask(&psk);

        for len in [
            0usize, 1, 7, 8, 19, 20, 21, 27, 28, 29, 63, 64, 65, 1199, 1200, 1372, 2047, 2048,
            2049, 2052, 2055, 2056, 2057, 2100,
        ] {
            let orig: Vec<u8> = (0..len).map(|i| ((i * 53 + 7) & 0xff) as u8).collect();
            let mut fast = orig.clone();
            let mut ref_buf = orig.clone();

            obfs_packet(&mut fast, &mask);
            if len >= 20 {
                let tag = [
                    ref_buf[len - 4],
                    ref_buf[len - 3],
                    ref_buf[len - 2],
                    ref_buf[len - 1],
                ];
                for (i, b) in ref_buf[..len - 4].iter_mut().enumerate() {
                    *b ^= mask[i & (MASK_LEN - 1)] ^ tag[i & 3];
                }
                for i in (len - 4)..len {
                    ref_buf[i] ^= mask[i & (MASK_LEN - 1)];
                }
            } else {
                for (i, b) in ref_buf.iter_mut().enumerate() {
                    *b ^= mask[i & (MASK_LEN - 1)];
                }
            }
            assert_eq!(fast, ref_buf, "wire mismatch vs byte reference for len={}", len);
            deobfs_packet(&mut fast, &mask);
            assert_eq!(fast, orig, "decode mismatch for len={}", len);
        }
    }
}
