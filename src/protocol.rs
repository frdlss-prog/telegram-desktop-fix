use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};

pub type Cipher = ctr::Ctr128BE<Aes256>;
pub struct Tunnel {
    pub dc: i16,
    pub tag: [u8; 4],
    pub init: [u8; 64],
    pub from_client: Cipher,
    pub to_client: Cipher,
    pub to_server: Cipher,
    pub from_server: Cipher,
}
fn cipher(material: &[u8], secret: Option<&[u8; 16]>) -> Cipher {
    let key = if let Some(secret) = secret {
        let mut digest = Sha256::new();
        digest.update(&material[..32]);
        digest.update(secret);
        <[u8; 32]>::from(digest.finalize())
    } else {
        material[..32].try_into().unwrap()
    };
    Cipher::new(&key.into(), material[32..48].into())
}
impl Tunnel {
    pub fn new(header: [u8; 64], secret: &[u8; 16]) -> Result<Self, String> {
        let mut from_client = cipher(&header[8..56], Some(secret));
        let mut plain = header;
        from_client.apply_keystream(&mut plain);
        let tag: [u8; 4] = plain[56..60].try_into().unwrap();
        let dc = i16::from_le_bytes(plain[60..62].try_into().unwrap());
        if ![[0xef; 4], [0xee; 4], [0xdd; 4]].contains(&tag)
            || !matches!(dc.unsigned_abs(), 1..=5 | 203)
        {
            return Err("Неверный секрет или неподдерживаемый дата-центр".into());
        }
        let mut reversed = header[8..56].to_vec();
        reversed.reverse();
        let to_client = cipher(&reversed, Some(secret));
        let mut init = [0; 64];
        loop {
            OsRng.fill_bytes(&mut init);
            if init[0] != 0xef
                && init[4..8] != [0; 4]
                && ![
                    b"HEAD",
                    b"POST",
                    b"GET ",
                    b"OPTI",
                    &[0xee; 4],
                    &[0xdd; 4],
                    &[0x16, 3, 1, 2],
                ]
                .iter()
                .any(|p| init[..4] == **p)
            {
                break;
            }
        }
        init[56..60].copy_from_slice(&tag);
        init[60..62].copy_from_slice(&dc.to_le_bytes());
        let mut to_server = cipher(&init[8..56], None);
        let mut encrypted = init;
        to_server.apply_keystream(&mut encrypted);
        init[56..].copy_from_slice(&encrypted[56..]);
        let mut reversed = init[8..56].to_vec();
        reversed.reverse();
        let from_server = cipher(&reversed, None);
        Ok(Self {
            dc,
            tag,
            init,
            from_client,
            to_client,
            to_server,
            from_server,
        })
    }
}

pub fn packet_length(tag: [u8; 4], bytes: &[u8]) -> Result<Option<usize>, String> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    let (header, payload) = if tag == [0xef; 4] {
        if first & 0x7f == 0x7f {
            if bytes.len() < 4 {
                return Ok(None);
            }
            (
                4,
                (u32::from_le_bytes([bytes[1], bytes[2], bytes[3], 0]) as usize) * 4,
            )
        } else {
            (1, ((first & 0x7f) as usize) * 4)
        }
    } else {
        if bytes.len() < 4 {
            return Ok(None);
        }
        (
            4,
            (u32::from_le_bytes(bytes[..4].try_into().unwrap()) & 0x7fffffff) as usize,
        )
    };
    if payload == 0 || payload > 16 * 1024 * 1024 {
        return Err("Неверный размер пакета MTProto".into());
    }
    let size = header + payload;
    Ok((bytes.len() >= size).then_some(size))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_packets() {
        assert_eq!(packet_length([0xef; 4], &[1, 0, 0]).unwrap(), None);
        assert_eq!(packet_length([0xef; 4], &[1, 0, 0, 0, 0]).unwrap(), Some(5));
        assert_eq!(
            packet_length([0xdd; 4], &[4, 0, 0, 0, 1, 2, 3, 4]).unwrap(),
            Some(8)
        );
        assert!(packet_length([0xdd; 4], &[0, 0, 0, 0]).is_err());
    }
    #[test]
    fn header_roundtrip() {
        let secret = [9; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&(-2i16).to_le_bytes());
        let mut encoded = header;
        cipher(&header[8..56], Some(&secret)).apply_keystream(&mut encoded);
        header[56..].copy_from_slice(&encoded[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();
        assert_eq!(tunnel.dc, -2);
        let mut decoded = tunnel.init;
        cipher(&tunnel.init[8..56], None).apply_keystream(&mut decoded);
        assert_eq!(&decoded[56..62], &[0xdd, 0xdd, 0xdd, 0xdd, 254, 255]);
    }
}
