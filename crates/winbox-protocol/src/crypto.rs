use crate::error::{Error, Result};
#[cfg(test)]
use crate::hexutil;
use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand::{rngs::OsRng, RngCore};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub struct SessionKeys {
    pub tx_aes: [u8; 16],
    pub tx_hmac: Vec<u8>,
    pub rx_aes: [u8; 16],
    pub rx_hmac: Vec<u8>,
}

fn p_field() -> BigUint {
    (BigUint::one() << 255usize) - BigUint::from(19u32)
}

fn r_scalar() -> BigUint {
    BigUint::parse_bytes(b"1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16).unwrap()
}

fn mont_a() -> BigUint {
    BigUint::from(486662u32)
}

fn mod_inv(a: &BigUint, p: &BigUint) -> BigUint {
    a.modpow(&(p - BigUint::from(2u32)), p)
}

fn h_offset(p: &BigUint) -> BigUint {
    &mont_a() * mod_inv(&BigUint::from(3u32), p) % p
}

fn mod_sub(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a + p - b) % p
}

fn mul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a * b) % p
}

fn square(a: &BigUint, p: &BigUint) -> BigUint {
    (a * a) % p
}

fn legendre(a: &BigUint, p: &BigUint) -> BigUint {
    let e = (p - BigUint::one()) >> 1;
    a.modpow(&e, p)
}

fn tonelli_shanks(a: &BigUint, p: &BigUint) -> Option<BigUint> {
    let a = a % p;
    let one = BigUint::one();
    if a.is_zero() {
        return Some(BigUint::zero());
    }
    if legendre(&a, p) != one {
        return None;
    }
    let mut q = p - &one;
    let mut s: usize = 0;
    while (&q & &one).is_zero() {
        q >>= 1usize;
        s += 1;
    }
    let mut z = BigUint::from(2u32);
    while legendre(&z, p) != p - &one {
        z += &one;
    }
    let mut c = z.modpow(&q, p);
    let exp_x = (&q + &one) >> 1;
    let mut x = a.modpow(&exp_x, p);
    let mut t = a.modpow(&q, p);
    let mut m = s;
    while t != one {
        let mut i: usize = 1;
        let mut tt = mul(&t, &t, p);
        while tt != one {
            i += 1;
            if i >= m {
                return None;
            }
            tt = square(&tt, p);
        }
        let shift = m - i - 1;
        let b = c.modpow(&(BigUint::one() << shift), p);
        x = mul(&x, &b, p);
        let b2 = square(&b, p);
        t = mul(&t, &b2, p);
        c = square(&b, p);
        m = i;
    }
    Some(x)
}

pub fn lift_x(mont_x: &BigUint, parity: u8) -> Option<(BigUint, BigUint)> {
    let p = p_field();
    let a = mont_a();
    let mx = mont_x % &p;
    let rhs = (&mx * &mx % &p * &mx + &a * &mx * &mx + &mx) % &p;
    let y0 = tonelli_shanks(&rhs, &p)?;
    let y1 = &p - &y0;
    let y = if (y0.bit(0) as u8) == parity { y0 } else { y1 };
    let xw = (mx + h_offset(&p)) % &p;
    Some((xw, y))
}

fn to_mont_bytes(pt: &(BigUint, BigUint)) -> ([u8; 32], u8) {
    let p = p_field();
    let xm = mod_sub(&pt.0, &h_offset(&p), &p);
    let mut be = xm.to_bytes_be();
    let mut out = [0u8; 32];
    if be.len() < 32 {
        let mut padded = vec![0u8; 32 - be.len()];
        padded.append(&mut be);
        be = padded;
    }
    out.copy_from_slice(&be[be.len() - 32..]);
    (out, (pt.1.bit(0)) as u8)
}

#[cfg(test)]
fn affine_add(a: &(BigUint, BigUint), b: &(BigUint, BigUint)) -> Option<(BigUint, BigUint)> {
    let p = p_field();
    let wa = wa_coeff(&p);
    if a.0 == b.0 {
        if (&a.1 + &b.1) % &p == BigUint::zero() {
            return None;
        }
        let num = (3u32 * square(&a.0, &p) + wa) % &p;
        let den = mul(&BigUint::from(2u32), &a.1, &p);
        let m = mul(&num, &mod_inv(&den, &p), &p);
        let x3 = mod_sub(&mod_sub(&square(&m, &p), &a.0, &p), &b.0, &p);
        let y3 = mod_sub(&mul(&m, &mod_sub(&a.0, &x3, &p), &p), &a.1, &p);
        Some((x3, y3))
    } else {
        let m = mul(&mod_sub(&b.1, &a.1, &p), &mod_inv(&mod_sub(&b.0, &a.0, &p), &p), &p);
        let x3 = mod_sub(&mod_sub(&square(&m, &p), &a.0, &p), &b.0, &p);
        let y3 = mod_sub(&mul(&m, &mod_sub(&a.0, &x3, &p), &p), &a.1, &p);
        Some((x3, y3))
    }
}

fn wa_coeff(p: &BigUint) -> BigUint {
    let a = mont_a();
    let term = mul(&square(&a, p), &mod_inv(&BigUint::from(3u32), p), p);
    mod_sub(&BigUint::one(), &term, p)
}

#[derive(Clone)]
struct JPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl JPoint {
    fn inf() -> Self {
        Self { x: BigUint::zero(), y: BigUint::one(), z: BigUint::zero() }
    }

    fn is_inf(&self) -> bool {
        self.z.is_zero()
    }

    fn from_affine(pt: &(BigUint, BigUint)) -> Self {
        Self { x: pt.0.clone(), y: pt.1.clone(), z: BigUint::one() }
    }

    fn to_affine(&self) -> Option<(BigUint, BigUint)> {
        if self.is_inf() {
            return None;
        }
        let p = p_field();
        let zinv = mod_inv(&self.z, &p);
        let zinv2 = square(&zinv, &p);
        let zinv3 = mul(&zinv2, &zinv, &p);
        Some((mul(&self.x, &zinv2, &p), mul(&self.y, &zinv3, &p)))
    }
}

fn j_double(p: &JPoint) -> JPoint {
    if p.is_inf() || p.y.is_zero() {
        return JPoint::inf();
    }
    let f = p_field();
    let a = square(&p.x, &f);
    let b = square(&p.y, &f);
    let c = square(&b, &f);
    let xb = (&p.x + &b) % &f;
    let d = mul(&BigUint::from(2u32), &mod_sub(&mod_sub(&square(&xb, &f), &a, &f), &c, &f), &f);
    let z2 = square(&p.z, &f);
    let z4 = square(&z2, &f);
    let e = (BigUint::from(3u32) * &a + wa_coeff(&f) * &z4) % &f;
    let ff = square(&e, &f);
    let x3 = mod_sub(&ff, &mul(&BigUint::from(2u32), &d, &f), &f);
    let eight_c = mul(&BigUint::from(8u32), &c, &f);
    let y3 = mod_sub(&mul(&e, &mod_sub(&d, &x3, &f), &f), &eight_c, &f);
    let z3 = mul(&BigUint::from(2u32), &mul(&p.y, &p.z, &f), &f);
    JPoint { x: x3, y: y3, z: z3 }
}

fn j_add(p: &JPoint, q: &JPoint) -> JPoint {
    if p.is_inf() {
        return q.clone();
    }
    if q.is_inf() {
        return p.clone();
    }
    let f = p_field();
    let z1z1 = square(&p.z, &f);
    let z2z2 = square(&q.z, &f);
    let u1 = mul(&p.x, &z2z2, &f);
    let u2 = mul(&q.x, &z1z1, &f);
    let s1 = mul(&mul(&p.y, &q.z, &f), &z2z2, &f);
    let s2 = mul(&mul(&q.y, &p.z, &f), &z1z1, &f);
    if u1 == u2 {
        if s1 != s2 {
            return JPoint::inf();
        }
        return j_double(p);
    }
    let h = mod_sub(&u2, &u1, &f);
    let r = mod_sub(&s2, &s1, &f);
    let h2 = square(&h, &f);
    let h3 = mul(&h2, &h, &f);
    let u_sum = (&u1 + &u2) % &f;
    let x3 = mod_sub(&square(&r, &f), &mul(&h2, &u_sum, &f), &f);
    let z3 = mul(&mul(&h, &p.z, &f), &q.z, &f);
    let inner = mod_sub(&mul(&u1, &h2, &f), &x3, &f);
    let y3 = mod_sub(&mul(&r, &inner, &f), &mul(&s1, &h3, &f), &f);
    JPoint { x: x3, y: y3, z: z3 }
}

fn scalar_mul(k: &BigUint, pt: &(BigUint, BigUint)) -> Option<(BigUint, BigUint)> {
    let mut res = JPoint::inf();
    let mut add = JPoint::from_affine(pt);
    let mut n = k.clone();
    let one = BigUint::one();
    while n > BigUint::zero() {
        if (&n & &one) == one {
            res = j_add(&res, &add);
        }
        add = j_double(&add);
        n >>= 1usize;
    }
    res.to_affine()
}

pub fn generator() -> (BigUint, BigUint) {
    lift_x(&BigUint::from(9u32), 0).expect("base point 9 is liftable")
}

pub fn redp1(x_bytes: &[u8], parity: u8) -> Result<(BigUint, BigUint)> {
    let p = p_field();
    let mut counter = sha256(x_bytes).to_vec();
    let mask = (BigUint::one() << 256usize) - BigUint::one();
    loop {
        let x2 = sha256(&counter);
        let mx = BigUint::from_bytes_be(&x2) % &p;
        if let Some(pt) = lift_x(&mx, parity) {
            return Ok(pt);
        }
        let next = (BigUint::from_bytes_be(&counter) + BigUint::one()) & &mask;
        let mut be = next.to_bytes_be();
        if be.len() > 32 {
            be = be[be.len() - 32..].to_vec();
        }
        while be.len() < 32 {
            be.insert(0, 0);
        }
        counter = be;
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(b);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hkdf_like_36(k16: &[u8]) -> [u8; 36] {
    let h1 = hmac_sha1(&[0u8; 64], k16);
    let mut prev = Vec::new();
    let mut out = Vec::new();
    for i in [1u8, 2u8] {
        prev.extend_from_slice(&[i]);
        prev = hmac_sha1(&h1, &prev);
        out.extend_from_slice(&prev);
    }
    out.truncate(36);
    out.try_into().unwrap()
}

pub fn derive_session_keys(secret: &[u8; 32]) -> SessionKeys {
    const MAGIC_SEND: &[u8; 84] = b"On the client side, this is the send key; on the server side, it is the receive key.";
    const MAGIC_RECV: &[u8; 84] = b"On the client side, this is the receive key; on the server side, it is the send key.";
    assert_eq!(MAGIC_SEND.len(), 84);
    assert_eq!(MAGIC_RECV.len(), 84);

    let mut tx_seed = Vec::with_capacity(32 + 40 + 84 + 40);
    tx_seed.extend_from_slice(secret);
    tx_seed.extend_from_slice(&[0u8; 40]);
    tx_seed.extend_from_slice(MAGIC_SEND);
    tx_seed.extend_from_slice(&[0xF2u8; 40]);

    let mut rx_seed = Vec::with_capacity(32 + 40 + 84 + 40);
    rx_seed.extend_from_slice(secret);
    rx_seed.extend_from_slice(&[0u8; 40]);
    rx_seed.extend_from_slice(MAGIC_RECV);
    rx_seed.extend_from_slice(&[0xF2u8; 40]);

    let tx_digest = Sha1::digest(&tx_seed);
    let rx_digest = Sha1::digest(&rx_seed);
    let tx_k = hkdf_like_36(&tx_digest[..16]);
    let rx_k = hkdf_like_36(&rx_digest[..16]);

    let mut tx_aes = [0u8; 16];
    let mut rx_aes = [0u8; 16];
    tx_aes.copy_from_slice(&tx_k[..16]);
    rx_aes.copy_from_slice(&rx_k[..16]);
    SessionKeys { tx_aes, tx_hmac: tx_k[16..36].to_vec(), rx_aes, rx_hmac: rx_k[16..36].to_vec() }
}

pub fn cbc_encrypt_blocks(aes_key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    assert_eq!(plaintext.len() % 16, 0);
    let cipher = Aes128::new(GenericArray::from_slice(aes_key));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(plaintext.len());
    for chunk in plaintext.as_chunks::<16>().0 {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ prev[i];
        }
        let mut ga = GenericArray::clone_from_slice(&blk);
        cipher.encrypt_block(&mut ga);
        prev.copy_from_slice(&ga);
        out.extend_from_slice(&ga);
    }
    out
}

pub fn cbc_decrypt_blocks(aes_key: &[u8; 16], iv: &[u8; 16], ciphertext: &[u8]) -> Vec<u8> {
    assert_eq!(ciphertext.len() % 16, 0);
    let cipher = Aes128::new(GenericArray::from_slice(aes_key));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.as_chunks::<16>().0 {
        let ga = GenericArray::clone_from_slice(chunk);
        let mut dec = ga;
        cipher.decrypt_block(&mut dec);
        for i in 0..16 {
            dec[i] ^= prev[i];
        }
        prev.copy_from_slice(&ga);
        out.extend_from_slice(&dec);
    }
    out
}

pub fn seal_record(m2_bytes: &[u8], keys: &SessionKeys) -> Vec<u8> {
    let mac = hmac_sha1(&keys.tx_hmac, m2_bytes);
    let mut body = Vec::with_capacity(m2_bytes.len() + 20 + 16);
    body.extend_from_slice(m2_bytes);
    body.extend_from_slice(&mac);
    let pad_byte = 0x0Fu8 - ((body.len() % 16) as u8);
    for _ in 0..(pad_byte as usize + 1) {
        body.push(pad_byte);
    }
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    let ct = cbc_encrypt_blocks(&keys.tx_aes, &iv, &body);
    assert_eq!(ct.len(), body.len());
    let mut rec = Vec::with_capacity(18 + ct.len());
    rec.extend_from_slice(&(ct.len() as u16).to_be_bytes());
    rec.extend_from_slice(&iv);
    rec.extend_from_slice(&ct);
    rec
}

pub fn open_record(record: &[u8], keys: &SessionKeys) -> Result<Vec<u8>> {
    if record.len() < 18 {
        return Err(Error::Format("encrypted record shorter than 18 bytes".into()));
    }
    let enc_len = u16::from_be_bytes([record[0], record[1]]) as usize;
    if record.len() != enc_len + 18 || enc_len == 0 || enc_len % 16 != 0 {
        return Err(Error::LengthMismatch { expected: enc_len + 18, actual: record.len() });
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&record[2..18]);
    let plain = cbc_decrypt_blocks(&keys.rx_aes, &iv, &record[18..]);
    let last = plain[plain.len() - 1] as usize;
    let strip_n = if last == 0 { 1 } else { last + 1 };
    if strip_n > plain.len() {
        return Err(Error::BadPadding);
    }
    let body = &plain[..plain.len() - strip_n];
    if body.len() < 20 {
        return Err(Error::BadPadding);
    }
    let msg = &body[..body.len() - 20];
    let mac = &body[body.len() - 20..];
    let exp_mac = hmac_sha1(&keys.rx_hmac, msg);
    let mut diff = 0u8;
    for i in 0..20 {
        diff |= exp_mac[i] ^ mac[i];
    }
    if diff != 0 {
        return Err(Error::HmacMismatch);
    }
    Ok(msg.to_vec())
}

pub struct SrpClient {
    priv_int: BigUint,
    pub_x: [u8; 32],
    pub_parity: u8,
}

pub struct SrpProof {
    pub client_cc: [u8; 32],
    pub expected_server_cc: [u8; 32],
    pub keys: SessionKeys,
}

impl SrpClient {
    pub fn generate() -> Self {
        let mut priv_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut priv_bytes);
        Self::from_private_bytes(priv_bytes)
    }

    pub fn from_private_bytes(priv_bytes: [u8; 32]) -> Self {
        let priv_int = BigUint::from_bytes_be(&priv_bytes);
        let g = generator();
        let pt = scalar_mul(&priv_int, &g).expect("nonzero private scalar gives finite public point");
        let (px, par) = to_mont_bytes(&pt);
        Self { priv_int, pub_x: px, pub_parity: par }
    }

    pub fn public_x(&self) -> [u8; 32] {
        self.pub_x
    }

    pub fn public_parity(&self) -> u8 {
        self.pub_parity
    }

    pub fn hello_payload(&self, username: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(username.len() + 34);
        out.extend_from_slice(username.as_bytes());
        out.push(0);
        out.extend_from_slice(&self.pub_x);
        out.push(self.pub_parity);
        out
    }

    pub fn compute_proof(&self, username: &str, password: &str, challenge: &[u8]) -> Result<SrpProof> {
        if challenge.len() != 49 {
            return Err(Error::AuthRejected(format!("unexpected SRP challenge length {}", challenge.len())));
        }
        let server_pub_x = &challenge[..32];
        let server_par = challenge[32];
        let salt = &challenge[33..49];

        let mut i_in = salt.to_vec();
        i_in.extend_from_slice(&sha256(format!("{username}:{password}").as_bytes()));
        let i_digest = sha256(&i_in);
        let i_int = BigUint::from_bytes_be(&i_digest);

        let g = generator();
        let xg_pt = scalar_mul(&i_int, &g).ok_or_else(|| Error::AuthRejected("i*G at infinity".into()))?;
        let (x_gamma, _) = to_mont_bytes(&xg_pt);
        let v_pt = redp1(&x_gamma, 1)?;

        let sb_x = BigUint::from_bytes_be(server_pub_x);
        let wb_pt = lift_x(&sb_x, server_par).ok_or_else(|| Error::AuthRejected("server public key x is not on curve".into()))?;
        let w_jac_a = JPoint::from_affine(&wb_pt);
        let w_jac_b = JPoint::from_affine(&v_pt);
        let w_pt = j_add(&w_jac_a, &w_jac_b)
            .to_affine()
            .ok_or_else(|| Error::AuthRejected("W at infinity".into()))?;

        let mut j_in = self.pub_x.to_vec();
        j_in.extend_from_slice(server_pub_x);
        let j_digest = sha256(&j_in);
        let r = r_scalar();
        let j_int = BigUint::from_bytes_be(&j_digest);
        let k = ((&i_int * &j_int) + &self.priv_int) % &r;

        let s_pt = scalar_mul(&k, &w_pt).ok_or_else(|| Error::AuthRejected("shared point at infinity".into()))?;
        let (z_bytes, _) = to_mont_bytes(&s_pt);

        let mut cc_in = j_digest.to_vec();
        cc_in.extend_from_slice(&z_bytes);
        let client_cc = sha256(&cc_in);

        let mut scc_in = j_digest.to_vec();
        scc_in.extend_from_slice(&client_cc);
        scc_in.extend_from_slice(&z_bytes);
        let expected_server_cc = sha256(&scc_in);

        let secret = sha256(&z_bytes);
        let keys = derive_session_keys(&secret);
        Ok(SrpProof { client_cc, expected_server_cc, keys })
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as Json;

    fn vectors() -> Json {
        let s = include_str!("../../../docs/protocol-test-vectors.json");
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn curve_constants_and_tonelli_shanks() {
        let p = p_field();
        assert_eq!(p, (BigUint::one() << 255) - 19u32);
        for n in 1u32..200 {
            let v = BigUint::from(n * n);
            let r = tonelli_shanks(&v, &p).unwrap();
            assert_eq!(square(&r, &p), v % &p);
        }
        let wb = (BigUint::from(2u32) * square(&mont_a(), &p) * mont_a() * mod_inv(&BigUint::from(27u32), &p)
            + (&p * (&mont_a() * mod_inv(&BigUint::from(3u32), &p) % &p)) - mont_a() * mod_inv(&BigUint::from(3u32), &p))
        % &p;
        let expected_wb = BigUint::parse_bytes(
            b"7b425ed097b425ed097b425ed097b425ed097b425ed097b4260b5e9c7710c864",
            16,
        )
        .unwrap();
        assert_eq!(wb, expected_wb);
    }

    #[test]
    fn jacobian_arithmetic_matches_affine_reference() {
        let g = generator();
        for k in [1u32, 2, 3, 5, 17] {
            let jm = scalar_mul(&BigUint::from(k), &g).unwrap();
            let mut af = None;
            for _ in 0..k {
                af = match af {
                    None => Some(g.clone()),
                    Some(ref cur) => affine_add(cur, &g),
                };
            }
            assert_eq!(Some(jm), af, "small scalar mismatch at {k}");
        }
        for (a, b) in [(12345u32, 6789u32), (99999, 11111), (123456, 789012)] {
            let ga = scalar_mul(&BigUint::from(a), &g).unwrap();
            let gb = scalar_mul(&BigUint::from(b), &g).unwrap();
            let gab = scalar_mul(&BigUint::from(a + b), &g).unwrap();
            let sum_via_j = j_add(&JPoint::from_affine(&ga), &JPoint::from_affine(&gb)).to_affine().unwrap();
            assert_eq!(sum_via_j, gab);
            let prod_a = scalar_mul(&(BigUint::from(a) * BigUint::from(b)), &g).unwrap();
            let prod_b = scalar_mul(&BigUint::from(a), &gb).unwrap();
            assert_eq!(prod_a, prod_b);
        }
    }

    #[test]
    fn deterministic_srp5_vector_matches_doc() {
        let v = vectors();
        let s = &v["srp5_deterministic"];
        let hx = |k: &str| hexutil::decode(s[k].as_str().unwrap()).unwrap();
        let mut sa = [0u8; 32];
        sa.copy_from_slice(&hx("s_a_hex"));
        let client = SrpClient::from_private_bytes(sa);
        assert_eq!(client.public_x().to_vec(), hx("client_pub_x_hex"));
        assert_eq!(client.public_parity(), s["client_pub_parity"].as_u64().unwrap() as u8);

        let sb = hx("s_b_hex");
        let server_pt = scalar_mul(&BigUint::from_bytes_be(&sb), &generator()).unwrap();
        let (bpub, bpar) = to_mont_bytes(&server_pt);
        assert_eq!(bpub.to_vec(), hx("server_pub_x_hex"));
        assert_eq!(bpar, s["server_pub_parity"].as_u64().unwrap() as u8);

        let mut challenge = bpub.to_vec();
        challenge.push(bpar);
        challenge.extend_from_slice(&hx("salt_hex"));
        let proof = client.compute_proof("admin", "interop-test", &challenge).unwrap();
        assert_eq!(proof.client_cc.to_vec(), hx("client_cc_hex"));
        assert_eq!(proof.expected_server_cc.to_vec(), hx("server_cc_hex"));
        assert_eq!(proof.keys.tx_aes.to_vec(), hx("client_tx_aes_hex"));
        assert_eq!(proof.keys.tx_hmac, hx("client_tx_hmac_hex"));
        assert_eq!(proof.keys.rx_aes.to_vec(), hx("client_rx_aes_hex"));
        assert_eq!(proof.keys.rx_hmac, hx("client_rx_hmac_hex"));
    }

    #[test]
    fn encrypted_record_vector_roundtrip_and_tamper_check() {
        let v = vectors();
        let r = &v["encrypted_m2_record"];
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&hexutil::decode(r["iv_hex"].as_str().unwrap()).unwrap());
        let padded = hexutil::decode(r["padded_plaintext_hex"].as_str().unwrap()).unwrap();
        let s = &v["srp5_deterministic"];
        let tx_aes: [u8; 16] = hexutil::decode(s["client_tx_aes_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        let ct = cbc_encrypt_blocks(&tx_aes, &iv, &padded);
        assert_eq!(hexutil::encode(&ct), r["ciphertext_hex"].as_str().unwrap());

        let rec = hexutil::decode(r["enc_record_hex"].as_str().unwrap()).unwrap();
        let keys = SessionKeys {
            tx_aes,
            tx_hmac: hexutil::decode(s["client_tx_hmac_hex"].as_str().unwrap()).unwrap(),
            rx_aes: tx_aes,
            rx_hmac: hexutil::decode(s["client_tx_hmac_hex"].as_str().unwrap()).unwrap(),
        };
        let opened = open_record(&rec, &keys).unwrap();
        assert_eq!(opened, hexutil::decode(r["plaintext_m2_hex"].as_str().unwrap()).unwrap());

        let mut bad = rec.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open_record(&bad, &keys).is_err());
    }
}
