use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use blowfish::Blowfish;
use des::Des;
use rc4::{Key, Rc4};

pub fn legacy_des_block(block: &mut [u8; 8], key: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let cipher = Des::new_from_slice(key)?;
    cipher.encrypt_block(block.into());
    Ok(())
}

pub fn rc4_stream(data: &mut [u8], key: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let mut rc4 = Rc4::new(Key::from_slice(key))?;
    rc4.apply_keystream(data);
    Ok(())
}

pub fn blowfish_block(block: &mut [u8; 8], key: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let cipher = Blowfish::new_from_slice(key)?;
    cipher.encrypt_block(block.into());
    Ok(())
}

pub fn encrypt_profile_blocks(data: &mut [u8], key: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let cipher = Aes128::new_from_slice(key)?;
    for chunk in data.chunks_mut(16) {
        cipher.encrypt_block(chunk.into());
    }
    Ok(())
}
