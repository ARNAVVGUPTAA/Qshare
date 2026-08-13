use libaes::Cipher;
fn main() {
    let key = [1u8; 32];
    let mut cipher = Cipher::new_256(&key);
    cipher.set_auto_padding(true);
    let iv = [0u8; 16];
    let encrypted = cipher.cbc_encrypt(&iv, &[1, 2, 3]);
    println!("encrypted length: {}", encrypted.len());
}
