use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio_tungstenite::connect_async;
use tungstenite::{
    Message,
    client::IntoClientRequest,
};
#[tokio::main]
async fn main() {
    let info = serde_json::json!({
        "token":"8aea59d7-861f-43d1-a58b-ee91b369eab7",
        "aes_key":"c4ca4238a0b923820dcc509a6f75849b",
        "device_id":"windows 123",
        "version":"0.1.0"
    })
    .to_string();
    let post_data =json!({
        "type":2,
        "data":info
    }).to_string();
    let pub_key = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwxXo4YOdcuunAr2MnAz0
ijavTWRP8uwUlIuIoqdUGFjl2CtTAhVkEavXVSWcJwlfpIG2llXCP4o+sUOA9J74
SVI/UtdR0U+6qwkFYEM3wRboFiIlgcc6623Wj+AmqhBtzlpByxSTfY+rIFCjRJ7Y
uPrgFW2a5HASNFIZGSxVvUISss9aP7/ptnbE/JkKF1qfYRCXamuCrSAMigIBi/5s
ejeYNpDBWnAOi2vgWwNGD1kSC71hDhRRlKknCQ6l06r+jtIlk0KKYckIRIH92BoX
VUOnMJbToKBoeKaVbbivzg4/GLoLZn8hxLtIICyqIjjO3Mz2qt8/Mp2Y6MZoKhUZ
NQIDAQAB
-----END PUBLIC KEY-----";
    let encryptor = cipher_util::RsaEncryptor::new(pub_key.as_bytes().to_vec()).unwrap();
    let request = "ws://127.0.0.1:5800/signal?client_code=c9cfa900-d65b-4618-9dab-128142f15765"
        .into_client_request()
        .unwrap();
    let (mut stream, _response) = connect_async(request).await.unwrap();
    stream
        .send(Message::binary(encryptor.encrypt(post_data.as_bytes()).unwrap()))
        .await
        .unwrap();
    let res = stream.next().await.unwrap().unwrap();
    let mut key = [0u8; 32];
    key.copy_from_slice(b"c4ca4238a0b923820dcc509a6f75849b");
    let aes_util = cipher_util::ring_aes_gcm_cipher::AesGcmCipher::new_256(key);
    let mut word_text:BytesMut = res.into_data().into();
    aes_util.decrypt_bytes(& mut word_text).unwrap();
    println!("{}", String::from_utf8_lossy(&word_text));
}
