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
        "device_id":"windows 1234",
        "version":"0.1.0"
    })
    .to_string();
    let post_data =json!({
        "type":2,
        "data":info
    }).to_string();
    let pub_key = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0SBME1p+BWTLm+/AsTxR
2P/x8UGKdai9A3rjHzhrvW90EdHD+EkTyHuLBBmrMfMZQZ+6rs3fSvjSxi6fqGmf
jGR1K5/2r7DuArlASvu/IKhYRP2z5Rvungl/pwpjsl4+4FbUxRabm41Mc3M0GR1l
S+82qQOKarb5Jh2u5365Ti+pRv2QRiCfNi7MtT3DRX4Cr/NKqeZtJ8pFn/Ci9yYw
nlbXSrOoKrjm301o6FAKGgYpQm4rLTQ5AenfOxftuBuRRFPn/TS3ITUb/WkgLwm0
DaDAxXGoZoq1TX8HtgX3nG5yVEN45et3sFsT32MlcE0VKwsDFX0zoEtrbA0mim8F
qQIDAQAB
-----END PUBLIC KEY-----";
    let encryptor = cipher_util::RsaEncryptor::new(pub_key.as_bytes().to_vec()).unwrap();
    let request = "ws://127.0.0.1:5800/signal?client_code=4b978967-0bd9-43ec-b8d7-fad475143ec2"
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
    println!("reg:\n{}", String::from_utf8_lossy(&word_text));
    let pull_subnets = aes_util.encrypt_bytes(json!({
        "type":4,
        "data":"",
    }).to_string().as_bytes()).unwrap();
    stream.send(Message::binary(pull_subnets)).await.unwrap();
    let res = stream.next().await.unwrap().unwrap();
    let mut word_text:BytesMut = res.into_data().into();
    aes_util.decrypt_bytes(& mut word_text).unwrap();
    println!("pull subnets:\n{}", String::from_utf8_lossy(&word_text));
}
