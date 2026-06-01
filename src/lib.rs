use wasm_bindgen::prelude::*;
use des::Des;

use des::cipher::block_padding::Pkcs7;
use des::cipher::{BlockModeEncrypt, BlockModeDecrypt, KeyInit, KeyIvInit, StreamCipher};

// Modos de bloque clásicos
type CbcEnc = cbc::Encryptor<Des>;
type CbcDec = cbc::Decryptor<Des>;
type EcbEnc = ecb::Encryptor<Des>;
type EcbDec = ecb::Decryptor<Des>;

// CFB
type CfbEnc = cfb_mode::Encryptor<Des>;
type CfbDec = cfb_mode::Decryptor<Des>;

// OFB y CTR
type Ofb = ofb::Ofb<Des>;
type Ctr = ctr::Ctr64BE<Des>;

#[wasm_bindgen]
pub fn procesar_imagen(
    datos: &[u8],
    llave_str: &str,
    iv_str: &str,
    modo: &str,
    es_cifrado: bool,
) -> Result<Vec<u8>, JsValue> {
    
    if datos.len() < 54 {
        return Err(JsValue::from_str("El archivo es demasiado pequeño para ser un BMP."));
    }

    let mut offset_bytes = [0u8; 4];
    offset_bytes.copy_from_slice(&datos[10..14]);
    let pixel_offset = u32::from_le_bytes(offset_bytes) as usize;

    if pixel_offset >= datos.len() {
        return Err(JsValue::from_str("Offset de BMP inválido."));
    }

    let (encabezado, pixeles) = datos.split_at(pixel_offset);

    // Preparar Llave y Vector de Inicialización (Obligatorio 8 bytes para DES)
    let mut key = [0u8; 8];
    let mut iv = [0u8; 8];
    
    for (i, b) in llave_str.as_bytes().iter().enumerate().take(8) {
        key[i] = *b;
    }
    for (i, b) in iv_str.as_bytes().iter().enumerate().take(8) {
        iv[i] = *b;
    }

    let mut pixeles_procesados = pixeles.to_vec();

    // Procesar según el modo
    match (modo, es_cifrado) {
        // --- ECB --- (Usa KeyInit, BlockModeEncrypt/Decrypt)
        ("ECB", true) => {
            pixeles_procesados = EcbEnc::new(&key.into())
                .encrypt_padded_vec::<Pkcs7>(&pixeles_procesados);
        }
        ("ECB", false) => {
            pixeles_procesados = EcbDec::new(&key.into())
                .decrypt_padded_vec::<Pkcs7>(&pixeles_procesados)
                .map_err(|_| JsValue::from_str("Error de descifrado ECB (Padding o clave errónea)"))?;
        }
        
        // --- CBC --- (Usa KeyIvInit, BlockModeEncrypt/Decrypt)
        ("CBC", true) => {
            pixeles_procesados = CbcEnc::new(&key.into(), &iv.into())
                .encrypt_padded_vec::<Pkcs7>(&pixeles_procesados);
        }
        ("CBC", false) => {
            pixeles_procesados = CbcDec::new(&key.into(), &iv.into())
                .decrypt_padded_vec::<Pkcs7>(&pixeles_procesados)
                .map_err(|_| JsValue::from_str("Error de descifrado CBC (Padding o clave errónea)"))?;
        }

        // --- CFB --- (En cfb-mode v0.9 los métodos correctos son .encrypt y .decrypt)
        ("CFB", true) => {
            CfbEnc::new(&key.into(), &iv.into()).encrypt(&mut pixeles_procesados);
        }
        ("CFB", false) => {
            CfbDec::new(&key.into(), &iv.into()).decrypt(&mut pixeles_procesados);
        }

        // --- OFB --- (Usa KeyIvInit + StreamCipher trait)
        ("OFB", _) => {
            let mut cipher = Ofb::new(&key.into(), &iv.into());
            cipher.apply_keystream(&mut pixeles_procesados);
        }
        
        // --- CTR --- (Usa KeyIvInit + StreamCipher trait)
        ("CTR", _) => {
            let mut cipher = Ctr::new(&key.into(), &iv.into());
            cipher.apply_keystream(&mut pixeles_procesados);
        }
        _ => return Err(JsValue::from_str("Modo no soportado.")),
    }

    // Reconstruir el archivo BMP
    let mut archivo_final = Vec::with_capacity(encabezado.len() + pixeles_procesados.len());
    archivo_final.extend_from_slice(encabezado);
    archivo_final.extend_from_slice(&pixeles_procesados);

    Ok(archivo_final)
}