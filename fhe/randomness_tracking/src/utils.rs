#![allow(unused_imports)]
use tfhe::core_crypto::algorithms::slice_algorithms::*;
use tfhe::core_crypto::algorithms::*;
use tfhe::core_crypto::commons::ciphertext_modulus::CiphertextModulusKind;
use tfhe::core_crypto::commons::generators::{EncryptionRandomGenerator, SecretRandomGenerator};
#[cfg(feature = "zk-pok")]
use tfhe::core_crypto::commons::math::random::BoundedDistribution;
use tfhe::core_crypto::commons::math::random::{
    DefaultRandomGenerator, Distribution, RandomGenerable, RandomGenerator, Uniform, UniformBinary,
};
use tfhe::core_crypto::commons::parameters::*;
use tfhe::core_crypto::commons::traits::*;
use tfhe::core_crypto::entities::*;
use rayon::prelude::*;
use pulp::Scalar;

use tfhe::core_crypto::commons::math::decomposition::{
    DecompositionLevel, DecompositionTerm, DecompositionTermNonNative, SignedDecomposer,
};
use tfhe::core_crypto::algorithms::*;
use tfhe::core_crypto::algorithms::polynomial_algorithms::*;
use tfhe_fft::c64;
use tfhe::core_crypto::prelude::ComputationBuffers;
use tfhe::core_crypto::fft_impl::fft64::math::fft::{Fft, FftView};
use dyn_stack::{PodStack, SizeOverflow, StackReq};

use bincode::{serialize_into, deserialize_from};
use clap::{Arg, ArgAction, Command};
// use std::panic;
// use core::panic;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use tfhe::core_crypto::prelude::LweSecretKey;
use tfhe::shortint::{ClassicPBSParameters, EncryptionKeyChoice};
use tfhe::{generate_keys, set_server_key, ClientKey, FheUint8, ServerKey, Unversionize, Versionize};
use tfhe::{prelude::*, ConfigBuilder};
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use tfhe::safe_serialization::{safe_deserialize, safe_serialize};
use tfhe::named::Named;
// use csv::Reader;
use csv::ReaderBuilder;

const SERIALIZE_SIZE_LIMIT: u64 = 1_000_000_000;

// safe_save write to a path a value that implement the tfhe-rs safe serialization
fn safe_save<T: Serialize + Versionize + Named>(path: &String, value: &T) {
    let file = fs::File::create(path).unwrap();
    safe_serialize(value, file, SERIALIZE_SIZE_LIMIT).unwrap()
}

// safe_load read from a path a value that implement the tfhe-rs safe serialization
fn safe_load<T: DeserializeOwned + Unversionize + Named>(path: &String) -> T {
    let file = fs::File::open(path).unwrap();
    safe_deserialize(file, SERIALIZE_SIZE_LIMIT).unwrap()
}

pub fn write_keys(
    client_key_path: &String,
    server_key_path: &String,
    output_lwe_path: &String,
    ksk_mask_vector_path: &String,
    ksk_msg_vector_path: &String,
    server_pk_path: &String,
    client_key: Option<ClientKey>,
    server_key: Option<ServerKey>,
    lwe_secret_key: Option<LweSecretKey<Vec<u64>>>,
    ksk_mask_vector: Option<Vec<Vec<PublicKeyRandomVectors<u64>>>>,
    ksk_msg_vector: Option<Vec<PlaintextListOwned<u64>>>,
    server_pk: Option<LwePublicKeyOwned<u64>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(ck) = client_key {
        let mut serialized_client_key = Vec::new();
        bincode::serialize_into(&mut serialized_client_key, &ck)?;
        let path_client_key: &Path = Path::new(client_key_path);
        fs::write(path_client_key, serialized_client_key).unwrap();
    }

    if let Some(sk) = server_key {
        let mut serialized_server_key = Vec::new();
        bincode::serialize_into(&mut serialized_server_key, &sk)?;
        let path_server_key: &Path = Path::new(server_key_path);
        fs::write(path_server_key, serialized_server_key).unwrap();
    }

    if let Some(lwe_sk) = lwe_secret_key {
        let mut serialized_lwe_key = Vec::new();
        bincode::serialize_into(&mut serialized_lwe_key, &lwe_sk)?;
        let path_lwe_key: &Path = Path::new(output_lwe_path);
        fs::write(path_lwe_key, serialized_lwe_key).unwrap();
    }

    if let Some(ksk_mask_vec) = ksk_mask_vector {
        let mut serialized_ksk_mask_vector = Vec::new();
        bincode::serialize_into(&mut serialized_ksk_mask_vector, &ksk_mask_vec)?;
        let path_ksk_mask_vector: &Path = Path::new(ksk_mask_vector_path);
        fs::write(path_ksk_mask_vector, serialized_ksk_mask_vector).unwrap();
    }

    if let Some(msg_vec) = ksk_msg_vector {
        let mut serialized_ksk_msg_vector = Vec::new();
        bincode::serialize_into(&mut serialized_ksk_msg_vector, &msg_vec)?;
        let path_ksk_msg_vector: &Path = Path::new(ksk_msg_vector_path);
        fs::write(path_ksk_msg_vector, serialized_ksk_msg_vector).unwrap();
    }

    if let Some(spk) = server_pk {
        let mut serialized_server_pk = Vec::new();
        bincode::serialize_into(&mut serialized_server_pk, &spk)?;
        let path_server_pk: &Path = Path::new(server_pk_path);
        fs::write(path_server_pk, serialized_server_pk).unwrap();
    }

    Ok(())
}

pub fn load_client_key(client_path: &String) -> ClientKey {
    let path_key: &Path = Path::new(client_path);
    let serialized_key = fs::read(path_key).unwrap();
    let mut serialized_data = Cursor::new(serialized_key);
    let client_key: ClientKey = bincode::deserialize_from(&mut serialized_data).unwrap();
    client_key
}

pub fn load_server_key(server_path: &String) -> ServerKey {
    let path_key: &Path = Path::new(server_path);
    let serialized_key = fs::read(path_key).unwrap();
    let mut serialized_data = Cursor::new(serialized_key);
    let server_key: ServerKey = bincode::deserialize_from(&mut serialized_data).unwrap();
    server_key
}

pub fn load_ksk_mask_vector(ksk_mask_vector_path: &String) -> Vec<Vec<PublicKeyRandomVectors<u64>>> {
    let path_key: &Path = Path::new(ksk_mask_vector_path);
    let serialized_key = fs::read(path_key).unwrap();
    let mut serialized_data = Cursor::new(serialized_key);
    let ksk_mask_vector: Vec<Vec<PublicKeyRandomVectors<u64>>> = bincode::deserialize_from(&mut serialized_data).unwrap();
    ksk_mask_vector
}

pub fn load_ksk_msg_vector(ksk_msg_vector_path: &String) -> Vec<PlaintextListOwned<u64>> {
    let path_key: &Path = Path::new(ksk_msg_vector_path);
    let serialized_key = fs::read(path_key).unwrap();
    let mut serialized_data = Cursor::new(serialized_key);
    let ksk_msg_vector: Vec<PlaintextListOwned<u64>> = bincode::deserialize_from(&mut serialized_data).unwrap();
    ksk_msg_vector
}

pub fn load_server_pk(server_pk_path: &String) -> LwePublicKeyOwned<u64> {
    let path_key: &Path = Path::new(server_pk_path);
    let serialized_key = fs::read(path_key).unwrap();
    let mut serialized_data = Cursor::new(serialized_key);
    let server_pk: LwePublicKeyOwned<u64> = bincode::deserialize_from(&mut serialized_data).unwrap();
    server_pk
}

pub fn serialize_fheuint8(fheuint: FheUint8, ciphertext_path: &String) {
    let mut serialized_ct = Vec::new();
    bincode::serialize_into(&mut serialized_ct, &fheuint).unwrap();
    let path_ct: &Path = Path::new(ciphertext_path);
    fs::write(path_ct, serialized_ct).unwrap();
}

pub fn deserialize_fheuint8(path: &String) -> FheUint8 {
    // let path_fheuint: &Path = Path::new(path);
    // let serialized_fheuint = fs::read(path_fheuint).unwrap();
    // let mut serialized_data = Cursor::new(serialized_fheuint);
    // bincode::deserialize_from(&mut serialized_data).unwrap()
    safe_load(path)
}


pub fn serialize_lwe_ciphertext<
    Scalar, 
    // C,
    // OutputCont, 
    // NoiseDistribution,
> (
    // lwe_ciphertext: &LweCiphertext<OutputCont>, 
    lwe_ciphertext: &LweCiphertext<Vec<Scalar>>, 
    // lwe_ciphertext: &LweCiphertext<C>, 
    ciphertext_path: &String
) where 
    // Scalar: Encryptable<Uniform, NoiseDistribution> + Serialize,
    Scalar: UnsignedInteger + Serialize,
    // NoiseDistribution: Distribution,
    // OutputCont: Container<Element = Scalar>,
{
    let mut serialized_ct = Vec::new();
    // serialized_ct = lwe_ciphertext.as_ref().to_vec();
    bincode::serialize_into(&mut serialized_ct, &lwe_ciphertext).unwrap();
    let path_ct: &Path = Path::new(ciphertext_path);
    fs::write(path_ct, serialized_ct).unwrap();
}

pub fn deserialize_lwe_ciphertext< 
    // 'a, 
    Scalar, 
    // Cont,
> (
    path: &String
// ) 
) -> LweCiphertext<Vec<Scalar>> 
// ) -> &LweCiphertext<Cont> 
where 
    // Cont: Container<Element = Scalar>
    Scalar: UnsignedInteger + DeserializeOwned,
    // Scalar: UnsignedInteger + Deserialize,
    // Scalar: UnsignedInteger + for<'a> Deserialize<'a>,
    // for<'a> Scalar: UnsignedInteger + Deserialize<'a>,
    // Scalar: UnsignedInteger + Deserialize<'a>,
{
    let path_lwe_ciphertext: &Path = Path::new(path);
    let serialized_lwe_ciphertext = fs::read(path_lwe_ciphertext).unwrap();
    let mut serialized_data = Cursor::new(serialized_lwe_ciphertext);
    // println!("serialized_data: {:?}", serialized_data);
    let ct : LweCiphertext<Vec<Scalar>> = bincode::deserialize_from(&mut serialized_data).unwrap();
    ct
}

// pub fn load_lwe_sk(lwe_sk_path: &String) -> LweSecretKey<Vec<u64>> {
//     let path_sk: &Path = Path::new(lwe_sk_path);
//     let serialized_sk = fs::read(path_sk).unwrap();
//     let mut serialized_data = Cursor::new(serialized_sk);
//     bincode::deserialize_from(&mut serialized_data).unwrap()
// }

// pub fn load_lwe_sk(lwe_sk_path: &String) -> LweSecretKey<Vec<u64>> {
//     let path_sk: &Path = Path::new(lwe_sk_path);
//     let serialized_sk = fs::read(path_sk).unwrap();
//     let mut serialized_data = Cursor::new(serialized_sk);
//     bincode::deserialize_from(&mut serialized_data).unwrap()
// }

pub fn save_lwe_sk(lwe_sk: LweSecretKey<Vec<u64>>, path: &String) {
    let file = fs::File::create(path).unwrap();
    safe_serialize(&lwe_sk, file, SERIALIZE_SIZE_LIMIT).unwrap()
}

pub fn load_lwe_sk(path: &String) -> LweSecretKey<Vec<u64>> {
    let file = fs::File::open(path).unwrap();
    safe_deserialize(file, SERIALIZE_SIZE_LIMIT).unwrap()
}

pub fn read_csv_into_u64_vector(file_path: &str) -> Result<Vec<u64>, Box<dyn std::error::Error>> {

    let path = Path::new(file_path);
    if !path.exists() {
        return Err(format!("File '{}' does not exist", file_path).into());
    }

    // Open the CSV file
    let mut reader = ReaderBuilder::new()
        .has_headers(false) // If your CSV does not have headers, set this to false
        .from_path(file_path)?;

    // Create a vector to hold the u64 values
    let mut result = Vec::new();

    // Iterate over each record and push it into the vector
    for result_record in reader.records() {
        let record = result_record?;

        // Assuming each row contains a single entry (field) that is convertible to u64
        if let Some(field) = record.get(0) {
            match field.parse::<u64>() {
                Ok(value) => result.push(value),
                Err(e) => eprintln!("Error parsing value {}: {}", field, e),
            }
        }
    }

    Ok(result)
}







