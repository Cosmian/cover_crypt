use crate::{
    Error,
    abe::{
        AccessPolicy, Covercrypt, MasterPublicKey, UserSecretKey,
        core::{SHARED_SECRET_LENGTH, XEnc},
        traits::KemAc,
    },
};
use cosmian_crypto_core::{
    Aes256Gcm, Nonce, Sampling, Secret, SymmetricKey, kdf256,
    reexport::rand_core::CryptoRng, traits::AEAD,
};
use zeroize::Zeroizing;

/// Encrypted header holding a `Covercrypt` encapsulation of a 256-byte secret, and metadata
/// encrypted under the scheme AES256Gcm using a key derived from the encapsulated secret.
#[derive(Debug, PartialEq)]
pub struct EncryptedHeader {
    encapsulation: XEnc,
    encrypted_metadata: Option<Vec<u8>>,
}

impl EncryptedHeader {
    /// Generates a new encrypted header for a random secret and the given metadata.
    /// Returns the encrypted header along with the secret.
    pub fn generate(
        rng: &mut impl CryptoRng,
        mpk: &MasterPublicKey,
        ap: &AccessPolicy,
        metadata: Option<&[u8]>,
        authentication_data: &[u8],
    ) -> Result<(Secret<SHARED_SECRET_LENGTH>, Self), Error> {
        let (seed, encapsulation) = Covercrypt::encaps(rng, mpk, ap)?;

        let encrypted_metadata = metadata
            .map(|bytes| {
                let mut key = SymmetricKey::default();
                kdf256!(&mut *key, &*seed, &[0]);
                let nonce = Nonce::random(rng);
                Aes256Gcm::encrypt(&key, bytes, &nonce, authentication_data)
                    .map_err(Error::CryptoCoreError)
            })
            .transpose()?;

        let mut secret = Secret::default();
        kdf256!(&mut *secret, &*seed, &[1u8]);

        Ok((
            secret,
            Self {
                encapsulation,
                encrypted_metadata,
            },
        ))
    }

    /// Decrypts the header with the given user secret key.
    pub fn decrypt(
        &self,
        rng: &mut impl CryptoRng,
        usk: &UserSecretKey,
        authentication_data: &[u8],
    ) -> Result<Option<CleartextHeader>, Error> {
        Covercrypt::decaps(rng, usk, &self.encapsulation)?
            .map(|seed| {
                let metadata = self
                    .encrypted_metadata
                    .as_ref()
                    .map(|ctx| {
                        let mut key = SymmetricKey::default();
                        kdf256!(&mut *key, &*seed, &[0]);
                        Aes256Gcm::decrypt(&key, ctx, authentication_data)
                    })
                    .transpose()?;

                let mut secret = Secret::<SHARED_SECRET_LENGTH>::default();
                kdf256!(&mut *secret, &*seed, &[1u8]);

                Ok(CleartextHeader { secret, metadata })
            })
            .transpose()
    }
}

/// Structure containing all data encrypted in an `EncryptedHeader`.
#[derive(Debug, PartialEq, Eq)]
pub struct CleartextHeader {
    secret: Secret<SHARED_SECRET_LENGTH>,
    metadata: Option<Zeroizing<Vec<u8>>>,
}

impl CleartextHeader {
    pub fn secret(&self) -> &Secret<SHARED_SECRET_LENGTH> {
        &self.secret
    }

    pub fn metadata(&self) -> Option<&[u8]> {
        self.metadata.as_ref().map(|bytes| bytes.as_slice())
    }
}

mod serialization {
    use super::*;
    use cosmian_crypto_core::bytes_ser_de::{
        Deserializer, Serializable, Serializer,
    };

    impl Serializable for EncryptedHeader {
        type Error = Error;

        fn length(&self) -> usize {
            self.encapsulation.length() + self.encrypted_metadata.length()
        }

        fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
            Ok(self.encapsulation.write(ser)?
                + self.encrypted_metadata.write(ser)?)
        }

        fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
            Ok(Self {
                encapsulation: de.read()?,
                encrypted_metadata: de.read()?,
            })
        }
    }

    impl Serializable for CleartextHeader {
        type Error = Error;

        fn length(&self) -> usize {
            self.secret.length() + self.metadata.length()
        }

        fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
            Ok(self.secret.write(ser)? + self.metadata.write(ser)?)
        }

        fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
            Ok(Self {
                secret: de.read()?,
                metadata: de.read()?,
            })
        }
    }

    #[test]
    fn test_ser() {
        use crate::test_utils::cc_keygen;
        use cosmian_crypto_core::{CsRng, bytes_ser_de::test_serialization};

        let mut rng = CsRng::from_entropy().unwrap();
        let (mut msk, mpk) = cc_keygen(&mut rng, false).unwrap();

        let usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("(DPT::MKG || DPT::FIN) && SEC::TOP").unwrap(),
        )
        .unwrap();

        //
        // Simple ciphertext.
        //

        let test_encrypted_header = |ap, metadata, authentication_data| {
            let mut rng = CsRng::from_entropy().unwrap();
            let (secret, encrypted_header) = EncryptedHeader::generate(
                &mut rng,
                &mpk,
                &ap,
                metadata,
                authentication_data,
            )
            .unwrap();
            test_serialization(&encrypted_header)
                .expect("failed serialization test for the encrypted header");
            let decrypted_header = encrypted_header
                .decrypt(&mut rng, &usk, authentication_data)
                .unwrap();
            let decrypted_header = decrypted_header.unwrap();
            test_serialization(&decrypted_header)
                .expect("failed serialization test for the cleartext header");
            assert_eq!(
                secret, decrypted_header.secret,
                "failed secret equality test"
            );
            assert_eq!(
                metadata,
                decrypted_header.metadata(),
                "failed metadata equality test"
            );
        };

        test_encrypted_header(
            AccessPolicy::parse("DPT::MKG").unwrap(),
            None,
            b"",
        );
        test_encrypted_header(
            AccessPolicy::parse("DPT::MKG").unwrap(),
            Some("metadata".as_bytes()),
            b"",
        );
        test_encrypted_header(
            AccessPolicy::parse("DPT::MKG").unwrap(),
            Some("metadata".as_bytes()),
            b"authentication data",
        );
        test_encrypted_header(
            AccessPolicy::parse("DPT::MKG").unwrap(),
            None,
            b"authentication data",
        );
    }
}
