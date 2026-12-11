use crate::Error;
use core::ops::Deref;
use cosmian_crypto_core::{
    CryptoBaseError, Secret, SymmetricKey,
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    reexport::{
        rand_core::CryptoRng,
        zeroize::{Zeroize, ZeroizeOnDrop},
    },
    traits::{KEM, SeedableKEM},
};
use ml_kem::{
    FromSeed, Kem, KeyExport, KeyInit,
    array::Array,
    kem::{Decapsulate, Encapsulate},
};

pub const KEY_LENGTH: usize = 32;

macro_rules! make_mlkem {
    ($base: ident, $ek: ident, $ek_len: literal, $dk: ident, $dk_len: literal, $enc: ident, $enc_len:literal) => {
        #[derive(Debug, PartialEq, Clone)]
        pub struct $ek(Box<<ml_kem::$base as Kem>::EncapsulationKey>);

        impl From<&$dk> for $ek {
            fn from(dk: &$dk) -> Self {
                Self(Box::new(dk.0.encapsulation_key().clone()))
            }
        }

        impl Serializable for $ek {
            type Error = CryptoBaseError;

            fn length(&self) -> usize {
                $ek_len
            }

            fn write(
                &self,
                ser: &mut Serializer,
            ) -> Result<usize, Self::Error> {
                let mut bytes = self.0.to_bytes();
                let n = ser.write_array(&bytes)?;
                bytes.zeroize();
                Ok(n)
            }

            fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
                let mut bytes = Array::from(de.read_array::<$ek_len>()?);
                let ek =
                    <<ml_kem::$base as Kem>::EncapsulationKey>::new(&bytes)
                        .map_err(|e| {
                            CryptoBaseError::GenericDeserializationError(
                                e.to_string(),
                            )
                        })?;
                bytes.zeroize();
                Ok(Self(Box::new(ek)))
            }
        }

        #[derive(Debug, Clone, PartialEq)]
        pub struct $dk(Box<<ml_kem::$base as Kem>::DecapsulationKey>);

        // DecapsulationKey implements ZeroizeOnDrop.
        impl ZeroizeOnDrop for $dk {}

        #[allow(dead_code)]
        impl $dk {
            pub fn ek(&self) -> $ek {
                $ek(Box::new(self.0.encapsulation_key().clone()))
            }
        }

        impl Serializable for $dk {
            type Error = CryptoBaseError;

            fn length(&self) -> usize {
                $dk_len
            }

            fn write(
                &self,
                ser: &mut Serializer,
            ) -> Result<usize, Self::Error> {
                let mut bytes = self.0.to_bytes();
                let n = ser.write_array(&bytes)?;
                bytes.zeroize();
                Ok(n)
            }

            fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
                let mut bytes = de.read_array::<$dk_len>()?;
                let dk = <<ml_kem::$base as Kem>::DecapsulationKey>::new(
                    Array::cast_from_core(&bytes),
                );
                bytes.zeroize();
                Ok(Self(Box::new(dk)))
            }
        }

        #[derive(Debug, PartialEq, Eq, Clone, Hash)]
        pub struct $enc(Box<Array<u8, <ml_kem::$base as Kem>::CiphertextSize>>);

        impl Deref for $enc {
            type Target = [u8];

            fn deref(&self) -> &Self::Target {
                self.0.as_slice()
            }
        }

        impl Serializable for $enc {
            type Error = CryptoBaseError;

            fn length(&self) -> usize {
                $enc_len
            }

            fn write(
                &self,
                ser: &mut Serializer,
            ) -> Result<usize, Self::Error> {
                ser.write_array(&self.0)
            }

            fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
                Ok(Self(Box::new(Array::<
                    u8,
                    <ml_kem::$base as Kem>::CiphertextSize,
                >::from(de.read_array::<$enc_len>()?))))
            }
        }

        #[derive(Debug, Copy, Clone)]
        pub struct $base;

        impl KEM<KEY_LENGTH> for $base {
            type EncapsulationKey = $ek;
            type DecapsulationKey = $dk;
            type Encapsulation = $enc;
            type Error = Error;

            fn keygen(
                rng: &mut impl CryptoRng,
            ) -> Result<
                (Self::DecapsulationKey, Self::EncapsulationKey),
                Self::Error,
            > {
                let (dk, ek) =
                    <ml_kem::$base as Kem>::generate_keypair_from_rng(rng);
                Ok(($dk(Box::new(dk)), $ek(Box::new(ek))))
            }

            fn enc(
                ek: &Self::EncapsulationKey,
                rng: &mut impl CryptoRng,
            ) -> Result<
                (SymmetricKey<KEY_LENGTH>, Self::Encapsulation),
                Self::Error,
            > {
                let (enc, mut ss) = ek.0.encapsulate_with_rng(rng);
                let ss = Secret::from_unprotected_bytes(ss.as_mut());
                Ok((ss.into(), $enc(Box::new(enc))))
            }

            fn dec(
                dk: &Self::DecapsulationKey,
                enc: &Self::Encapsulation,
            ) -> Result<SymmetricKey<KEY_LENGTH>, Self::Error> {
                let mut ss = dk.0.decapsulate(&enc.0);
                let ss = Secret::from_unprotected_bytes(ss.as_mut());
                Ok(ss.into())
            }
        }

        impl SeedableKEM<$dk_len, KEY_LENGTH> for $base {
            fn keygen_from_seed(
                seed: &Secret<$dk_len>,
            ) -> Result<
                (Self::DecapsulationKey, Self::EncapsulationKey),
                Self::Error,
            > {
                let (dk, ek) = {
                    <ml_kem::$base as FromSeed>::from_seed(
                        Array::cast_from_core(&**seed),
                    )
                };
                Ok(($dk(Box::new(dk)), $ek(Box::new(ek))))
            }
        }
    };
}

#[cfg(any(feature = "mlkem-512", feature = "generic-kem"))]
make_mlkem!(
    MlKem512,
    EncapsulationKey512,
    800,
    DecapsulationKey512,
    64,
    Encapsulation512,
    768
);

#[cfg(any(feature = "mlkem-768", feature = "generic-kem"))]
make_mlkem!(
    MlKem768,
    EncapsulationKey768,
    1184,
    DecapsulationKey768,
    64,
    Encapsulation768,
    1088
);

#[cfg(test)]
mod tests {
    use super::*;
    use cosmian_crypto_core::{CsRng, bytes_ser_de::test_serialization};

    macro_rules! test_mlkem {
        ($base:ident, $test_name:ident) => {
            #[test]
            fn $test_name() {
                let mut rng = CsRng::from_entropy().unwrap();
                let (dk, ek) = $base::keygen(&mut rng).unwrap();
                test_serialization(&dk).unwrap();
                test_serialization(&ek).unwrap();
                let (ss1, enc) = $base::enc(&ek, &mut rng).unwrap();
                test_serialization(&enc).unwrap();
                let ss2 = $base::dec(&dk, &enc).unwrap();
                assert_eq!(ss1, ss2);
            }
        };
    }

    #[cfg(any(feature = "mlkem-512", feature = "generic-kem"))]
    test_mlkem!(MlKem512, test_mlkem512);
    #[cfg(any(feature = "mlkem-768", feature = "generic-kem"))]
    test_mlkem!(MlKem768, test_mlkem768);
}
