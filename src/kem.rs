#![allow(clippy::type_complexity)]
use crate::{
    AccessPolicy, AccessStructure, Covercrypt, Error, MasterSecretKey,
    PublicKey, UserSecretKey, XEnc,
    providers::kem::mlkem::{MlKem512, MlKem768},
    traits::KemAc,
};
use cosmian_crypto_core::{
    CryptoBaseError,
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    reexport::rand_core::CryptoRngCore,
    traits::{KEM, cyclic_group_to_kem::GenericKem},
};
use cosmian_openssl_provider::{hash::Sha256, kem::MonadicKEM, p256::P256};
use cosmian_rust_curve25519_provider::R25519;
use zeroize::Zeroizing;

// In order to enforce type safety, KEM objects must be tagged by the concrete
// KEM used.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreQuantumKemTag {
    P256,
    R25519,
}

impl Serializable for PreQuantumKemTag {
    type Error = CryptoBaseError;

    fn length(&self) -> usize {
        1
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        match self {
            Self::P256 => ser.write(&1_u64),
            Self::R25519 => ser.write(&2_u64),
        }
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        match de.read::<u64>()? {
            1 => Ok(Self::P256),
            2 => Ok(Self::R25519),
            n => Err(CryptoBaseError::GenericDeserializationError(format!(
                "{n} is not a valid pre-quantum-KEM tag"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostQuantumKemTag {
    MlKem512,
    MlKem768,
}

impl Serializable for PostQuantumKemTag {
    type Error = CryptoBaseError;

    fn length(&self) -> usize {
        1
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        match self {
            Self::MlKem512 => ser.write(&1_u64),
            Self::MlKem768 => ser.write(&2_u64),
        }
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        match de.read::<u64>()? {
            1 => Ok(Self::MlKem512),
            2 => Ok(Self::MlKem768),
            n => Err(CryptoBaseError::GenericDeserializationError(format!(
                "{n} is not a valid post-quantum-KEM tag"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KemTag {
    PreQuantum(PreQuantumKemTag),
    PostQuantum(PostQuantumKemTag),
    Hybridized(PreQuantumKemTag, PostQuantumKemTag),
    Abe,
}

impl Serializable for KemTag {
    type Error = CryptoBaseError;

    fn length(&self) -> usize {
        match self {
            Self::PreQuantum(_) | Self::PostQuantum(_) => 2,
            Self::Hybridized(_, _) => 3,
            Self::Abe => 1,
        }
    }

    fn write(
        &self,
        ser: &mut cosmian_crypto_core::bytes_ser_de::Serializer,
    ) -> Result<usize, Self::Error> {
        match self {
            Self::PreQuantum(tag) => Ok(ser.write(&1_u64)? + ser.write(tag)?),
            Self::PostQuantum(tag) => Ok(ser.write(&2_u64)? + ser.write(tag)?),
            Self::Hybridized(tag1, tag2) => {
                Ok(ser.write(&3_u64)? + ser.write(tag1)? + ser.write(tag2)?)
            }
            Self::Abe => Ok(ser.write(&4_u64)?),
        }
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        match de.read::<usize>()? {
            1 => de.read::<PreQuantumKemTag>().map(Self::PreQuantum),
            2 => de.read::<PostQuantumKemTag>().map(Self::PostQuantum),
            3 => de
                .read::<(PreQuantumKemTag, PostQuantumKemTag)>()
                .map(|(tag1, tag2)| Self::Hybridized(tag1, tag2)),
            4 => Ok(Self::Abe),
            n => Err(CryptoBaseError::GenericDeserializationError(format!(
                "{n} is not a valid KEM tag"
            ))),
        }
    }
}

// In order to avoid defining one enumeration type per KEM object with one
// variant per concrete KEM option, this module uses dynamic typing on the
// concrete key and encapsulation types by to consuming and returning byte
// strings. Serialization can be used once the concrete KEM is chosen to
// retrieve the typed objects.
//
// The following functions implement this logic: they are parametric on a KEM
// type -- and thus need to be called once the concrete KEM implementation is
// known, and perform both the KEM operation and serialization/deserialization
// of the key and encapsulation objects.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurableKemDk(KemTag, Zeroizing<Vec<u8>>);

impl ConfigurableKemDk {
    pub fn new(tag: KemTag, bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        // Check whether the given bytes are a valid serialization of the
        // decapsulation key of the tagged KEM.
        match tag {
            KemTag::PreQuantum(PreQuantumKemTag::P256) => {
                <P256Kem as KEM<{ P256Kem::KEY_LENGTH }>>::DecapsulationKey::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::PreQuantum(PreQuantumKemTag::R25519) => {
                <R25519Kem as KEM<{ R25519Kem::KEY_LENGTH }>>::DecapsulationKey::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem512) => {
                <MlKem512 as KEM<{ MlKem512::KEY_LENGTH }>>::DecapsulationKey::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem768) => {
                <MlKem768 as KEM<{ MlKem768::KEY_LENGTH }>>::DecapsulationKey::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::P256, PostQuantumKemTag::MlKem512) => {
                <KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem512> as KEM<
                    { P256Kem::KEY_LENGTH },
                >>::DecapsulationKey::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::P256, PostQuantumKemTag::MlKem768) => {
                <KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem768> as KEM<
                    { P256Kem::KEY_LENGTH },
                >>::DecapsulationKey::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::R25519, PostQuantumKemTag::MlKem512) => {
                <KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem512> as KEM<
                    { R25519Kem::KEY_LENGTH },
                >>::DecapsulationKey::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::R25519, PostQuantumKemTag::MlKem768) => {
                <KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem768> as KEM<
                    { R25519Kem::KEY_LENGTH },
                >>::DecapsulationKey::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Abe => {
                // For Covercrypt, the bytes can either be a valid MSK or USK.
                MasterSecretKey::deserialize(&bytes)
                    .map_or_else(
                        |_| UserSecretKey::deserialize(&bytes).map(|_| ()),
                        |_| Ok(()),
                    )
                    .map_err(|e| CryptoBaseError::GenericDeserializationError(e.to_string()))
            }
        }
        .map_err(|_| {
            Error::KeyError(format!(
                "failed to construct a configurable-KEM decapsulation key: \
                 the given bytes are not a valid decapsulation key for the KEM with tag: {tag:?}"
            ))
        })?;

        Ok(Self(tag, bytes))
    }

    pub fn get_tag(&self) -> KemTag {
        self.0
    }

    pub fn get_bytes(&self) -> &Zeroizing<Vec<u8>> {
        &self.1
    }
}

impl Serializable for ConfigurableKemDk {
    type Error = CryptoBaseError;

    fn length(&self) -> usize {
        self.0.length() + self.1.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(ser.write(&self.0)? + ser.write(&self.1)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self(de.read()?, de.read()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurableKemEk(KemTag, Zeroizing<Vec<u8>>);

impl ConfigurableKemEk {
    pub fn new(tag: KemTag, bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        // Check whether the given bytes are a valid serialization of the
        // encapsulation key of the tagged KEM.
        match tag {
            KemTag::PreQuantum(PreQuantumKemTag::P256) => {
                <P256Kem as KEM<{ P256Kem::KEY_LENGTH }>>::EncapsulationKey::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::PreQuantum(PreQuantumKemTag::R25519) => {
                <R25519Kem as KEM<{ R25519Kem::KEY_LENGTH }>>::EncapsulationKey::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem512) => {
                <MlKem512 as KEM<{ MlKem512::KEY_LENGTH }>>::EncapsulationKey::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem768) => {
                <MlKem768 as KEM<{ MlKem768::KEY_LENGTH }>>::EncapsulationKey::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::P256, PostQuantumKemTag::MlKem512) => {
                <KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem512> as KEM<
                    { P256Kem::KEY_LENGTH },
                >>::EncapsulationKey::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::P256, PostQuantumKemTag::MlKem768) => {
                <KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem768> as KEM<
                    { P256Kem::KEY_LENGTH },
                >>::EncapsulationKey::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::R25519, PostQuantumKemTag::MlKem512) => {
                <KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem512> as KEM<
                    { R25519Kem::KEY_LENGTH },
                >>::EncapsulationKey::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::R25519, PostQuantumKemTag::MlKem768) => {
                <KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem768> as KEM<
                    { R25519Kem::KEY_LENGTH },
                >>::EncapsulationKey::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Abe => PublicKey::deserialize(&bytes)
                .map(|_| ())
                .map_err(|e| CryptoBaseError::GenericDeserializationError(e.to_string())),
        }
        .map_err(|_| {
            Error::KeyError(format!(
                "failed to construct a configurable-KEM encapsulation key: \
                 the given bytes are not a valid encapsulation key for the KEM with tag: {tag:?}"
            ))
        })?;

        Ok(Self(tag, bytes))
    }

    pub fn get_tag(&self) -> KemTag {
        self.0
    }

    pub fn get_bytes(&self) -> &Zeroizing<Vec<u8>> {
        &self.1
    }
}

impl Serializable for ConfigurableKemEk {
    type Error = CryptoBaseError;

    fn length(&self) -> usize {
        self.0.length() + self.1.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(ser.write(&self.0)? + ser.write(&self.1)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self(de.read()?, de.read()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurableKemEnc(KemTag, Zeroizing<Vec<u8>>);

impl ConfigurableKemEnc {
    pub fn new(tag: KemTag, bytes: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        // Check whether the given bytes are a valid serialization of the
        // encapsulation of the tagged KEM.
        match tag {
            KemTag::PreQuantum(PreQuantumKemTag::P256) => {
                <P256Kem as KEM<{ P256Kem::KEY_LENGTH }>>::Encapsulation::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::PreQuantum(PreQuantumKemTag::R25519) => {
                <R25519Kem as KEM<{ R25519Kem::KEY_LENGTH }>>::Encapsulation::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem512) => {
                <MlKem512 as KEM<{ MlKem512::KEY_LENGTH }>>::Encapsulation::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem768) => {
                <MlKem768 as KEM<{ MlKem768::KEY_LENGTH }>>::Encapsulation::deserialize(&bytes)
                    .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::P256, PostQuantumKemTag::MlKem512) => {
                <KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem512> as KEM<
                    { P256Kem::KEY_LENGTH },
                >>::Encapsulation::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::P256, PostQuantumKemTag::MlKem768) => {
                <KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem768> as KEM<
                    { P256Kem::KEY_LENGTH },
                >>::Encapsulation::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::R25519, PostQuantumKemTag::MlKem512) => {
                <KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem512> as KEM<
                    { R25519Kem::KEY_LENGTH },
                >>::Encapsulation::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Hybridized(PreQuantumKemTag::R25519, PostQuantumKemTag::MlKem768) => {
                <KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem768> as KEM<
                    { R25519Kem::KEY_LENGTH },
                >>::Encapsulation::deserialize(&bytes)
                .map(|_| ())
            }
            KemTag::Abe => {
                // For Covercrypt, the bytes can either be a valid MSK or USK.
                XEnc::deserialize(&bytes)
                    .map(|_| ())
                    .map_err(|e| CryptoBaseError::GenericDeserializationError(e.to_string()))
            }
        }
        .map_err(|_| {
            Error::KeyError(format!(
                "failed to construct a configurable-KEM encapsulation: \
                 the given bytes are not a valid encapsulation for the KEM with tag: {tag:?}"
            ))
        })?;

        Ok(Self(tag, bytes))
    }

    pub fn get_tag(&self) -> KemTag {
        self.0
    }

    pub fn get_bytes(&self) -> &Zeroizing<Vec<u8>> {
        &self.1
    }
}

impl Serializable for ConfigurableKemEnc {
    type Error = CryptoBaseError;

    fn length(&self) -> usize {
        self.0.length() + self.1.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(ser.write(&self.0)? + ser.write(&self.1)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self(de.read()?, de.read()?))
    }
}

#[allow(clippy::type_complexity)]
fn generic_keygen<const KEY_LENGTH: usize, Kem: KEM<KEY_LENGTH>>(
    rng: &mut impl CryptoRngCore,
    tag: KemTag,
) -> Result<(ConfigurableKemDk, ConfigurableKemEk), Error>
where
    Kem::DecapsulationKey: Serializable,
{
    let (dk, ek) = Kem::keygen(rng).map_err(|e| Error::Kem(e.to_string()))?;
    Ok((
        ConfigurableKemDk(
            tag,
            dk.serialize().map_err(|e| {
                Error::ConversionFailed(format!(
                    "failed serializing the decapsulation key in configurable KEM: {e}"
                ))
            })?,
        ),
        ConfigurableKemEk(
            tag,
            ek.serialize().map_err(|e| {
                Error::ConversionFailed(format!(
                    "failed serializing the encapsulation key in configurable KEM: {e}"
                ))
            })?,
        ),
    ))
}

fn generic_enc<const KEY_LENGTH: usize, Kem: KEM<KEY_LENGTH>>(
    rng: &mut impl CryptoRngCore,
    ek: &ConfigurableKemEk,
) -> Result<(Zeroizing<Vec<u8>>, ConfigurableKemEnc), Error> {
    let tag = ek.get_tag();
    let ek =
        <Kem as KEM<KEY_LENGTH>>::EncapsulationKey::deserialize(ek.get_bytes()).map_err(|e| {
            Error::ConversionFailed(format!(
                "failed deserializing the encapsulation key in configurable KEM: {e}"
            ))
        })?;

    let (key, enc) = Kem::enc(&ek, rng).map_err(|e| {
        Error::Kem(format!("configurable-KEM encapsulation error: {e}"))
    })?;

    Ok((
        key.serialize()?,
        ConfigurableKemEnc(
            tag,
            enc.serialize().map_err(|e| {
                Error::ConversionFailed(format!(
                    "failed serializing the encapsulation in configurable KEM: {e}"
                ))
            })?,
        ),
    ))
}

fn generic_dec<const KEY_LENGTH: usize, Kem: KEM<KEY_LENGTH>>(
    dk: &ConfigurableKemDk,
    enc: &ConfigurableKemEnc,
) -> Result<Zeroizing<Vec<u8>>, Error>
where
    Kem::DecapsulationKey: Serializable,
{
    let tag = dk.get_tag();

    if tag != enc.get_tag() {
        return Err(Error::OperationNotPermitted(format!(
            "heterogeneous decapsulation-key and encapsulation tags: {tag:?} != {:?}",
            enc.get_tag()
        )));
    }

    let dk =
        <Kem as KEM<KEY_LENGTH>>::DecapsulationKey::deserialize(dk.get_bytes()).map_err(|e| {
            Error::ConversionFailed(format!(
                "failed deserializing the decapsulation key in configurable KEM: {e}"
            ))
        })?;

    let enc = <Kem as KEM<KEY_LENGTH>>::Encapsulation::deserialize(
        enc.get_bytes(),
    )
    .map_err(|e| {
        Error::ConversionFailed(format!(
            "failed deserializing the encapsulation in configurable KEM: {e}"
        ))
    })?;

    let key = Kem::dec(&dk, &enc).map_err(|e| {
        Error::Kem(format!("configurable-KEM decapsulation error: {e}"))
    })?;

    Ok(key.serialize()?)
}

// We can now implement a KEM-like interface for our configurable KEM which
// deserializes KEM objects as couple (tag, bytes), checks tag legality and
// compatibility across objects before the KEM operation with corresponding
// implementation, and finally serializes returned objects as (tag, bytes)
// couples.

type P256Kem = MonadicKEM<32, P256, Sha256>;
type R25519Kem = GenericKem<32, R25519, Sha256>;

// Even though lengths of the keys encapsulated by the two combined KEM schemes
// can vary, it is much simpler to enforce their equality, which is performed
// here by binding the three key lengths required by the KEM combiner to the
// same one.
type KemCombiner<const LENGTH: usize, Kem1, Kem2> =
    cosmian_crypto_core::traits::kem_combiner::KemCombiner<
        LENGTH,
        LENGTH,
        LENGTH,
        Kem1,
        Kem2,
        Sha256, // SHA256 from the OpenSSL provider.
    >;

pub struct ConfigurableKEM;

impl ConfigurableKEM {
    #[allow(clippy::too_many_arguments)]
    pub fn keygen(
        rng: &mut impl CryptoRngCore,
        tag: KemTag,
        access_structure: Option<AccessStructure>,
    ) -> Result<(ConfigurableKemDk, ConfigurableKemEk), Error> {
        match tag {
            KemTag::PreQuantum(PreQuantumKemTag::P256) => {
                generic_keygen::<{ P256Kem::KEY_LENGTH }, P256Kem>(rng, tag)
            }
            KemTag::PreQuantum(PreQuantumKemTag::R25519) => {
                generic_keygen::<{ R25519Kem::KEY_LENGTH }, R25519Kem>(rng, tag)
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem512) => {
                generic_keygen::<{ MlKem512::KEY_LENGTH }, MlKem512>(rng, tag)
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem768) => {
                generic_keygen::<{ MlKem768::KEY_LENGTH }, MlKem768>(rng, tag)
            }
            KemTag::Hybridized(
                PreQuantumKemTag::P256,
                PostQuantumKemTag::MlKem512,
            ) => generic_keygen::<
                { P256Kem::KEY_LENGTH },
                KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem512>,
            >(rng, tag),
            KemTag::Hybridized(
                PreQuantumKemTag::P256,
                PostQuantumKemTag::MlKem768,
            ) => generic_keygen::<
                { P256Kem::KEY_LENGTH },
                KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem768>,
            >(rng, tag),
            KemTag::Hybridized(
                PreQuantumKemTag::R25519,
                PostQuantumKemTag::MlKem512,
            ) => generic_keygen::<
                { R25519Kem::KEY_LENGTH },
                KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem512>,
            >(rng, tag),
            KemTag::Hybridized(
                PreQuantumKemTag::R25519,
                PostQuantumKemTag::MlKem768,
            ) => generic_keygen::<
                { R25519Kem::KEY_LENGTH },
                KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem768>,
            >(rng, tag),
            KemTag::Abe => {
                let access_structure = access_structure.ok_or_else(|| {
                    Error::OperationNotPermitted(
                        "cannot execute a Covercrypt key generation without an access structure"
                            .to_owned(),
                    )
                })?;
                let mut msk = Covercrypt::setup(rng)?;

                Covercrypt::edit_msk(&mut msk, {
                    |structure| {
                        *structure = access_structure;
                        Ok(())
                    }
                })?;

                let pk = Covercrypt::gen_pk(&msk, AccessPolicy::parse("*")?)?;

                Ok((
                    ConfigurableKemDk(tag, msk.serialize()?),
                    ConfigurableKemEk(tag, pk.serialize()?),
                ))
            }
        }
    }

    pub fn enc(
        rng: &mut impl CryptoRngCore,
        ek: &ConfigurableKemEk,
        access_policy: Option<&AccessPolicy>,
    ) -> Result<(Zeroizing<Vec<u8>>, ConfigurableKemEnc), Error> {
        match ek.get_tag() {
            KemTag::PreQuantum(PreQuantumKemTag::P256) => {
                generic_enc::<{ P256Kem::KEY_LENGTH }, P256Kem>(rng, ek)
            }
            KemTag::PreQuantum(PreQuantumKemTag::R25519) => {
                generic_enc::<{ R25519Kem::KEY_LENGTH }, R25519Kem>(rng, ek)
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem512) => {
                generic_enc::<{ MlKem512::KEY_LENGTH }, MlKem512>(rng, ek)
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem768) => {
                generic_enc::<{ MlKem768::KEY_LENGTH }, MlKem768>(rng, ek)
            }
            KemTag::Hybridized(
                PreQuantumKemTag::P256,
                PostQuantumKemTag::MlKem512,
            ) => generic_enc::<
                { P256Kem::KEY_LENGTH },
                KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem512>,
            >(rng, ek),
            KemTag::Hybridized(
                PreQuantumKemTag::P256,
                PostQuantumKemTag::MlKem768,
            ) => generic_enc::<
                { P256Kem::KEY_LENGTH },
                KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem768>,
            >(rng, ek),
            KemTag::Hybridized(
                PreQuantumKemTag::R25519,
                PostQuantumKemTag::MlKem512,
            ) => generic_enc::<
                { R25519Kem::KEY_LENGTH },
                KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem512>,
            >(rng, ek),
            KemTag::Hybridized(
                PreQuantumKemTag::R25519,
                PostQuantumKemTag::MlKem768,
            ) => generic_enc::<
                { R25519Kem::KEY_LENGTH },
                KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem768>,
            >(rng, ek),
            KemTag::Abe => {
                let ap = access_policy.ok_or_else(|| {
                    Error::OperationNotPermitted(
                        "cannot create a Covercrypt encapsulation without an access policy"
                            .to_owned(),
                    )
                })?;
                let tag = ek.get_tag();
                let pk = PublicKey::deserialize(ek.get_bytes())?;
                let (key, enc) = Covercrypt::encaps(rng, &pk, ap)?;
                Ok((
                    key.serialize()?,
                    ConfigurableKemEnc(tag, enc.serialize()?),
                ))
            }
        }
    }

    pub fn dec(
        rng: &mut impl CryptoRngCore,
        dk: &ConfigurableKemDk,
        enc: &ConfigurableKemEnc,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        match dk.get_tag() {
            KemTag::PreQuantum(PreQuantumKemTag::P256) => {
                generic_dec::<{ P256Kem::KEY_LENGTH }, P256Kem>(dk, enc)
            }
            KemTag::PreQuantum(PreQuantumKemTag::R25519) => {
                generic_dec::<{ R25519Kem::KEY_LENGTH }, R25519Kem>(dk, enc)
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem512) => {
                generic_dec::<{ MlKem512::KEY_LENGTH }, MlKem512>(dk, enc)
            }
            KemTag::PostQuantum(PostQuantumKemTag::MlKem768) => {
                generic_dec::<{ MlKem768::KEY_LENGTH }, MlKem768>(dk, enc)
            }
            KemTag::Hybridized(
                PreQuantumKemTag::P256,
                PostQuantumKemTag::MlKem512,
            ) => generic_dec::<
                { P256Kem::KEY_LENGTH },
                KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem512>,
            >(dk, enc),
            KemTag::Hybridized(
                PreQuantumKemTag::P256,
                PostQuantumKemTag::MlKem768,
            ) => generic_dec::<
                { P256Kem::KEY_LENGTH },
                KemCombiner<{ P256Kem::KEY_LENGTH }, P256Kem, MlKem768>,
            >(dk, enc),
            KemTag::Hybridized(
                PreQuantumKemTag::R25519,
                PostQuantumKemTag::MlKem512,
            ) => generic_dec::<
                { R25519Kem::KEY_LENGTH },
                KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem512>,
            >(dk, enc),
            KemTag::Hybridized(
                PreQuantumKemTag::R25519,
                PostQuantumKemTag::MlKem768,
            ) => generic_dec::<
                { R25519Kem::KEY_LENGTH },
                KemCombiner<{ R25519Kem::KEY_LENGTH }, R25519Kem, MlKem768>,
            >(dk, enc),
            KemTag::Abe => {
                if enc.get_tag() != KemTag::Abe {
                    return Err(Error::OperationNotPermitted(format!(
                        "heterogeneous decapsulation-key and encapsulation tags: {:?} != {:?}",
                        KemTag::Abe,
                        enc.get_tag(),
                    )));
                }

                let enc = XEnc::deserialize(enc.get_bytes()).map_err(|e| {
                    Error::ConversionFailed(format!(
                        "failed deserializing the CoverCrypt encapsulation in configurable KEM: {e}"
                    ))
                })?;

                let usk = UserSecretKey::deserialize(dk.get_bytes()).map_err(|e| {
                    Error::ConversionFailed(format!(
                        "failed deserializing the CoverCrypt encapsulation in configurable KEM: {e}"
                    ))
                })?;

                let key = Covercrypt::decaps(rng, &usk, &enc)?.ok_or_else(|| {
                    Error::OperationNotPermitted(
                        "cannot open Covercrypt encapsulation: incompatible access rights"
                            .to_owned(),
                    )
                })?;

                Ok(key.serialize()?)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gen_structure;
    use cosmian_crypto_core::{
        CsRng, bytes_ser_de::test_serialization,
        reexport::rand_core::SeedableRng,
    };

    #[test]
    fn test_tag_serialization() {
        // Exhaustively test serializations.
        test_serialization(&KemTag::PreQuantum(PreQuantumKemTag::P256))
            .unwrap();
        test_serialization(&KemTag::PreQuantum(PreQuantumKemTag::R25519))
            .unwrap();
        test_serialization(&KemTag::PostQuantum(PostQuantumKemTag::MlKem512))
            .unwrap();
        test_serialization(&KemTag::Hybridized(
            PreQuantumKemTag::P256,
            PostQuantumKemTag::MlKem512,
        ))
        .unwrap();
        test_serialization(&KemTag::Hybridized(
            PreQuantumKemTag::R25519,
            PostQuantumKemTag::MlKem512,
        ))
        .unwrap();
        test_serialization(&KemTag::Abe).unwrap();
    }

    #[test]
    fn test_configurable_kem() {
        let mut rng = CsRng::from_entropy();

        fn run_test(rng: &mut impl CryptoRngCore, tag: KemTag) {
            let (dk, ek) = ConfigurableKEM::keygen(rng, tag, None).unwrap();
            test_serialization(&dk).unwrap();
            test_serialization(&ek).unwrap();
            let (key, enc) = ConfigurableKEM::enc(rng, &ek, None).unwrap();
            test_serialization(&enc).unwrap();
            let key_ = ConfigurableKEM::dec(rng, &dk, &enc).unwrap();
            assert_eq!(key, key_);
        }

        run_test(&mut rng, KemTag::PreQuantum(PreQuantumKemTag::P256));

        run_test(&mut rng, KemTag::PreQuantum(PreQuantumKemTag::R25519));

        run_test(&mut rng, KemTag::PostQuantum(PostQuantumKemTag::MlKem512));

        run_test(&mut rng, KemTag::PostQuantum(PostQuantumKemTag::MlKem768));

        run_test(
            &mut rng,
            KemTag::Hybridized(
                PreQuantumKemTag::P256,
                PostQuantumKemTag::MlKem512,
            ),
        );

        run_test(
            &mut rng,
            KemTag::Hybridized(
                PreQuantumKemTag::P256,
                PostQuantumKemTag::MlKem768,
            ),
        );

        run_test(
            &mut rng,
            KemTag::Hybridized(
                PreQuantumKemTag::R25519,
                PostQuantumKemTag::MlKem512,
            ),
        );

        run_test(
            &mut rng,
            KemTag::Hybridized(
                PreQuantumKemTag::R25519,
                PostQuantumKemTag::MlKem768,
            ),
        );

        println!("testing CoverCrypt ABE...");
        let mut access_structure = AccessStructure::new();
        gen_structure(&mut access_structure, true).unwrap();
        let usk_access_policy = AccessPolicy::parse("DPT::MKG").unwrap();
        let enc_access_policy = AccessPolicy::parse("*").unwrap();

        let (msk, pk) = ConfigurableKEM::keygen(
            &mut rng,
            KemTag::Abe,
            Some(access_structure),
        )
        .unwrap();
        let tag = msk.get_tag();
        let mut msk = MasterSecretKey::deserialize(msk.get_bytes()).unwrap();
        let usk =
            Covercrypt::gen_usk(&mut rng, &mut msk, usk_access_policy).unwrap();
        let usk =
            ConfigurableKemDk::new(tag, usk.serialize().unwrap()).unwrap();
        let (key, enc) =
            ConfigurableKEM::enc(&mut rng, &pk, Some(&enc_access_policy))
                .unwrap();
        let key_ = ConfigurableKEM::dec(&mut rng, &usk, &enc).unwrap();
        assert_eq!(key, key_);
    }
}
