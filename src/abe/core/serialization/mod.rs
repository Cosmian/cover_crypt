//! Implements the serialization methods for the `Covercrypt` objects.

use crate::{
    Error,
    abe::core::{
        MasterSecretKey, PublicKey, RightPublicKey, RightSecretKey,
        TracingPublicKey, TracingSecretKey, UserId, UserSecretKey, XEnc,
    },
};
use cosmian_crypto_core::bytes_ser_de::{
    Deserializer, Serializable, Serializer,
};

impl Serializable for TracingPublicKey {
    type Error = Error;

    fn length(&self) -> usize {
        self.0.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(self.0.write(ser)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self(de.read()?))
    }
}

impl Serializable for RightPublicKey {
    type Error = Error;

    fn length(&self) -> usize {
        1 + match self {
            Self::PreQuantum { H } => H.length(),
            Self::PostQuantum { ek } => ek.length(),
            Self::Hybridized { H, ek } => H.length() + ek.length(),
        }
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        match self {
            Self::PreQuantum { H } => Ok(0usize.write(ser)? + H.write(ser)?),
            Self::PostQuantum { ek } => Ok(2usize.write(ser)? + ek.write(ser)?),
            Self::Hybridized { H, ek } => {
                Ok(1usize.write(ser)? + H.write(ser)? + ek.write(ser)?)
            }
        }
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        let is_hybridized = de.read::<usize>()?;
        match is_hybridized {
            0 => Ok(Self::PreQuantum { H: de.read()? }),
            2 => Ok(Self::PostQuantum { ek: de.read()? }),
            1 => Ok(Self::Hybridized {
                H: de.read()?,
                ek: de.read()?,
            }),
            n => Err(Error::ConversionFailed(format!(
                "invalid hybridization flag {n}"
            ))),
        }
    }
}

impl Serializable for PublicKey {
    type Error = Error;

    fn length(&self) -> usize {
        self.rev.length()
            + self.tpk.length()
            + self.encryption_keys.length()
            + self.access_structure.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(self.rev.write(ser)?
            + self.tpk.write(ser)?
            + self.encryption_keys.write(ser)?
            + self.access_structure.write(ser)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self {
            rev: de.read()?,
            tpk: de.read()?,
            encryption_keys: de.read()?,
            access_structure: de.read()?,
        })
    }
}

impl Serializable for TracingSecretKey {
    type Error = Error;

    fn length(&self) -> usize {
        self.s.length() + self.users.length() + self.tracers.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(self.s.write(ser)?
            + self.tracers.write(ser)?
            + self.users.write(ser)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self {
            s: de.read()?,
            tracers: de.read()?,
            users: de.read()?,
        })
    }
}

impl Serializable for MasterSecretKey {
    type Error = Error;

    fn length(&self) -> usize {
        self.rev.length()
            + self.tsk.length()
            + self.seed.length()
            + self.secrets.length()
            + self.signing_key.length()
            + self.access_structure.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(self.rev.write(ser)?
            + self.tsk.write(ser)?
            + self.seed.write(ser)?
            + self.secrets.write(ser)?
            + self.signing_key.write(ser)?
            + self.access_structure.write(ser)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self {
            rev: de.read()?,
            tsk: de.read()?,
            seed: de.read()?,
            secrets: de.read()?,
            signing_key: de.read()?,
            access_structure: de.read()?,
        })
    }
}

impl Serializable for UserId {
    type Error = Error;

    fn length(&self) -> usize {
        self.0.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        #[allow(clippy::needless_question_mark)]
        Ok(self.0.write(ser)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        #[allow(clippy::needless_question_mark)]
        Ok(Self(de.read()?))
    }
}

impl Serializable for RightSecretKey {
    type Error = Error;

    fn length(&self) -> usize {
        1 + match self {
            Self::Hybridized { sk, dk } => sk.length() + dk.length(),
            Self::PreQuantum { sk } => sk.length(),
            Self::PostQuantum { dk } => dk.length(),
        }
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        match self {
            Self::PreQuantum { sk } => Ok(0usize.write(ser)? + sk.write(ser)?),
            Self::PostQuantum { dk } => Ok(2usize.write(ser)? + dk.write(ser)?),
            Self::Hybridized { sk, dk } => {
                Ok(1usize.write(ser)? + sk.write(ser)? + dk.write(ser)?)
            }
        }
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        let mode = de.read_leb128_u64()?;
        match mode {
            0 => Ok(Self::PreQuantum { sk: de.read()? }),
            1 => Ok(Self::Hybridized {
                sk: de.read()?,
                dk: de.read()?,
            }),
            2 => Ok(Self::PostQuantum { dk: de.read()? }),
            _ => Err(Error::ConversionFailed(format!(
                "invalid hybridization flag {mode}"
            ))),
        }
    }
}

impl Serializable for UserSecretKey {
    type Error = Error;

    fn length(&self) -> usize {
        self.rev.length()
            + self.id.length()
            + self.ps.length()
            + self.secrets.length()
            + self.signature.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(self.rev.write(ser)?
            + self.id.write(ser)?
            + self.ps.write(ser)?
            + self.secrets.write(ser)?
            + self.signature.write(ser)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self {
            rev: de.read()?,
            id: de.read()?,
            ps: de.read()?,
            secrets: de.read()?,
            signature: de.read()?,
        })
    }
}

impl Serializable for XEnc {
    type Error = Error;

    fn length(&self) -> usize {
        1 + match self {
            Self::PreQuantum {
                tag,
                c,
                encapsulations,
            } => tag.length() + c.length() + encapsulations.length(),
            Self::PostQuantum {
                tag,
                encapsulations,
            } => tag.length() + encapsulations.length(),
            Self::Hybridized {
                tag,
                c,
                encapsulations,
            } => tag.length() + c.length() + encapsulations.length(),
        }
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        match self {
            XEnc::PreQuantum {
                tag,
                c,
                encapsulations,
            } => Ok(0usize.write(ser)?
                + tag.write(ser)?
                + c.write(ser)?
                + encapsulations.write(ser)?),
            XEnc::PostQuantum {
                tag,
                encapsulations,
            } => Ok(1usize.write(ser)?
                + tag.write(ser)?
                + encapsulations.write(ser)?),
            XEnc::Hybridized {
                tag,
                c,
                encapsulations,
            } => Ok(2usize.write(ser)?
                + tag.write(ser)?
                + c.write(ser)?
                + encapsulations.write(ser)?),
        }
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        let mode = usize::read(de)?;
        match mode {
            0 => Ok(Self::PreQuantum {
                tag: de.read()?,
                c: de.read()?,
                encapsulations: de.read()?,
            }),
            1 => Ok(Self::PostQuantum {
                tag: de.read()?,
                encapsulations: de.read()?,
            }),
            2 => Ok(Self::Hybridized {
                tag: de.read()?,
                c: de.read()?,
                encapsulations: de.read()?,
            }),
            n => Err(Error::ConversionFailed(format!(
                "invalid encapsulation type: {n}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use cosmian_crypto_core::{
        CsRng,
        bytes_ser_de::{Serializable, test_serialization},
        reexport::rand_core::SeedableRng,
    };

    use crate::{
        MasterSecretKey, PublicKey, UserSecretKey, XEnc,
        abe::{
            api::Covercrypt,
            core::{
                MIN_TRACING_LEVEL,
                primitives::{encaps, rekey, setup, update_msk, usk_keygen},
            },
            policy::{
                AccessPolicy, EncryptionStatus, HybridizationStatus, Right,
            },
            traits::KemAc,
        },
        test_utils::cc_keygen,
    };

    #[test]
    fn test_serializations() {
        {
            let mut rng = CsRng::from_entropy();
            let coordinate_1 = Right::random(&mut rng);
            let coordinate_2 = Right::random(&mut rng);
            let coordinate_3 = Right::random(&mut rng);

            let universe = BTreeMap::from([
                (
                    coordinate_1.clone(),
                    (
                        HybridizationStatus::Hybridized,
                        EncryptionStatus::EncryptDecrypt,
                    ),
                ),
                (
                    coordinate_2.clone(),
                    (
                        HybridizationStatus::Hybridized,
                        EncryptionStatus::EncryptDecrypt,
                    ),
                ),
                (
                    coordinate_3.clone(),
                    (
                        HybridizationStatus::Hybridized,
                        EncryptionStatus::EncryptDecrypt,
                    ),
                ),
            ]);

            let user_set =
                BTreeSet::from([coordinate_1.clone(), coordinate_3.clone()]);
            let target_set = BTreeSet::from([coordinate_1, coordinate_3]);
            let mut rng = CsRng::from_entropy();

            let mut msk = setup(MIN_TRACING_LEVEL + 2, &mut rng).unwrap();
            update_msk(&mut msk, universe.clone()).unwrap();
            let pk = msk.gen_pk(&universe.keys().cloned().collect()).unwrap();
            let usk = usk_keygen(&mut rng, &mut msk, user_set).unwrap();
            let (_, enc) = encaps(&mut rng, &pk, &target_set).unwrap();

            test_serialization(&msk).unwrap();
            test_serialization(&pk).unwrap();
            test_serialization(&usk).unwrap();
            test_serialization(&enc).unwrap();

            rekey(&mut msk, universe.keys().cloned().collect()).unwrap();
            test_serialization(&msk).unwrap();
        }

        {
            let mut rng = CsRng::from_entropy();
            let (mut msk, pk) = cc_keygen(&mut rng, false).unwrap();

            let usk = Covercrypt::gen_usk(
                &mut rng,
                &mut msk,
                AccessPolicy::parse("SEC::TOP").unwrap(),
            )
            .unwrap();

            let (_, enc) = Covercrypt::encaps(
                &mut rng,
                &pk,
                &AccessPolicy::parse("DPT::MKG").unwrap(),
            )
            .unwrap();

            test_serialization(&msk).unwrap();
            test_serialization(&pk).unwrap();
            test_serialization(&usk).unwrap();
            test_serialization(&enc).unwrap();

            let msk_bytes_1 = msk.serialize().unwrap().to_vec();
            let msk_2 = MasterSecretKey::deserialize(&msk_bytes_1).unwrap();
            let msk_bytes_2 = msk_2.serialize().unwrap().to_vec();
            assert_eq!(msk_bytes_1, msk_bytes_2);

            let pk_bytes_1 = pk.serialize().unwrap().to_vec();
            let pk_2 = PublicKey::deserialize(&pk_bytes_1).unwrap();
            let pk_bytes_2 = pk_2.serialize().unwrap().to_vec();
            assert_eq!(pk_bytes_1, pk_bytes_2);

            let usk_bytes_1 = usk.serialize().unwrap().to_vec();
            let usk_2 = UserSecretKey::deserialize(&usk_bytes_1).unwrap();
            let usk_bytes_2 = usk_2.serialize().unwrap().to_vec();
            assert_eq!(usk_bytes_1, usk_bytes_2);

            let enc_bytes_1 = enc.serialize().unwrap().to_vec();
            let enc_2 = XEnc::deserialize(&enc_bytes_1).unwrap();
            let enc_bytes_2 = enc_2.serialize().unwrap().to_vec();
            assert_eq!(enc_bytes_1, enc_bytes_2);
        }
    }
}
