use crate::{
    Error,
    abe::{
        core::{
            MIN_TRACING_LEVEL, MasterSecretKey, PublicKey,
            SHARED_SECRET_LENGTH, UserSecretKey, XEnc,
            primitives::{
                self, master_decaps, prune, refresh, rekey, setup, update_msk,
                usk_keygen,
            },
        },
        policy::AccessPolicy,
        traits::{KemAc, PkeAc},
    },
};
use cosmian_crypto_core::{
    Secret,
    reexport::rand_core::CryptoRng,
    traits::{AE, KDF},
};

#[derive(Default, Debug, Clone)]
pub struct Covercrypt;

impl Covercrypt {
    /// Sets up the Covercrypt scheme.
    ///
    /// Generates a MSK and a PK only holing broadcasting keys, and with a
    /// tracing level of [`MIN_TRACING_LEVEL`](core::MIN_TRACING_LEVEL).
    pub fn setup(
        rng: &mut impl CryptoRng,
    ) -> Result<(MasterSecretKey, PublicKey), Error> {
        let mut msk = setup(MIN_TRACING_LEVEL, rng)?;
        let rights = msk.access_structure.omega()?;
        update_msk(&mut msk, rights)?;
        let pk = msk.gen_pk(None)?;
        Ok((msk, pk))
    }

    /// Updates the MSK according to its access structure. Returns the new
    /// version of the PK.
    ///
    /// Sets the MSK rights to the one defined by the access structure:
    ///
    /// - removes rights from the MSK that don't belong to the access structure
    ///   along with their associated secrets;
    ///
    /// - adds the rights that don't belong yet to the MSK, generating new
    ///   secrets.
    ///
    /// The new PK holds the latest encryption key of each right of the access
    /// structure.
    // TODO: this function should be internalized and replaced by specialized
    // functions.
    pub fn update_msk(msk: &mut MasterSecretKey) -> Result<PublicKey, Error> {
        update_msk(msk, msk.access_structure.omega()?)?;
        msk.gen_pk(None)
    }

    /// Generates new secrets for each right a USK associated to the given
    /// access policy would hold, updates the MSK and returns the new PK.
    ///
    /// User keys need to be refreshed.
    // TODO document error cases.
    pub fn rekey(
        msk: &mut MasterSecretKey,
        ap: &AccessPolicy,
    ) -> Result<PublicKey, Error> {
        rekey(msk, msk.access_structure.ap_to_usk_rights(ap)?)?;
        msk.gen_pk(None)
    }

    /// Removes from the master secret key all but the latest secret of each
    /// right a USK associated to the given access policy would hold. Returns
    /// the new PK.
    ///
    /// This action is *irreversible*, and all user keys need to be refreshed.
    // TODO document error cases.
    pub fn prune_master_secret_key(
        msk: &mut MasterSecretKey,
        ap: &AccessPolicy,
    ) -> Result<PublicKey, Error> {
        prune(msk, &msk.access_structure.ap_to_usk_rights(ap)?);
        msk.gen_pk(None)
    }

    /// Generates the PK associated to this MSK.
    ///
    /// If an access policy was given, restrains the PK to the keys required to
    /// generate encapsulations under this (or any stricter) access policy.
    pub fn gen_pk(
        msk: &MasterSecretKey,
        ap: Option<&AccessPolicy>,
    ) -> Result<PublicKey, Error> {
        msk.gen_pk(
            ap.map(|ap| msk.access_structure.ap_to_enc_rights(ap))
                .transpose()?
                .as_ref(),
        )
    }

    /// Generates a USK associated to the given access policy.
    ///
    /// The new key is given the latest secret of each right in the
    /// complementary space of its access policy.
    // TODO document error cases.
    pub fn generate_user_secret_key(
        rng: &mut impl CryptoRng,
        msk: &mut MasterSecretKey,
        ap: &AccessPolicy,
    ) -> Result<UserSecretKey, Error> {
        usk_keygen(rng, msk, msk.access_structure.ap_to_usk_rights(ap)?)
    }

    /// Refreshes the USK with respect to the given MSK.
    ///
    /// The USK is given all missing secrets since the first secret hold by the
    /// USK, for each right in the complementary space of its access policy.
    /// Secrets hold by the USK but have been removed from the MSK are removed.
    ///
    /// If `keep_old_secrets` is set to false, only the latest secret of each
    /// right is kept instead.
    ///
    /// Updates the tracing level to match the one of the MSK if needed.
    // TODO document error cases.
    pub fn refresh_usk(
        rng: &mut impl CryptoRng,
        msk: &mut MasterSecretKey,
        usk: &mut UserSecretKey,
        keep_old_secrets: bool,
    ) -> Result<(), Error> {
        refresh(rng, msk, usk, keep_old_secrets)
    }

    /// Returns a new encapsulation with the same rights as the one given, along
    /// with a freshly generated shared secret.
    pub fn recaps(
        rng: &mut impl CryptoRng,
        msk: &MasterSecretKey,
        pk: &PublicKey,
        encapsulation: &XEnc,
    ) -> Result<(Secret<32>, XEnc), Error> {
        let (_ss, rights) = master_decaps(msk, encapsulation, true)?;
        primitives::encaps(rng, pk, &rights)
    }
}

impl KemAc<SHARED_SECRET_LENGTH> for Covercrypt {
    type EncapsulationKey = PublicKey;
    type DecapsulationKey = UserSecretKey;
    type Encapsulation = XEnc;
    type Error = Error;

    fn encaps(
        rng: &mut impl CryptoRng,
        ek: &Self::EncapsulationKey,
        ap: &AccessPolicy,
    ) -> Result<(Secret<SHARED_SECRET_LENGTH>, Self::Encapsulation), Self::Error>
    {
        primitives::encaps(rng, ek, &ek.access_structure.ap_to_enc_rights(ap)?)
    }

    fn decaps(
        rng: &mut impl CryptoRng,
        dk: &Self::DecapsulationKey,
        enc: &Self::Encapsulation,
    ) -> Result<Option<Secret<SHARED_SECRET_LENGTH>>, Error> {
        primitives::decaps(rng, dk, enc)
    }
}

impl<
    const KEY_LENGTH: usize,
    const NONCE_LENGTH: usize,
    const TAG_LENGTH: usize,
    Kdf: KDF<KEY_LENGTH>,
    E: AE<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
> PkeAc<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kdf, E> for Covercrypt
{
    type EncryptionKey = PublicKey;
    type DecryptionKey = UserSecretKey;
    type Ciphertext = (XEnc, E::Ciphertext);
    type Error = Error;

    fn encrypt(
        rng: &mut impl CryptoRng,
        pk: &Self::EncryptionKey,
        ap: &AccessPolicy,
        ptx: &[u8],
    ) -> Result<Self::Ciphertext, Self::Error> {
        let (seed, enc) = Self::encaps(rng, pk, ap)?;
        let key = Kdf::derive(&*seed, vec![b"Covercrypt AE key"])
            .map_err(|e| Self::Error::Kdf(e.to_string()))?;
        let mut nonce = [0; NONCE_LENGTH];
        rng.fill_bytes(&mut nonce);
        let ctx = E::encrypt(&key, ptx, &nonce)
            .map_err(|e| Self::Error::Ae(e.to_string()))?;
        Ok((enc, ctx))
    }

    fn decrypt(
        rng: &mut impl CryptoRng,
        usk: &Self::DecryptionKey,
        ctx: &Self::Ciphertext,
    ) -> Result<Option<E::Plaintext>, Self::Error> {
        Self::decaps(rng, usk, &ctx.0)?
            .map(|seed| {
                let key = Kdf::derive(&*seed, vec![b"Covercrypt AE key"])
                    .map_err(|e| Self::Error::Kdf(e.to_string()))?;
                E::decrypt(&key, ctx.1.as_ref())
                    .map_err(|e| Self::Error::Ae(e.to_string()))
            })
            .transpose()
    }
}

/// Select a single feature combination.
#[cfg(test)]
mod tests {
    use crate::{
        Covercrypt, QualifiedAttribute, assert_authorization,
        assert_unauthorization, test_utils::cc_keygen,
    };
    use cosmian_crypto_core::CsRng;

    #[test]
    fn test_cc_kem() {
        let mut rng = CsRng::from_entropy().unwrap();
        let (mut msk, pk) = cc_keygen(&mut rng, true).unwrap();

        assert_authorization!(msk, pk, "*", "*");

        assert_authorization!(msk, pk, "*", "SEC::LOW");
        assert_authorization!(msk, pk, "*", "SEC::TOP");

        assert_authorization!(msk, pk, "SEC::LOW", "SEC::*");
        assert_authorization!(msk, pk, "SEC::TOP", "SEC::*");

        assert_authorization!(
            msk,
            pk,
            "DPT::DEV && SEC::LOW",
            "DPT::* && SEC::*"
        );
        assert_authorization!(
            msk,
            pk,
            "DPT::MKG && SEC::TOP",
            "DPT::* &&
        SEC::*"
        );

        msk.access_structure
            .add_attribute(
                QualifiedAttribute::new(
                    "SEC".to_string(),
                    "LOWEST".to_string(),
                ),
                crate::HybridizationStatus::Classic,
                None,
            )
            .unwrap();

        let pk = Covercrypt::update_msk(&mut msk).unwrap();

        assert_authorization!(msk, pk, "SEC::LOWEST", "SEC::LOW");
        assert_unauthorization!(msk, pk, "SEC::LOW", "SEC::LOWEST");
    }

    #[cfg(all(
        feature = "curve25519",
        feature = "mlkem-512",
        not(feature = "p-256"),
        not(feature = "mlkem-768")
    ))]
    mod non_regression {

        use crate::{
            AccessPolicy, Covercrypt, test_utils::cc_keygen, traits::KemAc,
        };
        use cosmian_crypto_core::{
            CsRng, bytes_ser_de::Serializable, reexport::rand_core::SeedableRng,
        };
        use regression_test::RegTest;

        #[test]
        fn test_regressions() {
            {
                // Ensure the (MSK, PK) couple can be deterministically populated.
                let mut rng = CsRng::from_seed([0; 32]);
                let (msk_1, pk_1) = cc_keygen(&mut rng, true).unwrap();
                let mut rng = CsRng::from_seed([0; 32]);
                let (msk_2, pk_2) = cc_keygen(&mut rng, true).unwrap();

                assert_eq!(msk_1, msk_2);
                assert_eq!(pk_1, pk_2);
            }

            let mut rng = CsRng::from_seed([0; 32]);
            let (mut msk, pk) = cc_keygen(&mut rng, true).unwrap();

            let usk_1 = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse(
                "SEC::LOW || (SEC::TOP && ((CTR::FR || CTR::EN) || DPT::FIN))",
            )
            .unwrap(),
        )
        .unwrap();

            let usk_2 = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse(
                "(SEC::LOW && DPT::FIN) || (SEC::MED && CTR::FR && DPT::DEV)",
            )
            .unwrap(),
        )
        .unwrap();

            let enc_1 = Covercrypt::encaps(
            &mut rng,
            &pk,
            &AccessPolicy::parse(
                "SEC::TOP && (((CTR::FR || CTR::EN) && DPT::DEV) || DPT::FIN)",
            )
            .unwrap(),
        )
        .unwrap();

            let enc_2 = Covercrypt::encaps(
                &mut rng,
                &pk,
                &AccessPolicy::parse("*").unwrap(),
            )
            .unwrap();

            RegTest::new("./test-data/msk")
                .unwrap()
                .regtest_dbg(msk.serialize().unwrap().to_vec());

            RegTest::new("./test-data/pk")
                .unwrap()
                .regtest_dbg(pk.serialize().unwrap().to_vec());

            RegTest::new("./test-data/usk_1")
                .unwrap()
                .regtest_dbg(usk_1.serialize().unwrap().to_vec());

            RegTest::new("./test-data/usk_2")
                .unwrap()
                .regtest_dbg(usk_2.serialize().unwrap().to_vec());

            RegTest::new("./test-data/enc_1")
                .unwrap()
                .regtest_dbg(enc_1.serialize().unwrap().to_vec());

            RegTest::new("./test-data/enc_2")
                .unwrap()
                .regtest_dbg(enc_2.serialize().unwrap().to_vec());
        }
    }
}
