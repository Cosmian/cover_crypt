use cosmian_crypto_core::reexport::rand_core::CryptoRng;

use crate::{
    Error,
    abe::gen_structure,
    abe::{Covercrypt, MasterPublicKey, MasterSecretKey},
};

/// Creates the test access structure.
pub fn cc_keygen(
    rng: &mut impl CryptoRng,
    complete: bool,
) -> Result<(MasterSecretKey, MasterPublicKey), Error> {
    let (mut msk, _) = Covercrypt::setup(rng)?;
    gen_structure(&mut msk.access_structure, complete)?;
    let mpk = Covercrypt::update_msk(&mut msk)?;
    Ok((msk, mpk))
}

#[macro_export]
macro_rules! assert_authorization {
    ($msk:ident, $mpk:ident, $eap:literal, $uap:literal) => {{
        use cosmian_crypto_core::CsRng;
        use $crate::{AccessPolicy, Covercrypt, traits::KemAc};

        let mut rng = CsRng::from_entropy().unwrap();

        let (key, enc) = Covercrypt::encaps(
            &mut rng,
            &$mpk,
            &AccessPolicy::parse($eap).unwrap(),
        )
        .unwrap();

        let usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut $msk,
            &AccessPolicy::parse($uap).unwrap(),
        )
        .unwrap();

        let res = Covercrypt::decaps(&mut rng, &usk, &enc).unwrap();

        assert_eq!(Some(key), res);
    }};
}

#[macro_export]
macro_rules! assert_unauthorization {
    ($msk:ident, $mpk:ident, $eap:literal, $uap:literal) => {{
        use cosmian_crypto_core::CsRng;
        use $crate::{AccessPolicy, Covercrypt, traits::KemAc};

        let mut rng = CsRng::from_entropy().unwrap();

        let (_, enc) = Covercrypt::encaps(
            &mut rng,
            &$mpk,
            &AccessPolicy::parse($eap).unwrap(),
        )
        .unwrap();

        let usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut $msk,
            &AccessPolicy::parse($uap).unwrap(),
        )
        .unwrap();

        let res = Covercrypt::decaps(&mut rng, &usk, &enc).unwrap();

        assert!(res.is_none());
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abe::{
        AccessPolicy, Covercrypt, HybridizationStatus, QualifiedAttribute,
        encrypted_header::EncryptedHeader, traits::KemAc,
    };
    use cosmian_crypto_core::CsRng;

    #[test]
    fn test_add_attribute() {
        let mut rng = CsRng::from_entropy().unwrap();
        let (mut msk, _mpk) = cc_keygen(&mut rng, false).unwrap();

        let mut low_secret_usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("SEC::LOW").unwrap(),
        )
        .unwrap();

        let _ = &mut msk
            .access_structure
            .add_attribute(
                QualifiedAttribute::new("DPT".to_owned(), "Sales".to_owned()),
                HybridizationStatus::Classic,
                None,
            )
            .unwrap();
        let mpk = Covercrypt::update_msk(&mut msk).unwrap();

        let (_, encrypted_header) = EncryptedHeader::generate(
            &mut rng,
            &mpk,
            &AccessPolicy::parse("SEC::LOW && DPT::Sales").unwrap(),
            None,
            b"",
        )
        .unwrap();

        // User cannot decrypt new message without refreshing its key
        assert!(
            encrypted_header
                .decrypt(&mut rng, &low_secret_usk, b"")
                .unwrap()
                .is_none()
        );

        Covercrypt::refresh_usk(&mut rng, &mut msk, &mut low_secret_usk, false)
            .unwrap();

        assert!(
            encrypted_header
                .decrypt(&mut rng, &low_secret_usk, b"")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_delete_attribute() {
        let mut rng = CsRng::from_entropy().unwrap();
        let (mut msk, mpk) = cc_keygen(&mut rng, false).unwrap();

        // New user secret key
        let mut top_secret_fin_usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("SEC::TOP && (DPT::FIN || DPT::HR)").unwrap(),
        )
        .unwrap();

        // Encrypt
        let (_, encrypted_header) = EncryptedHeader::generate(
            &mut rng,
            &mpk,
            &AccessPolicy::parse("SEC::TOP && DPT::FIN").unwrap(),
            None,
            b"",
        )
        .unwrap();

        // remove the FIN department
        msk.access_structure
            .del_attribute(&QualifiedAttribute::new(
                "DPT".to_owned(),
                "FIN".to_owned(),
            ))
            .unwrap();

        // update the master keys
        let _ = Covercrypt::update_msk(&mut msk).unwrap();

        assert!(
            encrypted_header
                .decrypt(&mut rng, &top_secret_fin_usk, b"")
                .unwrap()
                .is_some()
        );

        // Refreshing the USK removes the keys associated to rights that do not
        // exist anymore in the MSK, even if it is asked to preserve the old
        // secrets.
        Covercrypt::refresh_usk(
            &mut rng,
            &mut msk,
            &mut top_secret_fin_usk,
            true,
        )
        .unwrap();

        assert!(
            encrypted_header
                .decrypt(&mut rng, &top_secret_fin_usk, b"")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_deactivate_attribute() {
        let mut rng = CsRng::from_entropy().unwrap();
        let (mut msk, mpk) = cc_keygen(&mut rng, false).unwrap();

        // New user secret key
        let mut top_secret_fin_usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("SEC::TOP && (DPT::FIN || DPT::HR)").unwrap(),
        )
        .unwrap();

        // Encrypt
        let (_, encrypted_header) = EncryptedHeader::generate(
            &mut rng,
            &mpk,
            &AccessPolicy::parse("SEC::TOP && DPT::FIN").unwrap(),
            None,
            b"",
        )
        .unwrap();

        // remove the FIN department
        msk.access_structure
            .disable_attribute(&QualifiedAttribute::new(
                "DPT".to_owned(),
                "FIN".to_owned(),
            ))
            .unwrap();

        // update the master keys
        let mpk = Covercrypt::update_msk(&mut msk).unwrap();

        assert!(
            encrypted_header
                .decrypt(&mut rng, &top_secret_fin_usk, b"")
                .unwrap()
                .is_some()
        );

        // Can not encrypt using deactivated attribute
        assert!(
            EncryptedHeader::generate(
                &mut rng,
                &mpk,
                &AccessPolicy::parse("SEC::TOP && DPT::FIN").unwrap(),
                None,
                b""
            )
            .is_err()
        );

        // refresh the user key and preserve old secrets
        Covercrypt::refresh_usk(
            &mut rng,
            &mut msk,
            &mut top_secret_fin_usk,
            true,
        )
        .unwrap();

        assert!(
            encrypted_header
                .decrypt(&mut rng, &top_secret_fin_usk, b"")
                .unwrap()
                .is_some()
        );

        // refresh the user key and remove old secrets
        Covercrypt::refresh_usk(
            &mut rng,
            &mut msk,
            &mut top_secret_fin_usk,
            false,
        )
        .unwrap();

        assert!(
            encrypted_header
                .decrypt(&mut rng, &top_secret_fin_usk, b"")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_rename_attribute() {
        let mut rng = CsRng::from_entropy().unwrap();
        let (mut msk, mpk) = cc_keygen(&mut rng, false).unwrap();

        // New user secret key
        let mut top_secret_fin_usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("SEC::TOP && DPT::FIN").unwrap(),
        )
        .unwrap();

        // Encrypt
        let (_, encrypted_header) = EncryptedHeader::generate(
            &mut rng,
            &mpk,
            &AccessPolicy::parse("SEC::TOP && DPT::FIN").unwrap(),
            None,
            b"",
        )
        .unwrap();

        // remove the FIN department
        msk.access_structure
            .rename_attribute(
                &QualifiedAttribute::new("DPT".to_owned(), "FIN".to_owned()),
                "Finance".to_string(),
            )
            .unwrap();

        // update the master keys
        let _ = Covercrypt::update_msk(&mut msk).unwrap();

        assert!(
            encrypted_header
                .decrypt(&mut rng, &top_secret_fin_usk, b"")
                .unwrap()
                .is_some()
        );

        // refresh the user key and preserve old secrets
        Covercrypt::refresh_usk(
            &mut rng,
            &mut msk,
            &mut top_secret_fin_usk,
            false,
        )
        .unwrap();

        assert!(
            encrypted_header
                .decrypt(&mut rng, &top_secret_fin_usk, b"")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn encrypt_decrypt_sym_key() {
        let mut rng = CsRng::from_entropy().unwrap();
        let (mut msk, mpk) = cc_keygen(&mut rng, false).unwrap();

        let (sym_key, encrypted_key) = Covercrypt::encaps(
            &mut rng,
            &mpk,
            &AccessPolicy::parse("DPT::MKG && SEC::TOP").unwrap(),
        )
        .unwrap();

        // A user secret key with matching access policy is able to open an
        // encapsulation.
        let usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("(DPT::MKG || DPT::FIN) && SEC::TOP").unwrap(),
        )
        .unwrap();
        let recovered_key =
            Covercrypt::decaps(&mut rng, &usk, &encrypted_key).unwrap();
        assert_eq!(Some(&sym_key), recovered_key.as_ref());

        // When left implicit, the bottom element of a hierarchical dimension is
        // derived for user secret keys, which prevent them from opening
        // encapsulations for higher attributes.
        let usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("DPT::MKG || DPT::FIN").unwrap(),
        )
        .unwrap();
        let recovered_key =
            Covercrypt::decaps(&mut rng, &usk, &encrypted_key).unwrap();
        assert!(recovered_key.is_none());

        // When left implicit, the bottom element of a hierarchical dimension is
        // derived for encapsulation, and acts as a broadcast, allowing all user
        // secret keys to open it.
        let (sym_key, encrypted_key) = Covercrypt::encaps(
            &mut rng,
            &mpk,
            &AccessPolicy::parse("DPT::MKG").unwrap(),
        )
        .unwrap();

        let usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("(DPT::MKG || DPT::FIN) && SEC::TOP").unwrap(),
        )
        .unwrap();

        let recovered_key =
            Covercrypt::decaps(&mut rng, &usk, &encrypted_key).unwrap();
        assert_eq!(Some(&sym_key), recovered_key.as_ref());

        let usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("(DPT::MKG || DPT::FIN) && SEC::LOW").unwrap(),
        )
        .unwrap();
        let recovered_key =
            Covercrypt::decaps(&mut rng, &usk, &encrypted_key).unwrap();
        assert_eq!(Some(&sym_key), recovered_key.as_ref());

        let usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("(DPT::MKG || DPT::FIN)").unwrap(),
        )
        .unwrap();
        let recovered_key =
            Covercrypt::decaps(&mut rng, &usk, &encrypted_key).unwrap();
        assert_eq!(Some(&sym_key), recovered_key.as_ref());
    }

    #[test]
    fn test_single_attribute_in_access_policy() {
        let mut rng = CsRng::from_entropy().unwrap();
        let (mut msk, _mpk) = cc_keygen(&mut rng, false).unwrap();

        //
        // New user secret key
        let _user_key = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("SEC::TOP").unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn test_rotate_then_encrypt() {
        let top_secret_ap = &AccessPolicy::parse("SEC::TOP").unwrap();

        let mut rng = CsRng::from_entropy().unwrap();
        let (mut msk, mpk) = cc_keygen(&mut rng, false).unwrap();

        //
        // New user secret key
        let mut top_secret_fin_usk = Covercrypt::generate_user_secret_key(
            &mut rng,
            &mut msk,
            &AccessPolicy::parse("SEC::TOP && DPT::FIN").unwrap(),
        )
        .unwrap();

        //
        // Encrypt
        let (_, encrypted_header) = EncryptedHeader::generate(
            &mut rng,
            &mpk,
            &top_secret_ap.clone(),
            None,
            b"",
        )
        .unwrap();

        let _plaintext_header = encrypted_header
            .decrypt(&mut rng, &top_secret_fin_usk, b"")
            .unwrap();

        assert!(_plaintext_header.is_some());

        //
        // Rotate argument (must update master keys)
        let rekey_ap =
            AccessPolicy::Term(QualifiedAttribute::from(("SEC", "TOP")));
        let mpk = Covercrypt::rekey(&mut msk, &rekey_ap).unwrap();

        //
        // Encrypt with new attribute
        let (_, encrypted_header) = EncryptedHeader::generate(
            &mut rng,
            &mpk,
            &top_secret_ap.clone(),
            None,
            b"",
        )
        .unwrap();

        // Decryption fails without refreshing the user key
        assert!(
            encrypted_header
                .decrypt(&mut rng, &top_secret_fin_usk, b"")
                .unwrap()
                .is_none()
        );

        Covercrypt::refresh_usk(
            &mut rng,
            &mut msk,
            &mut top_secret_fin_usk,
            false,
        )
        .unwrap();

        // The refreshed key can decrypt the header
        assert!(
            encrypted_header
                .decrypt(&mut rng, &top_secret_fin_usk, b"")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_broadcast() {
        let mut rng = CsRng::from_entropy().unwrap();
        let ap = AccessPolicy::parse("*").unwrap();
        let (mut msk, mpk) = Covercrypt::setup(&mut rng).unwrap();
        let usk = Covercrypt::generate_user_secret_key(&mut rng, &mut msk, &ap)
            .unwrap();
        let (secret, bc) = Covercrypt::encaps(&mut rng, &mpk, &ap).unwrap();
        let res = Covercrypt::decaps(&mut rng, &usk, &bc).unwrap();
        assert_eq!(Some(secret), res);
    }
}
