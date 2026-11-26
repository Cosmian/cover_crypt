//! This module defines methods to parse and manipulate access policies.
//!
//! Access policies are boolean equations of *qualified attributes*. Attributes are
//! defined as a combination of a dimension name and a component name (belonging
//! to the named dimension).

use crate::{
    Error,
    abe::policy::{QualifiedAttribute, attribute::Version},
};
use cosmian_crypto_core::bytes_ser_de::{
    Deserializer, Serializable, Serializer,
};
use pest::{
    Parser,
    iterators::{Pair, Pairs},
};
use pest_derive::Parser;
use std::{
    borrow::Borrow,
    fmt::{Debug, Display},
    num::ParseIntError,
    ops::{BitAnd, BitOr, Deref},
};

#[allow(dead_code)]
#[derive(Parser)]
#[grammar = "abe/policy/access_policy.pest"]
pub(crate) struct AccessPolicyParser;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Clause {
    Broadcast,
    Conjunction(Vec<QualifiedAttribute>),
}

impl Clause {
    pub fn new(attribute: QualifiedAttribute) -> Self {
        Self::Conjunction(vec![attribute])
    }

    pub fn broadcast() -> Self {
        Self::Broadcast
    }

    pub fn is_broadcast(&self) -> bool {
        matches!(self, Self::Broadcast)
    }

    pub fn attributes(&self) -> &[QualifiedAttribute] {
        match self {
            Self::Broadcast => &[],
            Self::Conjunction(attributes) => attributes,
        }
    }
}

impl BitAnd for &Clause {
    type Output = Clause;

    fn bitand(self, rhs: Self) -> Self::Output {
        match (self, rhs) {
            (Clause::Broadcast, Clause::Broadcast) => Clause::Broadcast,
            (Clause::Broadcast, Clause::Conjunction(rhs)) => {
                Clause::Conjunction(rhs.clone())
            }
            (Clause::Conjunction(lhs), Clause::Broadcast) => {
                Clause::Conjunction(lhs.clone())
            }
            (Clause::Conjunction(lhs), Clause::Conjunction(rhs)) => {
                Clause::Conjunction([lhs.as_slice(), rhs.as_slice()].concat())
            }
        }
    }
}

pub enum Dnf {
    Broadcast,
    Disjunction(Vec<Clause>),
}

impl Dnf {
    pub fn new(clause: Clause) -> Self {
        Self::Disjunction(vec![clause])
    }

    pub fn broadcast() -> Self {
        Self::Broadcast
    }

    pub fn clauses(&self) -> Option<&[Clause]> {
        match self {
            Self::Broadcast => None,
            Self::Disjunction(clauses) => Some(clauses),
        }
    }
}

impl BitOr for Dnf {
    type Output = Dnf;

    fn bitor(self, rhs: Self) -> Self::Output {
        match (self, rhs) {
            (Dnf::Broadcast, Dnf::Broadcast) => Dnf::Broadcast,
            (Dnf::Broadcast, Dnf::Disjunction(_)) => Dnf::Broadcast,
            (Dnf::Disjunction(_), Dnf::Broadcast) => Dnf::Broadcast,
            (Dnf::Disjunction(lhs), Dnf::Disjunction(rhs)) => {
                Dnf::Disjunction([lhs, rhs].concat())
            }
        }
    }
}

impl BitAnd for Dnf {
    type Output = Dnf;

    fn bitand(self, rhs: Self) -> Self::Output {
        match (self, rhs) {
            (Dnf::Broadcast, Dnf::Broadcast) => Dnf::Broadcast,
            (Dnf::Broadcast, Dnf::Disjunction(clauses)) => {
                Dnf::Disjunction(clauses)
            }
            (Dnf::Disjunction(clauses), Dnf::Broadcast) => {
                Dnf::Disjunction(clauses)
            }
            (Dnf::Disjunction(lhs), Dnf::Disjunction(rhs)) => {
                let mut res = Vec::with_capacity(lhs.len() * rhs.len());
                for lhs_clause in &lhs {
                    for rhs_clause in &rhs {
                        res.push(lhs_clause & rhs_clause);
                    }
                }
                Dnf::Disjunction(res)
            }
        }
    }
}

/// An access policy is a boolean expression of qualified attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessPolicy {
    Broadcast,
    Term(QualifiedAttribute),
    Conjunction(Box<AccessPolicy>, Box<AccessPolicy>),
    Disjunction(Box<AccessPolicy>, Box<AccessPolicy>),
}

impl AccessPolicy {
    /// Parses the given string into an access policy.
    ///
    /// The abstract grammar defining what is a valid access policy can be found
    /// in (access_policy.pest)[./access_policy.pest].
    ///
    /// # Precedence rule
    ///
    /// The usual precedence rules hold when expressing an access policy:
    /// 1. grouping takes precedence over all operators;
    /// 2. the logical AND takes precedence over the logical OR.
    ///
    /// # Examples
    ///
    /// The following expressions define valid access policies:
    ///
    /// - "*"
    /// - "DPT::MKG && (CTR::FR || CTR::DE)"
    /// - "SEC::LowSecret && CTR::FR"
    /// - "Security::* && Country::France"
    ///
    /// Notice that the arity of the `&&` and `||` operators is two. The
    /// following access policy is therefore *invalid*:
    ///
    /// - "DPT::MKG (&& CTR::FR || CTR::DE)"
    ///
    /// It is not possible to concatenate attributes. The following access
    /// policy is therefore *invalid*:
    ///
    /// - "DPT::MKG DPT::FIN"
    ///
    /// Finally, the empty policy is an invalid policy.
    pub fn parse(ap: &str) -> Result<Self, Error> {
        enum Operator {
            Conj,
            Disj,
        }

        fn get_operator(pair: Pair<Rule>) -> Result<Operator, Error> {
            match pair.as_rule() {
                Rule::and => Ok(Operator::Conj),
                Rule::or => Ok(Operator::Disj),
                _ => Err(Error::InvalidAccessPolicy(
                    "unexpected rule".to_owned(),
                )),
            }
        }

        fn get_version(pair: Pair<Rule>) -> Result<Version, Error> {
            match pair.as_rule() {
                Rule::tag => Ok(Version::Tag(pair.as_str().to_owned())),
                Rule::version_number => Ok(Version::Num(
                    pair.as_str().parse().map_err(|e: ParseIntError| {
                        Error::InvalidAccessPolicy(format!(
                            "invalid version number: {:?} ({:?})",
                            pair.as_str(),
                            e.to_string()
                        ))
                    })?,
                )),
                _ => Err(Error::InvalidAccessPolicy(format!(
                    "not a valid tag: '{:?}'",
                    pair.as_str()
                ))),
            }
        }

        fn get_qualified_attribute(
            pair: Pair<Rule>,
        ) -> Result<AccessPolicy, Error> {
            match pair.as_rule() {
                Rule::qualified_attribute => {
                    let mut pairs = pair.into_inner();

                    let dimension = pairs
                        .next()
                        .ok_or_else(|| {
                            Error::InvalidAccessPolicy(
                                "missing dimension name".to_owned(),
                            )
                        })?
                        .as_str()
                        .to_string();

                    let attribute = pairs
                        .next()
                        .ok_or_else(|| {
                            Error::InvalidAccessPolicy(
                                "missing dimension name".to_owned(),
                            )
                        })?
                        .as_str()
                        .to_string();

                    let version = pairs.next().map(get_version).transpose()?;

                    Ok(AccessPolicy::Term(QualifiedAttribute {
                        dimension,
                        attribute,
                        version,
                    }))
                }
                _ => Err(Error::InvalidAccessPolicy(format!(
                    "not a qualified attribute {:?}",
                    pair.as_str()
                ))),
            }
        }

        fn get_block(pair: Pair<Rule>) -> Result<AccessPolicy, Error> {
            match pair.as_rule() {
                Rule::qualified_attribute => get_qualified_attribute(pair),
                Rule::eq => get_eq(&mut pair.into_inner()),
                _ => Err(Error::InvalidAccessPolicy(format!(
                    "not a block {:?}",
                    pair.as_str()
                ))),
            }
        }

        fn get_eq(pairs: &mut Pairs<Rule>) -> Result<AccessPolicy, Error> {
            let mut access_policy =
                get_block(pairs.next().ok_or_else(|| {
                    Error::InvalidAccessPolicy(format!(
                        "missing block in {}",
                        pairs
                    ))
                })?)?;

            while !Pairs::is_empty(pairs) {
                let op = pairs.next().expect("iterator is not empty");
                match get_operator(op)? {
                    Operator::Conj => {
                        // Conjunction is eager since it takes precedence.
                        let block = pairs.next().ok_or_else(|| {
                            Error::InvalidAccessPolicy(format!(
                                "missing block in {}",
                                pairs
                            ))
                        })?;

                        access_policy = AccessPolicy::Conjunction(
                            Box::new(access_policy),
                            Box::new(get_block(block)?),
                        )
                    }
                    Operator::Disj => {
                        access_policy = AccessPolicy::Disjunction(
                            Box::new(access_policy),
                            Box::new(get_eq(pairs)?),
                        )
                    }
                }
            }

            Ok(access_policy)
        }

        let ap = ap.trim();

        let policy = AccessPolicyParser::parse(Rule::policy, ap)
            .map_err(|_| Error::InvalidAccessPolicy(ap.to_owned()))?
            .next()
            .ok_or_else(|| Error::InvalidAccessPolicy(ap.to_owned()))?;

        if ap != policy.as_span().as_str() {
            return Err(Error::InvalidAccessPolicy(format!(
                "failed to match a valid token in '{}' after '{}'",
                ap.to_owned(),
                policy.as_span().as_str()
            )));
        }

        match policy.as_rule() {
            Rule::eq => get_eq(&mut policy.into_inner()),
            Rule::broadcast => Ok(AccessPolicy::Broadcast),
            _ => Err(Error::InvalidAccessPolicy(format!(
                "not a policy {:?}",
                policy.as_str()
            ))),
        }
    }

    /// Converts the access policy into the Disjunctive Normal Form (DNF) of its
    /// attributes. Returns the DNF as the list of its conjunctions, themselves
    /// represented as the list of their attributes.
    pub fn to_dnf(self) -> Dnf {
        match self {
            Self::Term(attr) => Dnf::new(Clause::new(attr)),
            Self::Conjunction(lhs, rhs) => lhs.to_dnf() & rhs.to_dnf(),
            Self::Disjunction(lhs, rhs) => lhs.to_dnf() | rhs.to_dnf(),
            Self::Broadcast => Dnf::broadcast(),
        }
    }
}

impl BitAnd for AccessPolicy {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        if self == Self::Broadcast {
            rhs
        } else if rhs == Self::Broadcast {
            self
        } else {
            Self::Conjunction(Box::new(self), Box::new(rhs))
        }
    }
}

impl BitOr for AccessPolicy {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        if self == Self::Broadcast {
            self
        } else if rhs == Self::Broadcast {
            rhs
        } else {
            Self::Disjunction(Box::new(self), Box::new(rhs))
        }
    }
}

pub const BROADCAST: &str = "*";

fn validate_name(name: &str) -> Result<(), Error> {
    if name == BROADCAST {
        return Err(Error::InvalidName(
            "broadcast '*' is not a valid name".to_owned(),
        ));
    }

    let ident = AccessPolicyParser::parse(Rule::ident, name)
        .map_err(|_| Error::InvalidAccessPolicy(name.to_owned()))?
        .next()
        .ok_or_else(|| Error::InvalidAccessPolicy(name.to_owned()))?;

    if name != ident.as_span().as_str() {
        return Err(Error::InvalidName(format!(
            "failed to match a valid token in '{}' after '{}'",
            name.to_owned(),
            ident.as_span().as_str()
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, Hash, Ord, PartialOrd, Eq, PartialEq)]
pub struct NameRef<'a>(&'a str);

impl<'a> Deref for NameRef<'a> {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0
    }
}

impl<'a> TryFrom<&'a str> for NameRef<'a> {
    type Error = Error;

    fn try_from(name: &'a str) -> Result<Self, Self::Error> {
        validate_name(name).map(|_| Self(name))
    }
}

#[derive(Clone, Debug, Hash, Ord, PartialOrd, Eq, PartialEq)]
pub struct Name(String);

impl Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Deref for Name {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Borrow<str> for Name {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl From<Name> for String {
    fn from(name: Name) -> Self {
        name.0
    }
}

impl TryFrom<String> for Name {
    type Error = Error;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        validate_name(&name).map(|_| Self(name))
    }
}

impl<'a> From<&'a Name> for NameRef<'a> {
    fn from(name: &'a Name) -> Self {
        NameRef(&name.0)
    }
}

impl<'a> From<NameRef<'a>> for Name {
    fn from(value: NameRef<'a>) -> Self {
        Self(value.to_string())
    }
}

impl Serializable for Name {
    type Error = Error;

    fn length(&self) -> usize {
        self.0.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        ser.write(&self.0).map_err(Error::from)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        de.read().map(Self).map_err(Error::from)
    }
}

impl Serializable for AccessPolicy {
    type Error = Error;

    fn length(&self) -> usize {
        match self {
            AccessPolicy::Broadcast => 1,
            AccessPolicy::Term(qualified_attribute) => {
                1 + qualified_attribute.length()
            }
            AccessPolicy::Conjunction(access_policy, access_policy1) => {
                1 + access_policy.length() + access_policy1.length()
            }
            AccessPolicy::Disjunction(access_policy, access_policy1) => {
                1 + access_policy.length() + access_policy1.length()
            }
        }
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        match self {
            AccessPolicy::Broadcast => ser.write(&0_u64).map_err(Error::from),
            AccessPolicy::Term(qualified_attribute) => {
                Ok(ser.write(&1_u64)? + ser.write(qualified_attribute)?)
            }
            AccessPolicy::Conjunction(access_policy, access_policy1) => Ok(ser
                .write(&2_u64)?
                + ser.write(access_policy.deref())?
                + ser.write(access_policy1.deref())?),
            AccessPolicy::Disjunction(access_policy, access_policy1) => Ok(ser
                .write(&3_u64)?
                + ser.write(access_policy.deref())?
                + ser.write(access_policy1.deref())?),
        }
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        match de.read::<u64>()? {
            0 => Ok(Self::Broadcast),
            1 => Ok(Self::Term(de.read()?)),
            2 => Ok(Self::Conjunction(
                Box::new(de.read()?),
                Box::new(de.read()?),
            )),
            3 => Ok(Self::Disjunction(
                Box::new(de.read()?),
                Box::new(de.read()?),
            )),
            n => Err(Error::ConversionFailed(format!(
                "{n} is not a valid access policy tag"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AccessPolicy, validate_name};
    use crate::{QualifiedAttribute, abe::policy::attribute::Version};
    use cosmian_crypto_core::bytes_ser_de::test_serialization;

    #[test]
    fn test_names() {
        assert!(validate_name("A-1").is_ok());
        assert!(validate_name("AB-1b-1-1-1").is_ok());
        assert!(validate_name("A----1").is_err());
        assert!(validate_name("1-A").is_err());
        assert!(validate_name("*").is_err());
    }

    #[test]
    fn test_access_policy_parsing() {
        //
        // These are valid access policies.
        //

        let ap = AccessPolicy::parse("*").unwrap();
        test_serialization(&ap).unwrap();
        assert_eq!(ap, AccessPolicy::Broadcast);

        let ap = AccessPolicy::parse("(D1::A)").unwrap();
        assert_eq!(
            ap,
            AccessPolicy::Term(QualifiedAttribute::new(
                "D1".to_owned(),
                "A".to_owned()
            ))
        );

        let ap = AccessPolicy::parse("(D1::*)").unwrap();
        assert_eq!(
            ap,
            AccessPolicy::Term(QualifiedAttribute::new(
                "D1".to_owned(),
                "*".to_owned()
            ))
        );

        let ap = AccessPolicy::parse("D1::A && (D2::B)").unwrap();
        assert_eq!(
            ap,
            AccessPolicy::Conjunction(
                Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                    "D1".to_owned(),
                    "A".to_owned()
                ),)),
                Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                    "D2".to_owned(),
                    "B".to_owned()
                ),))
            ),
        );

        let ap = AccessPolicy::parse("D1::A && (D2::B) && (D3::C)").unwrap();
        assert_eq!(
            ap,
            AccessPolicy::Conjunction(
                Box::new(AccessPolicy::Conjunction(
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D1".to_owned(),
                        "A".to_owned()
                    ),)),
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D2".to_owned(),
                        "B".to_owned()
                    ),))
                )),
                Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                    "D3".to_owned(),
                    "C".to_owned()
                ),))
            ),
        );

        let ap = AccessPolicy::parse("(D1::A && ((D2::A) && D2::B))").unwrap();
        println!("{ap:#?}");
        test_serialization(&ap).unwrap();
        assert_eq!(
            ap,
            AccessPolicy::Conjunction(
                Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                    "D1".to_owned(),
                    "A".to_owned()
                ),)),
                Box::new(AccessPolicy::Conjunction(
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D2".to_owned(),
                        "A".to_owned()
                    ),)),
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D2".to_owned(),
                        "B".to_owned()
                    ),)),
                )),
            )
        );

        let ap = AccessPolicy::parse("D1::A && D2::A || D2::B").unwrap();
        println!("{ap:#?}");
        test_serialization(&ap).unwrap();
        assert_eq!(
            ap,
            AccessPolicy::Disjunction(
                Box::new(AccessPolicy::Conjunction(
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D1".to_owned(),
                        "A".to_owned()
                    ),)),
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D2".to_owned(),
                        "A".to_owned()
                    ),)),
                )),
                Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                    "D2".to_owned(),
                    "B".to_owned()
                ),)),
            )
        );

        let ap = AccessPolicy::parse("D1::A || D2::A && D2::B").unwrap();
        println!("{ap:#?}");
        test_serialization(&ap).unwrap();
        assert_eq!(
            ap,
            AccessPolicy::Disjunction(
                Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                    "D1".to_owned(),
                    "A".to_owned()
                ),)),
                Box::new(AccessPolicy::Conjunction(
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D2".to_owned(),
                        "A".to_owned()
                    ),)),
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D2".to_owned(),
                        "B".to_owned()
                    ),)),
                ))
            )
        );

        let ap = AccessPolicy::parse("D1::A && (D2::A || D2::B)").unwrap();
        println!("{ap:#?}");
        test_serialization(&ap).unwrap();
        assert_eq!(
            ap,
            AccessPolicy::Conjunction(
                Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                    "D1".to_owned(),
                    "A".to_owned()
                ),)),
                Box::new(AccessPolicy::Disjunction(
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D2".to_owned(),
                        "A".to_owned()
                    ),)),
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D2".to_owned(),
                        "B".to_owned()
                    )))
                ),)
            )
        );

        let ap = AccessPolicy::parse("(D1::A && (D2::A) || D2::B)").unwrap();
        println!("{ap:#?}");
        assert_eq!(
            ap,
            AccessPolicy::Disjunction(
                Box::new(AccessPolicy::Conjunction(
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D1".to_owned(),
                        "A".to_owned()
                    ),)),
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D2".to_owned(),
                        "A".to_owned()
                    ),))
                )),
                Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                    "D2".to_owned(),
                    "B".to_owned()
                ),)),
            )
        );

        let ap =
            AccessPolicy::parse("D-1::A@1 && (D-2::A@version-1 || D-2::B)")
                .unwrap();
        println!("{ap:#?}");
        assert_eq!(
            ap,
            AccessPolicy::Conjunction(
                Box::new(AccessPolicy::Term(QualifiedAttribute {
                    dimension: "D-1".to_string(),
                    attribute: "A".to_string(),
                    version: Some(Version::Num(1)),
                })),
                Box::new(AccessPolicy::Disjunction(
                    Box::new(AccessPolicy::Term(QualifiedAttribute {
                        dimension: "D-2".to_string(),
                        attribute: "A".to_string(),
                        version: Some(Version::Tag("version-1".to_string()))
                    })),
                    Box::new(AccessPolicy::Term(QualifiedAttribute::new(
                        "D-2".to_owned(),
                        "B".to_owned()
                    )))
                ),)
            )
        );

        //
        // These are invalid access policies.
        //

        assert!(AccessPolicy::parse("").is_err());
        assert!(AccessPolicy::parse("()").is_err());
        assert!(AccessPolicy::parse("D1").is_err());
        assert!(AccessPolicy::parse("D1::A || ").is_err());
        assert!(AccessPolicy::parse("D1::A && ").is_err());
        assert!(AccessPolicy::parse("D1::A (&& D2::A || D2::B)").is_err());
        assert!(AccessPolicy::parse("|| D2::B").is_err());
        assert!(AccessPolicy::parse("(é::à && (ó::ï) || ø::ú)").is_err());
        assert!(AccessPolicy::parse("D1::A (D2::A || D2::B)").is_err());
    }
}
