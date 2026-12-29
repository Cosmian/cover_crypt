use crate::Error;
use cosmian_crypto_core::bytes_ser_de::{
    Deserializer, Serializable, Serializer,
};
use std::{convert::TryFrom, fmt::Debug, ops::BitOr, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HybridizationStatus {
    Classic,
    PostQuantum,
    Hybridized,
}

impl Serializable for HybridizationStatus {
    type Error = Error;

    fn length(&self) -> usize {
        1
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        match self {
            Self::Classic => ser.write(&0usize),
            Self::Hybridized => ser.write(&1usize),
            Self::PostQuantum => ser.write(&2usize),
        }
        .map_err(Error::from)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        let status = de.read::<usize>()?;
        match status {
            0 => Ok(Self::Classic),
            1 => Ok(Self::Hybridized),
            2 => Ok(Self::PostQuantum),
            n => Err(Error::ConversionFailed(format!(
                "invalid security mode: {}",
                n
            ))),
        }
    }
}

/// Whether to provide an encryption key in the master public key for this
/// attribute.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum EncryptionStatus {
    #[default]
    EncryptDecrypt,
    DecryptOnly,
}

impl BitOr for EncryptionStatus {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        if self == Self::DecryptOnly || rhs == Self::DecryptOnly {
            Self::DecryptOnly
        } else {
            Self::EncryptDecrypt
        }
    }
}

impl From<EncryptionStatus> for bool {
    fn from(val: EncryptionStatus) -> Self {
        val == EncryptionStatus::EncryptDecrypt
    }
}

impl Serializable for EncryptionStatus {
    type Error = Error;

    fn length(&self) -> usize {
        1
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        match self {
            Self::DecryptOnly => ser.write(&0usize),
            Self::EncryptDecrypt => ser.write(&1usize),
        }
        .map_err(Error::from)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        let status = de.read::<usize>()?;
        match status {
            0 => Ok(Self::DecryptOnly),
            1 => Ok(Self::EncryptDecrypt),
            n => Err(Error::ConversionFailed(format!(
                "invalid attribute-status value: {}",
                n
            ))),
        }
    }
}

#[derive(Hash, PartialEq, Eq, Clone, PartialOrd, Ord)]
pub enum Version {
    Tag(String),
    Num(usize),
}

/// A qualified attribute is composed of a dimension and attribute names and an
/// optional version number or tag.
#[derive(Hash, PartialEq, Eq, Clone, PartialOrd, Ord)]
pub struct QualifiedAttribute {
    pub dimension: String,
    pub attribute: String,
    pub version: Option<Version>,
}

impl QualifiedAttribute {
    /// Creates a qualified attribute with the given dimension and attribute
    /// names.
    pub fn new(dimension: String, attribute: String) -> Self {
        Self {
            dimension,
            attribute,
            version: None,
        }
    }
}

impl Debug for QualifiedAttribute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.version {
            Some(Version::Tag(tag)) => f.write_fmt(format_args!(
                "{}::{}@{}",
                &*self.dimension, &*self.attribute, tag
            )),
            Some(Version::Num(num)) => f.write_fmt(format_args!(
                "{}::{}@{}",
                &*self.dimension, &*self.attribute, num
            )),
            None => f.write_fmt(format_args!(
                "{}::{}",
                &*self.dimension, &*self.attribute,
            )),
        }
    }
}

impl std::fmt::Display for QualifiedAttribute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<QualifiedAttribute> for String {
    fn from(attr: QualifiedAttribute) -> Self {
        attr.to_string()
    }
}

impl From<(String, String)> for QualifiedAttribute {
    fn from(value: (String, String)) -> Self {
        let (dimension, attribute) = value;
        Self::new(dimension, attribute)
    }
}

impl From<(&str, &str)> for QualifiedAttribute {
    fn from(value: (&str, &str)) -> Self {
        Self::from((value.0.to_owned(), value.1.to_owned()))
    }
}

impl FromStr for QualifiedAttribute {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (dimension, component) = s.split_once("::").ok_or_else(|| {
            Error::InvalidAttribute(format!(
                "at least one separator '::' expected in {s}"
            ))
        })?;

        if component.contains("::") {
            return Err(Error::InvalidAttribute(format!(
                "separator '::' expected only once in {s}"
            )));
        }

        if dimension.is_empty() || component.is_empty() {
            return Err(Error::InvalidAttribute(format!(
                "empty dimension or empty name in {s}"
            )));
        }

        Ok(Self::from((dimension.trim(), component.trim())))
    }
}

impl TryFrom<&str> for QualifiedAttribute {
    type Error = Error;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl Serializable for QualifiedAttribute {
    type Error = Error;

    fn length(&self) -> usize {
        self.dimension.length() + self.attribute.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(ser.write(&self.dimension)? + ser.write(&self.attribute)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self {
            dimension: de.read()?,
            attribute: de.read()?,
            version: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qualified_attribute_from_str() {
        let expected = QualifiedAttribute::from(("SEC", "TOP"));
        assert_eq!("SEC::TOP".parse::<QualifiedAttribute>().unwrap(), expected);
        assert_eq!(
            " SEC :: TOP ".parse::<QualifiedAttribute>().unwrap(),
            expected
        );
        assert_eq!(QualifiedAttribute::try_from("SEC::TOP").unwrap(), expected);

        for invalid in ["", "SECTOP", "SEC::TOP::LOW", "::TOP", "SEC::"] {
            assert!(
                matches!(
                    invalid.parse::<QualifiedAttribute>(),
                    Err(Error::InvalidAttribute(_))
                ),
                "{invalid}"
            );
            assert!(
                matches!(
                    QualifiedAttribute::try_from(invalid),
                    Err(Error::InvalidAttribute(_))
                ),
                "{invalid}"
            );
        }
    }
}
