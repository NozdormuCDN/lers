use std::fmt::{self, Debug, Formatter};

use crate::proto_error::ProtoError;
use crate::tls_reader::Reader;
use crate::trust_anchor_id::TrustAnchorId;

/// The proof that a Merkle Tree Certificate carries as its signature value
/// (draft-ietf-plants-merkle-tree-certs-09 §6.2): an inclusion proof of the certificate's entry
/// in a subtree of the CA's issuance log, and signatures over that subtree.
///
/// A standalone certificate carries the cosignatures that relying parties require (§6.3). A
/// landmark-relative certificate needs none, because relying parties already trust the subtree
/// of its landmark, but it may still carry some, such as GREASE cosignatures (§6.4.4).
///
/// lers parses the proof to describe certificates; it does not verify it.
#[derive(Clone, PartialEq, Eq)]
pub struct MtcProof {
    extensions: Vec<u8>,
    start: u64,
    end: u64,
    inclusion_proof: Vec<u8>,
    cosignatures: Vec<Cosignature>,
}

impl MtcProof {
    /// Parses an `MTCProof`, the contents of the signature value of a Merkle Tree Certificate.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidMtcProof`] if the proof is truncated or followed by more data,
    /// if its subtree ends before it starts, or if its cosignatures are not sorted by cosigner ID
    /// or a cosigner ID repeats, which the draft requires parsers to reject. Returns
    /// [`ProtoError::InvalidTrustAnchorId`] if a cosigner ID is malformed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        let invalid = |reason| ProtoError::InvalidMtcProof { reason };
        let mut reader = Reader::new(bytes);
        let extensions = reader
            .vector_u16()
            .ok_or(invalid("the extensions are truncated"))?;
        let (Some(start), Some(end)) = (reader.u48(), reader.u48()) else {
            return Err(invalid("the subtree is truncated"));
        };
        if start > end {
            return Err(invalid("the subtree ends before it starts"));
        }
        let inclusion_proof = reader
            .vector_u16()
            .ok_or(invalid("the inclusion proof is truncated"))?;
        let mut signatures = Reader::new(
            reader
                .vector_u24()
                .ok_or(invalid("the signatures are truncated"))?,
        );
        if !reader.is_empty() {
            return Err(invalid("data follows the proof"));
        }
        let mut cosignatures: Vec<Cosignature> = Vec::new();
        while !signatures.is_empty() {
            let (Some(cosigner_id), Some(signature)) =
                (signatures.vector_u8(), signatures.vector_u16())
            else {
                return Err(invalid("a cosignature is truncated"));
            };
            let cosigner_id = TrustAnchorId::from_binary(cosigner_id)?;
            if cosignatures
                .last()
                .is_some_and(|previous| sort_key(&previous.cosigner_id) >= sort_key(&cosigner_id))
            {
                return Err(invalid(
                    "the cosignatures are not sorted by cosigner ID, or a cosigner ID repeats",
                ));
            }
            cosignatures.push(Cosignature {
                cosigner_id,
                signature: signature.to_vec(),
            });
        }
        Ok(Self {
            extensions: extensions.to_vec(),
            start,
            end,
            inclusion_proof: inclusion_proof.to_vec(),
            cosignatures,
        })
    }

    /// Returns the extensions of the certificate's log entry (§5.2), the serialized
    /// `MTCLogEntryExtension` values without the length prefix of their vector.
    #[must_use]
    pub fn extensions(&self) -> &[u8] {
        &self.extensions
    }

    /// Returns the first index of the subtree that the proof covers.
    #[must_use]
    pub fn start(&self) -> u64 {
        self.start
    }

    /// Returns the index after the last one of the subtree that the proof covers.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Returns the inclusion proof: the hashes of the proof, concatenated in order.
    #[must_use]
    pub fn inclusion_proof(&self) -> &[u8] {
        &self.inclusion_proof
    }

    /// Returns the signatures over the subtree, sorted by cosigner ID.
    #[must_use]
    pub fn cosignatures(&self) -> &[Cosignature] {
        &self.cosignatures
    }
}

impl Debug for MtcProof {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtcProof")
            .field("start", &self.start)
            .field("end", &self.end)
            .field("extensions_len", &self.extensions.len())
            .field("inclusion_proof_len", &self.inclusion_proof.len())
            .field("cosignatures", &self.cosignatures)
            .finish()
    }
}

/// A signature over the subtree of an [`MtcProof`] (§5.3).
#[derive(Clone, PartialEq, Eq)]
pub struct Cosignature {
    cosigner_id: TrustAnchorId,
    signature: Vec<u8>,
}

impl Cosignature {
    /// Returns the ID of the cosigner, which names its key and signature algorithm. The CA's own
    /// subtree signatures are cosignatures too.
    #[must_use]
    pub fn cosigner_id(&self) -> &TrustAnchorId {
        &self.cosigner_id
    }

    /// Returns the signature.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

impl Debug for Cosignature {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cosignature")
            .field("cosigner_id", &self.cosigner_id)
            .field("signature_len", &self.signature.len())
            .finish()
    }
}

/// Orders cosigner IDs as §6.2 requires: shorter binary representations first, those of the same
/// length lexicographically.
fn sort_key(id: &TrustAnchorId) -> (usize, &[u8]) {
    (id.as_binary().len(), id.as_binary())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cosigner ID 32473.101, in binary.
    const SHORT_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x65];
    /// Cosigner ID 32473.100.0.8, in binary.
    const LONG_ID: &[u8] = &[0x81, 0xfd, 0x59, 0x64, 0x00, 0x08];

    /// Serializes an `MTCProof`.
    fn encode(
        extensions: &[u8],
        start: u64,
        end: u64,
        inclusion_proof: &[u8],
        cosignatures: &[(&[u8], &[u8])],
    ) -> Vec<u8> {
        let mut signatures = Vec::new();
        for (cosigner_id, signature) in cosignatures {
            signatures.push(u8::try_from(cosigner_id.len()).unwrap());
            signatures.extend_from_slice(cosigner_id);
            signatures.extend(u16::try_from(signature.len()).unwrap().to_be_bytes());
            signatures.extend_from_slice(signature);
        }
        let mut proof = u16::try_from(extensions.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        proof.extend_from_slice(extensions);
        proof.extend(&start.to_be_bytes()[2..]);
        proof.extend(&end.to_be_bytes()[2..]);
        proof.extend(u16::try_from(inclusion_proof.len()).unwrap().to_be_bytes());
        proof.extend_from_slice(inclusion_proof);
        proof.extend(&u32::try_from(signatures.len()).unwrap().to_be_bytes()[1..]);
        proof.extend(signatures);
        proof
    }

    #[test]
    fn proofs_with_and_without_cosignatures_parse() {
        let hashes = [0x11; 64];
        let bytes = encode(
            &[],
            1024,
            2048,
            &hashes,
            &[(SHORT_ID, b"short"), (LONG_ID, b"long")],
        );
        let proof = MtcProof::from_bytes(&bytes).unwrap();
        assert_eq!((proof.start(), proof.end()), (1024, 2048));
        assert_eq!(proof.inclusion_proof(), hashes);
        assert_eq!(proof.extensions(), [0_u8; 0]);
        let cosigners: Vec<String> = proof
            .cosignatures()
            .iter()
            .map(|cosignature| cosignature.cosigner_id().to_string())
            .collect();
        assert_eq!(cosigners, ["32473.101", "32473.100.0.8"]);
        assert_eq!(proof.cosignatures()[0].signature(), b"short");
        assert_eq!(
            format!("{proof:?}"),
            "MtcProof { start: 1024, end: 2048, extensions_len: 0, inclusion_proof_len: 64, \
             cosignatures: [Cosignature { cosigner_id: TrustAnchorId(32473.101), \
             signature_len: 5 }, Cosignature { cosigner_id: TrustAnchorId(32473.100.0.8), \
             signature_len: 4 }] }"
        );

        let bytes = encode(&[0x00, 0x01, 0x00, 0x00], 0, 1 << 47, &[], &[]);
        let proof = MtcProof::from_bytes(&bytes).unwrap();
        assert_eq!(proof.extensions(), [0x00, 0x01, 0x00, 0x00]);
        assert_eq!(proof.end(), 1 << 47);
        assert!(proof.cosignatures().is_empty(), "{proof:?}");
    }

    #[test]
    fn malformed_proofs_are_rejected() {
        let invalid = |reason| Err(ProtoError::InvalidMtcProof { reason });
        let valid = encode(&[], 0, 8, &[0x22; 32], &[(SHORT_ID, b"signature")]);
        for len in 0..valid.len() {
            assert!(MtcProof::from_bytes(&valid[..len]).is_err(), "{len} bytes");
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            MtcProof::from_bytes(&trailing),
            invalid("data follows the proof")
        );
        assert_eq!(
            MtcProof::from_bytes(&encode(&[], 8, 4, &[], &[])),
            invalid("the subtree ends before it starts")
        );
        let unsorted =
            invalid("the cosignatures are not sorted by cosigner ID, or a cosigner ID repeats");
        let misordered: [[(&[u8], &[u8]); 2]; 3] = [
            [(LONG_ID, b"a"), (SHORT_ID, b"b")],
            [(SHORT_ID, b"a"), (SHORT_ID, b"b")],
            // 32473.102 after 32473.101.
            [(&[0x81, 0xfd, 0x59, 0x66], b"a"), (SHORT_ID, b"b")],
        ];
        for cosignatures in misordered {
            assert_eq!(
                MtcProof::from_bytes(&encode(&[], 0, 8, &[], &cosignatures)),
                unsorted,
                "{cosignatures:?}"
            );
        }
        assert_eq!(
            MtcProof::from_bytes(&encode(&[], 0, 8, &[], &[(&[], b"a")])),
            Err(ProtoError::InvalidTrustAnchorId {
                reason: "the ID is empty"
            })
        );
    }
}
