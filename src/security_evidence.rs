//! OFFLINE evidence review only. No stake mutation, automatic slashing or key custody.
use crate::{
    bft_phase2::Phase2Vote,
    codec,
    consensus::{ValidatorSet, VoteStep},
};

/// Verify two incompatible votes from the same validator in the same slot.
/// The set must come from a trusted historical checkpoint, never the accuser.
/// The identifier is per slot (not per pair), so a future slash registry can deduplicate.
/// No penalty is applied here. Different rounds or phases are not equivocation.
pub fn equivocation_id(
    set: &ValidatorSet,
    a: &Phase2Vote,
    b: &Phase2Vote,
) -> Result<String, String> {
    a.verify(set).map_err(|e| e.to_string())?;
    b.verify(set).map_err(|e| e.to_string())?;
    if a.signer != b.signer
        || a.height != b.height
        || a.round != b.round
        || a.step != b.step
        || a.target == b.target
    {
        return Err("not conflicting votes in one authenticated slot".into());
    }
    let mut bytes = b"SPIDER/SECURITY/EQUIVOCATION-SLOT/V1\0".to_vec();
    for value in [
        &a.chain_id,
        &a.genesis_hash,
        &a.validator_set_hash,
        &a.signer,
    ] {
        codec::push_str(&mut bytes, value);
    }
    codec::push_u64(&mut bytes, a.height);
    codec::push_u64(&mut bytes, u64::from(a.round));
    codec::push_u8(
        &mut bytes,
        match a.step {
            VoteStep::Prevote => 1,
            VoteStep::Precommit => 2,
        },
    );
    Ok(codec::hex_hash(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bft_phase2::Ballot, consensus::Validator, crypto};
    use ed25519_dalek::SigningKey;
    fn vote(set: &ValidatorSet, key: &SigningKey, round: u32, target: Ballot) -> Phase2Vote {
        let signer = hex::encode(key.verifying_key().to_bytes());
        let mut b = b"SPIDER/BFT/PHASE2/VOTE/V1\0".to_vec();
        for x in [&set.chain_id, &set.genesis_hash, &set.hash()] {
            codec::push_str(&mut b, x);
        }
        codec::push_u64(&mut b, 1);
        codec::push_u64(&mut b, u64::from(round));
        codec::push_u8(&mut b, 1);
        match &target {
            Ballot::Nil => codec::push_u8(&mut b, 0),
            Ballot::Block(h) => {
                codec::push_u8(&mut b, 1);
                codec::push_str(&mut b, h);
            }
        }
        codec::push_str(&mut b, &signer);
        Phase2Vote {
            chain_id: set.chain_id.clone(),
            genesis_hash: set.genesis_hash.clone(),
            validator_set_hash: set.hash(),
            height: 1,
            round,
            step: VoteStep::Prevote,
            target,
            signer,
            signature: hex::encode(crypto::sign(key, &b)),
        }
    }
    #[test]
    fn only_signed_same_slot_conflicts_and_stable_id() {
        let k = SigningKey::from_bytes(&[61; 32]);
        let k2 = SigningKey::from_bytes(&[62; 32]);
        let members = [&k, &k2]
            .iter()
            .map(|key| Validator {
                public_key: hex::encode(key.verifying_key().to_bytes()),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new("offline-security".into(), "ab".repeat(32), members).unwrap();
        let a = vote(&set, &k, 0, Ballot::Block("11".repeat(32)));
        let b = vote(&set, &k, 0, Ballot::Nil);
        let c = vote(&set, &k, 0, Ballot::Block("22".repeat(32)));
        let id = equivocation_id(&set, &a, &b).unwrap();
        assert_eq!(id, equivocation_id(&set, &b, &a).unwrap());
        assert_eq!(id, equivocation_id(&set, &a, &c).unwrap());
        assert!(equivocation_id(&set, &a, &a).is_err());
        assert!(equivocation_id(&set, &a, &vote(&set, &k, 1, Ballot::Nil)).is_err());
        assert!(equivocation_id(&set, &a, &vote(&set, &k2, 0, Ballot::Nil)).is_err());
        let mut forged = b;
        forged.signature = "00".repeat(64);
        assert!(equivocation_id(&set, &a, &forged).is_err());
        let other = ValidatorSet::new(
            "other".into(),
            set.genesis_hash.clone(),
            set.members.clone(),
        )
        .unwrap();
        assert!(equivocation_id(&other, &a, &c).is_err());
    }
}
