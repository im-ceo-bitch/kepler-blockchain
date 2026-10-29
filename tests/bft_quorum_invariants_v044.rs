//! Small exhaustive four-validator quorum-intersection model. Not a proof of
//! live BFT correctness: checks one prerequisite under <=1 Byzantine signer.
#[test]
fn every_two_strict_three_of_four_quorums_intersect_in_at_least_two_signers() {
    let mut quorums = Vec::new();
    for mask in 0u8..16 {
        if mask.count_ones() > 2 {
            quorums.push(mask);
        }
    }
    assert_eq!(quorums.len(), 5); // four 3/4 subsets, one 4/4
    for &a in &quorums {
        for &b in &quorums {
            assert!((a & b).count_ones() >= 2);
            // With at most one Byzantine validator, the intersection
            // necessarily contains an honest validator.
            for bad in 0..4 {
                let honest = (a & b) & !(1u8 << bad);
                assert_ne!(honest, 0);
            }
        }
    }
}

#[test]
fn strict_quorum_excludes_two_of_four_even_if_two_more_are_offline() {
    for mask in 0u8..16 {
        if mask.count_ones() <= 2 {
            assert!(mask.count_ones() * 3 <= 4 * 2);
        }
    }
}
