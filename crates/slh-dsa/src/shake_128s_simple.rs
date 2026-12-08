use crate::parameter_set::ParameterSet;

const SHAKE_128S_NODE_BYTE_LENGTH: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shake128sSimple;

impl ParameterSet for Shake128sSimple {
    type Node = [u8; SHAKE_128S_NODE_BYTE_LENGTH];

    const HYPERTREE_HEIGHT: usize = 63;
    const HYPERTREE_LAYER_COUNT: usize = 7;
    const FORS_TREE_HEIGHT: usize = 12;
    const FORS_TREE_COUNT: usize = 14;
}

const _: () = Shake128sSimple::PARAMETERS_ARE_CONSISTENT;

#[cfg(test)]
mod tests {
    use super::Shake128sSimple;
    use crate::parameter_set::ParameterSet;

    #[test]
    fn wots_uses_thirty_two_message_chains_and_three_checksum_chains() {
        assert_eq!(Shake128sSimple::WOTS_MESSAGE_CHAIN_COUNT, 32);
        assert_eq!(Shake128sSimple::WOTS_CHECKSUM_CHAIN_COUNT, 3);
        assert_eq!(Shake128sSimple::WOTS_CHAIN_COUNT, 35);
    }

    #[test]
    fn message_digest_splits_into_fors_tree_and_leaf_parts() {
        assert_eq!(Shake128sSimple::FORS_MESSAGE_BYTE_LENGTH, 21);
        assert_eq!(Shake128sSimple::TREE_INDEX_BYTE_LENGTH, 7);
        assert_eq!(Shake128sSimple::LEAF_INDEX_BYTE_LENGTH, 2);
        assert_eq!(Shake128sSimple::MESSAGE_DIGEST_BYTE_LENGTH, 30);
    }

    #[test]
    fn key_and_signature_lengths_match_the_specification_table() {
        assert_eq!(Shake128sSimple::PUBLIC_KEY_BYTE_LENGTH, 32);
        assert_eq!(Shake128sSimple::SIGNATURE_BYTE_LENGTH, 7856);
    }
}
