use crate::parameter_set::ParameterSet;
use crate::shake_128s::Shake128s;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TurboShake128s;

impl ParameterSet for TurboShake128s {
    type Node = <Shake128s as ParameterSet>::Node;

    const HYPERTREE_HEIGHT: usize = Shake128s::HYPERTREE_HEIGHT;
    const HYPERTREE_LAYER_COUNT: usize = Shake128s::HYPERTREE_LAYER_COUNT;
    const FORS_TREE_HEIGHT: usize = Shake128s::FORS_TREE_HEIGHT;
    const FORS_TREE_COUNT: usize = Shake128s::FORS_TREE_COUNT;
}

const _: () = TurboShake128s::PARAMETERS_ARE_CONSISTENT;
