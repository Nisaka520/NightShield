use crate::private_params::SPN_ROT;
use crate::traits::{Block, BlockCipher};
use zeroize::Zeroizing;

pub struct Spn;

// 把分组看成四个并列的位平面。对相同位号的四个比特同时做布尔代换，
// 等价于并行处理 32 个小单元。控制位保持原值，所以再做一次就能撤销。
fn substitute(planes: &mut [u32; 4]) {
    planes[0] ^= planes[1] & planes[2];
    planes[3] ^= planes[1] | planes[2];
}

fn map(block: &mut Block, inverse: bool) {
    let mut planes = Zeroizing::new([0u32; 4]);
    let words = block.as_chunks_mut::<4>().0;
    for (plane, word) in planes.iter_mut().zip(words.iter()) {
        *plane = u32::from_le_bytes(*word);
    }
    // 线性层只移动各平面中的比特位置。分支取决于公开方向。
    if !inverse {
        substitute(&mut planes);
    }
    for (plane, shift) in planes.iter_mut().zip(SPN_ROT) {
        *plane = if inverse {
            plane.rotate_right(shift)
        } else {
            plane.rotate_left(shift)
        };
    }
    if inverse {
        substitute(&mut planes);
    }
    for (word, plane) in words.iter_mut().zip(planes.iter()) {
        *word = plane.to_le_bytes();
    }
}

impl BlockCipher for Spn {
    fn name(&self) -> &'static str {
        "spn"
    }
    fn id(&self) -> u8 {
        3
    }
    fn encode(&self, block: &mut Block) {
        map(block, false);
    }
    fn decode(&self, block: &mut Block) {
        map(block, true);
    }
}
