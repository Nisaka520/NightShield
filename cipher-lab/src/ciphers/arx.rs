use crate::private_params::{ARX_ADD, ARX_ROT, ARX_XOR};
use crate::traits::{Block, BlockCipher};
use zeroize::Zeroize;

pub struct Arx;

impl BlockCipher for Arx {
    fn name(&self) -> &'static str {
        "arx"
    }
    fn id(&self) -> u8 {
        1
    }

    // 四个小端字分别编码。模加允许回绕，旋转不会丢掉高位，异或自身可逆。
    fn encode(&self, block: &mut Block) {
        for word in block.as_chunks_mut::<4>().0 {
            let mut x = u32::from_le_bytes(*word);
            *word = (x.wrapping_add(ARX_ADD).rotate_left(ARX_ROT) ^ ARX_XOR).to_le_bytes();
            x.zeroize();
        }
    }

    // 逆序撤销三个操作。全程使用公开的常量，没有按输入值查表。
    fn decode(&self, block: &mut Block) {
        for word in block.as_chunks_mut::<4>().0 {
            let mut x = u32::from_le_bytes(*word);
            *word = (x ^ ARX_XOR)
                .rotate_right(ARX_ROT)
                .wrapping_sub(ARX_ADD)
                .to_le_bytes();
            x.zeroize();
        }
    }
}
