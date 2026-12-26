use crate::private_params::FEISTEL_ROT;
use crate::traits::{Block, BlockCipher};
use zeroize::Zeroize;

pub struct Feistel;

// 一次公开的左右半块变换。F 可以丢信息，因为整个右半块仍被保留。
fn f(x: u64) -> u64 {
    x & x.rotate_left(FEISTEL_ROT)
}

impl BlockCipher for Feistel {
    fn name(&self) -> &'static str {
        "feistel"
    }
    fn id(&self) -> u8 {
        2
    }

    // (L, R) -> (R, L XOR F(R))
    fn encode(&self, block: &mut Block) {
        let mut pair = u128::from_le_bytes(*block);
        let mut r = (pair >> 64) as u64;
        let mut l = pair as u64;
        *block = (u128::from(r) | (u128::from(l ^ f(r)) << 64)).to_le_bytes();
        pair.zeroize();
        l.zeroize();
        r.zeroize();
    }

    // 先交换两半，调用同一操作，再交换回来，无需 F 的逆函数。
    fn decode(&self, block: &mut Block) {
        block.rotate_left(8);
        self.encode(block);
        block.rotate_left(8);
    }
}
