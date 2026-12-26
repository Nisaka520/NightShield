//! 离线练习入口。只修改公开表示和它的逆操作，密钥与认证路径由公共层处理。
//! 公开参数集中到 profile.toml，改变格式时更新版本、指纹和已知答案。

use crate::private_params::CUSTOM_SHIFT;
use crate::traits::{Block, BlockCipher};

pub struct MyCustom;

impl BlockCipher for MyCustom {
    fn name(&self) -> &'static str {
        "my_custom"
    }
    fn id(&self) -> u8 {
        4
    }

    fn encode(&self, block: &mut Block) {
        // 正向示例：将前几个字节移到末尾，再反转每个四字节小组。
        block.rotate_left(CUSTOM_SHIFT % 16);
        for lane in block.as_chunks_mut::<4>().0 {
            lane.reverse();
        }
    }

    fn decode(&self, block: &mut Block) {
        // 逆向必须以相反顺序撤销每一步。长度不足一块的尾部由公共层处理。
        for lane in block.as_chunks_mut::<4>().0 {
            lane.reverse();
        }
        block.rotate_right(CUSTOM_SHIFT % 16);
    }
}
