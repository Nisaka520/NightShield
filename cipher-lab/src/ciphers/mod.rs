//! 四种公开数据表示。每种都没有密钥、密钥调度或保密承诺。

mod arx;
mod feistel;
mod my_custom;
mod spn;

use crate::traits::StreamTransform;

pub const LAYERS: [&dyn StreamTransform; 4] = [
    &arx::Arx,
    &feistel::Feistel,
    &spn::Spn,
    &my_custom::MyCustom,
];

pub fn named(name: &str) -> Option<&'static dyn StreamTransform> {
    LAYERS.into_iter().find(|layer| layer.name() == name)
}

pub fn by_id(id: u8) -> Option<&'static dyn StreamTransform> {
    LAYERS.into_iter().find(|layer| layer.id() == id)
}
