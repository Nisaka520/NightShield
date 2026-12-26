//! Private v1 boundary. No data-dependent dispatch or key material here.
pub(super) trait Payload {
    fn before_seal(bytes: &mut [u8]) -> &mut [u8];
    fn after_open(bytes: &mut [u8]) -> &mut [u8];
}

pub(super) struct V1;

impl Payload for V1 {
    #[inline(always)]
    fn before_seal(bytes: &mut [u8]) -> &mut [u8] {
        bytes
    }

    #[inline(always)]
    fn after_open(bytes: &mut [u8]) -> &mut [u8] {
        bytes
    }
}
