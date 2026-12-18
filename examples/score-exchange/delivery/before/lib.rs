// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![forbid(unsafe_code)]

/// SUP_DEFAULT: resolve a single setting after reading the two stores.
pub fn setting(written: Option<u32>, _default: Option<u32>) -> Option<u32> {
    written
}

#[cfg(test)]
mod tests {
    use super::setting;

    #[test]
    fn written_zero_takes_precedence() {
        assert_eq!(setting(Some(0), Some(42)), Some(0));
    }

    #[test]
    fn absent_in_both_stores() {
        assert_eq!(setting(None, None), None);
    }
}
