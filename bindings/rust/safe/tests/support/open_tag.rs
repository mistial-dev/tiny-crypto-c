// SPDX-License-Identifier: GPL-2.0-or-later
//! Open a vector with its own tag length, through the method that length needs.

macro_rules! open_vector {
    ($key:expr, $full:ident, $short:ident, $length:ty, $tag:ident, ($($arg:expr),*)) => {{
        let length = <$length>::try_from($tag.as_bytes().len()).unwrap();
        // Without the footgun no short length converts, and callers skip it.
        #[cfg(tc_footgun_short_tags)]
        let opened = if length.is_short() {
            $key.$short($($arg,)* &$tag, length)
        } else {
            $key.$full($($arg,)* &$tag, length)
        };
        #[cfg(not(tc_footgun_short_tags))]
        let opened = $key.$full($($arg,)* &$tag, length);
        opened
    }};
}
