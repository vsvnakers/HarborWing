use std::{cmp::Reverse, ptr, slice};

fn rank(pairs: &[[u64; 2]], limit: usize) -> Vec<usize> {
    let mut indices: Vec<_> = (0..pairs.len()).collect();
    let key = |&i: &usize| {
        let [up, down] = pairs[i];
        (Reverse(up as u128 + down as u128), i)
    };
    if limit < indices.len() {
        indices.select_nth_unstable_by_key(limit, key);
        indices.truncate(limit);
    }
    indices.sort_unstable_by_key(key);
    indices
}

/// Return the number of indices written, in descending byte order.
///
/// # Safety
/// Input must contain n aligned pairs. Output must hold min(n, limit)
/// aligned indices and must be disjoint from the input.
#[no_mangle]
pub unsafe extern "C" fn wing_top(
    input: *const [u64; 2], n: usize, limit: usize, output: *mut usize,
) -> usize {
    if input.is_null() || output.is_null() || n > 1_000_000 || limit == 0 {
        return 0;
    }
    let indices = rank(slice::from_raw_parts(input, n), limit);
    ptr::copy_nonoverlapping(indices.as_ptr(), output, indices.len());
    indices.len()
}

#[test]
fn stable_and_wide() {
    let data = [[2, 2], [3, 1], [u64::MAX, 1], [0, 0]];
    assert_eq!(rank(&data, 2), [2, 0]);
    assert_eq!(rank(&data, 6), [2, 0, 1, 3]);
    assert_eq!(rank(&[], 1), []);
    assert_eq!(rank(&data, 0), []);
}
