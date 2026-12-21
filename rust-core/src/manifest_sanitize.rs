// Binary Android XML (AXML) in-place split-flag sanitizer.
// Neutralizes Play Store split metadata keys/attributes using exact same-length replacements
// so string pool offsets, indices, and chunk sizes remain 100% intact.

const REPLACEMENTS: &[(&[u8], &[u8])] = &[
    (
        b"com.android.vending.splits.required",
        b"com.android.vending.splits.merged__",
    ),
    (b"com.android.vending.splits", b"com.android.vending.merged"),
    (
        b"com.android.vending.derived.apk.id",
        b"com.android.vending.merged_.apk.id",
    ),
    (b"com.android.stamp.source", b"com.android.stmp_.source"),
    (b"com.android.stamp.type", b"com.android.stmp_.type"),
    (b"requiredSplitTypes", b"__req_SplitTypes__"),
    (b"isSplitRequired", b"__isSplitReqd__"),
    (b"configForSplit", b"__cfgForSplit_"),
    (b"isFeatureSplit", b"__isFeatSplit_"),
    (b"isolatedSplits", b"__isolated_spt"),
    (b"splitTypes", b"__sptTypes"),
];

#[allow(dead_code)]
pub fn sanitize_axml(data: &[u8]) -> Vec<u8> {
    sanitize_axml_with_report(data).0
}

/// Sanitizes split and Play stamp metadata strings in-place (exact same byte length)
/// and returns `(sanitized_bytes, replacement_count)`.
pub fn sanitize_axml_with_report(data: &[u8]) -> (Vec<u8>, usize) {
    let mut buffer = data.to_vec();
    if buffer.len() < 8 {
        return (buffer, 0);
    }

    let mut count = 0usize;
    for &(target, replacement) in REPLACEMENTS {
        debug_assert_eq!(target.len(), replacement.len());
        count += replace_all(&mut buffer, target, replacement);
    }
    for &(target, replacement) in REPLACEMENTS {
        let u16_target = to_utf16le(target);
        let u16_replacement = to_utf16le(replacement);
        count += replace_all(&mut buffer, &u16_target, &u16_replacement);
    }
    (buffer, count)
}

fn replace_all(buffer: &mut [u8], target: &[u8], replacement: &[u8]) -> usize {
    if target.is_empty() || buffer.len() < target.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut i = 0;
    while i + target.len() <= buffer.len() {
        if &buffer[i..i + target.len()] == target {
            buffer[i..i + target.len()].copy_from_slice(replacement);
            count += 1;
            i += target.len();
        } else {
            i += 1;
        }
    }
    count
}

fn to_utf16le(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(b);
        out.push(0x00);
    }
    out
}
