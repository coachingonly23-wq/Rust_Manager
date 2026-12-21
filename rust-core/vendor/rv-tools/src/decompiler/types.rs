//! DEX descriptor -> Java type name conversion and small helpers.

pub fn descriptor_to_java(desc: &str) -> String {
    if desc.is_empty() {
        return "Object".to_string();
    }
    if let Some(rest) = desc.strip_prefix('[') {
        return format!("{}[]", descriptor_to_java(rest));
    }
    match desc {
        "V" => "void".to_string(),
        "Z" => "boolean".to_string(),
        "B" => "byte".to_string(),
        "S" => "short".to_string(),
        "C" => "char".to_string(),
        "I" => "int".to_string(),
        "J" => "long".to_string(),
        "F" => "float".to_string(),
        "D" => "double".to_string(),
        _ => {
            let inner = desc
                .strip_prefix('L')
                .and_then(|s| s.strip_suffix(';'))
                .unwrap_or(desc);
            inner.replace(['/', '$'], ".")
        }
    }
}

pub fn is_wide_descriptor(desc: &str) -> bool {
    matches!(desc, "J" | "D")
}

pub fn primitive_of_op_suffix(mnemonic: &str) -> Option<&'static str> {
    // e.g. add-int, aget-object -> java primitive/object marker string
    for (suffix, java) in [
        ("-boolean", "boolean"),
        ("-byte", "byte"),
        ("-char", "char"),
        ("-short", "short"),
        ("-int", "int"),
        ("-long", "long"),
        ("-float", "float"),
        ("-double", "double"),
        ("-object", "Object"),
        ("-wide", "long"),
    ] {
        if mnemonic.ends_with(suffix) {
            return Some(java);
        }
    }
    None
}

/// Split a proto descriptor into (param descriptors, return descriptor).
pub fn split_proto(proto: &str) -> (Vec<String>, String) {
    let chars: Vec<char> = proto.chars().collect();
    let mut params = Vec::new();
    let mut i = 1usize;
    while i < chars.len() && chars[i] != ')' {
        let start = i;
        if chars[i] == 'L' {
            while i < chars.len() && chars[i] != ';' {
                i += 1;
            }
            i += 1;
        } else if chars[i] == '[' {
            while i < chars.len() && chars[i] == '[' {
                i += 1;
            }
            if i < chars.len() && chars[i] == 'L' {
                while i < chars.len() && chars[i] != ';' {
                    i += 1;
                }
                i += 1;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
        params.push(chars[start..i].iter().collect());
    }
    let ret: String = if i + 1 < chars.len() {
        chars[i + 1..].iter().collect()
    } else {
        String::new()
    };
    (params, ret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        assert_eq!(descriptor_to_java("I"), "int");
        assert_eq!(descriptor_to_java("J"), "long");
        assert_eq!(descriptor_to_java("Ljava/lang/String;"), "java.lang.String");
        assert_eq!(
            descriptor_to_java("Lcom/foo/Outer$Inner;"),
            "com.foo.Outer.Inner"
        );
        assert_eq!(descriptor_to_java("[[I"), "int[][]");
        assert_eq!(
            descriptor_to_java("[Ljava/lang/Object;"),
            "java.lang.Object[]"
        );
        assert_eq!(descriptor_to_java("V"), "void");
        let (params, ret) = split_proto("(IJLjava/lang/String;)Z");
        assert_eq!(params, vec!["I", "J", "Ljava/lang/String;"]);
        assert_eq!(ret, "Z");
    }
}
