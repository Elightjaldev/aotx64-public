use super::{
    Export, Exports, Headers, Import, ImportDll, PeImage, RuntimeFunction, Section, Tls, UnwindInfo,
};
use std::fmt::Write;

#[derive(Default)]
pub struct InspectOptions {
    pub sections: bool,
    pub pdata: bool,
    pub imports: bool,
    pub exports: bool,
    pub tls: bool,
}

trait Json {
    fn json(&self, out: &mut String);
}

impl Json for str {
    fn json(&self, out: &mut String) {
        out.push('"');
        for c in self.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\x00'..='\x1f' => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                _ => out.push(c),
            }
        }
        out.push('"');
    }
}

impl Json for String {
    fn json(&self, out: &mut String) {
        self.as_str().json(out);
    }
}

macro_rules! numbers {
    ($($ty:ty),*) => { $(impl Json for $ty {
        fn json(&self, out: &mut String) {let _ = write!(out, "{self}");}
    })* };
}
numbers!(u8, u16, u32, u64);

impl<T: Json> Json for Box<T> {
    fn json(&self, out: &mut String) {
        self.as_ref().json(out);
    }
}
impl<T: Json> Json for Option<T> {
    fn json(&self, out: &mut String) {
        match self {
            Some(v) => v.json(out),
            None => out.push_str("null"),
        }
    }
}
impl<T: Json> Json for Vec<T> {
    fn json(&self, out: &mut String) {
        out.push('[');
        for (i, item) in self.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            item.json(out);
        }
        out.push(']');
    }
}

// The field lists are also the stable wire order; no map iteration or timestamps.
macro_rules! object {
    ($ty:ty, $first:ident $(, $field:ident)* $(,)?) => {
        impl Json for $ty {
            fn json(&self, out: &mut String) {
                out.push_str(concat!("{\"", stringify!($first), "\":"));
                self.$first.json(out);
                $(out.push_str(concat!(",\"", stringify!($field), "\":"));
                  self.$field.json(out);)*
                out.push('}');
            }
        }
    };
}
object!(
    Headers,
    machine,
    entry_point_rva,
    image_base,
    size_of_image,
    size_of_headers
);
object!(
    Section,
    name,
    virtual_address,
    virtual_size,
    raw_data_ptr,
    raw_data_size,
    characteristics
);
object!(RuntimeFunction, begin_rva, end_rva, unwind_info_rva, unwind);
object!(
    UnwindInfo,
    version,
    flags,
    size_of_prolog,
    count_of_codes,
    frame_register,
    frame_offset,
    handler_rva,
    chained
);
object!(ImportDll, dll_name, first_thunk, symbols);
object!(Import, iat_rva, ordinal, hint, name);
object!(Exports, dll_name, ordinal_base, entries);
object!(Export, ordinal, name, rva, forwarder);
object!(
    Tls,
    start_address_of_raw_data,
    end_address_of_raw_data,
    address_of_index,
    address_of_callbacks,
    size_of_zero_fill,
    characteristics,
    callback_rvas
);

impl PeImage<'_> {
    /// Empty filter means all five groups. Header and input digest are unconditional.
    pub fn to_json(&self, opt: &InspectOptions) -> String {
        let mut out = String::from("{\"sha256\":\"");
        for b in self.sha256 {
            let _ = write!(out, "{b:02x}");
        }
        out.push_str("\",\"headers\":");
        self.headers.json(&mut out);
        let all = !(opt.sections || opt.pdata || opt.imports || opt.exports || opt.tls);
        macro_rules! group {
            ($field:ident) => {
                if all || opt.$field {
                    out.push_str(concat!(",\"", stringify!($field), "\":"));
                    self.$field.json(&mut out);
                }
            };
        }
        group!(sections);
        group!(pdata);
        group!(imports);
        group!(exports);
        group!(tls);
        out.push('}');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::Json;
    #[test]
    fn escapes_control_characters() {
        let mut out = String::new();
        "\"\\\x08\x0c\n\r\t\x00\x1fЖ".json(&mut out);
        assert_eq!(out, r#""\"\\\b\f\n\r\t\u0000\u001fЖ""#);
        let mut all = String::new();
        ('\0'..='\x1f').collect::<String>().json(&mut all);
        assert!(!all.chars().any(|c| c < ' '));
    }
}
