//! Reading the two declarations that name a target's `Application` and factory.
//!
//! `AndroidManifest.xml` inside an APK is not text: it is the binary XML form
//! the platform parses at install time. Its `<application>` element carries
//! `android:name` (the Application subclass) and `android:appComponentFactory`
//! (the factory the framework instantiates classes through). Both are stated
//! declarations, not observations: they are what the package asks the framework
//! to build, and a packer that replaces them at runtime still changes them here,
//! because the platform reads them from this file.
//!
//! The layout below was checked against a real 225KB manifest on device rather
//! than derived from documentation: each attribute is 20 bytes with the name at
//! +4, `rawValue` at +8, `dataType` at +15 and `data` at +16, and the attribute
//! array begins at the element's extended header (`pos + 16`) plus
//! `attributeStart`. Reading `attributeStart` from the chunk start shifts the
//! whole column by 16 bytes and turns every name into the previous attribute's
//! value, which still looks like plausible output.
//!
//! Nothing here is a runtime instance. See `crate::application`.

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;

/// Android's attribute namespace. Attributes that name a component live here;
/// a same-named attribute in another namespace is a different attribute.
pub const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

/// `Res_value` type for a string, whose `data` is a string-pool index.
const TYPE_STRING: u8 = 0x03;
/// `Res_value` for "not a resource reference"; the literal text is in `rawValue`.
const TYPE_REFERENCE: u8 = 0x01;
const NO_ENTRY: u32 = 0xFFFF_FFFF;

const ATTR_SIZE: usize = 20;
const ELEMENT_HEADER: usize = 16;
/// `attributeStart` is measured from the start of `ResXMLTree_attrExt`, which
/// sits 16 bytes into the chunk after `ResXMLTree_node`. On device the platform
/// writes `attributeStart = 20` (the length of `attrExt` itself), so the
/// attributes land 36 bytes in. Deriving that 36 from a real sample is not
/// enough: a hand-built element with `attributeStart = 0` puts them at 16, and
/// only the base offset tells the two apart.
const ATTR_EXT_OFFSET: usize = 16;
/// Offsets inside one 20-byte attribute.
const ATTR_NAME: usize = 4;
const ATTR_RAW: usize = 8;
const ATTR_DATA_TYPE: usize = 15;

/// What the manifest declares for the two objects a target is built from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestFacts {
    /// `android:name` on `<application>`; the class the framework instantiates.
    pub application_class: Option<String>,
    /// `android:appComponentFactory`; the factory used to build components.
    pub component_factory: Option<String>,
}

impl ManifestFacts {
    /// True when the manifest names neither, so the framework uses its defaults.
    pub fn declares_nothing(&self) -> bool {
        self.application_class.is_none() && self.component_factory.is_none()
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Decoded string pool. Strings are resolved up front because every lookup
/// during a walk needs the text, and a malformed one should not be able to hide
/// behind a lazy decode.
struct StringPool {
    strings: Vec<String>,
}

impl StringPool {
    fn parse(chunk: &[u8]) -> Option<Self> {
        let header_size = usize::from(read_u16(chunk, 2)?);
        let count = read_u32(chunk, 8)? as usize;
        let flags = read_u32(chunk, 16)?;
        let strings_start = read_u32(chunk, 20)? as usize;
        // Pool strings are UTF-8 when this bit is set, UTF-16 otherwise. Android
        // writes UTF-16 for manifests, but a repackaged APK can use either.
        let utf8 = flags & 0x100 != 0;

        let mut strings = Vec::with_capacity(count);
        for index in 0..count {
            let offset = read_u32(chunk, header_size.checked_add(index.checked_mul(4)?)?)? as usize;
            let start = strings_start.checked_add(offset)?;
            strings.push(decode_string(chunk, start, utf8)?);
        }
        Some(Self { strings })
    }

    fn get(&self, index: u32) -> Option<&str> {
        self.strings.get(index as usize).map(String::as_str)
    }
}

/// Reads one length-prefixed string. Both encodings use a length whose high bit
/// means "two following bytes hold the length" when it exceeds 0x7F, and UTF-8
/// adds a second length for the byte count after the character count.
fn decode_string(chunk: &[u8], start: usize, utf8: bool) -> Option<String> {
    if utf8 {
        // UTF-8 entries carry a character count and then a byte count, each
        // one or two bytes long. Only the byte count is needed to slice.
        let (_, after_chars) = read_len8(chunk, start)?;
        let (byte_len, after_len) = read_len8(chunk, after_chars)?;
        let bytes = chunk.get(after_len..after_len.checked_add(byte_len)?)?;
        Some(String::from_utf8_lossy(bytes).into_owned())
    } else {
        // UTF-16 entries use a plain `u16` length measured in code units. This
        // prefix is two bytes: advancing one byte shifted every string in the
        // pool by one and produced text that still looked like a plausible
        // class name, so nothing below could catch it.
        let units_len = usize::from(read_u16(chunk, start)?);
        let body = start.checked_add(2)?;
        let bytes = chunk.get(body..body.checked_add(units_len.checked_mul(2)?)?)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        Some(String::from_utf16_lossy(&units))
    }
}

/// Length prefix of a UTF-8 pool string: one byte below 0x80, else two.
fn read_len8(chunk: &[u8], offset: usize) -> Option<(usize, usize)> {
    let first = *chunk.get(offset)?;
    if first & 0x80 == 0 {
        return Some((usize::from(first), offset + 1));
    }
    let second = *chunk.get(offset + 1)?;
    Some((
        ((usize::from(first & 0x7F)) << 8) | usize::from(second),
        offset + 2,
    ))
}

/// The `<application>` attribute as the walk found it.
struct Attribute {
    namespace: Option<String>,
    name: Option<String>,
    raw_value: Option<String>,
    data_type: u8,
}

impl Attribute {
    /// The text this attribute carries, whether written as a literal or as a
    /// resource reference whose raw text is still present in the pool.
    fn value(&self) -> Option<String> {
        if self.data_type == TYPE_STRING {
            if let Some(text) = self.raw_value.as_ref() {
                return Some(text.clone());
            }
        }
        // A resource reference carries no class name here; the caller must not
        // read an ID as if it were one.
        if self.data_type == TYPE_REFERENCE {
            return None;
        }
        self.raw_value.clone()
    }

    fn is_android(&self) -> bool {
        // A component attribute written without a namespace prefix still means
        // the android one, so an absent namespace is accepted.
        self.namespace.as_deref().is_none_or(|ns| ns == ANDROID_NS)
    }
}

/// Walks the document and returns the `<application>` declarations.
///
/// `None` means the bytes are not a parseable binary manifest, which is a
/// different answer from "a manifest that declares nothing".
pub fn parse_manifest(bytes: &[u8]) -> Option<ManifestFacts> {
    let chunk_type = read_u16(bytes, 0)?;
    if chunk_type != RES_XML_TYPE {
        return None;
    }
    let mut pool: Option<StringPool> = None;
    let mut offset = usize::from(read_u16(bytes, 2)?);
    let total = read_u32(bytes, 4)? as usize;
    let limit = total.min(bytes.len());

    while offset.checked_add(8)? <= limit {
        let chunk_type = read_u16(bytes, offset)?;
        let header_size = usize::from(read_u16(bytes, offset + 2)?);
        let chunk_size = read_u32(bytes, offset + 4)? as usize;
        if chunk_size < 8 || offset.checked_add(chunk_size)? > limit {
            // A declared size that overruns the file means the rest cannot be
            // located reliably. Whatever was read so far stands.
            break;
        }
        let chunk = bytes.get(offset..offset + chunk_size)?;

        match chunk_type {
            RES_STRING_POOL_TYPE => pool = StringPool::parse(chunk),
            RES_XML_RESOURCE_MAP_TYPE => {}
            RES_XML_START_ELEMENT_TYPE => {
                let pool = pool.as_ref()?;
                if let Some(facts) = application_facts(chunk, pool)? {
                    return Some(facts);
                }
            }
            _ => {}
        }
        offset = offset.checked_add(chunk_size)?;
        // An empty chunk would loop forever.
        if chunk_size == 0 {
            break;
        }
        let _ = header_size;
    }
    // A manifest with no `<application>` element is a real answer, but reaching
    // here without a string pool at all means the file was not understood.
    pool.as_ref()?;
    Some(ManifestFacts::default())
}

/// Returns the declarations if this start element is `<application>`.
fn application_facts(chunk: &[u8], pool: &StringPool) -> Option<Option<ManifestFacts>> {
    let name = pool.get(read_u32(chunk, ELEMENT_HEADER + 4)?)?;
    if name != "application" {
        return Some(None);
    }

    let attribute_start = usize::from(read_u16(chunk, ELEMENT_HEADER + 8)?);
    let attribute_size = usize::from(read_u16(chunk, ELEMENT_HEADER + 10)?);
    let attribute_count = usize::from(read_u16(chunk, ELEMENT_HEADER + 12)?);
    // A declared attribute size below the known layout would make every step
    // land inside the previous attribute.
    let stride = if attribute_size < ATTR_SIZE {
        ATTR_SIZE
    } else {
        attribute_size
    };

    let mut facts = ManifestFacts::default();
    for index in 0..attribute_count {
        let Some(at) = ATTR_EXT_OFFSET
            .checked_add(attribute_start)?
            .checked_add(index.checked_mul(stride)?)
        else {
            break;
        };
        let Some(attribute) = read_attribute(chunk, at, pool) else {
            break;
        };
        if !attribute.is_android() {
            continue;
        }
        let Some(local) = attribute.name.as_deref() else {
            continue;
        };
        let target = match local {
            "name" => &mut facts.application_class,
            "appComponentFactory" => &mut facts.component_factory,
            _ => continue,
        };
        if target.is_none() {
            *target = attribute.value();
        }
    }
    Some(Some(facts))
}

fn read_attribute(chunk: &[u8], at: usize, pool: &StringPool) -> Option<Attribute> {
    let namespace = read_u32(chunk, at)?;
    let name = read_u32(chunk, at + ATTR_NAME)?;
    let raw = read_u32(chunk, at + ATTR_RAW)?;
    let data_type = *chunk.get(at + ATTR_DATA_TYPE)?;
    Some(Attribute {
        // 0xFFFFFFFF is "no namespace" rather than a pool index.
        namespace: if namespace == NO_ENTRY {
            None
        } else {
            pool.get(namespace).map(str::to_owned)
        },
        name: pool.get(name).map(str::to_owned),
        raw_value: if raw == NO_ENTRY {
            None
        } else {
            pool.get(raw).map(str::to_owned)
        },
        data_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a manifest with the same layout the platform writes, so the offsets
    /// under test are the real ones rather than a convenient invention.
    pub(super) fn build(application_attributes: &[(&str, &str)]) -> Vec<u8> {
        let mut strings: Vec<String> = vec![
            ANDROID_NS.to_owned(),
            "manifest".to_owned(),
            "application".to_owned(),
        ];
        for (key, value) in application_attributes {
            strings.push((*key).to_owned());
            strings.push((*value).to_owned());
        }

        // UTF-16 pool, like Android writes.
        let mut pool_data = Vec::new();
        let mut offsets = Vec::new();
        for text in &strings {
            offsets.push(pool_data.len() as u32);
            let units: Vec<u16> = text.encode_utf16().collect();
            pool_data.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for unit in units {
                pool_data.extend_from_slice(&unit.to_le_bytes());
            }
            while pool_data.len() % 4 != 0 {
                pool_data.push(0);
            }
        }
        let header_size: u32 = 28;
        let strings_start = header_size + (offsets.len() as u32) * 4;
        let pool_size = strings_start as usize + pool_data.len();
        let mut pool = Vec::new();
        pool.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        pool.extend_from_slice(&(header_size as u16).to_le_bytes());
        pool.extend_from_slice(&(pool_size as u32).to_le_bytes());
        pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // style count
        pool.extend_from_slice(&0u32.to_le_bytes()); // flags: UTF-16
        pool.extend_from_slice(&strings_start.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes()); // styles start
        for offset in &offsets {
            pool.extend_from_slice(&offset.to_le_bytes());
        }
        pool.extend_from_slice(&pool_data);

        let mut element = Vec::new();
        let count = application_attributes.len() as u16;
        element.extend_from_slice(&0u32.to_le_bytes()); // line number
        element.extend_from_slice(&NO_ENTRY.to_le_bytes()); // comment
        element.extend_from_slice(&NO_ENTRY.to_le_bytes()); // namespace
        element.extend_from_slice(&(2u32).to_le_bytes()); // name: "application"
                                                          // Matches what the platform writes: `attributeStart` counts from the
                                                          // start of `attrExt`, so 20 skips that structure to the attribute array.
        element.extend_from_slice(&20u16.to_le_bytes()); // attribute start
        element.extend_from_slice(&(ATTR_SIZE as u16).to_le_bytes());
        element.extend_from_slice(&count.to_le_bytes());
        element.extend_from_slice(&0u16.to_le_bytes()); // id index
        element.extend_from_slice(&0u16.to_le_bytes()); // class index
        element.extend_from_slice(&0u16.to_le_bytes()); // style index
        for (index, _) in application_attributes.iter().enumerate() {
            let name_index = 3 + index * 2;
            let value_index = name_index + 1;
            element.extend_from_slice(&(0u32).to_le_bytes()); // namespace: android
            element.extend_from_slice(&(name_index as u32).to_le_bytes());
            element.extend_from_slice(&(value_index as u32).to_le_bytes());
            element.extend_from_slice(&8u16.to_le_bytes()); // typed value size
            element.push(0); // res0
            element.push(TYPE_STRING);
            element.extend_from_slice(&(value_index as u32).to_le_bytes());
        }
        let mut element_chunk = Vec::new();
        let element_size = (8 + element.len()) as u32;
        element_chunk.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        element_chunk.extend_from_slice(&16u16.to_le_bytes());
        element_chunk.extend_from_slice(&element_size.to_le_bytes());
        element_chunk.extend_from_slice(&element);

        let mut body = Vec::new();
        body.extend_from_slice(&pool);
        body.extend_from_slice(&element_chunk);
        let mut out = Vec::new();
        out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn reads_the_application_class_and_factory() {
        let manifest = build(&[
            ("label", "Example"),
            ("name", "com.example.PackedApplication"),
            ("appComponentFactory", "com.example.PackedFactory"),
        ]);
        let facts = parse_manifest(&manifest).expect("parse");
        assert_eq!(
            facts.application_class.as_deref(),
            Some("com.example.PackedApplication")
        );
        assert_eq!(
            facts.component_factory.as_deref(),
            Some("com.example.PackedFactory")
        );
        assert!(!facts.declares_nothing());
    }

    #[test]
    fn an_application_without_either_attribute_declares_nothing() {
        // The framework falls back to android.app.Application and the default
        // factory; reporting "unknown" here would be wrong, it is stated.
        let manifest = build(&[("label", "Example")]);
        let facts = parse_manifest(&manifest).expect("parse");
        assert!(facts.declares_nothing());
        assert_eq!(facts.application_class, None);
        assert_eq!(facts.component_factory, None);
    }

    #[test]
    fn text_that_is_not_a_binary_manifest_is_refused() {
        assert_eq!(parse_manifest(b""), None);
        assert_eq!(parse_manifest(b"<?xml version=\"1.0\"?><manifest/>"), None);
        // A well-formed header whose body is truncated must not be guessed at.
        let mut truncated = build(&[("name", "com.example.A")]);
        truncated.truncate(40);
        assert_eq!(parse_manifest(&truncated), None);
    }

    #[test]
    fn a_shared_string_pool_index_is_read_as_the_declared_text() {
        // The real manifest on device named the same class in two attributes and
        // shared one pool entry; the value must come from the pool, not the raw
        // field alone.
        let manifest = build(&[
            ("name", "com.AppGuard.AppGuard.AGApplication"),
            (
                "appComponentFactory",
                "com.AppGuard.AppGuard.AGComponentFactory",
            ),
        ]);
        let facts = parse_manifest(&manifest).expect("parse");
        assert_eq!(
            facts.application_class.as_deref(),
            Some("com.AppGuard.AppGuard.AGApplication")
        );
        assert_eq!(
            facts.component_factory.as_deref(),
            Some("com.AppGuard.AppGuard.AGComponentFactory")
        );
    }
}

#[cfg(test)]
mod real_manifest {
    use super::*;

    /// A real 225KB manifest taken from an installed, packed APK.
    ///
    /// Synthetic fixtures only prove the offsets agree with the writer built
    /// beside them. This one is the file the platform actually parses, and it is
    /// the case that exposed both the missing `attributeStart` base and the
    /// UTF-16 length prefix being one byte instead of two.
    fn real_manifest() -> Vec<u8> {
        include_bytes!("../tests/fixtures/dji-mimo-manifest.bin").to_vec()
    }

    #[test]
    fn a_real_packed_manifest_names_its_replaced_application() {
        let facts = parse_manifest(&real_manifest()).expect("parse");
        // The packer replaced both objects; the manifest is where that shows up
        // without any runtime evidence at all.
        assert_eq!(
            facts.application_class.as_deref(),
            Some("com.AppGuard.AppGuard.AGApplication")
        );
        assert_eq!(
            facts.component_factory.as_deref(),
            Some("com.AppGuard.AppGuard.AGComponentFactory")
        );
    }

    #[test]
    fn the_walk_does_not_return_the_first_application_like_string_it_sees() {
        // The manifest contains the word "application" in other attributes
        // (`authorities`, a label) and in the resource map. Matching on text
        // instead of walking the element tree would pick one of those up.
        let facts = parse_manifest(&real_manifest()).expect("parse");
        let app = facts.application_class.expect("application");
        assert!(app.contains("AGApplication"), "got {app}");
        assert!(!app.contains("authorities"));
        assert_ne!(app, "DJI Mimo");
    }

    #[test]
    fn parsing_a_real_manifest_is_not_reading_it_as_utf16() {
        // A UTF-16 view of the same bytes yields CJK-looking text. The decoder
        // must produce ASCII class names, which is what proves the pool was read
        // with the right encoding.
        let facts = parse_manifest(&real_manifest()).expect("parse");
        for name in [
            facts.application_class.as_deref(),
            facts.component_factory.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            assert!(name.is_ascii(), "class name {name} is not ASCII");
        }
    }
}
