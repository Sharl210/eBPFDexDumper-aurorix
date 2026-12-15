//! Reading the framework's own fields out of a live process.
//!
//! The component factory is built inside `LoadedApk`'s constructor, before any
//! application code runs, and `LoadedApk` itself is a boot-image class that the
//! interpreter never enters. No probe on method execution can see either event,
//! which is why runs kept reporting the factory as "not observed" while the
//! framework was holding one the whole time. Answering which factory is in use
//! therefore has to read the field the framework stored it in.
//!
//! Everything here rests on two primitives: a 32-bit compressed heap reference
//! and a 64-bit native pointer. Both go through a caller-supplied read function,
//! so the same logic runs against a live process and against a synthetic memory
//! image in a test.

/// The smallest value accepted as a heap pointer.
///
/// Zero is null and the first page is never a heap object, so a field holding a
/// small integer must not be followed as a reference.
const MIN_POINTER: u64 = 0x1000;

/// A mirrored object starts with a 4-byte class reference and a 4-byte monitor.
pub const OBJECT_HEADER_SIZE: u64 = 0x08;

/// `mirror::Class::dex_cache_`, a 32-bit `HeapReference<DexCache>`.
///
/// The same offset the BPF side uses for `class_dex_cache_offset`.
pub const CLASS_DEX_CACHE_OFFSET: u64 = 0x10;
/// `mirror::Class::name_`, a 32-bit `HeapReference<String>`.
///
/// ART fills this lazily from `ComputeName`, so it can still be null.
pub const CLASS_NAME_OFFSET: u64 = 0x1c;
/// `mirror::Class::super_class_`, a 32-bit `HeapReference<Class>`.
pub const CLASS_SUPER_CLASS_OFFSET: u64 = 0x20;
/// `mirror::Class::dex_type_idx_`, the DEX type index of this class.
///
/// Set when the class is defined, so unlike `name_` it is never absent.
pub const CLASS_DEX_TYPE_IDX_OFFSET: u64 = 0x4c;
/// `mirror::DexCache::dex_file_`, a native pointer to the `DexFile`.
pub const DEX_CACHE_DEX_FILE_OFFSET: u64 = 0x10;
/// `mirror::String::count_`, the character count with compression in the low bit.
pub const STRING_COUNT_OFFSET: u64 = 0x08;
/// The first character of a `mirror::String`, as Latin-1 or UTF-16.
pub const STRING_VALUE_OFFSET: u64 = 0x10;

/// Where `DexFile::begin_` sits, in the order to try them.
///
/// The field moved between ART releases (it is at +0x08 on some builds and +0x18
/// on Android 15), and the header check below rejects a wrong slot, so the same
/// fallback list the BPF side uses is repeated here rather than guessed at.
const DEX_FILE_BEGIN_OFFSETS: [u64; 5] = [0x08, 0x10, 0x18, 0x20, 0x28];
/// `DexHeader::file_size`.
const DEX_HEADER_FILE_SIZE_OFFSET: u64 = 0x20;
/// The smallest plausible DEX, its header being 0x70 bytes.
const MIN_DEX_SIZE: u32 = 0x70;
/// No real DEX approaches this; a larger number means the bytes are not a header.
const MAX_DEX_SIZE: u32 = 512 * 1024 * 1024;

/// How many bytes of one object to scan for references.
///
/// A `LoadedApk` carries a dozen reference fields before its first scalar, and an
/// `Application` subclass inherits several more, so a window this size covers both
/// without reading enough to be expensive.
const FIELD_WINDOW: u32 = 0x200;

/// Random access to another process's memory.
///
/// A short answer means the range was not fully readable; the caller must not
/// treat a partial read as content.
pub trait RemoteMemory {
    fn read(&self, pid: u32, address: u64, len: u32) -> Vec<u8>;
}

impl<F: Fn(u32, u64, u32) -> Vec<u8>> RemoteMemory for F {
    fn read(&self, pid: u32, address: u64, len: u32) -> Vec<u8> {
        self(pid, address, len)
    }
}

/// Typed reads over one target process.
pub struct HeapReader<'a> {
    pid: u32,
    memory: &'a dyn RemoteMemory,
}

impl<'a> HeapReader<'a> {
    pub fn new(pid: u32, memory: &'a dyn RemoteMemory) -> Self {
        Self { pid, memory }
    }

    /// Exactly `len` bytes at `address`, or `None` when the range was short.
    pub fn bytes(&self, address: u64, len: u32) -> Option<Vec<u8>> {
        if address < MIN_POINTER {
            return None;
        }
        let bytes = self.memory.read(self.pid, address, len);
        if bytes.len() != len as usize {
            return None;
        }
        Some(bytes)
    }

    /// Up to `len` bytes at `address`. For windows whose tail may run past the last
    /// readable page, where the readable part is still useful.
    pub fn bytes_partial(&self, address: u64, len: u32) -> Vec<u8> {
        if address < MIN_POINTER {
            return Vec::new();
        }
        self.memory.read(self.pid, address, len)
    }

    pub fn u32(&self, address: u64) -> Option<u32> {
        let bytes = self.bytes(address, 4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn u64(&self, address: u64) -> Option<u64> {
        let bytes = self.bytes(address, 8)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes);
        Some(u64::from_le_bytes(raw))
    }

    /// A 32-bit compressed heap reference stored at `address`.
    ///
    /// ART stores `HeapReference` as 32 bits on arm64 — that is what the BPF side
    /// already assumes when it reads `ArtMethod::declaring_class_` and
    /// `Class::dex_cache_`. Reading eight bytes here would fold the next field into
    /// the value and then follow the combination as an address.
    pub fn reference(&self, address: u64) -> Option<u64> {
        let value = u64::from(self.u32(address)?);
        if value < MIN_POINTER {
            return None;
        }
        Some(value)
    }
}

/// Resolves the descriptor of a runtime class, which needs the DEX defining it.
///
/// Implemented where DEX indexes are available, so this module stays free of the
/// index cache and of the process's DEX bookkeeping.
pub trait DescriptorSource {
    /// The descriptor of `class_ptr`, such as `Landroid/app/LoadedApk;`.
    fn descriptor_of(&self, class_ptr: u64) -> Option<String>;
}

/// Reads one `mirror::String` as text.
///
/// `count_` is ambiguous between two ART builds. With string compression on it
/// holds the character count shifted left one place, the low bit marking a Latin-1
/// body; with compression off it is the bare character count, which can be any
/// number including an odd one. The flag is a build-time constant, not something
/// stored beside the value, so it cannot be read out of `count_` itself.
///
/// Both readings are therefore tried, most likely first, and a candidate is
/// rejected when it decodes to text containing a NUL. That rejects the wrong
/// reading rather than picking one: treating a 31-character name as compressed
/// yields `"a\0n\0d\0…"`, and treating a compressed body as UTF-16 yields the same
/// kind of noise. A real class name has no NUL in it either way.
pub fn read_string(reader: &HeapReader<'_>, string_ptr: u64) -> Option<String> {
    let count = reader.u32(string_ptr + STRING_COUNT_OFFSET)?;
    let latin1_first = count & 1 == 1;
    let mut candidates = Vec::new();
    if latin1_first {
        candidates.push((count >> 1, true));
        candidates.push((count, false));
    } else {
        candidates.push((count, false));
        candidates.push((count >> 1, true));
    }
    for (length, compressed) in candidates {
        let length = length as usize;
        if length == 0 || length > 4096 {
            continue;
        }
        let Some(text) = read_string_body(reader, string_ptr, length, compressed) else {
            continue;
        };
        if !text.contains('\0') {
            return Some(text);
        }
    }
    None
}

fn read_string_body(
    reader: &HeapReader<'_>,
    string_ptr: u64,
    length: usize,
    compressed: bool,
) -> Option<String> {
    let value = string_ptr + STRING_VALUE_OFFSET;
    if compressed {
        let bytes = reader.bytes(value, length as u32)?;
        Some(bytes.into_iter().map(char::from).collect())
    } else {
        let bytes = reader.bytes(value, (length * 2) as u32)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16(&units).ok()
    }
}

/// `Landroid/app/LoadedApk;` → `android.app.LoadedApk`.
pub fn descriptor_to_class(descriptor: &str) -> String {
    descriptor
        .trim_start_matches('L')
        .trim_end_matches(';')
        .replace('/', ".")
}

/// `android.app.LoadedApk` → `Landroid/app/LoadedApk;`.
fn class_to_descriptor(class: &str) -> String {
    format!("L{};", class.replace('.', "/"))
}

/// One reference field found in an object, with the offset it sits at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldRef {
    pub offset: u32,
    pub pointer: u64,
}

/// The framework path that produced a factory answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameworkFactory {
    /// The live Application instance the walk started from.
    pub application: u64,
    /// The `LoadedApk` the framework attached to that application.
    pub loaded_apk: u64,
    /// Which `LoadedApk` field held the factory.
    pub loaded_apk_field: u32,
    /// The factory object itself.
    pub factory: u64,
    /// The factory's runtime class name, dotted.
    pub factory_class: String,
}

impl FrameworkFactory {
    /// Whether the framework fell back to its own default factory.
    ///
    /// `createAppFactory` returns `AppComponentFactory.DEFAULT` when the package
    /// declares no factory or the declared class cannot be built, so this one class
    /// name means "nothing was installed here".
    pub fn is_platform_default(&self) -> bool {
        self.factory_class == "android.app.AppComponentFactory"
    }
}

/// Walks every reference field of one object.
///
/// The window is read in a single call; a tail that runs past the last readable
/// page only shortens the list. Field order is not assumed — a `LoadedApk`'s layout
/// differs between releases, so callers identify fields by what they point at, not
/// by their offset.
pub fn field_references(reader: &HeapReader<'_>, object: u64) -> Vec<FieldRef> {
    let bytes = reader.bytes_partial(object, FIELD_WINDOW);
    let mut out = Vec::new();
    let mut offset = OBJECT_HEADER_SIZE as usize;
    while offset + 4 <= bytes.len() {
        let value = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        if u64::from(value) >= MIN_POINTER {
            out.push(FieldRef {
                offset: offset as u32,
                pointer: u64::from(value),
            });
        }
        offset += 4;
    }
    out
}

/// The runtime class pointer of an object.
pub fn class_of(reader: &HeapReader<'_>, object: u64) -> Option<u64> {
    reader.reference(object)
}

/// The runtime class name of an object, dotted, when its class can be named.
pub fn class_name_of(
    reader: &HeapReader<'_>,
    descriptors: &dyn DescriptorSource,
    object: u64,
) -> Option<String> {
    let class_ptr = class_of(reader, object)?;
    let descriptor = descriptor_of_class(reader, descriptors, class_ptr)?;
    Some(descriptor_to_class(&descriptor))
}

/// The descriptor of a class object.
///
/// `Class.name_` is tried first because it is one indirection away, but ART fills
/// it lazily from `ComputeName`, so it can still be null. The DEX type index is the
/// fallback: it is set when the class is defined and cannot be missing.
///
/// Always returns the `L...;` form, whichever path produced it, so callers compare
/// one shape.
pub fn descriptor_of_class(
    reader: &HeapReader<'_>,
    descriptors: &dyn DescriptorSource,
    class_ptr: u64,
) -> Option<String> {
    if let Some(name_ptr) = reader.reference(class_ptr + CLASS_NAME_OFFSET) {
        if let Some(text) = read_string(reader, name_ptr) {
            if let Some(descriptor) = as_descriptor(&text) {
                return Some(descriptor);
            }
        }
    }
    descriptors.descriptor_of(class_ptr)
}

/// Accepts either shape a class name appears in and returns the descriptor form.
///
/// `Class.name_` holds the dotted name while every DEX table holds the descriptor,
/// so a walk that mixes them compares `android.app.X` against `Landroid/app/X;` and
/// finds nothing. Text that fits neither shape is not a class name.
fn as_descriptor(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    let looks_like_segment = |rest: &str, separator: char| {
        !rest.is_empty()
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == separator || c == '_' || c == '$')
    };
    if let Some(inner) = trimmed.strip_prefix('L').and_then(|t| t.strip_suffix(';')) {
        return looks_like_segment(inner, '/').then(|| trimmed.to_owned());
    }
    if trimmed.contains('.') && looks_like_segment(trimmed, '.') {
        return Some(class_to_descriptor(trimmed));
    }
    None
}

/// Finds the `LoadedApk` the framework attached to `application`.
///
/// Two independent signals, either of which is enough: the candidate's class name,
/// and the back-reference from `LoadedApk.mApplication` to the application object we
/// started from. The back-reference needs no names at all, so it still answers when
/// the DEX that defines `LoadedApk` was never captured.
fn find_loaded_apk(
    reader: &HeapReader<'_>,
    descriptors: &dyn DescriptorSource,
    application: u64,
) -> Option<u64> {
    let mut back_reference = None;
    for field in field_references(reader, application) {
        if let Some(name) = class_name_of(reader, descriptors, field.pointer) {
            if name == "android.app.LoadedApk" {
                return Some(field.pointer);
            }
        }
        if back_reference.is_none() && holds_pointer_to(reader, field.pointer, application) {
            back_reference = Some(field.pointer);
        }
    }
    back_reference
}

/// Whether `object` has a reference field pointing at `target`.
///
/// This is the name-free half of `LoadedApk` recognition: the framework stores the
/// application it belongs to in `LoadedApk.mApplication`, so the pair points at each
/// other.
fn holds_pointer_to(reader: &HeapReader<'_>, object: u64, target: u64) -> bool {
    let target = target & 0xffff_ffff;
    field_references(reader, object)
        .iter()
        .any(|field| field.pointer & 0xffff_ffff == target)
}

/// Reads the factory the framework holds for one live application.
///
/// `LoadedApk.mAppComponentFactory` is the only place the answer exists: the
/// framework reads the class name out of `ApplicationInfo`, builds the instance
/// while constructing `LoadedApk`, and from then on only reads that field.
pub fn read_framework_factory(
    reader: &HeapReader<'_>,
    descriptors: &dyn DescriptorSource,
    application: u64,
) -> Option<FrameworkFactory> {
    let loaded_apk = find_loaded_apk(reader, descriptors, application)?;
    for field in field_references(reader, loaded_apk) {
        let Some(descriptor) = descriptor_of_class_of_object(reader, descriptors, field.pointer)
        else {
            continue;
        };
        let class = descriptor_to_class(&descriptor);
        if !class.ends_with("ComponentFactory") {
            continue;
        }
        return Some(FrameworkFactory {
            application,
            loaded_apk,
            loaded_apk_field: field.offset,
            factory: field.pointer,
            factory_class: class,
        });
    }
    None
}

fn descriptor_of_class_of_object(
    reader: &HeapReader<'_>,
    descriptors: &dyn DescriptorSource,
    object: u64,
) -> Option<String> {
    let class_ptr = class_of(reader, object)?;
    descriptor_of_class(reader, descriptors, class_ptr)
}

/// Reads a DEX header's declared size at `begin`, or `None` when it is not a DEX.
///
/// The magic plus a size that fits the file is what separates a real header from a
/// plausible-looking pointer in some other field.
pub fn dex_size_at(reader: &HeapReader<'_>, begin: u64) -> Option<u32> {
    let header = reader.bytes(begin, 0x24)?;
    if header.get(0..4)? != b"dex\n" {
        return None;
    }
    let at = DEX_HEADER_FILE_SIZE_OFFSET as usize;
    let size = u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]]);
    (MIN_DEX_SIZE..=MAX_DEX_SIZE)
        .contains(&size)
        .then_some(size)
}

/// The DEX a runtime class was defined in, as its `begin_` address and size.
///
/// Follows `Class.dex_cache_ → DexCache.dex_file_ → DexFile.begin_`, the same chain
/// the BPF side uses. Every candidate `begin_` offset is checked against the DEX
/// magic, so a wrong slot cannot be mistaken for an answer.
///
/// A boot-image class still has a `DexCache`, so this answers for `LoadedApk` too —
/// what it cannot do is hand back the file's bytes when the framework's own DEX was
/// never captured.
pub fn dex_of_class(reader: &HeapReader<'_>, class_ptr: u64) -> Option<(u64, u32)> {
    let dex_cache = reader.reference(class_ptr + CLASS_DEX_CACHE_OFFSET)?;
    let dex_file = reader.u64(dex_cache + DEX_CACHE_DEX_FILE_OFFSET)? & 0x0000_ffff_ffff_ffff;
    if dex_file < MIN_POINTER {
        return None;
    }
    for offset in DEX_FILE_BEGIN_OFFSETS {
        let Some(begin) = reader.u64(dex_file + offset) else {
            continue;
        };
        let begin = begin & 0x0000_ffff_ffff_ffff;
        if begin < MIN_POINTER {
            continue;
        }
        if let Some(size) = dex_size_at(reader, begin) {
            return Some((begin, size));
        }
    }
    None
}

/// The DEX type index of a class object.
///
/// This is the fallback identity for a class whose `name_` has not been computed
/// yet: it is written when the class is defined, so it is always present for a
/// class that came out of a DEX.
pub fn dex_type_idx_of_class(reader: &HeapReader<'_>, class_ptr: u64) -> Option<u32> {
    reader.u32(class_ptr + CLASS_DEX_TYPE_IDX_OFFSET)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// A synthetic target address space: object address → bytes.
    ///
    /// Every read is clipped to the object that owns the address, so a walk that
    /// steps past a field window sees a short read exactly as on a real target.
    #[derive(Default)]
    struct Image {
        regions: RefCell<HashMap<u64, Vec<u8>>>,
    }

    impl Image {
        fn alloc(&self, address: u64, bytes: Vec<u8>) {
            self.regions.borrow_mut().insert(address, bytes);
        }

        fn read(&self, _pid: u32, address: u64, len: u32) -> Vec<u8> {
            let regions = self.regions.borrow();
            let Some((base, bytes)) = regions
                .iter()
                .filter(|(base, _)| **base <= address)
                .max_by_key(|(base, _)| **base)
            else {
                return Vec::new();
            };
            let start = (address - base) as usize;
            if start >= bytes.len() {
                return Vec::new();
            }
            let take = (bytes.len() - start).min(len as usize);
            bytes[start..start + take].to_vec()
        }

        fn reader(&self) -> HeapReader<'_> {
            HeapReader::new(1, self)
        }
    }

    impl RemoteMemory for Image {
        fn read(&self, pid: u32, address: u64, len: u32) -> Vec<u8> {
            Image::read(self, pid, address, len)
        }
    }

    /// A class object whose `name_` already holds the dotted `name`.
    fn class_object(image: &Image, class_ptr: u64, name: &str) {
        let mut bytes = vec![0u8; 0x80];
        let string_ptr = class_ptr + 0x200;
        bytes[CLASS_NAME_OFFSET as usize..CLASS_NAME_OFFSET as usize + 4]
            .copy_from_slice(&(string_ptr as u32).to_le_bytes());
        image.alloc(class_ptr, bytes);
        string_object(image, string_ptr, name);
    }

    fn string_object(image: &Image, string_ptr: u64, text: &str) {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut bytes = vec![0u8; STRING_VALUE_OFFSET as usize + units.len() * 2];
        bytes[STRING_COUNT_OFFSET as usize..STRING_COUNT_OFFSET as usize + 4]
            .copy_from_slice(&(units.len() as u32).to_le_bytes());
        for (index, unit) in units.iter().enumerate() {
            let at = STRING_VALUE_OFFSET as usize + index * 2;
            bytes[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        }
        image.alloc(string_ptr, bytes);
    }

    /// An object of `class_ptr` whose fields point at `fields` (offset, target).
    fn object_with_fields(image: &Image, address: u64, class_ptr: u64, fields: &[(u32, u64)]) {
        let mut bytes = vec![0u8; FIELD_WINDOW as usize];
        bytes[0..4].copy_from_slice(&(class_ptr as u32).to_le_bytes());
        for (offset, target) in fields {
            let at = *offset as usize;
            bytes[at..at + 4].copy_from_slice(&(*target as u32).to_le_bytes());
        }
        image.alloc(address, bytes);
    }

    struct NoDescriptors;
    impl DescriptorSource for NoDescriptors {
        fn descriptor_of(&self, _class_ptr: u64) -> Option<String> {
            None
        }
    }

    struct FixedDescriptors(HashMap<u64, String>);
    impl DescriptorSource for FixedDescriptors {
        fn descriptor_of(&self, class_ptr: u64) -> Option<String> {
            self.0.get(&class_ptr).cloned()
        }
    }

    #[test]
    fn a_compressed_string_is_read_at_half_its_count() {
        let image = Image::default();
        let string_ptr = 0x10_0000u64;
        let text = "Landroid/app/LoadedApk;";
        let mut bytes = vec![0u8; STRING_VALUE_OFFSET as usize + text.len()];
        let count = ((text.len() as u32) << 1) | 1;
        bytes[STRING_COUNT_OFFSET as usize..STRING_COUNT_OFFSET as usize + 4]
            .copy_from_slice(&count.to_le_bytes());
        bytes[STRING_VALUE_OFFSET as usize..].copy_from_slice(text.as_bytes());
        image.alloc(string_ptr, bytes);

        let reader = image.reader();
        assert_eq!(read_string(&reader, string_ptr).as_deref(), Some(text));
    }

    #[test]
    fn an_uncompressed_string_is_read_as_utf16() {
        let image = Image::default();
        string_object(&image, 0x10_0000, "dji.mimo.main.DJIApplication");
        let reader = image.reader();
        assert_eq!(
            read_string(&reader, 0x10_0000).as_deref(),
            Some("dji.mimo.main.DJIApplication")
        );
    }

    #[test]
    fn a_reference_is_four_bytes_not_eight() {
        // ART's HeapReference is 32 bits on arm64. Reading eight would append the
        // next field to the pointer and then follow the combination.
        let image = Image::default();
        let object = 0x20_0000u64;
        let mut bytes = vec![0u8; 0x10];
        bytes[0x08..0x0c].copy_from_slice(&0x12_3456u32.to_le_bytes());
        bytes[0x0c..0x10].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        image.alloc(object, bytes);

        let reader = image.reader();
        assert_eq!(reader.reference(object + 0x08), Some(0x12_3456));
    }

    #[test]
    fn a_small_integer_field_is_not_followed_as_a_pointer() {
        let image = Image::default();
        let object = 0x20_0000u64;
        let mut bytes = vec![0u8; 0x10];
        bytes[0x08..0x0c].copy_from_slice(&7u32.to_le_bytes());
        image.alloc(object, bytes);

        let reader = image.reader();
        assert_eq!(reader.reference(object + 0x08), None);
    }

    #[test]
    fn the_factory_is_found_through_the_field_the_framework_stored() {
        // The whole point: the factory never executes a watched method, so only the
        // field can name it.
        let image = Image::default();
        let application = 0x30_0000u64;
        let loaded_apk = 0x40_0000u64;
        let factory = 0x50_0000u64;
        let application_class = 0x60_0000u64;
        let loaded_apk_class = 0x70_0000u64;
        let factory_class = 0x80_0000u64;

        class_object(&image, application_class, "dji.mimo.main.DJIApplication");
        class_object(&image, loaded_apk_class, "android.app.LoadedApk");
        class_object(
            &image,
            factory_class,
            "com.AppGuard.AppGuard.AGComponentFactory",
        );

        object_with_fields(
            &image,
            application,
            application_class,
            &[(0x10, loaded_apk)],
        );
        object_with_fields(
            &image,
            loaded_apk,
            loaded_apk_class,
            &[(0x14, application), (0x40, factory)],
        );
        object_with_fields(&image, factory, factory_class, &[]);

        let reader = image.reader();
        let found = read_framework_factory(&reader, &NoDescriptors, application).expect("factory");
        assert_eq!(found.loaded_apk, loaded_apk);
        assert_eq!(found.loaded_apk_field, 0x40);
        assert_eq!(found.factory, factory);
        assert_eq!(
            found.factory_class,
            "com.AppGuard.AppGuard.AGComponentFactory"
        );
        assert!(!found.is_platform_default());
    }

    #[test]
    fn the_platform_default_factory_is_reported_as_such() {
        let image = Image::default();
        let application = 0x30_0000u64;
        let loaded_apk = 0x40_0000u64;
        let factory = 0x50_0000u64;
        let application_class = 0x60_0000u64;
        let loaded_apk_class = 0x70_0000u64;
        let factory_class = 0x80_0000u64;

        class_object(&image, application_class, "dji.mimo.main.DJIApplication");
        class_object(&image, loaded_apk_class, "android.app.LoadedApk");
        class_object(&image, factory_class, "android.app.AppComponentFactory");

        object_with_fields(
            &image,
            application,
            application_class,
            &[(0x10, loaded_apk)],
        );
        object_with_fields(
            &image,
            loaded_apk,
            loaded_apk_class,
            &[(0x14, application), (0x40, factory)],
        );
        object_with_fields(&image, factory, factory_class, &[]);

        let reader = image.reader();
        let found = read_framework_factory(&reader, &NoDescriptors, application).expect("factory");
        assert!(found.is_platform_default());
    }

    #[test]
    fn the_back_reference_finds_the_loaded_apk_without_any_class_names() {
        // Naming a boot-image class needs the DEX that defines it, and that DEX is
        // not always captured. The two objects pointing at each other is enough.
        let image = Image::default();
        let application = 0x30_0000u64;
        let loaded_apk = 0x40_0000u64;
        let factory = 0x50_0000u64;
        let application_class = 0x60_0000u64;
        let factory_class = 0x80_0000u64;

        class_object(&image, application_class, "dji.mimo.main.DJIApplication");
        class_object(&image, factory_class, "com.shell.ShellComponentFactory");
        object_with_fields(
            &image,
            application,
            application_class,
            &[(0x10, loaded_apk)],
        );
        // The LoadedApk class has no name this source can give.
        object_with_fields(
            &image,
            loaded_apk,
            0x99_0000,
            &[(0x14, application), (0x40, factory)],
        );
        object_with_fields(&image, factory, factory_class, &[]);

        let descriptors = FixedDescriptors(HashMap::new());
        let reader = image.reader();
        let found = read_framework_factory(&reader, &descriptors, application).expect("factory");
        assert_eq!(found.loaded_apk, loaded_apk);
        assert_eq!(found.factory_class, "com.shell.ShellComponentFactory");
    }

    #[test]
    fn an_application_with_no_loaded_apk_yields_nothing() {
        let image = Image::default();
        let application = 0x30_0000u64;
        let application_class = 0x60_0000u64;
        class_object(&image, application_class, "dji.mimo.main.DJIApplication");
        object_with_fields(&image, application, application_class, &[]);

        let reader = image.reader();
        assert!(read_framework_factory(&reader, &NoDescriptors, application).is_none());
    }

    #[test]
    fn a_loaded_apk_holding_no_factory_yields_nothing() {
        let image = Image::default();
        let application = 0x30_0000u64;
        let loaded_apk = 0x40_0000u64;
        let application_class = 0x60_0000u64;
        let loaded_apk_class = 0x70_0000u64;

        class_object(&image, application_class, "dji.mimo.main.DJIApplication");
        class_object(&image, loaded_apk_class, "android.app.LoadedApk");
        object_with_fields(
            &image,
            application,
            application_class,
            &[(0x10, loaded_apk)],
        );
        object_with_fields(&image, loaded_apk, loaded_apk_class, &[(0x14, application)]);

        let reader = image.reader();
        assert!(read_framework_factory(&reader, &NoDescriptors, application).is_none());
    }

    #[test]
    fn a_lazily_unnamed_class_falls_back_to_its_dex_type_index() {
        // ART fills Class.name_ in ComputeName, so a class nobody asked about yet
        // has a null there. The DEX type index is set at definition time.
        let image = Image::default();
        let class_ptr = 0x60_0000u64;
        let mut bytes = vec![0u8; 0x80];
        bytes[CLASS_NAME_OFFSET as usize..CLASS_NAME_OFFSET as usize + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        image.alloc(class_ptr, bytes);

        let descriptors = FixedDescriptors(HashMap::from([(
            class_ptr,
            "Landroid/app/LoadedApk;".to_owned(),
        )]));
        let reader = image.reader();
        assert_eq!(
            descriptor_of_class(&reader, &descriptors, class_ptr).as_deref(),
            Some("Landroid/app/LoadedApk;")
        );
    }

    #[test]
    fn a_non_name_in_the_name_slot_is_rejected() {
        assert_eq!(as_descriptor(""), None);
        assert_eq!(as_descriptor("   "), None);
        assert_eq!(as_descriptor("abc"), None);
        assert_eq!(as_descriptor("L;"), None);
        assert_eq!(as_descriptor("Lbad name;"), None);
        assert_eq!(
            as_descriptor("Landroid/app/LoadedApk;").as_deref(),
            Some("Landroid/app/LoadedApk;")
        );
        assert_eq!(
            as_descriptor("android.app.LoadedApk").as_deref(),
            Some("Landroid/app/LoadedApk;")
        );
    }

    #[test]
    fn a_read_past_the_object_still_returns_the_readable_fields() {
        // The window is one call over 0x200 bytes, but a real object can be shorter;
        // a short tail must shorten the list, not lose the whole scan.
        let image = Image::default();
        let object = 0x20_0000u64;
        let mut bytes = vec![0u8; 0x18];
        bytes[0..4].copy_from_slice(&0x60_0000u32.to_le_bytes());
        bytes[0x0c..0x10].copy_from_slice(&0x70_0000u32.to_le_bytes());
        image.alloc(object, bytes);

        let reader = image.reader();
        let fields = field_references(&reader, object);
        assert_eq!(
            fields,
            vec![FieldRef {
                offset: 0x0c,
                pointer: 0x70_0000
            }]
        );
    }
}
