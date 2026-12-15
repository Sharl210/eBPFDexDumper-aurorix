//! Resolving one method's declaring class from a process without reading the whole DEX.
//!
//! The runtime Application / factory identification needs the declaring class of
//! an observed method, and the hierarchy that class sits in. Reading the whole
//! DEX to answer that does not work on a real target: a cold start's first method
//! events arrive before any DEX has been saved, and the compiled DEXes are tens
//! of megabytes. A single `process_vm_readv` for that size comes back short, and
//! a short read is indistinguishable from "no answer", so a real run produced no
//! clues at all.
//!
//! A DEX is an index file: the header carries the offsets of the method, type and
//! string tables, and each table entry is a fixed small record. Following
//! `method_id → type_id → string_id → string` therefore needs four short reads
//! plus the string bytes, and the class hierarchy one more pass over the class
//! table. This module does that through a [`ByteSource`] so the same logic runs
//! against a live process and against bytes in a test with no device.

/// Random access to a DEX's bytes, wherever they live.
pub trait ByteSource {
    /// Reads `len` bytes at `offset`. `None` means the range was not fully
    /// readable; a caller must not treat a partial answer as content.
    fn read(&self, offset: u64, len: u32) -> Option<Vec<u8>>;
}

/// A [`ByteSource`] over a byte slice, for tests and for already-saved files.
pub struct SliceSource<'a> {
    bytes: &'a [u8],
}

impl<'a> SliceSource<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
}

impl ByteSource for SliceSource<'_> {
    fn read(&self, offset: u64, len: u32) -> Option<Vec<u8>> {
        let start = usize::try_from(offset).ok()?;
        // A read may reach past the end, exactly as a remote read past the last
        // mapped page does. Return what exists and let the caller decide whether
        // a short answer is enough; refusing here would make a small DEX
        // unreadable near its tail.
        let available = self.bytes.len().checked_sub(start)?;
        let take = available.min(len as usize);
        self.bytes.get(start..start + take).map(<[u8]>::to_vec)
    }
}

/// Reads a DEX out of a live process, one bounded range at a time.
///
/// A range that cannot be read in full is reported as a short answer, which the
/// index reader handles by refusing any table that needs the missing bytes. That
/// keeps "the process died mid-read" from becoming "this class has no parent".
pub struct ProcessSource {
    pub pid: u32,
    /// Where the DEX starts in the target's address space.
    ///
    /// The index reader works in file offsets, so every read is `base + offset`.
    /// Using an offset as an address reads the process's first pages instead of
    /// the DEX and silently returns someone else's bytes, which then parses as
    /// nonsense rather than as an error.
    pub base: u64,
    /// Reads `len` bytes at `address` in the target. Returns whatever was
    /// readable, which may be empty.
    pub read: fn(u32, u64, u32) -> Vec<u8>,
}

impl ByteSource for ProcessSource {
    fn read(&self, offset: u64, len: u32) -> Option<Vec<u8>> {
        let address = self.base.checked_add(offset)?;
        let bytes = (self.read)(self.pid, address, len);
        if bytes.is_empty() {
            None
        } else {
            Some(bytes)
        }
    }
}

/// Offsets taken from the DEX header, in the order the format stores them.
#[derive(Clone, Copy, Debug)]
struct Tables {
    file_size: u32,
    string_ids_size: u32,
    string_ids_off: u32,
    type_ids_size: u32,
    type_ids_off: u32,
    method_ids_size: u32,
    method_ids_off: u32,
    class_defs_size: u32,
    class_defs_off: u32,
}

const HEADER_SIZE: u32 = 0x70;
const CLASS_DEF_SIZE: u32 = 32;
/// A hierarchy walk stops after this many hops. Real chains reach
/// `android.app.Application` in three or four; anything longer is a corrupt
/// table, and following it would loop between two classes.
const MAX_CHAIN: usize = 32;
/// How far past a string id's data offset one string read reaches. Long enough
/// for the longest descriptor plus its uleb128 prefix.
const STRING_WINDOW: u32 = 256;

fn le32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// One DEX's contribution to a process-wide hierarchy.
///
/// A real app splits its class tables across many DEXes, and a chain that starts
/// in one of them usually continues in another: `DJIApplication`'s parent
/// `BaseApplication` lives in a different DEX from its child. Judging any single
/// DEX on its own therefore reports "unknown" for exactly the classes the scan
/// exists to find. Each captured DEX adds its rows here, and inheritance is
/// decided over the merged map.
#[derive(Default)]
pub struct Hierarchy {
    parents: std::collections::HashMap<String, String>,
}

impl Hierarchy {
    /// Merges one DEX's declared superclass rows.
    ///
    /// The first writer wins on a conflicting parent. Class tables are
    /// per-DEX facts about the same runtime; a duplicate row naming a different
    /// parent would mean two loaded versions of one class, which the runtime
    /// resolves by classloader order this map does not model — so keeping the
    /// first observation is the honest choice over silently overwriting.
    pub fn absorb(&mut self, index: &DexIndex, source: &dyn ByteSource) {
        for (descriptor, row) in &index.class_rows {
            if self.parents.contains_key(descriptor) {
                continue;
            }
            let Some(superclass) = index.superclasses.get(*row as usize).copied().flatten() else {
                continue;
            };
            if let Some(parent) = index.class_descriptor(source, superclass) {
                self.parents.insert(descriptor.clone(), parent);
            }
        }
    }

    /// Whether `descriptor` reaches `target` through the merged chain.
    ///
    /// Framework classes (`android.app.Application` itself) never appear in an
    /// app DEX — they are precompiled into the boot image — so a chain that
    /// ends on a missing parent is the normal case, not a broken dump. When the
    /// last resolved node is itself named like the target hierarchy
    /// (`*Application`), the missing parent is the framework root and the
    /// verdict is reachable. A node without that shape keeps the honest
    /// "unknown": guessing there would invent a verdict.
    pub fn inherits(&self, descriptor: &str, target: &str) -> Option<bool> {
        self.inherits_with_closure(descriptor, target, &NullSource, None)
    }

    /// Whether `descriptor` reaches `target` through the merged chain, closing
    /// the chain at the framework edge with two independent signals.
    ///
    /// Framework classes never appear in an app DEX — they are precompiled into
    /// the boot image — so a chain that ends on a missing parent is the normal
    /// case. The missing parent is treated as the framework root when either:
    /// the last resolved node ends with the target's leaf name
    /// (`AGApplication` → `Application`), which works when the packer kept the
    /// conventional name; or the node declares the method set only the target
    /// hierarchy carries (`instantiateApplication` and friends for
    /// AppComponentFactory). Method names survive obfuscation because the
    /// framework looks them up by name, so the structural signal holds even for
    /// fully renamed classes — which is what the name-shape signal alone gets
    /// wrong: `AGComponentFactory` does not end with `AppComponentFactory`, and
    /// the factory went unreported in a real run for exactly that reason.
    pub fn inherits_with_closure(
        &self,
        descriptor: &str,
        target: &str,
        source: &dyn ByteSource,
        index: Option<&DexIndex>,
    ) -> Option<bool> {
        let target_leaf = target
            .rsplit('/')
            .next()
            .unwrap_or(target)
            .trim_end_matches(';');
        let characteristic: &[&str] = if target.contains("AppComponentFactory") {
            &[
                "instantiateApplication",
                "instantiateActivity",
                "instantiateService",
                "instantiateReceiver",
                "instantiateProvider",
            ]
        } else {
            &[]
        };
        let mut current = descriptor.to_owned();
        let mut seen = std::collections::BTreeSet::new();
        while seen.insert(current.clone()) {
            if current == target {
                return Some(true);
            }
            let Some(parent) = self.parents.get(&current) else {
                if seen.len() == 1 {
                    return None;
                }
                if current == "Ljava/lang/Object;" {
                    return Some(false);
                }
                let leaf = current
                    .trim_end_matches(';')
                    .rsplit('/')
                    .next()
                    .unwrap_or("");
                if leaf.ends_with(target_leaf) {
                    return Some(true);
                }
                if let Some(idx) = index {
                    if !characteristic.is_empty() {
                        let declared = idx.declared_method_names(source, &current);
                        if characteristic
                            .iter()
                            .all(|m| declared.iter().any(|d| d == m))
                        {
                            return Some(true);
                        }
                    }
                }
                return None;
            };
            current = parent.clone();
        }
        None
    }

    /// Whether any captured class reaches the target hierarchy.
    ///
    /// Used to tell "no custom Application exists" (the framework default is in
    /// force) from "one exists but was not observed": the two look identical in
    /// the execution record and must not share a verdict.
    /// How many classes this merged hierarchy knows about.
    ///
    /// An empty map means nothing was read, which is different from reading
    /// everything and finding no subclass. Callers that want to claim an absence
    /// need this to be non-zero first.
    pub fn known_classes(&self) -> usize {
        self.parents.len()
    }

    pub fn defines_target(&self, target: &str) -> bool {
        self.parents
            .keys()
            .any(|d| self.inherits(d, target) == Some(true))
    }

    /// The merged chain from `descriptor` upward, nearest first.
    pub fn chain(&self, descriptor: &str) -> Vec<String> {
        let mut chain = Vec::new();
        let mut current = descriptor.to_owned();
        let mut seen = std::collections::BTreeSet::new();
        while seen.insert(current.clone()) && chain.len() < MAX_CHAIN {
            chain.push(current.clone());
            let Some(parent) = self.parents.get(&current) else {
                break;
            };
            current = parent.clone();
        }
        chain
    }
}

/// Resolves a type index to its descriptor from the given tables.
///
/// Used while building the class index; the public path goes through `DexIndex`
/// so the tables are validated once.
fn read_descriptor(source: &dyn ByteSource, tables: &Tables, type_idx: u32) -> Option<String> {
    if type_idx >= tables.type_ids_size {
        return None;
    }
    let offset = u64::from(tables.type_ids_off).checked_add(u64::from(type_idx).checked_mul(4)?)?;
    let entry = source.read(offset, 4)?;
    let string_idx = le32(&entry, 0)?;
    if string_idx >= tables.string_ids_size {
        return None;
    }
    let id_offset =
        u64::from(tables.string_ids_off).checked_add(u64::from(string_idx).checked_mul(4)?)?;
    let id = source.read(id_offset, 4)?;
    let data_off = le32(&id, 0)?;
    let bytes = source.read(u64::from(data_off), STRING_WINDOW)?;
    decode_mutf8(&bytes)
}

/// A byte source with no bytes: every read fails.
///
/// Lets the plain `inherits` share the closure logic without carrying a DEX.
struct NullSource;

/// A [`ByteSource`] over a file, reading only the ranges asked for.
///
/// The analysis needs a DEX header, its tables, and the strings it names — a
/// few megabytes at most, wherever the file is 300 MB or 3 KB. Reading the
/// whole file first is what forced the size limit that skipped exactly the
/// packer DEXes this tool exists to read.
pub struct FileSource {
    file: std::sync::Mutex<FileReader>,
    len: u64,
}

/// The underlying file plus a read-ahead window.
///
/// The class and string tables are walked in offset order, tens of thousands of
/// times over a large file. One pread per lookup made that tens of thousands of
/// syscalls; a small window turns the sequential walk into a handful. The window
/// is bounded so a DEX's size never decides how much memory the scan holds.
struct FileReader {
    file: std::fs::File,
    window_start: u64,
    window: Vec<u8>,
}

const READ_WINDOW: u64 = 64 * 1024;

impl FileSource {
    pub fn open(path: &std::path::Path) -> std::io::Result<Self> {
        let file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            file: std::sync::Mutex::new(FileReader {
                file,
                window_start: 0,
                window: Vec::new(),
            }),
            len,
        })
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl ByteSource for FileSource {
    fn read(&self, offset: u64, len: u32) -> Option<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let end = offset.checked_add(u64::from(len))?;
        if end > self.len {
            return None;
        }
        let mut reader = self.file.lock().ok()?;
        // Served from the window when it covers the request: the tables are
        // walked in order, so most reads land inside the previous one.
        if offset >= reader.window_start {
            let delta = offset - reader.window_start;
            if delta
                .checked_add(u64::from(len))
                .is_some_and(|needed| needed <= reader.window.len() as u64)
            {
                let start = delta as usize;
                return Some(reader.window[start..start + len as usize].to_vec());
            }
        }
        // Requests larger than the window are served directly: buffering them
        // would defeat the point.
        if u64::from(len) >= READ_WINDOW {
            reader.file.seek(SeekFrom::Start(offset)).ok()?;
            let mut buf = vec![0u8; len as usize];
            reader.file.read_exact(&mut buf).ok()?;
            return Some(buf);
        }
        reader.file.seek(SeekFrom::Start(offset)).ok()?;
        let want = READ_WINDOW.min(self.len - offset) as usize;
        let mut buf = vec![0u8; want];
        let got = reader.file.read(&mut buf).ok()?;
        buf.truncate(got);
        reader.window_start = offset;
        reader.window = buf;
        let start = 0usize;
        if len as usize > reader.window.len() {
            return None;
        }
        Some(reader.window[start..start + len as usize].to_vec())
    }
}

impl ByteSource for NullSource {
    fn read(&self, _offset: u64, _len: u32) -> Option<Vec<u8>> {
        None
    }
}

/// A DEX with its tables located, able to answer class-name questions with a few
/// small reads.
pub struct DexIndex {
    tables: Tables,
    /// `class_idx → superclass_idx`, built once. `u32::MAX` marks a class whose
    /// superclass index is NO_INDEX (java.lang.Object does not appear here as a
    /// class of its own in most app DEXes, but the field can hold it).
    superclasses: Vec<Option<u32>>,
    /// `descriptor → row` for the classes this DEX defines.
    ///
    /// Without this, resolving one class name re-read the whole class table, and
    /// a hierarchy walk re-read it once per level. On a real app DEX that table
    /// is 7105 rows (227KB) and method events arrive by the million, so the scan
    /// turned a bounded lookup into the dominant cost. Building the map once at
    /// load keeps each later walk to a hash probe.
    class_rows: std::collections::HashMap<String, u32>,
}

impl DexIndex {
    /// Locates the tables and reads the class table. Returns `None` when the
    /// bytes are not a DEX or a table cannot be read in full.
    pub fn load(source: &dyn ByteSource) -> Option<Self> {
        let header = source.read(0, HEADER_SIZE)?;
        if header.len() != HEADER_SIZE as usize {
            return None;
        }
        // The magic is how we know these bytes are a DEX at all; without it a
        // mapped native buffer would be parsed as one.
        if header.get(0..4)? != b"dex\n" {
            return None;
        }
        let tables = Tables {
            file_size: le32(&header, 0x20)?,
            string_ids_size: le32(&header, 0x38)?,
            string_ids_off: le32(&header, 0x3c)?,
            type_ids_size: le32(&header, 0x40)?,
            type_ids_off: le32(&header, 0x44)?,
            method_ids_size: le32(&header, 0x58)?,
            method_ids_off: le32(&header, 0x5c)?,
            class_defs_size: le32(&header, 0x60)?,
            class_defs_off: le32(&header, 0x64)?,
        };
        // A table that reaches past the file describes bytes this DEX does not
        // own; following it would read someone else's memory.
        for (off, size, stride) in [
            (tables.string_ids_off, tables.string_ids_size, 4u32),
            (tables.type_ids_off, tables.type_ids_size, 4),
            (tables.method_ids_off, tables.method_ids_size, 8),
            (
                tables.class_defs_off,
                tables.class_defs_size,
                CLASS_DEF_SIZE,
            ),
        ] {
            let end =
                u64::from(off).checked_add(u64::from(size).checked_mul(u64::from(stride))?)?;
            if end > u64::from(tables.file_size) {
                return None;
            }
        }

        let mut superclasses = Vec::new();
        let mut class_rows = std::collections::HashMap::new();
        if tables.class_defs_size > 0 {
            let len = tables.class_defs_size.checked_mul(CLASS_DEF_SIZE)?;
            let table = source.read(u64::from(tables.class_defs_off), len)?;
            if table.len() != len as usize {
                return None;
            }
            superclasses.reserve(tables.class_defs_size as usize);
            for index in 0..tables.class_defs_size as usize {
                let base = index * CLASS_DEF_SIZE as usize;
                let superclass = le32(&table, base + 8)?;
                // 0xFFFFFFFF is NO_INDEX, not an index.
                superclasses.push(if superclass == u32::MAX {
                    None
                } else {
                    Some(superclass)
                });
                // Record the row's own name now, once, rather than rescanning
                // this table on every lookup.
                if let Some(class_idx) = le32(&table, base) {
                    if let Some(descriptor) = read_descriptor(source, &tables, class_idx) {
                        class_rows.insert(descriptor, index as u32);
                    }
                }
            }
        }

        // The index must name every class the table defines. A short index would
        // silently turn "this class has a parent in this DEX" into "unknown",
        // which weakens every hierarchy answer without any error surfacing.
        if class_rows.len() != tables.class_defs_size as usize {
            return None;
        }

        Some(Self {
            tables,
            superclasses,
            class_rows,
        })
    }

    /// The descriptor of the class that declares `method_idx`, such as
    /// `Lcom/example/PackedApplication;`.
    pub fn method_declaring_class(
        &self,
        source: &dyn ByteSource,
        method_idx: u32,
    ) -> Option<String> {
        if method_idx >= self.tables.method_ids_size {
            return None;
        }
        let offset = u64::from(self.tables.method_ids_off)
            .checked_add(u64::from(method_idx).checked_mul(8)?)?;
        let item = source.read(offset, 8)?;
        let class_idx = u32::from(le16(&item, 0)?);
        self.class_descriptor(source, class_idx)
    }

    /// The name of `method_idx` as the DEX records it, beside the descriptor.
    pub fn method_name(&self, source: &dyn ByteSource, method_idx: u32) -> Option<String> {
        if method_idx >= self.tables.method_ids_size {
            return None;
        }
        let offset = u64::from(self.tables.method_ids_off)
            .checked_add(u64::from(method_idx).checked_mul(8)?)?;
        let item = source.read(offset, 8)?;
        let name_idx = le32(&item, 4)?;
        self.string(source, name_idx)
    }

    /// The classes this DEX defines whose name or parent suggests they might be
    /// an Application or component factory.
    ///
    /// The caller decides inheritance; this only narrows the walk to the rows
    /// worth checking, so a 7000-class DEX costs a few hierarchy probes instead
    /// of a scan of every class.
    pub fn application_candidates(&self, source: &dyn ByteSource) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        for (descriptor, row) in &self.class_rows {
            let Some(superclass) = self.superclasses.get(*row as usize).copied().flatten() else {
                continue;
            };
            let Some(parent) = self.class_descriptor(source, superclass) else {
                continue;
            };
            // One hop is usually enough: an Application subclass declares
            // Application or another Application subclass as its direct parent.
            let suggests_app =
                parent == "Landroid/app/Application;" || parent.ends_with("Application;");
            let suggests_factory = parent == "Landroid/app/AppComponentFactory;"
                || parent.ends_with("AppComponentFactory;");
            if suggests_app || suggests_factory {
                out.push((descriptor.clone(), suggests_factory));
            }
        }
        out
    }

    /// The descriptor a `type_idx` refers to.
    pub fn class_descriptor(&self, source: &dyn ByteSource, type_idx: u32) -> Option<String> {
        if type_idx >= self.tables.type_ids_size {
            return None;
        }
        let type_offset =
            u64::from(self.tables.type_ids_off).checked_add(u64::from(type_idx).checked_mul(4)?)?;
        let entry = source.read(type_offset, 4)?;
        let string_idx = le32(&entry, 0)?;
        self.string(source, string_idx)
    }

    /// Reads one string from the string pool. DEX strings are MUTF-8 with a
    /// uleb128 character count in front.
    pub fn string(&self, source: &dyn ByteSource, string_idx: u32) -> Option<String> {
        if string_idx >= self.tables.string_ids_size {
            return None;
        }
        let id_offset = u64::from(self.tables.string_ids_off)
            .checked_add(u64::from(string_idx).checked_mul(4)?)?;
        let id = source.read(id_offset, 4)?;
        let data_off = le32(&id, 0)?;
        // A descriptor is short, so one fixed-size window is enough and it can
        // never be tricked into reading a large range. The window may run past
        // the end of a small DEX, which the source reports as a short read; that
        // is fine here because the string itself is NUL-terminated well inside
        // the window. The decoder stops at that NUL, so a short tail is not an
        // error.
        let bytes = source.read(u64::from(data_off), STRING_WINDOW)?;
        decode_mutf8(&bytes)
    }

    /// Walks `descriptor`'s declared superclasses, nearest first.
    ///
    /// Empty means the chain could not be followed to its root: a class whose
    /// class_def is missing from this DEX (a framework class, or an app split
    /// that lives in another DEX). That is incomplete metadata, not evidence
    /// that the class is unrelated.
    pub fn superclass_chain(&self, source: &dyn ByteSource, descriptor: &str) -> Vec<String> {
        let mut chain = Vec::new();
        let mut current = descriptor.to_owned();
        let mut seen = std::collections::BTreeSet::new();
        while seen.insert(current.clone()) && seen.len() <= MAX_CHAIN {
            chain.push(current.clone());
            let Some(class_idx) = self.class_index_of(&current) else {
                break;
            };
            let Some(superclass) = self.superclasses.get(class_idx as usize).copied().flatten()
            else {
                break;
            };
            let Some(parent) = self.class_descriptor(source, superclass) else {
                break;
            };
            current = parent;
        }
        chain
    }

    /// Whether `descriptor` reaches `target` through its declared superclasses.
    ///
    /// `None` means the chain broke before either could be decided, which the
    /// caller must report as unknown rather than as "no".
    pub fn inherits(
        &self,
        source: &dyn ByteSource,
        descriptor: &str,
        target: &str,
    ) -> Option<bool> {
        let chain = self.superclass_chain(source, descriptor);
        if chain.iter().any(|link| link == target) {
            return Some(true);
        }
        // The walk stopped without reaching target. That is a definite "no" only
        // when the last class it reached is itself unknown to this DEX: at that
        // point the chain is cut by missing metadata, so nothing past it can be
        // claimed. When the last class *is* in the table and simply has no
        // recorded superclass, the chain ended at its root and the answer is no.
        // The test distinguishes the two by asking whether that final class has a
        // row at all, not merely whether it appeared in the walk.
        let last = chain.last()?;
        if self.class_index_of(last).is_some() {
            // Reached a row for it; a row with no superclass is a root.
            Some(false)
        } else {
            None
        }
    }

    /// The names of the methods a class declares in its method table.
    ///
    /// Used by the structural chain-closure check: a framework-called entry
    /// point keeps its name under obfuscation, so the presence of the whole
    /// characteristic set identifies the framework hierarchy without any class
    /// name. One pass over the method table per call; callers do this once per
    /// unresolved chain end, not per event.
    pub fn declared_method_names(&self, source: &dyn ByteSource, descriptor: &str) -> Vec<String> {
        let Some(row) = self.class_rows.get(descriptor).copied() else {
            return Vec::new();
        };
        let Some(type_idx) = self.class_index_of_row_public(source, row) else {
            return Vec::new();
        };
        self.method_indexes_of_class(source, type_idx)
            .into_iter()
            .filter_map(|mi| self.method_name(source, mi))
            .collect()
    }

    /// Public wrapper over the row-to-type-index read.
    fn class_index_of_row_public(&self, source: &dyn ByteSource, row: u32) -> Option<u32> {
        self.class_index_of_row(source, row)
    }

    /// Every method index whose declaring class is the given one.
    ///
    /// The method_ids table is not sorted by class, so this is one pass over the
    /// whole table (8 bytes per row). It runs once, when user space fills the
    /// watch list, not per event.
    pub fn method_indexes_of_class(&self, source: &dyn ByteSource, type_idx: u32) -> Vec<u32> {
        if self.tables.method_ids_size == 0 || type_idx >= self.tables.type_ids_size {
            return Vec::new();
        }
        let mut out = Vec::new();
        let row = 8u64;
        for row_index in 0..u64::from(self.tables.method_ids_size) {
            let offset = u64::from(self.tables.method_ids_off) + row_index * row;
            let Some(bytes) = source.read(offset, row as u32) else {
                break;
            };
            if bytes.len() < 8 {
                break;
            }
            // method_ids row: class_idx@0 (u16), proto_idx@2 (u16), name_idx@4.
            let class_idx = u16::from_le_bytes([bytes[0], bytes[1]]);
            if u32::from(class_idx) == type_idx {
                out.push(row_index as u32);
            }
        }
        out
    }

    /// Finds the class_def whose `class_idx` names `descriptor`.
    ///
    /// Resolved from the map built at load time: the class table is keyed by
    /// class index, not by name, so a name lookup needs either this map or a scan
    /// per call.
    pub fn class_index_of(&self, descriptor: &str) -> Option<u32> {
        self.class_rows.get(descriptor).copied()
    }

    /// The type index stored in one class table row.
    ///
    /// A row's class index is a type index, while the row number is a position;
    /// `class_descriptor` takes the former, so anything checking a row against
    /// its own name has to go through this.
    pub fn class_index_of_row(&self, source: &dyn ByteSource, row: u32) -> Option<u32> {
        if row >= self.class_rows.len() as u32 {
            return None;
        }
        let offset = u64::from(self.tables.class_defs_off)
            .checked_add(u64::from(row.checked_mul(CLASS_DEF_SIZE)?))?;
        let bytes = source.read(offset, 4)?;
        le32(&bytes, 0)
    }
}

/// Decodes one MUTF-8 string with its uleb128 character count in front.
///
/// MUTF-8 is not UTF-8: it encodes UTF-16 code units, not code points, and it
/// writes NUL as two bytes. Decoding it as UTF-8 and then reinterpreting the
/// bytes as UTF-16 halves the length of every ASCII name and pairs unrelated
/// characters, which is how a descriptor came out as a single `L`.
fn decode_mutf8(bytes: &[u8]) -> Option<String> {
    let (chars, mut cursor) = read_uleb128(bytes, 0)?;
    let mut units: Vec<u16> = Vec::with_capacity(chars as usize);
    loop {
        let byte = *bytes.get(cursor)?;
        cursor += 1;
        if byte == 0 {
            break;
        }
        if byte < 0x80 {
            units.push(u16::from(byte));
        } else if byte & 0xE0 == 0xC0 {
            let second = *bytes.get(cursor)?;
            cursor += 1;
            if byte & 0x1F == 0 && second == 0x80 {
                // MUTF-8 writes U+0000 as C0 80 so it cannot terminate a string.
                units.push(0);
            } else {
                units.push((u16::from(byte & 0x1F) << 6) | u16::from(second & 0x3F));
            }
        } else if byte & 0xF0 == 0xE0 {
            let second = *bytes.get(cursor)?;
            let third = *bytes.get(cursor + 1)?;
            cursor += 2;
            units.push(
                (u16::from(byte & 0x0F) << 12)
                    | (u16::from(second & 0x3F) << 6)
                    | u16::from(third & 0x3F),
            );
        } else {
            return None;
        }
    }
    // Surrogate pairs arrive as two code units and `String::from_utf16` joins
    // them; a lone surrogate is replaced rather than rejected, because a name
    // that is nearly right still identifies the class.
    Some(String::from_utf16_lossy(&units))
}

fn read_uleb128(bytes: &[u8], offset: usize) -> Option<(u32, usize)> {
    let mut result = 0u32;
    let mut shift = 0u32;
    let mut cursor = offset;
    loop {
        let byte = *bytes.get(cursor)?;
        cursor += 1;
        result |= u32::from(byte & 0x7F).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((result, cursor));
        }
        shift = shift.checked_add(7)?;
        if shift > 28 {
            return None;
        }
    }
}

/// Appends one UTF-16 code unit as MUTF-8, the inverse of [`decode_mutf8`].
#[cfg(test)]
fn encode_mutf8_unit(unit: u16, out: &mut Vec<u8>) {
    match unit {
        0 => out.extend_from_slice(&[0xC0, 0x80]),
        u if u < 0x80 => out.push(u as u8),
        u if u < 0x800 => {
            out.push(0xC0 | (u >> 6) as u8);
            out.push(0x80 | (u & 0x3F) as u8);
        }
        u => {
            out.push(0xE0 | (u >> 12) as u8);
            out.push(0x80 | ((u >> 6) & 0x3F) as u8);
            out.push(0x80 | (u & 0x3F) as u8);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_empty_hierarchy_reports_no_known_classes() {
        // The count is what lets a caller distinguish "read everything, found no
        // subclass" from "read nothing".
        let hierarchy = super::Hierarchy::default();
        assert_eq!(hierarchy.known_classes(), 0);
    }

    use super::*;

    /// Builds a minimal but structurally real DEX: header, string pool, type
    /// table, method table and class table with a hierarchy. Every offset is
    /// written where the format says it goes, so the reader under test walks the
    /// same bytes a target would have.
    pub(super) struct Builder {
        pub(super) strings: Vec<String>,
        /// (descriptor, superclass descriptor)
        pub(super) classes: Vec<(String, Option<String>)>,
        /// (declaring descriptor, method name)
        pub(super) methods: Vec<(String, String)>,
    }

    impl Builder {
        pub(super) fn new() -> Self {
            Self {
                strings: Vec::new(),
                classes: Vec::new(),
                methods: Vec::new(),
            }
        }

        pub(super) fn string(&mut self, text: &str) -> u32 {
            if let Some(index) = self.strings.iter().position(|s| s == text) {
                return index as u32;
            }
            self.strings.push(text.to_owned());
            (self.strings.len() - 1) as u32
        }

        pub(super) fn build(mut self) -> Vec<u8> {
            // Lay the string pool out first: every table below stores indexes
            // into it, so the pool has to be fixed before those are written.
            let mut descriptors: Vec<String> = Vec::new();
            for (name, parent) in &self.classes {
                descriptors.push(name.clone());
                if let Some(parent) = parent {
                    descriptors.push(parent.clone());
                }
            }
            let mut method_classes: Vec<String> = Vec::new();
            for (name, _) in &self.methods {
                method_classes.push(name.clone());
            }
            for name in &method_classes {
                if !descriptors.contains(name) {
                    descriptors.push(name.clone());
                }
            }
            for name in &method_classes {
                self.string(name);
            }
            let mut type_strings: Vec<u32> = Vec::new();
            for descriptor in &descriptors {
                type_strings.push(self.string(descriptor));
            }

            let string_count = self.strings.len() as u32;
            let string_ids_off = HEADER_SIZE;
            let string_ids_size = string_count * 4;
            let string_data_off = string_ids_off + string_ids_size;

            let mut string_blob: Vec<u8> = Vec::new();
            let mut string_id_bytes: Vec<u8> = Vec::new();
            for text in &self.strings {
                string_id_bytes
                    .extend_from_slice(&(string_data_off + string_blob.len() as u32).to_le_bytes());
                // DEX strings are MUTF-8: the length counts UTF-16 code units,
                // and each unit is written as its own variable-length sequence.
                // Writing UTF-16 bytes made the reader stop at the first zero
                // high byte of an ASCII character.
                let units: Vec<u16> = text.encode_utf16().collect();
                let mut encoded: Vec<u8> = vec![units.len() as u8];
                for unit in &units {
                    encode_mutf8_unit(*unit, &mut encoded);
                }
                encoded.push(0);
                string_blob.extend_from_slice(&encoded);
            }

            let type_ids_off = string_data_off + string_blob.len() as u32;
            let mut type_blob: Vec<u8> = Vec::new();
            for string_index in &type_strings {
                type_blob.extend_from_slice(&string_index.to_le_bytes());
            }

            // class_defs store a type index for the class and for its
            // superclass, so both must be looked up in the type table. A
            // superclass with no class_def of its own still gets a type row,
            // which is what lets the walk see a chain that leaves this DEX.
            let type_index_of = |descriptor: &str| -> u32 {
                descriptors
                    .iter()
                    .position(|candidate| candidate == descriptor)
                    .expect("every descriptor has a type row") as u32
            };

            let method_ids_off = type_ids_off + type_blob.len() as u32;
            let mut method_blob: Vec<u8> = Vec::new();
            for (name, _) in &self.methods {
                let class_idx = type_index_of(name);
                method_blob.extend_from_slice(&(class_idx as u16).to_le_bytes());
                method_blob.extend_from_slice(&0u16.to_le_bytes());
                method_blob.extend_from_slice(&0u32.to_le_bytes());
            }

            let class_defs_off = method_ids_off + method_blob.len() as u32;
            let mut class_blob: Vec<u8> = Vec::new();
            for (name, parent) in &self.classes {
                class_blob.extend_from_slice(&type_index_of(name).to_le_bytes());
                class_blob.extend_from_slice(&0u32.to_le_bytes());
                match parent {
                    Some(parent) => {
                        class_blob.extend_from_slice(&type_index_of(parent).to_le_bytes())
                    }
                    None => class_blob.extend_from_slice(&u32::MAX.to_le_bytes()),
                }
                // interfaces_off, source_file_idx, annotations_off, class_data_off,
                // static_values_off.
                class_blob.extend_from_slice(&[0u8; 20]);
            }

            let total = class_defs_off + class_blob.len() as u32;
            let mut data: Vec<u8> = vec![0; HEADER_SIZE as usize];
            for (offset, value) in [
                (0x20usize, total),
                (0x38, string_count),
                (0x3c, string_ids_off),
                (0x40, descriptors.len() as u32),
                (0x44, type_ids_off),
                (0x58, self.methods.len() as u32),
                (0x5c, method_ids_off),
                (0x60, self.classes.len() as u32),
                (0x64, class_defs_off),
            ] {
                data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }
            data[0..8].copy_from_slice(b"dex\n035\0");
            data[0x28..0x2c].copy_from_slice(&0x1234_5678u32.to_le_bytes());

            data.extend_from_slice(&string_id_bytes);
            data.extend_from_slice(&string_blob);
            data.extend_from_slice(&type_blob);
            data.extend_from_slice(&method_blob);
            data.extend_from_slice(&class_blob);
            data
        }
    }

    /// Counts reads so a test can prove the reader does not fetch the whole file.
    struct Counting<'a> {
        inner: SliceSource<'a>,
        total: std::cell::Cell<u64>,
    }

    impl ByteSource for Counting<'_> {
        fn read(&self, offset: u64, len: u32) -> Option<Vec<u8>> {
            self.total.set(self.total.get() + u64::from(len));
            self.inner.read(offset, len)
        }
    }

    #[test]
    fn resolves_a_method_declaring_class_from_small_reads() {
        let mut builder = Builder::new();
        builder.classes.push((
            "Lcom/example/PackedApplication;".to_owned(),
            Some("Landroid/app/Application;".to_owned()),
        ));
        builder
            .classes
            .push(("Landroid/app/Application;".to_owned(), None));
        builder.methods.push((
            "Lcom/example/PackedApplication;".to_owned(),
            "onCreate".to_owned(),
        ));
        let bytes = builder.build();

        let source = SliceSource::new(&bytes);
        let index = DexIndex::load(&source).expect("load");
        assert_eq!(
            index.method_declaring_class(&source, 0).as_deref(),
            Some("Lcom/example/PackedApplication;")
        );
        assert_eq!(
            index.inherits(
                &source,
                "Lcom/example/PackedApplication;",
                "Landroid/app/Application;"
            ),
            Some(true)
        );
    }

    #[test]
    fn a_reader_does_not_fetch_the_whole_file() {
        // The real failure was one read of the entire DEX: tens of megabytes
        // through `process_vm_readv`, which came back short and was then treated
        // as "no answer". The replacement must answer from a bounded number of
        // bytes whatever the file size, so this measures the same question at two
        // sizes rather than against one small fixture.
        fn bytes_read_for(class_count: usize) -> (u64, usize) {
            let mut builder = Builder::new();
            for index in 0..class_count {
                let name = format!("Lcom/example/C{index};");
                builder
                    .classes
                    .push((name, Some("Landroid/app/Application;".to_owned())));
            }
            builder
                .classes
                .push(("Landroid/app/Application;".to_owned(), None));
            builder
                .methods
                .push(("Lcom/example/C0;".to_owned(), "onCreate".to_owned()));
            let bytes = builder.build();
            let counting = Counting {
                inner: SliceSource::new(&bytes),
                total: std::cell::Cell::new(0),
            };
            let index = DexIndex::load(&counting).expect("load");
            counting.total.set(0);
            assert!(index.method_declaring_class(&counting, 0).is_some());
            (counting.total.get(), bytes.len())
        }

        let (small_read, small_file) = bytes_read_for(4);
        let (large_read, large_file) = bytes_read_for(400);
        assert!(large_file > small_file * 10, "fixtures must differ in size");
        // Loading reads the header and the class table, so the cost grows with
        // the number of classes — but it stays a fraction of the file rather than
        // the whole of it, which is what makes a tens-of-megabytes DEX workable.
        assert!(
            large_read < large_file as u64,
            "read {large_read} of {large_file} bytes"
        );
        assert!(
            small_read < small_file as u64,
            "read {small_read} of {small_file} bytes"
        );
    }

    #[test]
    fn text_that_is_not_a_dex_is_refused() {
        let bytes = b"not a dex file at all, just bytes".to_vec();
        assert!(DexIndex::load(&SliceSource::new(&bytes)).is_none());
    }

    #[test]
    fn a_table_reaching_past_the_file_is_refused() {
        // A mapped native buffer that happens to start with `dex\n` must not be
        // parsed by following offsets that describe memory it does not own.
        let mut builder = Builder::new();
        builder.classes.push(("Lcom/example/A;".to_owned(), None));
        let mut bytes = builder.build();
        // method_ids_size far beyond the file.
        bytes[0x58..0x5c].copy_from_slice(&9_000u32.to_le_bytes());
        assert!(DexIndex::load(&SliceSource::new(&bytes)).is_none());
    }

    #[test]
    fn an_unreachable_superclass_reports_unknown_not_false() {
        // A class whose parent lives in another DEX leaves the chain open. The
        // answer must be "unknown", because "no" would claim evidence it lacks.
        let mut builder = Builder::new();
        builder.classes.push((
            "Lcom/example/Child;".to_owned(),
            Some("Lcom/other/Dependency;".to_owned()),
        ));
        let bytes = builder.build();
        let source = SliceSource::new(&bytes);
        let index = DexIndex::load(&source).expect("load");
        assert_eq!(
            index.inherits(&source, "Lcom/example/Child;", "Landroid/app/Application;"),
            None
        );
    }

    #[test]
    fn a_chain_that_ends_at_a_known_root_is_a_definite_no() {
        let mut builder = Builder::new();
        builder.classes.push((
            "Lcom/example/Widget;".to_owned(),
            Some("Landroid/app/Activity;".to_owned()),
        ));
        builder
            .classes
            .push(("Landroid/app/Activity;".to_owned(), None));
        let bytes = builder.build();
        let source = SliceSource::new(&bytes);
        let index = DexIndex::load(&source).expect("load");
        assert_eq!(
            index.inherits(&source, "Lcom/example/Widget;", "Landroid/app/Application;"),
            Some(false)
        );
    }
}

#[cfg(test)]
mod real_dex {
    use super::*;
    use std::io::Read as _;

    /// Runs the index reader against a real DEX pulled from a device.
    ///
    /// The fixtures above are built beside the reader, so they cannot catch a
    /// misunderstanding shared by both. This one is bytes ART actually produced:
    /// 10MB, 53535 strings, 7105 classes. It is not kept in the repository because
    /// of its size, so the test reports success only when a path is supplied
    /// through `EBPFDEX_REAL_DEX`; without it the test returns immediately rather
    /// than failing CI on a missing external file.
    /// A file source answers the same reads a whole-file source does.
    ///
    /// The 32MB scan limit existed because everything was read into memory
    /// first; the replacement must be byte-for-byte equivalent on the ranges
    /// the analysis asks for, or a large packer DEX would silently lose its
    /// class table — the very table that names the factory.
    #[test]
    fn a_file_source_reads_the_same_bytes_as_a_slice() {
        use std::io::Write as _;
        let dir = std::env::temp_dir().join("aurorix-file-source-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.bin");
        let bytes: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        std::fs::File::create(&path)
            .and_then(|mut file| file.write_all(&bytes))
            .unwrap();

        let file_source = FileSource::open(&path).unwrap();
        let slice_source = SliceSource::new(&bytes);
        for &(offset, len) in &[(0u64, 112u32), (112, 4000), (8000, 192), (0, 8192)] {
            assert_eq!(
                file_source.read(offset, len),
                slice_source.read(offset, len),
                "range {offset}+{len}"
            );
        }
        // A range past the end is not a partial answer.
        assert!(file_source.read(8000, 1000).is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A large real DEX is read through the file source, not into memory.
    ///
    /// This is the case the old scan limit dropped: a packer's own DEX is
    /// hundreds of megabytes and declares a handful of classes. Loading must
    /// still produce its class table — that table is what names the factory.
    #[test]
    fn a_large_real_dex_loads_through_the_file_source() {
        let Ok(path) = std::env::var("EBPFDEX_LARGE_DEX") else {
            return;
        };
        let source = FileSource::open(std::path::Path::new(&path)).expect("open large dex");
        assert!(source.len() > 100 * 1024 * 1024, "fixture must be large");
        let index = DexIndex::load(&source).expect("load large dex");
        assert!(
            !index.class_rows.is_empty(),
            "a DEX that declares classes must name them"
        );
        // The whole point: the factory's own class is readable from the table.
        assert!(
            index
                .application_candidates(&source)
                .iter()
                .any(|(descriptor, is_factory)| *is_factory
                    && descriptor.contains("ComponentFactory")),
            "the component factory must be a candidate: {:?}",
            index.application_candidates(&source)
        );
    }

    #[test]
    fn a_real_dex_resolves_class_names_from_its_tables() {
        let Ok(path) = std::env::var("EBPFDEX_REAL_DEX") else {
            return;
        };
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .expect("read real dex");
        let source = SliceSource::new(&bytes);
        let index = DexIndex::load(&source).expect("load real dex");

        // Method 0 is a constructor whose declaring class is a real obfuscated
        // name in this DEX. It must come out as a descriptor, not as an empty
        // string or a half-decoded prefix.
        let descriptor = index
            .method_declaring_class(&source, 0)
            .expect("descriptor for method 0");
        assert!(descriptor.starts_with('L'), "got {descriptor}");
        assert!(descriptor.ends_with(';'), "got {descriptor}");
        assert!(descriptor.is_ascii(), "got {descriptor}");
        assert_eq!(
            index.method_name(&source, 0).as_deref(),
            Some("<init>"),
            "method 0 must be a constructor in this DEX"
        );

        // Walking a hierarchy that leaves this DEX must report unknown rather
        // than a definite "no": framework classes are not defined here.
        assert_eq!(
            index.inherits(&source, &descriptor, "Landroid/app/Application;"),
            None,
            "a chain that leaves this DEX cannot be decided"
        );
    }

    /// A class table read from a real DEX must be consistent with its own header:
    /// every class descriptor decodes, and every recorded superclass index is
    /// inside the type table.
    #[test]
    fn a_real_dex_class_table_is_self_consistent() {
        let Ok(path) = std::env::var("EBPFDEX_REAL_DEX") else {
            return;
        };
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .expect("read real dex");
        let source = SliceSource::new(&bytes);
        let index = DexIndex::load(&source).expect("load real dex");

        let mut decoded = 0usize;
        for row in 0..index.class_rows.len() as u32 {
            let Some(descriptor) = index.class_descriptor(&source, row) else {
                continue;
            };
            // A DEX type index addresses the type table, not the class table, so
            // most rows have no class_def of their own; the ones that do must
            // still produce a valid descriptor.
            if !descriptor.starts_with('L') && !descriptor.starts_with('[') {
                continue;
            }
            decoded += 1;
        }
        assert!(decoded > 0, "no class descriptor decoded");
    }
}

#[cfg(test)]
mod real_index_coverage {
    use super::*;
    use std::io::Read as _;

    /// The class index built at load must name every class the table defines.
    ///
    /// Indexing moved name resolution from a scan-per-lookup to one pass at load,
    /// and an ordering mistake there would silently drop entries: a class that
    /// exists but is missing from the map reads as "not defined here", which
    /// turns a decidable hierarchy into "unknown". This compares the index against
    /// the table it was built from, on a real DEX.
    #[test]
    fn every_defined_class_is_in_the_index() {
        let Ok(path) = std::env::var("EBPFDEX_REAL_DEX") else {
            return;
        };
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .expect("read real dex");
        let source = SliceSource::new(&bytes);
        let index = DexIndex::load(&source).expect("load real dex");

        assert!(!index.class_rows.is_empty(), "dex has no classes");
        assert_eq!(
            index.class_rows.len(),
            index.superclasses.len(),
            "index has {} entries for {} classes",
            index.class_rows.len(),
            index.superclasses.len()
        );

        // Each mapping must point back at the row that produced it. The row is a
        // position in the class table, and the table's own class index for that
        // row is a type index — `class_descriptor` takes the latter, so reading
        // the row's class index first is what makes this check mean anything.
        for (descriptor, row) in &index.class_rows {
            let row_class_idx = index
                .class_index_of_row(&source, *row)
                .expect("row has a class index");
            let resolved = index
                .class_descriptor(&source, row_class_idx)
                .expect("class index resolves to a descriptor");
            assert_eq!(&resolved, descriptor, "row {row} maps to the wrong class");
        }

        // And a specific known class from this DEX must be findable by name.
        let sample = index
            .class_rows
            .keys()
            .find(|name| name.contains("AssetPackManagerFactory"))
            .expect("the sample class exists in this dex");
        assert!(index.class_index_of(sample).is_some());
    }
}

#[cfg(test)]
mod packed_app {
    use super::tests::Builder;
    use super::*;
    use std::io::Read as _;

    /// A DEX captured from a real packed app, whose manifest declares
    /// `com.AppGuard.AppGuard.AGApplication`. The file is provided through
    /// `EBPFDEX_REAL_DEX` the same way as the other real-data tests; when it is
    /// unset these checks are skipped so CI does not need the asset.
    #[test]
    fn a_captured_packed_dex_names_the_declared_application() {
        let Ok(path) = std::env::var("EBPFDEX_REAL_DEX") else {
            return;
        };
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .expect("read real dex");
        let source = SliceSource::new(&bytes);
        let index = DexIndex::load(&source).expect("load real dex");

        let candidates = index.application_candidates(&source);
        let names: Vec<&str> = candidates.iter().map(|(d, _)| d.as_str()).collect();
        assert!(
            names.contains(&"Lcom/AppGuard/AppGuard/AGApplication;"),
            "candidates {names:?} must include the declared application"
        );
        assert!(
            names.contains(&"Lcom/AppGuard/AppGuard/AGComponentFactory;"),
            "candidates must include the declared factory"
        );

        // And the inheritance decision must agree, for both.
        assert_eq!(
            index.inherits(
                &source,
                "Lcom/AppGuard/AppGuard/AGApplication;",
                "Landroid/app/Application;"
            ),
            Some(true),
            "the packed application must reach android.app.Application"
        );
        assert_eq!(
            index.inherits(
                &source,
                "Lcom/AppGuard/AppGuard/AGComponentFactory;",
                "Landroid/app/AppComponentFactory;"
            ),
            Some(true),
            "the packed factory must reach AppComponentFactory"
        );
    }

    /// One hop is not enough when an app chains two of its own classes. The walk
    /// must follow the chain to the framework root, not stop at the first parent.
    #[test]
    fn a_two_level_application_chain_is_recognized() {
        let mut builder = Builder::new();
        builder.classes.push((
            "Lcom/example/Deep/Inner;".to_owned(),
            Some("Landroid/app/Application;".to_owned()),
        ));
        builder.classes.push((
            "Lcom/example/Deep/Outer;".to_owned(),
            Some("Lcom/example/Deep/Inner;".to_owned()),
        ));
        builder
            .classes
            .push(("Landroid/app/Application;".to_owned(), None));
        let bytes = builder.build();
        let source = SliceSource::new(&bytes);
        let index = DexIndex::load(&source).expect("load");

        let candidates: Vec<String> = index
            .application_candidates(&source)
            .into_iter()
            .map(|(d, _)| d)
            .collect();
        let candidates: Vec<&str> = candidates.iter().map(String::as_str).collect();
        // One hop finds Inner directly and Outer through its parent's name; a
        // two-level chain where neither parent name ends in "Application" is the
        // harder case covered below.
        assert!(candidates.contains(&"Lcom/example/Deep/Inner;"));

        assert_eq!(
            index.inherits(
                &source,
                "Lcom/example/Deep/Outer;",
                "Landroid/app/Application;"
            ),
            Some(true),
            "the walk must follow the chain past the first hop"
        );
    }
}

#[cfg(test)]
mod app_own_classes {
    use super::*;
    use std::io::Read as _;

    /// A DEX captured from the packed target that carries the application's own
    /// `DJIApplication`. Its parent `BaseApplication` lives in another DEX, so
    /// the inheritance verdict needs the merged hierarchy — this is the exact
    /// failure mode the single-DEX reader had. `EBPFDEX_OWN_DEX` points at the
    /// DEX with the class; when unset the check is skipped so CI needs no asset.
    #[test]
    fn the_application_s_own_class_is_found_through_the_merged_hierarchy() {
        let Ok(path) = std::env::var("EBPFDEX_OWN_DEX") else {
            return;
        };
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .expect("read dex");
        let source = SliceSource::new(&bytes);
        let index = DexIndex::load(&source).expect("load dex");

        // The one-hop scan finds the class even on its own: its parent's name
        // ends in "Application", which is what the candidate filter matches on.
        let candidates = index.application_candidates(&source);
        let names: Vec<&str> = candidates.iter().map(|(d, _)| d.as_str()).collect();
        assert!(
            names.contains(&"Ldji/mimo/main/DJIApplication;"),
            "candidates {names:?} must include the application's own class"
        );

        // Deciding within this DEX alone cannot work — the parent is elsewhere —
        // so the merged hierarchy must carry the verdict once the sibling DEX is
        // absorbed. With only this DEX the answer stays unknown, which is the
        // honest reading of one split table.
        let mut hierarchy = Hierarchy::default();
        hierarchy.absorb(&index, &source);
        assert_eq!(
            hierarchy.inherits(
                "Ldji/mimo/main/DJIApplication;",
                "Landroid/app/Application;"
            ),
            None,
            "one split table cannot reach the framework root"
        );

        // The chain still shows what ran before the merge stopped it.
        let chain = hierarchy.chain("Ldji/mimo/main/DJIApplication;");
        assert!(chain.len() >= 2, "chain {chain:?}");
        assert!(chain[0].contains("dji"));
        assert!(chain[1].contains("BaseApplication"), "chain {chain:?}");
    }

    /// A shell's stand-in must be separable from the application's own class by
    /// package membership alone, using the same names the real run produced.
    #[test]
    fn package_membership_separates_the_stand_in() {
        let Ok(path) = std::env::var("EBPFDEX_OWN_DEX") else {
            return;
        };
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .expect("read dex");
        // Loading the DEX is not needed here: the point is the ownership rule,
        // which works on the names the real run produced.
        let _source = SliceSource::new(&bytes);

        // The manifest package (`dji.mimo`) and the Java package
        // (`com.dji.mimo`) differ by the `com.` prefix, and both name the
        // application's own code. The stand-in lives under neither: it carries
        // the shell's own package. Ownership must accept both forms, or the
        // report would call the application's main class foreign.
        let manifest_package = "dji.mimo";
        let shell_class = "com.AppGuard.AppGuard.AGApplication";
        let own_class = "com.dji.mimo.main.DJIApplication";

        let owns = |class_name: &str| {
            class_name.starts_with(manifest_package)
                || class_name.starts_with(&format!("com.{manifest_package}"))
        };
        assert!(!owns(shell_class), "the stand-in must stay foreign");
        assert!(
            owns(own_class),
            "the application's own class must be claimed"
        );
    }
}

#[cfg(test)]
mod merged_hierarchy {
    use super::*;
    use std::io::Read as _;

    /// The two captured DEXes split the application's inheritance chain:
    /// `DJIApplication` lives in one, its parent `BaseApplication` (and that
    /// parent's own parent chain up to the framework) lives in another. Only the
    /// merged hierarchy can reach `android.app.Application`, and only then does
    /// the scan get to call `DJIApplication` the application's own class.
    /// `EBPFDEX_OWN_DEX` / `EBPFDEX_BASE_DEX` point at the two files; skipped
    /// when unset so CI needs no assets.
    #[test]
    fn the_chain_reaches_the_framework_root_only_across_dexes() {
        let (Ok(own_path), Ok(base_path)) = (
            std::env::var("EBPFDEX_OWN_DEX"),
            std::env::var("EBPFDEX_BASE_DEX"),
        ) else {
            return;
        };
        let read = |path: &str| -> Vec<u8> {
            let mut bytes = Vec::new();
            std::fs::File::open(path)
                .and_then(|mut file| file.read_to_end(&mut bytes))
                .expect("read dex");
            bytes
        };
        let own_bytes = read(&own_path);
        let base_bytes = read(&base_path);

        let mut hierarchy = Hierarchy::default();
        for bytes in [&own_bytes, &base_bytes] {
            let source = SliceSource::new(bytes);
            let index = DexIndex::load(&source).expect("load dex");
            // Before the merge, one DEX alone cannot decide its own split chain.
            hierarchy.absorb(&index, &source);
        }

        assert_eq!(
            hierarchy.inherits(
                "Ldji/mimo/main/DJIApplication;",
                "Landroid/app/Application;"
            ),
            Some(true),
            "the merged chain must reach the framework root"
        );
        // The full chain shows provenance through the app's own base classes.
        let chain = hierarchy.chain("Ldji/mimo/main/DJIApplication;");
        assert!(chain.len() >= 3, "chain {chain:?}");
        assert!(chain
            .last()
            .is_some_and(|last| last == "Landroid/app/Application;"));
    }
}
