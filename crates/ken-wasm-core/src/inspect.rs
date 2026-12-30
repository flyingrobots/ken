//! Pure-Rust WebAssembly binary section parser and zero-host-import auditor (`T07`, `PR06`).
//!
//! Parses WebAssembly 1.0 binary modules directly (no external parser crate or unsafe code)
//! to extract the complete import inventory, export inventory, and SHA-256 build ID so every
//! build can fail closed if any undeclared host dependency appears in the compiled `.wasm`.

#![deny(clippy::arithmetic_side_effects)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Standard 4-byte WebAssembly binary magic prefix (`\0asm`).
pub const WASM_BINARY_MAGIC: &[u8; 4] = b"\0asm";

/// Supported WebAssembly binary format version (`1`).
pub const WASM_BINARY_VERSION: u32 = 1;

/// Maximum number of imports or exports accepted while auditing a module.
const MAX_SECTION_ENTRIES: usize = 65_536;

/// Maximum byte length of a single WASM import/export UTF-8 name.
const MAX_NAME_BYTES: usize = 4_096;

/// WebAssembly import descriptor kind (Core Spec §5.5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WasmImportKind {
    /// Imported function (`0x00`).
    Function,
    /// Imported table (`0x01`).
    Table,
    /// Imported linear memory (`0x02`).
    Memory,
    /// Imported global (`0x03`).
    Global,
    /// Imported exception tag (`0x04`).
    Tag,
}

/// WebAssembly export descriptor kind (Core Spec §5.5.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WasmExportKind {
    /// Exported function (`0x00`).
    Function,
    /// Exported table (`0x01`).
    Table,
    /// Exported linear memory (`0x02`).
    Memory,
    /// Exported global (`0x03`).
    Global,
    /// Exported exception tag (`0x04`).
    Tag,
}

/// One declared import entry extracted from a WebAssembly binary's Import Section (id `2`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmImport {
    /// Host module name.
    pub module: String,
    /// Imported field name within `module`.
    pub name: String,
    /// Descriptor kind.
    pub kind: WasmImportKind,
}

/// One declared export entry extracted from a WebAssembly binary's Export Section (id `7`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmExport {
    /// Exported symbol name.
    pub name: String,
    /// Descriptor kind.
    pub kind: WasmExportKind,
}

/// Audited inventory of a compiled WebAssembly binary module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmModuleInventory {
    /// WebAssembly binary format version (always `1`).
    pub version: u32,
    /// Exact module byte length.
    pub byte_len: usize,
    /// Lowercase 64-hex SHA-256 build digest of the `.wasm` bytes.
    pub sha256_hex: String,
    /// Complete list of declared host imports (must be empty for pure offline KEN).
    pub imports: Vec<WasmImport>,
    /// Complete list of declared module exports.
    pub exports: Vec<WasmExport>,
}

/// Errors returned while auditing a WebAssembly binary module.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WasmInspectError {
    /// Input does not begin with `\0asm`.
    #[error("invalid WebAssembly magic header")]
    InvalidMagic,
    /// Unsupported WebAssembly binary format version.
    #[error("unsupported WebAssembly binary version {found}; expected {WASM_BINARY_VERSION}")]
    UnsupportedVersion {
        /// Observed binary version.
        found: u32,
    },
    /// Unexpected end of WebAssembly module bytes.
    #[error("truncated WebAssembly binary while reading {context}")]
    Truncated {
        /// Section or field being parsed.
        context: &'static str,
    },
    /// Invalid or overflowing LEB128 integer encoding.
    #[error("malformed LEB128 encoding while reading {context}")]
    MalformedLeb128 {
        /// Field being decoded.
        context: &'static str,
    },
    /// Name entry contained invalid UTF-8.
    #[error("invalid UTF-8 in WebAssembly {context}")]
    InvalidUtf8 {
        /// Field being decoded.
        context: &'static str,
    },
    /// Unknown section, import, export, or limits descriptor byte.
    #[error("unsupported WebAssembly descriptor byte 0x{tag:02x} in {context}")]
    UnknownTag {
        /// Context where the byte occurred.
        context: &'static str,
        /// Observed byte tag.
        tag: u8,
    },
    /// Declared entry count or name length exceeded parser bounds.
    #[error("WebAssembly audit limit exceeded for {context}: {actual} > {limit}")]
    LimitExceeded {
        /// Bounded quantity name.
        context: &'static str,
        /// Configured upper bound.
        limit: usize,
        /// Observed count or byte length.
        actual: usize,
    },
    /// Compiled module declared one or more undeclared host imports.
    #[error("compiled WebAssembly module declares {count} unexpected host import(s): {summary}")]
    UnexpectedHostImports {
        /// Number of undeclared imports found.
        count: usize,
        /// Deterministic comma-separated `module::name` list.
        summary: String,
    },
}

/// Parses a WebAssembly binary module and extracts its build digest, import inventory,
/// and export inventory.
///
/// # Errors
///
/// Returns [`WasmInspectError`] if the module header, sections, import descriptors, or
/// export descriptors are malformed or truncated.
pub fn inspect_wasm_module(bytes: &[u8]) -> Result<WasmModuleInventory, WasmInspectError> {
    let header = bytes.get(..8).ok_or(WasmInspectError::Truncated {
        context: "module header",
    })?;
    if header.get(..4) != Some(WASM_BINARY_MAGIC.as_slice()) {
        return Err(WasmInspectError::InvalidMagic);
    }
    let version_bytes: [u8; 4] =
        header
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(WasmInspectError::Truncated {
                context: "module version",
            })?;
    let version = u32::from_le_bytes(version_bytes);
    if version != WASM_BINARY_VERSION {
        return Err(WasmInspectError::UnsupportedVersion { found: version });
    }

    let mut cursor = Cursor::new(bytes, 8);
    let mut imports = Vec::new();
    let mut exports = Vec::new();

    while !cursor.is_eof() {
        let section_id = cursor.read_u8("section id")?;
        let section_len = cursor.read_u32_leb("section size")?;
        let section_len_usize =
            usize::try_from(section_len).map_err(|_| WasmInspectError::Truncated {
                context: "section payload",
            })?;
        let payload = cursor.read_slice(section_len_usize, "section payload")?;

        match section_id {
            2 => parse_import_section(payload, &mut imports)?,
            7 => parse_export_section(payload, &mut exports)?,
            _ => {}
        }
    }

    let sha256_hex = hex::encode(Sha256::digest(bytes));
    Ok(WasmModuleInventory {
        version,
        byte_len: bytes.len(),
        sha256_hex,
        imports,
        exports,
    })
}

/// Audits `bytes` and fails closed if any host import is declared in the compiled module.
///
/// # Errors
///
/// Returns [`WasmInspectError::UnexpectedHostImports`] if one or more imports exist,
/// or another [`WasmInspectError`] if the binary is malformed.
pub fn verify_zero_host_imports(bytes: &[u8]) -> Result<WasmModuleInventory, WasmInspectError> {
    let inventory = inspect_wasm_module(bytes)?;
    if !inventory.imports.is_empty() {
        let summary = inventory
            .imports
            .iter()
            .map(|imp| format!("{}::{}", imp.module, imp.name))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(WasmInspectError::UnexpectedHostImports {
            count: inventory.imports.len(),
            summary,
        });
    }
    Ok(inventory)
}

fn parse_import_section(payload: &[u8], out: &mut Vec<WasmImport>) -> Result<(), WasmInspectError> {
    let mut c = Cursor::new(payload, 0);
    let count = usize::try_from(c.read_u32_leb("import count")?).map_err(|_| {
        WasmInspectError::LimitExceeded {
            context: "import count",
            limit: MAX_SECTION_ENTRIES,
            actual: usize::MAX,
        }
    })?;
    if count > MAX_SECTION_ENTRIES {
        return Err(WasmInspectError::LimitExceeded {
            context: "import count",
            limit: MAX_SECTION_ENTRIES,
            actual: count,
        });
    }

    for _ in 0..count {
        let module = c.read_name("import module")?;
        let name = c.read_name("import name")?;
        let kind_tag = c.read_u8("import kind")?;
        let kind = match kind_tag {
            0x00 => {
                let _ = c.read_u32_leb("func import typeidx")?;
                WasmImportKind::Function
            }
            0x01 => {
                let _ = c.read_u8("table reftype")?;
                skip_limits(&mut c)?;
                WasmImportKind::Table
            }
            0x02 => {
                skip_limits(&mut c)?;
                WasmImportKind::Memory
            }
            0x03 => {
                let _ = c.read_u8("global valtype")?;
                let _ = c.read_u8("global mutability")?;
                WasmImportKind::Global
            }
            0x04 => {
                let _ = c.read_u8("tag attribute")?;
                let _ = c.read_u32_leb("tag typeidx")?;
                WasmImportKind::Tag
            }
            tag => {
                return Err(WasmInspectError::UnknownTag {
                    context: "import descriptor",
                    tag,
                });
            }
        };
        out.push(WasmImport { module, name, kind });
    }
    if !c.is_eof() {
        return Err(WasmInspectError::Truncated {
            context: "import section trailing bytes",
        });
    }
    Ok(())
}

fn parse_export_section(payload: &[u8], out: &mut Vec<WasmExport>) -> Result<(), WasmInspectError> {
    let mut c = Cursor::new(payload, 0);
    let count = usize::try_from(c.read_u32_leb("export count")?).map_err(|_| {
        WasmInspectError::LimitExceeded {
            context: "export count",
            limit: MAX_SECTION_ENTRIES,
            actual: usize::MAX,
        }
    })?;
    if count > MAX_SECTION_ENTRIES {
        return Err(WasmInspectError::LimitExceeded {
            context: "export count",
            limit: MAX_SECTION_ENTRIES,
            actual: count,
        });
    }

    for _ in 0..count {
        let name = c.read_name("export name")?;
        let kind_tag = c.read_u8("export kind")?;
        let kind = match kind_tag {
            0x00 => WasmExportKind::Function,
            0x01 => WasmExportKind::Table,
            0x02 => WasmExportKind::Memory,
            0x03 => WasmExportKind::Global,
            0x04 => WasmExportKind::Tag,
            tag => {
                return Err(WasmInspectError::UnknownTag {
                    context: "export descriptor",
                    tag,
                });
            }
        };
        let _ = c.read_u32_leb("export index")?;
        out.push(WasmExport { name, kind });
    }
    if !c.is_eof() {
        return Err(WasmInspectError::Truncated {
            context: "export section trailing bytes",
        });
    }
    Ok(())
}

fn skip_limits(c: &mut Cursor<'_>) -> Result<(), WasmInspectError> {
    let flags = c.read_u8("limits flags")?;
    let _ = c.read_u32_leb("limits min")?;
    match flags {
        0x00 | 0x02 => Ok(()),
        0x01 | 0x03 => {
            let _ = c.read_u32_leb("limits max")?;
            Ok(())
        }
        tag => Err(WasmInspectError::UnknownTag {
            context: "limits flags",
            tag,
        }),
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn read_u8(&mut self, context: &'static str) -> Result<u8, WasmInspectError> {
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or(WasmInspectError::Truncated { context })?;
        self.pos = self
            .pos
            .checked_add(1)
            .ok_or(WasmInspectError::Truncated { context })?;
        Ok(byte)
    }

    fn read_slice(
        &mut self,
        len: usize,
        context: &'static str,
    ) -> Result<&'a [u8], WasmInspectError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(WasmInspectError::Truncated { context })?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(WasmInspectError::Truncated { context })?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32_leb(&mut self, context: &'static str) -> Result<u32, WasmInspectError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let byte = self.read_u8(context)?;
            let low = u32::from(byte & 0x7f);
            if shift == 28 && (byte & 0xf0) != 0 {
                return Err(WasmInspectError::MalformedLeb128 { context });
            }
            let shifted = low
                .checked_shl(shift)
                .ok_or(WasmInspectError::MalformedLeb128 { context })?;
            result |= shifted;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift = shift
                .checked_add(7)
                .ok_or(WasmInspectError::MalformedLeb128 { context })?;
        }
        Err(WasmInspectError::MalformedLeb128 { context })
    }

    fn read_name(&mut self, context: &'static str) -> Result<String, WasmInspectError> {
        let len = usize::try_from(self.read_u32_leb(context)?).map_err(|_| {
            WasmInspectError::LimitExceeded {
                context,
                limit: MAX_NAME_BYTES,
                actual: usize::MAX,
            }
        })?;
        if len > MAX_NAME_BYTES {
            return Err(WasmInspectError::LimitExceeded {
                context,
                limit: MAX_NAME_BYTES,
                actual: len,
            });
        }
        let slice = self.read_slice(len, context)?;
        std::str::from_utf8(slice)
            .map(ToOwned::to_owned)
            .map_err(|_| WasmInspectError::InvalidUtf8 { context })
    }
}
