use core::fmt;

pub const SKB_MAGIC: [u8; 4] = *b"SKB5";
pub const SKB_VERSION: u16 = 0x0001;
pub const SKB_HEADER_SIZE: usize = 0x24;
pub const SKB_PAYLOAD_OFFSET: usize = SKB_HEADER_SIZE;
pub const SKB_CHECKSUM_SIZE: usize = 32;
pub const SKB_ALIGNMENT: usize = 32;

pub mod flags {
    pub const ENCRYPTED: u16 = 0x0001;
    pub const SIGNED: u16 = 0x0002;
    pub const SIMD_READY: u16 = 0x0004;
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct SkbHeaderPacked {
    pub magic: [u8; 4],
    pub version: u16,
    pub bitcode: u64,
    pub flags: u16,
    pub aura_hash: [u8; 16],
    pub data_len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkbHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub bitcode: u64,
    pub flags: u16,
    pub aura_hash: [u8; 16],
    pub data_len: u32,
}

impl SkbHeader {
    pub fn is_valid(&self) -> bool {
        self.magic == SKB_MAGIC && self.version == SKB_VERSION
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkbBinaryError {
    InvalidSize,
    InvalidMagic,
    InvalidVersion,
    Misaligned,
    InvalidChecksum,
    Io,
}

impl fmt::Display for SkbBinaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSize => f.write_str("invalid skb size"),
            Self::InvalidMagic => f.write_str("invalid skb magic"),
            Self::InvalidVersion => f.write_str("invalid skb version"),
            Self::Misaligned => f.write_str("misaligned skb payload"),
            Self::InvalidChecksum => f.write_str("invalid skb checksum"),
            Self::Io => f.write_str("io error"),
        }
    }
}

pub fn parse_header_prefix(bytes: &[u8]) -> Result<SkbHeader, SkbBinaryError> {
    if bytes.len() < SKB_HEADER_SIZE {
        return Err(SkbBinaryError::InvalidSize);
    }

    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if magic != SKB_MAGIC {
        return Err(SkbBinaryError::InvalidMagic);
    }

    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != SKB_VERSION {
        return Err(SkbBinaryError::InvalidVersion);
    }

    let mut aura_hash = [0u8; 16];
    aura_hash.copy_from_slice(&bytes[0x10..0x20]);

    Ok(SkbHeader {
        magic,
        version,
        bitcode: u64::from_le_bytes([
            bytes[0x06], bytes[0x07], bytes[0x08], bytes[0x09], bytes[0x0A], bytes[0x0B], bytes[0x0C],
            bytes[0x0D],
        ]),
        flags: u16::from_le_bytes([bytes[0x0E], bytes[0x0F]]),
        aura_hash,
        data_len: u32::from_le_bytes([bytes[0x20], bytes[0x21], bytes[0x22], bytes[0x23]]),
    })
}

pub struct SkbFileView<'a> {
    bytes: &'a [u8],
    header: SkbHeader,
}

impl<'a> SkbFileView<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, SkbBinaryError> {
        if bytes.len() < SKB_HEADER_SIZE + SKB_CHECKSUM_SIZE {
            return Err(SkbBinaryError::InvalidSize);
        }

        let header = parse_header_prefix(bytes)?;
        let payload_end = SKB_PAYLOAD_OFFSET.saturating_add(header.data_len as usize);
        let expected = payload_end.saturating_add(SKB_CHECKSUM_SIZE);
        if expected != bytes.len() {
            return Err(SkbBinaryError::InvalidSize);
        }

        Ok(Self { bytes, header })
    }

    pub fn header(&self) -> SkbHeader {
        self.header
    }

    pub fn payload(&self) -> &'a [u8] {
        let len = self.header.data_len as usize;
        &self.bytes[SKB_PAYLOAD_OFFSET..SKB_PAYLOAD_OFFSET + len]
    }

    pub fn payload_i8(&self) -> &'a [i8] {
        let payload = self.payload();
        // Zero-copy view for Hacedle fused kernels.
        unsafe { core::slice::from_raw_parts(payload.as_ptr() as *const i8, payload.len()) }
    }

    pub fn checksum(&self) -> &'a [u8; SKB_CHECKSUM_SIZE] {
        let start = self.bytes.len() - SKB_CHECKSUM_SIZE;
        self.bytes[start..]
            .try_into()
            .expect("skb parse guarantees checksum length")
    }

    pub fn bytes_without_checksum(&self) -> &'a [u8] {
        &self.bytes[..self.bytes.len() - SKB_CHECKSUM_SIZE]
    }

    pub fn is_payload_aligned(&self, align: usize) -> bool {
        if align == 0 {
            return false;
        }
        self.payload().len() % align == 0
    }

    pub fn is_payload_ptr_aligned(&self, align: usize) -> bool {
        if align == 0 {
            return false;
        }
        (self.payload().as_ptr() as usize) % align == 0
    }

    #[cfg(feature = "std")]
    pub fn verify_checksum(&self) -> bool {
        let digest = blake3::hash(self.bytes_without_checksum());
        digest.as_bytes() == self.checksum()
    }

    #[cfg(not(feature = "std"))]
    pub fn verify_checksum(&self) -> bool {
        true
    }
}

#[cfg(feature = "std")]
pub struct SkbMmap {
    mmap: memmap2::Mmap,
}

#[cfg(feature = "std")]
impl SkbMmap {
    pub fn open(path: &std::path::Path) -> Result<Self, SkbBinaryError> {
        let file = std::fs::File::open(path).map_err(|_| SkbBinaryError::Io)?;
        let mmap = unsafe { memmap2::MmapOptions::new().map(&file) }.map_err(|_| SkbBinaryError::Io)?;
        Ok(Self { mmap })
    }

    pub fn bytes(&self) -> &[u8] {
        self.mmap.as_ref()
    }

    pub fn view(&self) -> Result<SkbFileView<'_>, SkbBinaryError> {
        SkbFileView::parse(self.mmap.as_ref())
    }
}

#[cfg(feature = "std")]
pub fn build_skb(bitcode: u64, flags: u16, aura_hash: [u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut aligned_payload = payload.to_vec();
    let rem = aligned_payload.len() % SKB_ALIGNMENT;
    if rem != 0 {
        aligned_payload.resize(aligned_payload.len() + (SKB_ALIGNMENT - rem), 0);
    }

    let mut out = Vec::with_capacity(SKB_HEADER_SIZE + aligned_payload.len() + SKB_CHECKSUM_SIZE);
    out.extend_from_slice(&SKB_MAGIC);
    out.extend_from_slice(&SKB_VERSION.to_le_bytes());
    out.extend_from_slice(&bitcode.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&aura_hash);
    out.extend_from_slice(&(aligned_payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&aligned_payload);

    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    out
}
