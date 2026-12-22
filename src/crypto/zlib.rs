//! Stock zlib's deflate, as the JDK's `Deflater` runs it. flate2's backends (miniz_oxide, zlib-rs) compress to other
//! bytes than zlib does; where the bytes are visible (a signed redirect binding query that a Java client deflates
//! again, a gzip'd theme resource), the output must be the same. `libz-sys`'s `static` feature builds the bundled
//! zlib, so the output does not depend on the host's libz.

use libz_sys as z;
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ffi::{c_int, c_void};

/// zlib's allocator hooks over Rust's allocator: each block carries its size ahead of it.
const HEADER: usize = 16;

unsafe extern "C" fn zalloc(_: *mut c_void, items: z::uInt, size: z::uInt) -> *mut c_void {
    let Some(len) = (items as usize)
        .checked_mul(size as usize)
        .and_then(|n| n.checked_add(HEADER))
    else {
        return std::ptr::null_mut();
    };
    let Ok(layout) = Layout::from_size_align(len, HEADER) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `layout` has a non-zero size; the block starts with room for the size.
    unsafe {
        let p = alloc_zeroed(layout);
        if p.is_null() {
            return std::ptr::null_mut();
        }
        p.cast::<usize>().write(len);
        p.add(HEADER).cast()
    }
}

unsafe extern "C" fn zfree(_: *mut c_void, address: *mut c_void) {
    if address.is_null() {
        return;
    }
    // SAFETY: `address` came from `zalloc`, which put the block's size `HEADER` bytes before it.
    unsafe {
        let p = address.cast::<u8>().sub(HEADER);
        let len = p.cast::<usize>().read();
        dealloc(p, Layout::from_size_align_unchecked(len, HEADER));
    }
}

/// `new Deflater(Deflater.DEFAULT_COMPRESSION, true)` over `plain` (what `DeflaterOutputStream` and `GZIPOutputStream`
/// write): stock zlib's raw deflate at the default level, window 15, memory level 8. `None` when zlib fails.
pub fn java_deflate(plain: &[u8]) -> Option<Vec<u8>> {
    let input_len = z::uInt::try_from(plain.len()).ok()?;
    let mut stream = z::z_stream {
        next_in: plain.as_ptr().cast_mut(),
        avail_in: input_len,
        total_in: 0,
        next_out: std::ptr::null_mut(),
        avail_out: 0,
        total_out: 0,
        msg: std::ptr::null_mut(),
        state: std::ptr::null_mut(),
        zalloc,
        zfree,
        opaque: std::ptr::null_mut(),
        data_type: 0,
        adler: 0,
        reserved: 0,
    };
    let mut out = Vec::new();
    // SAFETY: `stream` is initialised as `deflateInit2_` requires (allocator hooks set, `state` null), `next_in`
    // points at `avail_in` readable bytes that zlib only reads, `next_out` at `avail_out` writable bytes of `out`,
    // and `deflateEnd` releases the state on every path after a successful init.
    unsafe {
        let version = z::zlibVersion();
        let size = c_int::try_from(std::mem::size_of::<z::z_stream>()).ok()?;
        if z::deflateInit2_(
            &mut stream,
            z::Z_DEFAULT_COMPRESSION,
            z::Z_DEFLATED,
            -15,
            8,
            z::Z_DEFAULT_STRATEGY,
            version,
            size,
        ) != z::Z_OK
        {
            return None;
        }
        let bound = z::deflateBound(&mut stream, input_len.into()) as usize;
        out.resize(bound, 0);
        stream.next_out = out.as_mut_ptr();
        stream.avail_out = z::uInt::try_from(bound).unwrap_or(z::uInt::MAX);
        let status = z::deflate(&mut stream, z::Z_FINISH);
        let written = stream.total_out as usize;
        z::deflateEnd(&mut stream);
        if status != z::Z_STREAM_END {
            return None;
        }
        out.truncate(written);
    }
    Some(out)
}

/// `CRC32` over `plain`.
pub fn crc32(plain: &[u8]) -> u32 {
    // SAFETY: the pointer and the length (a `uInt`, the rest is fed in chunks) are those of `plain`.
    let mut crc = 0;
    for chunk in plain.chunks(z::uInt::MAX as usize) {
        crc = unsafe { z::crc32(crc, chunk.as_ptr(), chunk.len() as z::uInt) };
    }
    crc as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    const DOCUMENT: &str = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"ID_1\" Version=\"2.0\"><saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">consumer-sp</saml:Issuer><saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">consumer-sp</saml:Issuer><saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">consumer-sp</saml:Issuer></samlp:AuthnRequest>";
    /// `zlib.compressobj(-1, zlib.DEFLATED, -15, 8)` of [`DOCUMENT`]: stock zlib, as the JDK's `Deflater` runs it.
    const DEFLATED: &str = "d5d03d0bc2301485e1bf12eeae55c74b12287429e8a2e02a215cb0908f9a93803fdfea5410dc9dcfcb331c0d17c3cc7dabf77496471354f58c21813f83a156126787099c5c1470f57ce94f473e6c773c975cb3cf81d438181a87db9ed4550aa69c0c2d0159fd5678049a9495fb9b758094ba20647d4e6851ca06b3ee56d63fc2ddf7d5f605";

    #[test]
    fn deflates_as_stock_zlib_does() {
        let deflated = java_deflate(DOCUMENT.as_bytes()).unwrap();
        let hex: String = deflated.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, DEFLATED);
        let mut plain = String::new();
        flate2::read::DeflateDecoder::new(deflated.as_slice())
            .read_to_string(&mut plain)
            .unwrap();
        assert_eq!(plain, DOCUMENT);
    }

    #[test]
    fn crc32_of_the_check_string() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
