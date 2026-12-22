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

/// `new Deflater(Deflater.DEFAULT_COMPRESSION, true)` over `plain` (what `GZIPOutputStream` writes): stock zlib's raw
/// deflate at the default level, window 15, memory level 8. `None` when zlib fails.
pub fn java_deflate(plain: &[u8]) -> Option<Vec<u8>> {
    deflate_raw(plain, z::Z_DEFAULT_COMPRESSION)
}

/// `DeflateUtil.encode` (the SAML redirect binding): `new Deflater(Deflater.DEFLATED, true)`, whose first argument is
/// the *level*, and `Deflater.DEFLATED` is 8, not the default 6.
pub fn saml_deflate(plain: &[u8]) -> Option<Vec<u8>> {
    deflate_raw(plain, 8)
}

fn deflate_raw(plain: &[u8], level: c_int) -> Option<Vec<u8>> {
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
            level,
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

    const DOCUMENT: &str = "<Assertion a=\"manager83\">provider786</Assertion><email a=\"Attribute12\">session633</email><Subject a=\"realm82\">consumer587</Subject><AuthnStatement a=\"Assertion97\">AuthnStatement55</AuthnStatement><Conditions a=\"index87\">Assertion950</Conditions><Conditions a=\"index31\">Audience96</Conditions><AuthnStatement a=\"AuthnStatement56\">Audience730</AuthnStatement><index a=\"Conditions85\">Subject798</index><AuthnStatement a=\"Audience24\">Audience138</AuthnStatement><manager a=\"session0\">Issuer597</manager><session a=\"Assertion72\">Assertion538</session><NameID a=\"manager49\">session487</NameID><session a=\"AuthnStatement65\">role563</session><manager a=\"Issuer87\">AuthnStatement185</manager><realm a=\"role18\">Assertion195</realm><provider a=\"Conditions74\">consumer472</provider><Assertion a=\"Conditions3\">provider883</Assertion><Audience a=\"Subject6\">provider618</Audience><index a=\"Attribute91\">Issuer525</index><manager a=\"provider78\">AuthnStatement58</manager><email a=\"Conditions21\">Conditions535</email><Assertion a=\"Issuer4\">manager267</Assertion><NameID a=\"Conditions5\">consumer825</NameID><Conditions a=\"NameID51\">Attribute212</Conditions><NameID a=\"realm17\">Conditions986</NameID><NameID a=\"Attribute53\">index732</NameID><NameID a=\"AuthnStatement99\">Attribute959</NameID><provider a=\"NameID77\">Subject961</provider><AuthnStatement a=\"NameID5\">email549</AuthnStatement><provider a=\"Conditions89\">index901</provider><index a=\"Attribute90\">Issuer810</index><role a=\"realm96\">index903</role><NameID a=\"session97\">index589</NameID><provider a=\"NameID57\">Conditions440</provider><session a=\"role39\">AuthnStatement544</session><Assertion a=\"email10\">email29</Assertion><provider a=\"consumer78\">Attribute914</provider><Issuer a=\"email17\">AuthnStatement404</Issuer><realm a=\"NameID92\">consumer53</realm><role a=\"Attribute45\">Assertion794</role><Assertion a=\"role21\">email741</Assertion><Attribute a=\"NameID20\">session447</Attribute><Audience a=\"manager42\">Conditions574</Audience><role a=\"Assertion52\">AuthnStatement142</role><manager a=\"manager89\">NameID217</manager><manager a=\"NameID47\">Assertion240</manager><index a=\"realm61\">Subject664</index><index a=\"realm28\">provider483</index><Subject a=\"Issuer13\">manager47</Subject><session a=\"NameID40\">consumer776</session><session a=\"consumer26\">Audience343</session><provider a=\"Conditions96\">Attribute297</provider><AuthnStatement a=\"provider80\">index795</AuthnStatement><manager a=\"index98\">manager837</manager><provider a=\"Assertion21\">Conditions320</provider><session a=\"Conditions16\">Subject246</session>";
    /// `zlib.compressobj(-1, zlib.DEFLATED, -15, 8)` of [`DOCUMENT`]: stock zlib, as the JDK's `Deflater` runs it.
    const DEFLATED: &str = "7d56cb6edb3010fc95423f60f14d022c81a0bde4d24bbe40898956452c07925cf4f3cbe77209a9395a1c2e87b3334bdba76df3eb3edf972fd3d7e1362dd34fbf6a36b88ff5fe67befa5569692f0072d6dfa6f93d629ff67d9d5f1fbb2774709bdfb6b02c19b3978470f6e5f1fadbbfed11bafae9fda603ecedbe6c8f9b5f8556f65200ce3e3df65fcbcb3eedfee697b401ce336a70fdb210814ef7c5d96ff7e53a47f81637cfcbd5ffd571235411a3bd34d0e90646e249d7d92f6fdec81e7e42b0e724db5ec5c623c17442dcd7aa6a31b8a28032da5e12e4fca85c98f2760861fa7848695edc53da310eee79db1e416f13f42eebce96d54e6845915e22962f28677f4c37fffc1dd9831b68388f8dcc80be6ec74d86bbaef7772f24437511dfcc521f9a4db440bc938d929f422da2116162022e2d3b5b8ddbcbad78731f57d45e2a2c488e13d076a00c68cdba0cd436c40da587b2a12549cdc910d47b088c21d0172aa0f3488e96bd83fb35d203a2d848d350bafd124c401cbb5be6d38324a51695aabb606b392ad604d49176ed7a9fa5fc55c430d5eb5242fb38b5eaa9654461ce26ce9b5abb21a19a087d498a29464f819d5ec620224698b603db247f530a126924e91c720865b9e6e092ba829b631ccf7da84da16fc6ee881397407a3519c125d1faa09c91502c18342e61254ad0e2084d20a13fbdbee8dac0f988e9a168c763983918937314edce6c49223216ada8e99c8679547b25dbb7b0704c242bd2ca1e46061f033ea3d0c4c85734f809623031aaa670261768b628c3abb6ddb5e2a718b7c44371d24f885aaa1d4ec73635798c5b85f4f3a4ce58da0559713c5280300c6c7a989c9c56d668b0d4f73db4af9022f86140c8bcccf12b4aa325000b864d224a02d99192835b7b10d56d48f238520b0afd53c88d230c2613c77f14900b0bbfb1355429891c88a01540d12bcd387e89cea31ad3d586587c413f9b08f0568c753e99937f2a48e11c5c0d37d50cb702536a1de8a63ba3ff8b68c310097da11ce9f30f";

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

    /// `zlib.compressobj(8, zlib.DEFLATED, -15, 8)` of [`DOCUMENT`]: `DeflateUtil.encode`'s level 8.
    const SAML_DEFLATED: &str = "7d56cb6edb3010fc95423f60f14d022c81a0bde4d24bbe40898956452c07925cf4f3cbe77209a9395a1c2e87b3334bdba76df3eb3edf972fd3d7e1362dd34fbf6a36b88ff5fe67befa5569692f0072d6dfa6f93d629ff67d9d5f1fbb2774709bdfb6b02c19b3978470f6e5f1fadbbfed11bafae9fda603ecedbe6c8f9b5f8556f65200ce3e3df65fcbcb3eedfee697b401ce336a70fdb210814ef7c5d96ff7e53a47f81637cfcbd5ffd571235411a3bd34d0e90646e249d7d92f6fdec81e7e42b0e724db5ec5c623c17442dcd7aa6a31b8a28032da5e12e4fca85c98f2760861fa7848695edc53da310eee79db1e416f13f42eebce96d54e6845915e22962f28677f4c37fffc1dd9831b68388f8dcc80be6ec74d86bbaef7772f24437511dfcc521f9a4db440bc938d929f422da2116162022e2d3b5b8ddbcbad78731f57d45e2a2c488e13d076a00c68cdba0cd436c40da587b2a12549cdc910d47b088c21d0172aa0f3488e96bd83fb35d203a2d848d350bafd124c401cbb5be6d38324a51695aabb606b392ad604d49176ed7a9fa5fc55c430d5eb5242fb38b5eaa9654461ce26ce9b5abb21a19a087d498a29464f819d5ec620224698b603db247f530a126924e91c720865b9e6e092ba829b631ccf7da84da16fc6ee881397407a3519c125d1faa09c91502c18342e61254ad0e2084d20a13fbdbee8dac0f988e9a168c763983918937314edce6c49223216ada8e99c8679547b25dbb7b0704c242bd2ca1e46061f033ea3d0c4c85734f809623031aaa670261768b628c3abb6ddb5e2a718b7c44371d24f885aaa1d4ec73635798c5b85f4f3a4ce58da0559713c5280300c6c7a989c9c56d668b0d4f73db4af9022f86140c8bcccf12b4aa325000b864d224a02d99192835b7b10d56d48f238520b0afd53c88d230c2613c77f14900b0bbfb1355429891c88a01540d12bcd387e89cea31ad3d586587c413f9b08f0568c753e19f1e91b9d83abe1a69ae156604aad03dd7467f47f116d1822a12f94237dfe01";

    #[test]
    fn saml_deflates_at_level_eight() {
        let deflated = saml_deflate(DOCUMENT.as_bytes()).unwrap();
        let hex: String = deflated.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, SAML_DEFLATED);
    }

    #[test]
    fn crc32_of_the_check_string() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
