//! Transfer-coding and compression helpers used by protocol parsers.

use std::io::{Read, Write};

/// Gunzip a gzip stream (also accepts bare deflate payloads).
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    match decoder.read_to_end(&mut out) {
        Ok(_) => Ok(out),
        Err(_) => inflate(data),
    }
}

/// Inflate a zlib or bare deflate stream.
pub fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut zlib = flate2::read::ZlibDecoder::new(data);
    let mut out = Vec::new();
    if zlib.read_to_end(&mut out).is_ok() {
        return Ok(out);
    }
    let mut raw = flate2::read::DeflateDecoder::new(data);
    let mut out = Vec::new();
    raw.read_to_end(&mut out).map_err(|e| format!("deflate decode failed: {e}"))?;
    Ok(out)
}

/// Brotli decode with a generous output budget.
pub fn brotli_decode(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut reader = brotli::Decompressor::new(data, 4096);
    reader
        .read_to_end(&mut out)
        .map_err(|e| format!("brotli decode failed: {e}"))?;
    Ok(out)
}

/// Gzip encode (used by test fixtures).
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).expect("gzip encode");
    encoder.finish().expect("gzip finish")
}

/// Brotli encode (used by test fixtures).
pub fn brotli_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut params = brotli::enc::BrotliEncoderParams::default();
    params.quality = 5;
    let _ = brotli::BrotliCompress(&mut &data[..], &mut out, &params);
    out
}

/// Decodes a chunked body from a complete buffer. Returns the decoded bytes
/// and the number of input bytes consumed (including the final terminator).
pub fn decode_chunked(data: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    loop {
        let line_end = find_crlf(data, cursor).ok_or("truncated chunk size line")?;
        let size_line = std::str::from_utf8(&data[cursor..line_end]).map_err(|_| "chunk size is not ASCII")?;
        let size_text = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| format!("invalid chunk size {size_text:?}"))?;
        cursor = line_end + 2;
        if size == 0 {
            // Consume optional trailers up to the terminating CRLF CRLF.
            while let Some(end) = find_crlf(data, cursor) {
                let line = &data[cursor..end];
                cursor = end + 2;
                if line.is_empty() {
                    break;
                }
            }
            return Ok((out, cursor));
        }
        let end = cursor + size;
        if end + 2 > data.len() {
            return Err("truncated chunk data".to_string());
        }
        out.extend_from_slice(&data[cursor..end]);
        cursor = end;
        if &data[cursor..cursor + 2] != b"\r\n" {
            return Err("chunk data is not CRLF terminated".to_string());
        }
        cursor += 2;
    }
}

fn find_crlf(data: &[u8], from: usize) -> Option<usize> {
    (from..data.len().saturating_sub(1)).find(|&i| data[i] == b'\r' && data[i + 1] == b'\n')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_chunked_roundtrip_with_semicolon_extensions() {
        let mut wire = Vec::new();
        wire.extend_from_slice(b"4;ext=1\r\nWiki\r\n");
        wire.extend_from_slice(b"5\r\npedia\r\n");
        wire.extend_from_slice(b"E\r\n in\r\n\r\nchunks.\r\n");
        wire.extend_from_slice(b"0\r\nX-Trailer: v\r\n\r\n");
        let (decoded, consumed) = decode_chunked(&wire).unwrap();
        assert_eq!(decoded, b"Wikipedia in\r\n\r\nchunks.".to_vec());
        assert_eq!(consumed, wire.len());
    }

    #[test]
    fn decode_chunked_rejects_truncated_and_bad_sizes() {
        assert!(decode_chunked(b"4\r\nWik").is_err());
        assert!(decode_chunked(b"zz\r\n").is_err());
        assert!(decode_chunked(b"4\r\nWikiXX").is_err());
    }

    #[test]
    fn gzip_roundtrip() {
        let payload = b"compress me please".to_vec();
        assert_eq!(gunzip(&gzip(&payload)).unwrap(), payload);
    }

    #[test]
    fn brotli_roundtrip() {
        let payload = b"brotli me please".to_vec();
        assert_eq!(brotli_decode(&brotli_encode(&payload)).unwrap(), payload);
    }
}
