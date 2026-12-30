//! WebSocket upgrade relay: pass-through frame forwarding with direction
//! recording. Frames are relayed byte-exact (masks stay on the wire); only a
//! small unmasked payload preview is captured per frame.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::model::{WsDirection, WsFrame, WS_FRAME_PREVIEW_LIMIT, WS_FRAME_RECORD_LIMIT};
use crate::session::SessionStore;

/// Payload streaming chunk size while relaying large frames.
const RELAY_CHUNK: usize = 8192;
/// Flush recorded frames into the store at least this often.
const FLUSH_INTERVAL_MS: u128 = 250;
/// Flush recorded frames into the store at least this often (by count).
const FLUSH_EVERY_FRAMES: usize = 16;
/// A single frame must not exceed this size (guards against absurd lengths).
const MAX_FRAME_LEN: u64 = 256 * 1024 * 1024;

/// Parsed (not yet relayed) frame header.
struct FrameHead {
    opcode: u8,
    len: u64,
    mask: Option<[u8; 4]>,
    raw_header: Vec<u8>,
}

/// Read one frame header. `Ok(None)` = clean end (close frame was relayed).
async fn read_frame_header<R: AsyncRead + Unpin>(reader: &mut R) -> tokio::io::Result<Option<FrameHead>> {
    let mut header = [0u8; 2];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == tokio::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let mut raw_header = Vec::with_capacity(14);
    raw_header.extend_from_slice(&header);
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let mut len = (header[1] & 0x7f) as u64;
    if len == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext).await?;
        raw_header.extend_from_slice(&ext);
        len = u16::from_be_bytes(ext) as u64;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        reader.read_exact(&mut ext).await?;
        raw_header.extend_from_slice(&ext);
        len = u64::from_be_bytes(ext);
    }
    if len > MAX_FRAME_LEN {
        return Err(tokio::io::Error::new(
            tokio::io::ErrorKind::InvalidData,
            "websocket frame too large",
        ));
    }
    let mask = if masked {
        let mut key = [0u8; 4];
        reader.read_exact(&mut key).await?;
        raw_header.extend_from_slice(&key);
        Some(key)
    } else {
        None
    };
    Ok(Some(FrameHead { opcode, len, mask, raw_header }))
}

/// Streams one frame from `reader` to `writer`, returning the recorded frame.
/// `Ok(None)` = close frame relayed (direction ends).
pub(crate) async fn relay_frame<R, W>(
    reader: &mut R,
    writer: &mut W,
    direction: WsDirection,
    record: bool,
) -> tokio::io::Result<Option<WsFrame>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let Some(head) = read_frame_header(reader).await? else {
        return Ok(None);
    };
    writer.write_all(&head.raw_header).await?;
    let mut preview = Vec::new();
    let mut remaining = head.len;
    let mut offset: usize = 0;
    let mut chunk = vec![0u8; RELAY_CHUNK];
    let mut key_index = 0usize;
    while remaining > 0 {
        let want = (remaining as usize).min(chunk.len());
        let n = reader.read(&mut chunk[..want]).await?;
        if n == 0 {
            return Err(tokio::io::Error::new(tokio::io::ErrorKind::UnexpectedEof, "websocket payload truncated"));
        }
        writer.write_all(&chunk[..n]).await?;
        if record && preview.len() < WS_FRAME_PREVIEW_LIMIT {
            let take = n.min(WS_FRAME_PREVIEW_LIMIT - preview.len());
            let slice = &chunk[..take];
            match &head.mask {
                Some(key) => {
                    for (i, byte) in slice.iter().enumerate() {
                        preview.push(byte ^ key[(offset + key_index + i) % 4]);
                    }
                }
                None => preview.extend_from_slice(slice),
            }
        }
        offset += n;
        key_index += n;
        remaining -= n as u64;
    }
    let is_close = head.opcode == 8;
    let frame = if record && (is_close || matches!(head.opcode, 1 | 2)) {
        WsFrame {
            direction,
            opcode: head.opcode,
            len: head.len,
            payload_preview: preview,
        }
    } else if record {
        // Control frames other than close: record direction + opcode only.
        WsFrame { direction, opcode: head.opcode, len: head.len, payload_preview: Vec::new() }
    } else {
        return Ok(if is_close { None } else { Some(WsFrame { direction, opcode: head.opcode, len: head.len, payload_preview: Vec::new() }) });
    };
    Ok(if is_close { None } else { Some(frame) })
}

/// Shared recorder with periodic store flushing.
struct WsRecorder {
    store: Arc<SessionStore>,
    exchange_id: u64,
    inner: Mutex<RecorderInner>,
}

struct RecorderInner {
    frames: Vec<WsFrame>,
    since_flush: Instant,
    unflushed: usize,
    done: bool,
}

impl WsRecorder {
    fn new(store: Arc<SessionStore>, exchange_id: u64) -> Self {
        Self {
            store,
            exchange_id,
            inner: Mutex::new(RecorderInner {
                frames: Vec::new(),
                since_flush: Instant::now(),
                unflushed: 0,
                done: false,
            }),
        }
    }

    fn record(&self, frame: WsFrame) {
        let mut inner = self.inner.lock().expect("ws recorder lock");
        if inner.done || inner.frames.len() >= WS_FRAME_RECORD_LIMIT {
            return;
        }
        inner.frames.push(frame);
        inner.unflushed += 1;
    }

    fn maybe_flush(&self) {
        let flush = {
            let mut inner = self.inner.lock().expect("ws recorder lock");
            if inner.unflushed >= FLUSH_EVERY_FRAMES || inner.since_flush.elapsed().as_millis() >= FLUSH_INTERVAL_MS {
                inner.unflushed = 0;
                inner.since_flush = Instant::now();
                true
            } else {
                false
            }
        };
        if flush {
            self.flush();
        }
    }

    fn flush(&self) {
        let frames = {
            let mut inner = self.inner.lock().expect("ws recorder lock");
            inner.frames.clone()
        };
        if let Some(mut exchange) = self.store.get(self.exchange_id) {
            exchange.ws_frames = frames;
            self.store.update(exchange, None, None);
        }
    }

    fn finish(&self) {
        {
            let mut inner = self.inner.lock().expect("ws recorder lock");
            inner.done = true;
        }
        self.flush();
    }
}

/// Direction pump: parses frames from `reader`, relays raw bytes to `writer`,
/// records them, and returns when a close frame passes or the stream errors.
async fn pump_ws<R, W>(reader: &mut R, writer: &mut W, direction: WsDirection, recorder: &WsRecorder)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let frames_left = {
            let inner = recorder.inner.lock().expect("ws recorder lock");
            inner.frames.len() < WS_FRAME_RECORD_LIMIT
        };
        match relay_frame(reader, writer, direction, frames_left).await {
            Ok(Some(frame)) => {
                recorder.record(frame);
                recorder.maybe_flush();
            }
            Ok(None) => break, // close relayed
            Err(_) => break,   // transport error: both sides end together
        }
    }
}

/// Relays a WebSocket connection in both directions, recording frames into
/// `exchange_id`. Returns when both directions have finished.
pub async fn relay_websocket<C, U>(
    client: &mut C,
    upstream: &mut U,
    store: Arc<SessionStore>,
    exchange_id: u64,
) -> tokio::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let recorder = Arc::new(WsRecorder::new(store, exchange_id));
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

    let c2s_recorder = Arc::clone(&recorder);
    let s2c_recorder = Arc::clone(&recorder);
    let c2s = pump_ws(&mut client_read, &mut upstream_write, WsDirection::ClientToServer, &c2s_recorder);
    let s2c = pump_ws(&mut upstream_read, &mut client_write, WsDirection::ServerToClient, &s2c_recorder);
    let _ = tokio::join!(c2s, s2c);
    recorder.finish();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a masked client frame (RFC 6455 client→server framing).
    fn masked_frame(opcode: u8, payload: &[u8], key: [u8; 4]) -> Vec<u8> {
        let mut frame = vec![0x80 | opcode];
        let mask_bit = 0x80u8;
        if payload.len() < 126 {
            frame.push(mask_bit | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&key);
        for (i, byte) in payload.iter().enumerate() {
            frame.push(byte ^ key[i % 4]);
        }
        frame
    }

    fn unmasked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x80 | opcode];
        if payload.len() < 126 {
            frame.push(payload.len() as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        frame
    }

    #[tokio::test]
    async fn relay_unmasks_preview_and_passes_masked_bytes_through() {
        let key = [0x12, 0x34, 0x56, 0x78];
        let wire = masked_frame(1, b"hello ws", key);
        let mut source = std::io::Cursor::new(wire.clone());
        let mut sink = Vec::new();
        let frame = relay_frame(&mut source, &mut sink, WsDirection::ClientToServer, true)
            .await
            .unwrap()
            .expect("data frame");
        assert_eq!(frame.opcode, 1);
        assert_eq!(frame.len, 8);
        assert_eq!(frame.payload_preview, b"hello ws");
        // The relayed bytes must be byte-identical (mask preserved on the wire).
        assert_eq!(sink, wire);
    }

    #[tokio::test]
    async fn relay_handles_extended_lengths_and_close() {
        // 200-byte payload (16-bit extended length), then a close frame.
        let payload: Vec<u8> = (0..200).map(|i| (i % 251) as u8).collect();
        let mut wire = unmasked_frame(2, &payload);
        wire.extend_from_slice(&unmasked_frame(8, &[0x03, 0xE8]));
        let mut source = std::io::Cursor::new(wire);
        let mut sink = Vec::new();
        let frame = relay_frame(&mut source, &mut sink, WsDirection::ServerToClient, true)
            .await
            .unwrap()
            .expect("binary frame");
        assert_eq!(frame.opcode, 2);
        assert_eq!(frame.len, 200);
        assert_eq!(frame.payload_preview, payload[..WS_FRAME_PREVIEW_LIMIT.min(200)].to_vec());
        // The close frame is relayed but reported as a clean direction end.
        let closed = relay_frame(&mut source, &mut sink, WsDirection::ServerToClient, true)
            .await
            .unwrap();
        assert!(closed.is_none(), "close frame ends the direction");
        // After close, the stream reports clean end.
        assert!(relay_frame(&mut source, &mut sink, WsDirection::ServerToClient, true)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn control_frames_record_without_payload() {
        let mut source = std::io::Cursor::new(unmasked_frame(9, &[])); // ping
        let mut sink = Vec::new();
        let frame = relay_frame(&mut source, &mut sink, WsDirection::ClientToServer, true)
            .await
            .unwrap()
            .expect("ping frame");
        assert_eq!(frame.opcode, 9);
        assert!(frame.payload_preview.is_empty());
    }

    #[tokio::test]
    async fn recorder_flushes_frames_into_store() {
        use crate::model::{Exchange, Flags, Message, Protocol, ResponseOutcome, Scheme};
        let store = Arc::new(SessionStore::new(10));
        let exchange = Exchange {
            id: 0,
            scheme: Scheme::Https,
            protocol: Protocol::Http1,
            host: "ws.example.com".into(),
            port: 443,
            app: None,
            request: Message {
                method: "GET".into(),
                path: "/ws".into(),
                status: 0,
                headers: vec![],
                body_preview: vec![],
                body_total_len: 0,
                body_truncated: false,
                body_decoded: false,
            },
            response: ResponseOutcome::Response(Message {
                method: String::new(),
                path: "Switching Protocols".into(),
                status: 101,
                headers: vec![],
                body_preview: vec![],
                body_total_len: 0,
                body_truncated: false,
                body_decoded: false,
            }),
            started_at_ms: 0,
            elapsed_ms: 0,
            flags: Flags::default(),
            ws_frames: Vec::new(),
        };
        let id = store.begin(exchange);
        let recorder = WsRecorder::new(Arc::clone(&store), id);
        for i in 0..20u8 {
            recorder.record(WsFrame {
                direction: WsDirection::ClientToServer,
                opcode: 1,
                len: i as u64,
                payload_preview: vec![i],
            });
        }
        recorder.finish();
        let stored = store.get(id).unwrap();
        assert_eq!(stored.ws_frames.len(), 20);
        assert_eq!(stored.ws_frames[3].payload_preview, vec![3]);
    }
}
