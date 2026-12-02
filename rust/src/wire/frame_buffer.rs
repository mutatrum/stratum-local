// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Cancellation-safe 4-byte big-endian length-prefixed frame buffer.

use core::fmt;

use embedded_io_async::Read;

use crate::wire::messages::parse_frame_len;

/// Errors returned by [`FrameBuffer::read_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FrameError {
    /// Underlying transport read failed or reached EOF mid-frame.
    Transport,
    /// Frame length prefix was zero, unaligned to 8 bytes, or exceeded
    /// the local receive cap `N` (fail-closed per Section 1.1).
    InvalidLength,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport => f.write_str("transport read error or unexpected EOF"),
            Self::InvalidLength => f.write_str("invalid frame length prefix"),
        }
    }
}

impl core::error::Error for FrameError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    Header { filled: usize },
    Payload { expected: usize, filled: usize },
    Ready { len: usize },
}

/// Static receive buffer for length-prefixed Stratum Local frames.
///
/// Cancellation-safe: dropping a `read_frame` future preserves the
/// partial header or payload bytes already read so the next call
/// resumes at the exact byte offset.
pub struct FrameBuffer<const N: usize> {
    header: [u8; 4],
    payload: [u8; N],
    phase: ReadPhase,
}

impl<const N: usize> FrameBuffer<N> {
    /// Create an empty frame buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            header: [0u8; 4],
            payload: [0u8; N],
            phase: ReadPhase::Header { filled: 0 },
        }
    }

    /// True if a complete frame is staged for [`Self::frame`].
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self.phase, ReadPhase::Ready { .. })
    }

    /// Borrow the complete staged frame payload, or `None` if not ready.
    #[must_use]
    pub fn frame(&self) -> Option<&[u8]> {
        match self.phase {
            ReadPhase::Ready { len } => Some(&self.payload[..len]),
            _ => None,
        }
    }

    /// Mark the staged frame consumed and reset for the next frame.
    pub fn consume(&mut self) {
        self.phase = ReadPhase::Header { filled: 0 };
    }

    /// Drive incremental reads from `transport` until one full frame is
    /// staged.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::Transport`] on socket error or EOF, and
    /// [`FrameError::InvalidLength`] if the 4-byte length prefix violates
    /// framing bounds.
    pub async fn read_frame<T: Read>(&mut self, transport: &mut T) -> Result<(), FrameError> {
        loop {
            match self.phase {
                ReadPhase::Ready { .. } => return Ok(()),
                ReadPhase::Header { mut filled } => {
                    let read = transport
                        .read(&mut self.header[filled..])
                        .await
                        .map_err(|_| FrameError::Transport)?;
                    if read == 0 {
                        return Err(FrameError::Transport);
                    }
                    filled += read;
                    if filled < 4 {
                        self.phase = ReadPhase::Header { filled };
                        continue;
                    }
                    let Ok(expected) = parse_frame_len(&self.header, N) else {
                        self.phase = ReadPhase::Header { filled: 0 };
                        return Err(FrameError::InvalidLength);
                    };
                    self.phase = ReadPhase::Payload {
                        expected,
                        filled: 0,
                    };
                }
                ReadPhase::Payload {
                    expected,
                    mut filled,
                } => {
                    let read = transport
                        .read(&mut self.payload[filled..expected])
                        .await
                        .map_err(|_| FrameError::Transport)?;
                    if read == 0 {
                        return Err(FrameError::Transport);
                    }
                    filled += read;
                    if filled < expected {
                        self.phase = ReadPhase::Payload { expected, filled };
                    } else {
                        self.phase = ReadPhase::Ready { len: expected };
                        return Ok(());
                    }
                }
            }
        }
    }
}

impl<const N: usize> Default for FrameBuffer<N> {
    fn default() -> Self {
        Self::new()
    }
}
