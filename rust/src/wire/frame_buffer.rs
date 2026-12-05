// Copyright (c) 2026 The Stratum Local Authors
// SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0

//! Cancellation-safe self-framing Cap'n Proto frame buffer.

use core::fmt;

use embedded_io_async::Read;

use crate::wire::messages::parse_frame_len;

/// Errors returned by [`FrameBuffer::read_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FrameError {
    /// Underlying transport read failed or reached EOF mid-frame.
    Transport,
    /// Cap'n Proto stream header was multi-segment, below minimum size, or
    /// exceeded the local receive cap `N` (fail-closed per Section 1.1).
    InvalidLength,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport => f.write_str("transport read error or unexpected EOF"),
            Self::InvalidLength => f.write_str("invalid Cap'n Proto stream header"),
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

/// Static receive buffer for self-framing single-segment Cap'n Proto Stratum
/// Local frames.
///
/// Cancellation-safe: dropping a `read_frame` future preserves the
/// partial header or payload bytes already read so the next call
/// resumes at the exact byte offset.
pub struct FrameBuffer<const N: usize> {
    payload: [u8; N],
    phase: ReadPhase,
}

impl<const N: usize> FrameBuffer<N> {
    /// Create an empty frame buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            payload: [0u8; N],
            phase: ReadPhase::Header { filled: 0 },
        }
    }

    /// True if a complete frame is staged for [`Self::frame`].
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self.phase, ReadPhase::Ready { .. })
    }

    /// Borrow the complete staged frame (starting with Word 0), or `None` if
    /// not ready.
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
    /// [`FrameError::InvalidLength`] if the 8-byte Cap'n Proto stream header
    /// violates framing bounds.
    pub async fn read_frame<T: Read>(&mut self, transport: &mut T) -> Result<(), FrameError> {
        if N < 8 {
            return Err(FrameError::InvalidLength);
        }
        loop {
            match self.phase {
                ReadPhase::Ready { .. } => return Ok(()),
                ReadPhase::Header { mut filled } => {
                    let read = transport
                        .read(&mut self.payload[filled..8])
                        .await
                        .map_err(|_| FrameError::Transport)?;
                    if read == 0 {
                        return Err(FrameError::Transport);
                    }
                    filled += read;
                    if filled < 8 {
                        self.phase = ReadPhase::Header { filled };
                        continue;
                    }
                    let header: [u8; 8] = [
                        self.payload[0],
                        self.payload[1],
                        self.payload[2],
                        self.payload[3],
                        self.payload[4],
                        self.payload[5],
                        self.payload[6],
                        self.payload[7],
                    ];
                    let Ok(expected) = parse_frame_len(&header, N) else {
                        self.phase = ReadPhase::Header { filled: 0 };
                        return Err(FrameError::InvalidLength);
                    };
                    self.phase = ReadPhase::Payload {
                        expected,
                        filled: 8,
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
