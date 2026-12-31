//! AMD64 frontend with typed memory operations and precise trap metadata.
pub mod decode;
pub mod flags;
pub mod ir;
mod memory;
mod sse;

pub use abi_defs::CfStyle;
pub use decode::{decode, decode_avx, Alu, Arg, DecodeError, FenceKind, Inst, Op, Shift, Width};
pub use ir::{lift, Block, Graph, Node, Value};

pub use decode::{Action, Address, Extra, Operand, EXIT_ADDRESS, GUEST_SNIPPET_BASE};
pub use ir::{TrapKind, TrapSite};

pub use decode::{Sse, SseKind};
pub mod vex;
