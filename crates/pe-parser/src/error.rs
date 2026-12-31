use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    Invalid(&'static str),
    Truncated,
    Overflow,
    UnsupportedMachine(u16),
    UnsupportedPeFormat,
    InvalidRva(u32),
    InvalidVa(u64),
    Limit(&'static str),
    UnterminatedString,
    UnwindChainLoop,
    UnwindChainTooDeep,
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(field) => write!(f, "invalid {field}"),
            Self::Truncated => f.write_str("truncated PE data"),
            Self::Overflow => f.write_str("PE size or address overflow"),
            Self::UnsupportedMachine(m) => {
                write!(f, "unsupported machine {m:#06x} (expected AMD64)")
            }
            Self::UnsupportedPeFormat => {
                f.write_str("unsupported PE format (expected PE32+ 0x020B)")
            }
            Self::InvalidRva(rva) => write!(f, "unmapped or truncated RVA {rva:#x}"),
            Self::InvalidVa(va) => write!(f, "VA {va:#x} outside image"),
            Self::Limit(kind) => write!(f, "PE limit exceeded: {kind}"),
            Self::UnterminatedString => f.write_str("unterminated or oversized PE string"),
            Self::UnwindChainLoop => f.write_str("cycle in UNWIND_INFO chain"),
            Self::UnwindChainTooDeep => f.write_str("UNWIND_INFO chain exceeds 16 levels"),
        }
    }
}

impl std::error::Error for PeError {}
