//! Kernels that Ubuntu 24.04 really had, read from `vmlinuz` and `compile.h` of its packages
//! `linux-image-unsigned-6.8.0-N-generic` and `linux-headers-6.8.0-N-generic`.

use super::host::DAY;
use crate::{Company, Moment};

const COMPILERS: [&str; 2] = ["13.2.0-23ubuntu4) 13.2.0", "13.3.0-6ubuntu2~24.04.1) 13.3.0"];

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Kernel {
    number: u32,
    /// Number of the build machine.
    builder: u32,
    built: Moment,
    compiler: &'static str,
    /// The release of Ubuntu 24.04 that was the newest one then.
    pub(super) point: u32,
}

const fn kernel(number: u32, builder: u32, built: u64, point: u32) -> Kernel {
    let compiler = if number < 100 { COMPILERS[0] } else { COMPILERS[1] };
    Kernel { number, builder, built: Moment::at(built), compiler, point }
}

pub(super) static KERNELS: [Kernel; 9] = [
    kernel(49, 28, 1_730_685_984, 1),
    kernel(124, 19, 1_779_800_445, 4),
    kernel(130, 87, 1_780_059_691, 4),
    kernel(134, 7, 1_782_499_391, 4),
    kernel(136, 41, 1_782_942_785, 4),
    kernel(139, 36, 1_785_556_325, 4),
    kernel(142, 49, 1_788_359_067, 4),
    kernel(146, 111, 1_788_451_950, 5),
    kernel(149, 99, 1_792_761_670, 5),
];

impl Kernel {
    /// One of the newest that a machine which started at `boot` can run.
    pub(super) fn of(company: &Company, boot: Moment) -> &'static Self {
        let known = KERNELS.iter().take_while(|kernel| kernel.built.after(10 * DAY) <= boot).count().max(1);
        let age = company.number("updates missed", 0, 4) as usize;
        KERNELS.get(known.saturating_sub(1 + age)).unwrap_or(&KERNELS[0])
    }

    /// `uname -r`
    pub(super) fn release(&self) -> String {
        format!("6.8.0-{}-generic", self.number)
    }

    /// `uname -v`
    pub(super) fn version(&self) -> String {
        format!("#{}-Ubuntu SMP PREEMPT_DYNAMIC {}", self.number, self.built.unix())
    }

    /// `/proc/version`
    pub(super) fn banner(&self) -> String {
        format!(
            "Linux version {} (buildd@lcy02-amd64-{:03}) (x86_64-linux-gnu-gcc-13 (Ubuntu {}, GNU ld (GNU Binutils for Ubuntu) 2.42) {}\n",
            self.release(), self.builder, self.compiler, self.version()
        )
    }
}
