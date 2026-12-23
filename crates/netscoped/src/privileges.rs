//! Gives up every privilege the service does not need.

use rustix::io::{Errno, Result};
use rustix::thread::{
    CapabilitySet, CapabilitySets, capabilities, clear_ambient_capability_set,
    remove_capability_from_bounding_set, set_capabilities, set_no_new_privs,
};

/// BPF loads the programs, NET_ADMIN attaches one to a card, and PERFMON lets
/// the others look at the network functions of the kernel.
const NEEDED: CapabilitySet =
    CapabilitySet::BPF.union(CapabilitySet::NET_ADMIN).union(CapabilitySet::PERFMON);

/// To call while the process has a single thread: capabilities belong to threads.
pub fn drop_unneeded() -> Result<()> {
    if !capabilities(None)?.permitted.contains(NEEDED) {
        return Err(Errno::PERM);
    }
    // Even a program run by mistake could not get them back.
    for bit in 0..64 {
        let capability = CapabilitySet::from_bits_retain(1 << bit);
        if NEEDED.contains(capability) {
            continue;
        }
        match remove_capability_from_bounding_set(capability) {
            // The kernel does not know this one, nor any after it.
            Err(Errno::INVAL) => break,
            // Without SETPCAP, as under systemd, the bounding set is not ours.
            Err(Errno::PERM) => break,
            other => other?,
        }
    }
    clear_ambient_capability_set()?;
    set_no_new_privs(true)?;
    set_capabilities(
        None,
        CapabilitySets {
            effective: NEEDED,
            permitted: NEEDED,
            inheritable: CapabilitySet::empty(),
        },
    )
}
