use anyhow::Result;

#[derive(Debug, Clone)]
pub struct EbpfAttachConfig {
    pub pid: Option<u32>,
    pub interface: Option<String>,
}

pub fn attach_http_capture(_config: &EbpfAttachConfig) -> Result<()> {
    // MVP: control-plane interface is stable; actual eBPF attach logic is container/runtime dependent.
    Ok(())
}
