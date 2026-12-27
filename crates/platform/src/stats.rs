//! Processor, memory, disks, network traffic. Read only while something shows them.
use std::time::Instant;
use windows::core::*;
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::Ioctl::*;
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW, PdhOpenQueryW, PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_VALID_DATA, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE,
    PDH_HCOUNTER, PDH_HQUERY, PDH_MORE_DATA,
};
use windows::Win32::System::ProcessStatus::*;
use windows::Win32::System::SystemInformation::*;
use windows::Win32::System::Threading::*;
use windows::Win32::System::IO::DeviceIoControl;

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Disk {
    pub letter: char,
    pub label: String,
    pub free: u64,
    pub total: u64,
    /// How much of the time the drive it is on was at work, 0–1.
    pub busy: f32,
}
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Gpu {
    pub name: String,
    /// Overall utilisation across GPU engines, 0–1.
    pub usage: f32,
    /// 3D engine utilisation, 0–1.
    pub engine_3d: f32,
    /// Compute 0 engine utilisation, 0–1.
    pub compute_0: f32,
    /// Compute 1 engine utilisation, 0–1.
    pub compute_1: f32,
    /// Dedicated GPU memory currently in use, in bytes.
    pub mem_used: u64,
    /// Total dedicated GPU memory, in bytes.
    pub mem_total: u64,
}
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Stats {
    /// 0–1.
    pub cpu: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    pub gpu: Gpu,
    pub disks: Vec<Disk>,
    /// Bytes per second.
    pub down: f64,
    pub up: f64,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Process {
    pub exe: String,
    pub cpu: f32,
    pub memory: u64,
}

#[derive(Default)]
pub struct Sampler {
    cpu: (u64, u64),
    net: Option<(u64, u64, Instant)>,
    /// Idle time and clock of each drive, by its number.
    drives: std::collections::HashMap<u32, (i64, i64)>,
    per_process: std::collections::HashMap<u32, u64>,
    process_total: u64,
    gpu: Option<GpuSampler>,
}

fn ft(t: FILETIME) -> u64 {
    (t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64
}
fn cpu_times() -> (u64, u64) {
    let (mut i, mut k, mut u) = Default::default();
    unsafe {
        let _ = GetSystemTimes(Some(&mut i), Some(&mut k), Some(&mut u));
    }
    // Kernel time includes idle time.
    (ft(i), ft(k) + ft(u))
}

impl Sampler {
    pub fn sample(&mut self) -> Stats {
        self.sample_with(true)
    }
    pub fn sample_with(&mut self, want_gpu: bool) -> Stats {
        let (idle, total) = cpu_times();
        let (di, dt) = (idle.saturating_sub(self.cpu.0), total.saturating_sub(self.cpu.1));
        let first = self.cpu.1 == 0;
        self.cpu = (idle, total);
        let mut m = MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
        unsafe {
            let _ = GlobalMemoryStatusEx(&mut m);
        }
        let (rx, tx) = traffic();
        let now = Instant::now();
        let (mut down, mut up) = (0.0, 0.0);
        if let Some((r0, t0, at)) = self.net {
            let s = (now - at).as_secs_f64().max(0.001);
            (down, up) = (rx.saturating_sub(r0) as f64 / s, tx.saturating_sub(t0) as f64 / s);
        }
        self.net = Some((rx, tx, now));
        let mut disks = disks();
        self.activity(&mut disks);
        let gpu = if want_gpu { self.gpu.get_or_insert_with(GpuSampler::new).sample() } else { Gpu::default() };
        Stats { cpu: if first || dt == 0 { 0.0 } else { 1.0 - di as f32 / dt as f32 }, mem_used: m.ullTotalPhys - m.ullAvailPhys, mem_total: m.ullTotalPhys, gpu, disks, down, up }
    }

    /// Partitions of one drive share its activity, as in Task Manager.
    fn activity(&mut self, disks: &mut [Disk]) {
        let mut seen = std::collections::HashMap::new();
        for d in disks {
            let Some(n) = drive(d.letter) else { continue };
            let Some(now) = seen.get(&n).copied().or_else(|| drive_times(n)) else { continue };
            seen.insert(n, now);
            d.busy = self.drives.get(&n).map_or(0.0, |was| busy(*was, now));
        }
        self.drives = seen;
    }

    /// The hungriest programs, processes of one program added together.
    pub fn top(&mut self, n: usize, by_memory: bool) -> Vec<Process> {
        let mut out: Vec<Process> = vec![];
        let mut seen = std::collections::HashMap::new();
        let (_, total) = cpu_times();
        let dt = total.saturating_sub(self.process_total).max(1);
        unsafe {
            let Ok(s) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return out };
            let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
            let mut more = Process32FirstW(s, &mut e).is_ok();
            while more {
                let pid = e.th32ProcessID;
                if let Some(p) = (pid > 4).then(|| OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()).flatten() {
                    let mut c = PROCESS_MEMORY_COUNTERS_EX::default();
                    let _ = GetProcessMemoryInfo(p, &mut c as *mut _ as _, size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32);
                    let (mut a, mut b, mut k, mut u) = Default::default();
                    let _ = GetProcessTimes(p, &mut a, &mut b, &mut k, &mut u);
                    let (mut buf, mut len) = ([0u16; 1024], 1024u32);
                    let exe = QueryFullProcessImageNameW(p, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).map(|_| String::from_utf16_lossy(&buf[..len as usize])).unwrap_or_default();
                    let _ = CloseHandle(p);
                    let used = ft(k) + ft(u);
                    let cpu = self.per_process.get(&pid).map_or(0.0, |old| used.saturating_sub(*old) as f32 / dt as f32);
                    seen.insert(pid, used);
                    if !exe.is_empty() {
                        match out.iter_mut().find(|o| o.exe == exe) {
                            Some(o) => {
                                o.cpu += cpu;
                                o.memory += c.PrivateUsage as u64;
                            }
                            None => out.push(Process { exe, cpu, memory: c.PrivateUsage as u64 }),
                        }
                    }
                }
                more = Process32NextW(s, &mut e).is_ok();
            }
            let _ = CloseHandle(s);
        }
        self.per_process = seen;
        self.process_total = total;
        if by_memory {
            out.sort_by_key(|p| std::cmp::Reverse(p.memory));
        } else {
            out.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(b.memory.cmp(&a.memory)));
        }
        out.truncate(n);
        out
    }
}

fn traffic() -> (u64, u64) {
    unsafe {
        // Only the interface that leads to the internet; virtual ones would count twice.
        let mut i = 0u32;
        if GetBestInterface(u32::from_le_bytes([1, 1, 1, 1]), &mut i) != 0 {
            return (0, 0);
        }
        let mut row = MIB_IF_ROW2 { InterfaceIndex: i, ..Default::default() };
        if GetIfEntry2(&mut row).is_err() {
            return (0, 0);
        }
        (row.InOctets, row.OutOctets)
    }
}

/// The part of the time between two readings of (idle time, clock) that was not idle.
fn busy(was: (i64, i64), now: (i64, i64)) -> f32 {
    let (idle, time) = (now.0 - was.0, now.1 - was.1);
    if time <= 0 {
        return 0.0;
    }
    (1.0 - idle as f64 / time as f64).clamp(0.0, 1.0) as f32
}
/// Ask a drive something that needs no rights and does not wake it up.
fn ask<T: Default>(path: &str, code: u32) -> Option<T> {
    unsafe {
        let h = CreateFileW(&HSTRING::from(path), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, Default::default(), None).ok()?;
        let (mut out, mut n) = (T::default(), 0u32);
        let done = DeviceIoControl(h, code, None, 0, Some(&mut out as *mut T as _), size_of::<T>() as u32, Some(&mut n), None);
        let _ = CloseHandle(h);
        done.ok().map(|_| out)
    }
}
/// The number of the drive a letter is on. A volume over several drives has none.
fn drive(letter: char) -> Option<u32> {
    ask::<STORAGE_DEVICE_NUMBER>(&format!(r"\\.\{letter}:"), IOCTL_STORAGE_GET_DEVICE_NUMBER).map(|d| d.DeviceNumber)
}
fn drive_times(n: u32) -> Option<(i64, i64)> {
    ask::<DISK_PERFORMANCE>(&format!(r"\\.\PhysicalDrive{n}"), IOCTL_DISK_PERFORMANCE).map(|p| (p.IdleTime, p.QueryTime))
}

/// The letters of the disks that are built in, or behave like it.
pub(crate) fn fixed() -> Vec<char> {
    const FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    let letters = (0..26u32).filter(|i| mask & (1 << i) != 0).map(|i| (b'A' + i as u8) as char);
    letters.filter(|l| unsafe { GetDriveTypeW(&HSTRING::from(format!("{l}:\\"))) == FIXED }).collect()
}
pub fn disks() -> Vec<Disk> {
    fixed()
        .into_iter()
        .filter_map(|letter| unsafe {
            let root = HSTRING::from(format!("{letter}:\\"));
            let (mut free, mut total) = (0u64, 0u64);
            GetDiskFreeSpaceExW(&root, Some(&mut free), Some(&mut total), None).ok()?;
            let mut b = [0u16; 64];
            let _ = GetVolumeInformationW(&root, Some(&mut b), None, None, None, None);
            (total > 0).then(|| Disk { letter, label: crate::util::text(&b), free, total, busy: 0.0 })
        })
        .collect()
}

struct GpuAdapter {
    name: String,
    luid: String,
    mem_total: u64,
}

struct GpuSampler {
    adapter: Option<GpuAdapter>,
    query: Option<PDH_HQUERY>,
    engines: PDH_HCOUNTER,
    memory: PDH_HCOUNTER,
    primed: bool,
}

impl Drop for GpuSampler {
    fn drop(&mut self) {
        if let Some(q) = self.query.take() {
            unsafe {
                let _ = PdhCloseQuery(q);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EngineKind {
    ThreeD,
    Compute0,
    Compute1,
    ComputeAny,
    Other,
}

impl GpuSampler {
    fn new() -> Self {
        let adapter = primary_gpu_adapter();
        let mut query = PDH_HQUERY::default();
        let mut engines = PDH_HCOUNTER::default();
        let mut memory = PDH_HCOUNTER::default();
        let ok = unsafe {
            PdhOpenQueryW(None, 0, &mut query) == 0
                && PdhAddEnglishCounterW(query, w!("\\GPU Engine(*)\\Utilization Percentage"), 0, &mut engines) == 0
                && PdhAddEnglishCounterW(query, w!("\\GPU Adapter Memory(*)\\Dedicated Usage"), 0, &mut memory) == 0
        };
        if !ok && !query.is_invalid() {
            unsafe {
                let _ = PdhCloseQuery(query);
            }
        }
        GpuSampler { adapter, query: ok.then_some(query), engines, memory, primed: false }
    }

    fn sample(&mut self) -> Gpu {
        let Some(adapter) = &self.adapter else {
            return Gpu::default();
        };
        let mut out = Gpu { name: adapter.name.clone(), mem_total: adapter.mem_total, ..Default::default() };
        let Some(query) = self.query else {
            return out;
        };
        if unsafe { PdhCollectQueryData(query) } != 0 {
            return out;
        }
        let mem_items = counter_array(self.memory);
        out.mem_used = mem_items.iter().filter(|(name, _)| name.contains(&adapter.luid)).map(|(_, v)| v.max(0.0) as u64).sum();
        if !self.primed {
            self.primed = true;
            return out;
        }
        let eng_items = counter_array(self.engines);
        let (usage, engine_3d, compute_0, compute_1) = aggregate_gpu_engines(&eng_items, &adapter.luid);
        out.usage = usage;
        out.engine_3d = engine_3d;
        out.compute_0 = compute_0;
        out.compute_1 = compute_1;
        out
    }
}

fn primary_gpu_adapter() -> Option<GpuAdapter> {
    let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1().ok()? };
    let mut best: Option<GpuAdapter> = None;
    for i in 0..32 {
        let Ok(adapter) = (unsafe { factory.EnumAdapters1(i) }) else { break };
        let Ok(desc) = (unsafe { adapter.GetDesc1() }) else { continue };
        if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32) != 0 {
            continue;
        }
        let mem_total = desc.DedicatedVideoMemory as u64;
        if best.as_ref().is_none_or(|b| mem_total > b.mem_total) {
            best = Some(GpuAdapter {
                name: crate::util::text(&desc.Description).trim().to_string(),
                luid: format!("luid_0x{:08x}_0x{:08x}_", desc.AdapterLuid.HighPart as u32, desc.AdapterLuid.LowPart),
                mem_total,
            });
        }
    }
    best
}

fn counter_array(counter: PDH_HCOUNTER) -> Vec<(String, f64)> {
    let (mut bytes, mut count) = (0u32, 0u32);
    let first = unsafe { PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &mut bytes, &mut count, None) };
    if first != PDH_MORE_DATA || bytes == 0 {
        return vec![];
    }
    let cap = (bytes as usize).div_ceil(size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>());
    let mut buf = vec![PDH_FMT_COUNTERVALUE_ITEM_W::default(); cap];
    if unsafe { PdhGetFormattedCounterArrayW(counter, PDH_FMT_DOUBLE, &mut bytes, &mut count, Some(buf.as_mut_ptr())) } != 0 {
        return vec![];
    }
    buf.into_iter()
        .take(count as usize)
        .filter(|item| item.FmtValue.CStatus == PDH_CSTATUS_VALID_DATA || item.FmtValue.CStatus == PDH_CSTATUS_NEW_DATA)
        .filter_map(|item| {
            let name = unsafe { item.szName.to_string().ok()? }.to_ascii_lowercase();
            let val = unsafe { item.FmtValue.Anonymous.doubleValue };
            Some((name, val))
        })
        .collect()
}

fn parse_gpu_engine<'a>(instance: &'a str, luid: &str) -> Option<(&'a str, &'a str)> {
    let at = instance.find(luid)?;
    let rest = &instance[at + luid.len()..];
    let engtype = rest.find("_engtype_")?;
    let engine_id = &rest[..engtype];
    let kind = &rest[engtype + "_engtype_".len()..];
    Some((engine_id, kind))
}

fn classify_engine(kind: &str) -> EngineKind {
    match kind {
        "3d" => EngineKind::ThreeD,
        "compute 0" | "compute_0" => EngineKind::Compute0,
        "compute 1" | "compute_1" => EngineKind::Compute1,
        "compute" => EngineKind::ComputeAny,
        _ => EngineKind::Other,
    }
}

fn aggregate_gpu_engines(items: &[(String, f64)], luid: &str) -> (f32, f32, f32, f32) {
    let mut per_engine: std::collections::HashMap<&str, (EngineKind, f64)> = std::collections::HashMap::new();
    for (name, val) in items {
        let Some((id, kind)) = parse_gpu_engine(name, luid) else { continue };
        let entry = per_engine.entry(id).or_insert((classify_engine(kind), 0.0));
        entry.1 += val.max(0.0);
    }
    let (mut overall, mut d3, mut c0, mut c1, mut c_any, mut has_c0) = (0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64, false);
    for (kind, sum) in per_engine.into_values() {
        overall = overall.max(sum);
        match kind {
            EngineKind::ThreeD => d3 = d3.max(sum),
            EngineKind::Compute0 => {
                has_c0 = true;
                c0 = c0.max(sum);
            }
            EngineKind::Compute1 => c1 = c1.max(sum),
            EngineKind::ComputeAny => c_any = c_any.max(sum),
            EngineKind::Other => {}
        }
    }
    let norm = |v: f64| (v / 100.0).clamp(0.0, 1.0) as f32;
    (norm(overall), norm(d3), norm(if has_c0 { c0 } else { c_any }), norm(c1))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn activity_is_the_time_not_idle() {
        assert_eq!(busy((0, 0), (75, 100)), 0.25);
        assert_eq!(busy((50, 100), (50, 200)), 1.0);
        // The two clocks are not read at the very same moment.
        assert_eq!(busy((0, 0), (101, 100)), 0.0);
        assert_eq!(busy((10, 100), (10, 100)), 0.0);
        // After a drive was taken out and another has its number.
        assert_eq!(busy((500, 900), (1, 2)), 0.0);
    }

    #[test]
    fn gpu_engine_instances_aggregate_by_engine_and_luid() {
        let luid = "luid_0x00000000_0x7ec1eeaf_";
        let samples = vec![
            ("pid_100_luid_0x00000000_0x7ec1eeaf_phys_0_eng_0_engtype_3d".into(), 22.5),
            ("pid_200_luid_0x00000000_0x7ec1eeaf_phys_0_eng_0_engtype_3d".into(), 17.5),
            ("pid_100_luid_0x00000000_0x7ec1eeaf_phys_0_eng_2_engtype_compute 0".into(), 31.0),
            ("pid_300_luid_0x00000000_0x7ec1eeaf_phys_0_eng_3_engtype_compute_1".into(), 12.0),
            ("pid_400_luid_0x00000000_0x7ec1eeaf_phys_0_eng_12_engtype_video decode 1".into(), 65.0),
            ("pid_999_luid_0x00000000_0x0001405e_phys_0_eng_0_engtype_3d".into(), 99.0),
        ];
        let (usage, d3, c0, c1) = aggregate_gpu_engines(&samples, luid);
        assert!((usage - 0.65).abs() < 1e-4);
        assert!((d3 - 0.40).abs() < 1e-4);
        assert!((c0 - 0.31).abs() < 1e-4);
        assert!((c1 - 0.12).abs() < 1e-4);
    }
}
