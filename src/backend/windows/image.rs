//! The program that terminals start.
//!
//! A terminal runs the host executable a second time, outside the container.
//! Windows looks for the libraries of a program in its own folder before the
//! system folders. A command that can write to this folder could therefore
//! place code there that runs without confinement. In that case terminals
//! start a verified copy of the executable from a private folder.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, PoisonError, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

use super::{
    launcher::Area,
    policy::{FileId, file_id},
};

/// Set for the rest of the process, since a file can outlast the sandbox
/// whose command created it.
static EXPOSED: AtomicBool = AtomicBool::new(false);
static RUNNING: OnceLock<FileId> = OnceLock::new();
/// All sandboxes of the process share one copy. It goes with the last of them.
static SHARED: Mutex<Weak<Image>> = Mutex::new(Weak::new());

/// Commands can write to the folder of the executable.
pub fn expose() {
    EXPOSED.store(true, Ordering::Release);
}

/// Remember which file this process was started from. Another sandbox may be
/// able to put a different one in its place later.
pub fn register() {
    if let Ok(id) = std::env::current_exe()
        .and_then(File::open)
        .and_then(|file| file_id(&file))
    {
        let _ = RUNNING.set(id);
    }
}

pub struct Image {
    pub path: PathBuf,
    /// Keeps other programs from changing, replacing or moving the copy.
    _file: File,
    _area: Area,
}

impl Image {
    /// The copy to start, or `None` if the executable itself is safe.
    pub fn for_terminal(executable: &Path) -> io::Result<Option<Arc<Self>>> {
        if !EXPOSED.load(Ordering::Acquire) {
            return Ok(None);
        }
        let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(image) = shared.upgrade() {
            return Ok(Some(image));
        }
        let image = Arc::new(Self::copy(executable)?);
        *shared = Arc::downgrade(&image);
        Ok(Some(image))
    }

    fn copy(executable: &Path) -> io::Result<Self> {
        let mut original = open_unchanging(executable)?;
        if RUNNING.get() != Some(&file_id(&original)?) {
            return Err(io::Error::other(
                "the host executable was replaced while it was running; restart it to use terminals",
            ));
        }
        let area = Area::new([]).map_err(io::Error::other)?;
        let name = executable.file_name().expect("executable name");
        let path = area.work.join(name);
        io::copy(&mut original, &mut File::create_new(&path)?)?;
        // Compare through the handle that protects the copy from now on.
        let mut file = open_unchanging(&path)?;
        original.rewind()?;
        if !same_contents(&mut original, &mut file)? {
            return Err(io::Error::other(
                "the private copy of the host executable was changed",
            ));
        }
        Ok(Self {
            path,
            _file: file,
            _area: area,
        })
    }
}

/// Nobody can write to, rename or delete the file until the handle closes.
fn open_unchanging(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

fn same_contents(left: &mut File, right: &mut File) -> io::Result<bool> {
    if left.metadata()?.len() != right.metadata()?.len() {
        return Ok(false);
    }
    let (mut a, mut b) = (vec![0; 1 << 16], vec![0; 1 << 16]);
    loop {
        let count = left.read(&mut a)?;
        if count == 0 {
            return Ok(true);
        }
        right.read_exact(&mut b[..count])?;
        if a[..count] != b[..count] {
            return Ok(false);
        }
    }
}
