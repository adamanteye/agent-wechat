//! bounded image and video inspection for WeChat wire formats.
pub mod channels;
mod image;
pub mod isaac64;
mod video;
mod wxgf_container;

pub use image::ImageInspection;
pub use video::{inspect_video_container, inspect_video_reader};
pub use wxgf_container::{wxgf_hevc_still, WxgfHevcStill};

pub const MAX_IMAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FILE_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_VIDEO_SOURCE_BYTES: usize = MAX_FILE_BYTES;

/// inspect the WXGF envelope without decoding the HEVC stream.
pub fn inspect_image(bytes: &[u8]) -> anyhow::Result<ImageInspection> {
    if !bytes.starts_with(b"wxgf") {
        return image::inspect_standard_image(bytes);
    }
    let header = wxgf_container::header(bytes)?;
    Ok(ImageInspection {
        content_type: "image/x-wxgf".into(),
        width: header.width,
        height: header.height,
        frames: 1,
        animation_preserved: false,
    })
}
