// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 5: two screenshots of the same window size, and the areas that
//! differ, highlighted.
//!
//! The pictures are cut into cells of [`CELL`] pixels. A cell changed when
//! a pixel in it differs by more than [`TOLERANCE`] in a colour channel.
//! Touching changed cells form an area, and areas closer than [`GAP`]
//! cells are joined, so one changed element gives one box, not dozens.

use std::fmt;
use std::io::Cursor;

/// Cell size in pixels.
pub const CELL: u32 = 8;
/// Largest channel difference that still counts as the same colour
/// (anti-aliasing and image decoding noise).
pub const TOLERANCE: u8 = 32;
/// Areas this many cells apart or closer are joined.
pub const GAP: u32 = 2;
/// Largest picture accepted, in pixels per side.
pub const MAX_SIDE: u32 = 16_384;

/// An RGBA picture.
#[derive(Clone, PartialEq, Eq)]
pub struct Image {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// `width * height * 4` bytes, row by row.
    pub rgba: Vec<u8>,
}

impl fmt::Debug for Image {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Image({}x{})", self.width, self.height)
    }
}

/// A picture that cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum VisualError {
    /// Not a PNG, or a damaged one.
    #[error("PNG: {0}")]
    Png(#[from] png::DecodingError),
    /// Too large, or a colour format without 8-bit channels.
    #[error("picture: {0}")]
    Unsupported(String),
}

/// A box, in pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rect {
    /// Left.
    pub x: u32,
    /// Top.
    pub y: u32,
    /// Width.
    pub w: u32,
    /// Height.
    pub h: u32,
}

impl Rect {
    /// Right edge (exclusive).
    pub fn right(&self) -> u32 {
        self.x + self.w
    }
    /// Bottom edge (exclusive).
    pub fn bottom(&self) -> u32 {
        self.y + self.h
    }
    /// Whether `o` lies fully inside.
    pub fn contains(&self, o: &Rect) -> bool {
        o.x >= self.x && o.y >= self.y && o.right() <= self.right() && o.bottom() <= self.bottom()
    }
}

impl fmt::Display for Rect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}x{}+{}+{}", self.w, self.h, self.x, self.y)
    }
}

/// The result of comparing two pictures.
#[derive(Clone, Debug, PartialEq)]
pub struct VisualDiff {
    /// Width of the compared area (the larger of the two).
    pub width: u32,
    /// Height of the compared area (the larger of the two).
    pub height: u32,
    /// Pixels that differ; where only one picture has pixels, they differ.
    pub changed_pixels: u64,
    /// `changed_pixels` over all pixels.
    pub ratio: f64,
    /// Changed areas, top to bottom, then left to right.
    pub boxes: Vec<Rect>,
}

impl VisualDiff {
    /// Nothing changed.
    pub fn is_empty(&self) -> bool {
        self.boxes.is_empty()
    }
}

impl fmt::Display for VisualDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "visual {:.2}% of {}x{}",
            self.ratio * 100.0,
            self.width,
            self.height
        )?;
        for b in &self.boxes {
            write!(f, " {b}")?;
        }
        writeln!(f)
    }
}

impl Image {
    /// A picture of one colour.
    pub fn filled(width: u32, height: u32, rgba: [u8; 4]) -> Self {
        let n = (width as usize) * (height as usize);
        Image {
            width,
            height,
            rgba: rgba.repeat(n),
        }
    }

    /// Paint a box (tests and fixtures).
    pub fn fill(&mut self, r: Rect, rgba: [u8; 4]) {
        for y in r.y..r.bottom().min(self.height) {
            for x in r.x..r.right().min(self.width) {
                self.set(x, y, rgba);
            }
        }
    }

    fn at(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let i = ((y as usize) * (self.width as usize) + x as usize) * 4;
        Some([
            self.rgba[i],
            self.rgba[i + 1],
            self.rgba[i + 2],
            self.rgba[i + 3],
        ])
    }

    fn set(&mut self, x: u32, y: u32, p: [u8; 4]) {
        let i = ((y as usize) * (self.width as usize) + x as usize) * 4;
        self.rgba[i..i + 4].copy_from_slice(&p);
    }

    /// Read a PNG. Palette, grey and 16-bit pictures are turned into 8-bit
    /// RGBA.
    pub fn from_png(data: &[u8]) -> Result<Self, VisualError> {
        let mut d = png::Decoder::new(Cursor::new(data));
        d.set_transformations(png::Transformations::normalize_to_color8());
        let mut r = d.read_info()?;
        let (w, h) = (r.info().width, r.info().height);
        if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE {
            return Err(VisualError::Unsupported(format!("{w}x{h}")));
        }
        let mut buf = vec![
            0;
            r.output_buffer_size().ok_or_else(|| {
                VisualError::Unsupported("too large".to_owned())
            })?
        ];
        let frame = r.next_frame(&mut buf)?;
        buf.truncate(frame.buffer_size());
        if frame.bit_depth != png::BitDepth::Eight {
            return Err(VisualError::Unsupported(format!("{:?}", frame.bit_depth)));
        }
        let px = (w as usize) * (h as usize);
        let rgba = match frame.color_type {
            png::ColorType::Rgba => buf,
            png::ColorType::Rgb => buf
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|c| [c[0], c[1], c[2], 255])
                .collect(),
            png::ColorType::Grayscale => buf.iter().flat_map(|&g| [g, g, g, 255]).collect(),
            png::ColorType::GrayscaleAlpha => buf
                .as_chunks::<2>()
                .0
                .iter()
                .flat_map(|c| [c[0], c[0], c[0], c[1]])
                .collect(),
            other => return Err(VisualError::Unsupported(format!("{other:?}"))),
        };
        if rgba.len() != px * 4 {
            return Err(VisualError::Unsupported("short picture".to_owned()));
        }
        Ok(Image {
            width: w,
            height: h,
            rgba,
        })
    }

    /// Write as PNG.
    pub fn to_png(&self) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut e = png::Encoder::new(&mut out, self.width, self.height);
            e.set_color(png::ColorType::Rgba);
            e.set_depth(png::BitDepth::Eight);
            e.set_compression(png::Compression::Fast);
            let mut w = e.write_header().expect("in memory");
            w.write_image_data(&self.rgba).expect("in memory");
        }
        out
    }
}

fn differs(a: Option<[u8; 4]>, b: Option<[u8; 4]>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.iter().zip(b).any(|(x, y)| x.abs_diff(y) > TOLERANCE),
        (None, None) => false,
        _ => true,
    }
}

/// Step 5: the areas in which two pictures differ.
pub fn compare_images(old: &Image, new: &Image) -> VisualDiff {
    let (w, h) = (old.width.max(new.width), old.height.max(new.height));
    let (cw, ch) = (w.div_ceil(CELL), h.div_ceil(CELL));
    let mut cells = vec![false; (cw * ch) as usize];
    let mut changed = 0u64;
    for y in 0..h {
        for x in 0..w {
            if differs(old.at(x, y), new.at(x, y)) {
                changed += 1;
                cells[((y / CELL) * cw + x / CELL) as usize] = true;
            }
        }
    }
    // Touching cells (8 neighbours) form an area.
    let mut seen = vec![false; cells.len()];
    let mut areas: Vec<(u32, u32, u32, u32)> = Vec::new(); // cell x0, y0, x1, y1 inclusive
    for start in 0..cells.len() {
        if !cells[start] || seen[start] {
            continue;
        }
        let (sx, sy) = (start as u32 % cw, start as u32 / cw);
        let mut a = (sx, sy, sx, sy);
        let mut stack = vec![start];
        seen[start] = true;
        while let Some(i) = stack.pop() {
            let (x, y) = (i as u32 % cw, i as u32 / cw);
            a = (a.0.min(x), a.1.min(y), a.2.max(x), a.3.max(y));
            for dy in -1i64..=1 {
                for dx in -1i64..=1 {
                    let (nx, ny) = (i64::from(x) + dx, i64::from(y) + dy);
                    if nx < 0 || ny < 0 || nx >= i64::from(cw) || ny >= i64::from(ch) {
                        continue;
                    }
                    let j = (ny as u32 * cw + nx as u32) as usize;
                    if cells[j] && !seen[j] {
                        seen[j] = true;
                        stack.push(j);
                    }
                }
            }
        }
        areas.push(a);
    }
    // Join areas that are close, until nothing changes.
    let near = |a: &(u32, u32, u32, u32), b: &(u32, u32, u32, u32)| {
        a.0 <= b.2 + GAP + 1 && b.0 <= a.2 + GAP + 1 && a.1 <= b.3 + GAP + 1 && b.1 <= a.3 + GAP + 1
    };
    loop {
        let mut joined = false;
        'outer: for i in 0..areas.len() {
            for j in i + 1..areas.len() {
                if near(&areas[i], &areas[j]) {
                    let b = areas.swap_remove(j);
                    let a = &mut areas[i];
                    *a = (a.0.min(b.0), a.1.min(b.1), a.2.max(b.2), a.3.max(b.3));
                    joined = true;
                    break 'outer;
                }
            }
        }
        if !joined {
            break;
        }
    }
    let mut boxes: Vec<Rect> = areas
        .into_iter()
        .map(|(x0, y0, x1, y1)| {
            let (x, y) = (x0 * CELL, y0 * CELL);
            Rect {
                x,
                y,
                w: ((x1 + 1) * CELL).min(w) - x,
                h: ((y1 + 1) * CELL).min(h) - y,
            }
        })
        .collect();
    boxes.sort_by_key(|r| (r.y, r.x));
    let total = u64::from(w) * u64::from(h);
    VisualDiff {
        width: w,
        height: h,
        changed_pixels: changed,
        ratio: changed as f64 / total.max(1) as f64,
        boxes,
    }
}

/// The new picture with the changed areas tinted red and outlined. Where
/// the new picture is smaller than the compared area it is padded white.
pub fn highlight(new: &Image, d: &VisualDiff) -> Image {
    const RED: [u8; 4] = [230, 20, 40, 255];
    let mut out = Image::filled(d.width, d.height, [255, 255, 255, 255]);
    for y in 0..new.height.min(d.height) {
        for x in 0..new.width.min(d.width) {
            out.set(x, y, new.at(x, y).expect("inside"));
        }
    }
    for b in &d.boxes {
        for y in b.y..b.bottom() {
            for x in b.x..b.right() {
                let p = out.at(x, y).expect("inside");
                let edge = x < b.x + 2 || y < b.y + 2 || x + 2 >= b.right() || y + 2 >= b.bottom();
                let q = if edge {
                    RED
                } else {
                    let mix = |c: u8, r: u8| ((u16::from(c) * 7 + u16::from(r) * 3) / 10) as u8;
                    [mix(p[0], RED[0]), mix(p[1], RED[1]), mix(p[2], RED[2]), 255]
                };
                out.set(x, y, q);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHITE: [u8; 4] = [255, 255, 255, 255];
    const BLACK: [u8; 4] = [0, 0, 0, 255];

    #[test]
    fn same_picture_no_boxes() {
        let a = Image::filled(100, 60, WHITE);
        let mut b = a.clone();
        // Within tolerance: JPEG-like noise.
        b.fill(
            Rect {
                x: 10,
                y: 10,
                w: 5,
                h: 5,
            },
            [240, 250, 255, 255],
        );
        let d = compare_images(&a, &b);
        assert!(d.is_empty(), "{d}");
        assert_eq!(d.changed_pixels, 0);
    }

    #[test]
    fn boxes_cover_changes_and_join_near_ones() {
        let a = Image::filled(200, 100, WHITE);
        let mut b = a.clone();
        // Two words of one line, 10 px apart: one box.
        b.fill(
            Rect {
                x: 20,
                y: 20,
                w: 30,
                h: 10,
            },
            BLACK,
        );
        b.fill(
            Rect {
                x: 60,
                y: 20,
                w: 30,
                h: 10,
            },
            BLACK,
        );
        // Far away: its own box.
        b.fill(
            Rect {
                x: 150,
                y: 80,
                w: 10,
                h: 10,
            },
            BLACK,
        );
        let d = compare_images(&a, &b);
        assert_eq!(
            d.to_string(),
            "visual 3.50% of 200x100 80x16+16+16 16x16+144+80\n"
        );
        assert!(d.boxes[0].contains(&Rect {
            x: 20,
            y: 20,
            w: 70,
            h: 10
        }));
        let png = highlight(&b, &d).to_png();
        let back = Image::from_png(&png).unwrap();
        assert_eq!((back.width, back.height), (200, 100));
        assert_eq!(back.at(16, 16), Some([230, 20, 40, 255]), "outline");
        assert_eq!(back.at(0, 0), Some(WHITE), "outside boxes untouched");
    }

    #[test]
    fn taller_page_counts_the_new_part() {
        let a = Image::filled(64, 40, WHITE);
        let b = Image::filled(64, 56, WHITE);
        let d = compare_images(&a, &b);
        assert_eq!(
            d.boxes,
            vec![Rect {
                x: 0,
                y: 40,
                w: 64,
                h: 16
            }]
        );
        assert!(Image::from_png(b"not a png").is_err());
    }
}
